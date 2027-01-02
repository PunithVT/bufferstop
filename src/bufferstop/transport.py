"""Connections to the tool servers and from the agent."""

import asyncio
import codecs
import errno
import hmac
import logging
import os
import re
import shutil
import site
import socket
import sys
import threading
from collections.abc import AsyncIterator, Callable, Container, Iterable, Iterator
from contextlib import AsyncExitStack, asynccontextmanager, contextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TextIO

import anyio
import httpx2
import uvicorn
from anyio.abc import TaskGroup, TaskStatus
from mcp import Client, StdioServerParameters
from mcp.client.oauth import AuthorizationRequiredError
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.shared.exceptions import ConnectionClosedError, SessionNotFoundError
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from bufferstop.api_client import check_url
from bufferstop.http_client import MAX_MESSAGE, LimitedClient
from bufferstop.proxy.questions import FORMS_ONLY, QuestionRouter
from bufferstop.proxy.upstream import (
    ONLY_SERVER,
    ToolClient,
    ToolServers,
    Upstream,
)
from bufferstop.sandbox import Sandbox
from bufferstop.servers import ServerConfig, Servers
from bufferstop.sign_in import stored_sign_in
from bufferstop.tokens import AGENT_TOKEN, ConfigError, read_token

LOOPBACK = "127.0.0.1"
_SLOW = 10  # Seconds before a server that is still starting is named.
_RECONNECT_TIMEOUT = 60
_END_TIMEOUT = 5


logger = logging.getLogger(__name__)


class UpstreamError(Exception):
    """A tool server could not be reached. The message holds nothing the server sent."""

    def __init__(self, server: str = ONLY_SERVER) -> None:
        super().__init__(f"{describe(server)} did not answer or closed the connection")


class SignInNeededError(UpstreamError):
    """There is no stored token, or the tool server does not accept it any more."""

    def __init__(self, server: str = ONLY_SERVER) -> None:
        Exception.__init__(
            self,
            f"{describe(server)} needs you to sign in. Start Bufferstop once with --sign-in and "
            "the same server, but without --policy",
        )


def describe(server: str) -> str:
    return "the tool server" if server == ONLY_SERVER else f"the tool server '{server}'"


@asynccontextmanager
async def connect_servers(
    servers: Servers, asking: Container[str] = (), longest_call: int = 0
) -> AsyncIterator[ToolServers]:
    """Connect to every tool server, or to none: a missing one is reported at the start.

    Only the servers in `asking` are told that they can ask a question during a call.
    `longest_call` is how many seconds the policy gives the slowest tool.
    """
    async with AsyncExitStack() as stack:
        connected = {}
        for name, server in servers.items():
            # No time limit: the first start may have to download the server.
            notice = asyncio.get_running_loop().call_later(
                _SLOW, logger.warning, "Still waiting for %s to answer", describe(name)
            )
            try:
                connected[name] = await stack.enter_async_context(
                    _connect(name, server, name in asking, longest_call)
                )
            finally:
                notice.cancel()
        yield ToolServers(connected)


@asynccontextmanager
async def _connect(
    name: str, config: ServerConfig, asks: bool, longest_call: int
) -> AsyncIterator[Upstream]:
    """Start the tool server as a process, or connect to it over Streamable HTTP."""
    questions = QuestionRouter() if asks else None

    def client_for(transport: Any) -> Client:
        if questions is None:
            return Client(transport)
        return Client(
            transport, elicitation_callback=questions, elicitation_capabilities=FORMS_ONLY
        )

    opened = _process(config) if config.url is None else _http(config, longest_call)
    async with opened as transport:
        failed: Exception | None = None
        async with anyio.create_task_group() as tasks:
            upstream = ReconnectingUpstream(lambda: client_for(transport()), tasks, name, questions)
            try:
                async with upstream.session():
                    pass  # Report a server that does not work before serving the agent.
            except Exception as exc:
                failed = exc
            else:
                yield upstream
            tasks.cancel_scope.cancel()
        if failed is not None:
            raise failed  # Here, because the task group would put it into a group.


@asynccontextmanager
async def _process(config: ServerConfig) -> AsyncIterator[Callable[[], Any]]:
    """Yields what starts the server. Each start uses the command that was checked at first."""
    command = list(config.command)
    if config.sandbox is not None:
        command = config.sandbox.wrap(command)
    _check_program(command[0])
    server = StdioServerParameters(
        command=command[0],
        args=command[1:],
        env={name: os.environ[name] for name in config.env},
    )
    if config.sandbox is None:
        yield lambda: server
        return
    with _separate_errors() as errors:
        yield lambda: stdio_client(server, errlog=errors)


@asynccontextmanager
async def _http(config: ServerConfig, longest_call: int) -> AsyncIterator[Callable[[], Any]]:
    assert config.url is not None  # noqa: S101 - for the type checker
    url, loopback = check_url(config.url, "the tool server URL")
    headers = {}
    if config.token_env is not None:
        headers["Authorization"] = f"Bearer {os.environ[config.token_env]}"
    async with LimitedClient(
        headers=headers,
        auth=None if config.sign_in is None else stored_sign_in(str(url), config.sign_in),
        # The policy's time limit must come first, because it says more about what happened.
        timeout=httpx2.Timeout(30, read=max(300, longest_call + 30)),
        # A proxy set in the environment must not see loopback traffic.
        trust_env=not loopback,
    ) as http:
        yield lambda: streamable_http_client(
            str(url),
            http_client=http,
            # A server that ignores the goodbye would otherwise delay the exit for minutes.
            terminate_on_close=False,
            # One failed request must not end the gateway: a restart forgets the session's
            # labels, so a tool server could use that to clear them.
            keep_open_on_network_error=True,
            max_sse_event_size=MAX_MESSAGE,
        )


def check_servers(servers: Servers, files: Iterable[Path]) -> None:
    """Report mistakes before anything is started. `files` are the gateway's own."""
    own = tuple(files)
    for name, server in servers.items():
        others = [other for each, other in servers.items() if each != name]
        try:
            server.check()
            if server.sandbox is not None:
                server.sandbox.wrap(list(server.command))
                _check_sandbox(server.sandbox, own, "--allow-write" if not name else "write")
                _check_others(server.sandbox, others)
        except ConfigError as exc:
            if name == ONLY_SERVER:
                raise
            raise ConfigError(f"server '{name}': {exc}") from exc


def _check_others(sandbox: Sandbox, others: Iterable[ServerConfig]) -> None:
    """One server must not be able to take over another, which may be allowed more."""
    for other in others:
        for path in other.programs():
            if sandbox.can_change(path) or sandbox.find_linked([str(path)]):
                raise ConfigError(f"write must not include {path}, which starts another server")
        shared = other.sandbox
        for path in (*shared.read, *shared.write) if shared is not None else ():
            if sandbox.can_replace(path):
                # It could put a link there, which the next start would then share.
                raise ConfigError(
                    f"write must not hold {path}, which is shared with another server"
                )


def _check_sandbox(sandbox: Sandbox, files: tuple[Path, ...], option: str) -> None:
    package, library = Path(__file__).parent, Path(os.__file__).parent
    own = (*files, package, library)
    python = (sys.prefix, sys.base_prefix, sys.base_exec_prefix, sys.executable)
    for path in (*own, *map(Path, python)):
        if sandbox.can_change(path):
            raise ConfigError(f"{option} must not include {path}, which protects the gateway")
    # The gateway runs the code in these folders. Without a virtual environment the prefix can
    # be /usr, which also holds ordinary data.
    code = [package.parent, library]
    if sys.prefix != sys.base_prefix:
        code.append(Path(sys.prefix))
    cache = [Path(sys.pycache_prefix)] if sys.pycache_prefix else []
    for folder in sandbox.write:
        for path in code + cache:
            if Sandbox(write=(path,)).can_change(folder):
                raise ConfigError(f"{option} must not be inside {path}, which the gateway runs")
        if _hides_module(folder):
            raise ConfigError(f"{option} {folder} would replace a Python module of that name")
    modules = [file for module in [*sys.modules.values()] if (file := _file_of(module))]
    for name in (*sys.path, *modules, *map(str, cache), *_loaded_later()):
        if sandbox.can_change(Path(name)):
            raise ConfigError(f"{option} must not include {name or '.'}, used by the gateway")
    # uv installs packages as hard links to its cache, so a file can have a second name.
    names = [
        os.path.join(top, name)
        for path in code
        for top, _, names in os.walk(path)
        for name in names
    ]
    names += [*modules, *map(str, own)]
    if linked := sandbox.find_linked(names):
        raise ConfigError(
            f"{option} includes {linked[1]}, which is the same file as {linked[0]}, used by "
            "the gateway. uv links such files from its cache into every virtual environment."
        )


def _loaded_later() -> Iterator[str]:
    """Places that the next start would load code from, although this one may not have."""
    if site.ENABLE_USER_SITE:  # Python leaves it out of its path while it does not exist.
        yield site.getusersitepackages()
    for variable in ("LD_LIBRARY_PATH", "LD_PRELOAD", "LD_AUDIT"):
        if value := os.environ.get(variable):
            yield from re.split("[:; ]", value)


def _hides_module(folder: Path) -> bool:
    """Whether Python could import it in place of a module that the gateway uses."""
    place = os.path.realpath(folder)
    name = os.path.basename(place).split(".")[0]
    used = sys.stdlib_module_names | {module.split(".")[0] for module in sys.modules}
    return name in used and os.path.dirname(place) in map(os.path.realpath, sys.path)


def _file_of(module: object) -> str | None:
    file = getattr(module, "__file__", None)
    return file if isinstance(file, str) else None


@contextmanager
def _separate_errors() -> Iterator[TextIO]:
    """Give the server a pipe for its errors, and copy them to ours.

    With our own stderr it could read what is typed in the terminal, or empty a log file.
    """
    source, target = os.pipe()

    def copy() -> None:
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        with open(source, "rb", buffering=0) as errors:
            while chunk := errors.read(4096):
                # Without control characters, which could change what a terminal shows.
                text = decoder.decode(chunk)
                sys.stderr.write("".join(c for c in text if c in "\n\t" or c.isprintable()))
                sys.stderr.flush()

    copier = threading.Thread(target=copy, daemon=True)
    copier.start()
    with open(target, "w", encoding="utf-8") as errors:
        yield errors
    copier.join(2)


class ReconnectingUpstream:
    """Connects again when a server has forgotten the session, and starts a crashed one again.

    The failed call is not repeated, because it may have had an effect. The next one works.
    """

    def __init__(
        self,
        connect: Callable[[], Client],
        tasks: TaskGroup,
        name: str = ONLY_SERVER,
        questions: QuestionRouter | None = None,
    ) -> None:
        self.questions = questions
        self._connect = connect
        self._name = name
        self._tasks = tasks
        self._lock = anyio.Lock()
        self._current: _Connection | None = None
        self._was_connected = False

    @asynccontextmanager
    async def session(self) -> AsyncIterator[ToolClient]:
        connection = await self._join()
        try:
            yield connection.client
        except (SessionNotFoundError, ConnectionClosedError):
            self._retire(connection)
            raise
        except AuthorizationRequiredError:
            logger.warning("%s", SignInNeededError(self._name))
            raise
        finally:
            connection.users -= 1
            self._close_if_unused(connection)

    async def _join(self) -> "_Connection":
        async with self._lock:
            if self._current is None:
                if self._was_connected:
                    logger.warning("Connecting to %s again", describe(self._name))
                # The first start has no limit, because it may have to download the server.
                with anyio.fail_after(_RECONNECT_TIMEOUT if self._was_connected else None):
                    self._current = await self._tasks.start(self._hold)
                self._was_connected = True
            self._current.users += 1
            return self._current

    def _retire(self, connection: "_Connection") -> None:
        """New calls connect again. Calls that are still running keep the old connection."""
        connection.retired = True
        if self._current is connection:
            self._current = None

    def _close_if_unused(self, connection: "_Connection") -> None:
        if connection.retired and connection.users == 0:
            connection.done.set()

    async def _hold(self, *, task_status: TaskStatus["_Connection"]) -> None:
        """Keep one connection open. It must be opened and closed by the same task."""
        connection = None
        try:
            async with _opened(self._connect(), self._name) as client:
                connection = _Connection(client)
                task_status.started(connection)
                await connection.done.wait()
        except Exception as exc:
            if connection is None:
                raise
            logger.warning(
                "The connection to %s ended (%s)", describe(self._name), type(exc).__name__
            )
            self._retire(connection)


@dataclass(eq=False)
class _Connection:
    client: Client
    done: anyio.Event = field(default_factory=anyio.Event)
    users: int = 0
    retired: bool = False


@asynccontextmanager
async def _opened(client: Client, name: str) -> AsyncIterator[Client]:
    """Like the client's own context, but a failed handshake raises UpstreamError or OSError."""
    async with AsyncExitStack() as stack:
        try:
            opened = await stack.enter_async_context(client)
        except OSError:
            raise
        except AuthorizationRequiredError:
            raise SignInNeededError(name) from None
        except Exception:  # Also malformed answers, whose errors quote the server.
            raise UpstreamError(name) from None
        yield opened


async def serve_agent(proxy: Server[Any], port: int | None) -> None:
    if port is None:
        await _serve_stdio(proxy)
        return
    app = RequireToken(
        proxy.streamable_http_app(host=LOOPBACK), read_token(os.environ, AGENT_TOKEN)
    )
    # Bound here, so that a port in use is an ordinary error.
    with _listen(port) as listener:
        config = uvicorn.Config(
            app,
            log_level="warning",
            proxy_headers=False,
            server_header=False,
            timeout_graceful_shutdown=5,
        )
        await uvicorn.Server(config).serve(sockets=[listener])


async def _serve_stdio(proxy: Server[Any]) -> None:
    with _stdin_that_can_end() as (stdin, end):

        async def serve() -> None:
            async with stdio_server(stdin) as (read, write):
                await proxy.run(read, write, proxy.create_initialization_options())

        serving = asyncio.ensure_future(serve())
        try:
            await asyncio.shield(serving)
        except asyncio.CancelledError:
            end()
            with anyio.CancelScope(shield=True):
                await asyncio.wait([serving], timeout=_END_TIMEOUT)
                if serving.cancel():
                    await asyncio.wait([serving], timeout=_END_TIMEOUT)
            raise


@contextmanager
def _stdin_that_can_end() -> Iterator[tuple[anyio.AsyncFile[str] | None, Callable[[], None]]]:
    """Yield stdin, and what makes it look closed.

    A thread that waits for input cannot be interrupted. Without this, a gateway that is told to
    stop would wait until the agent closes the connection.
    """
    if sys.platform == "win32":  # Nothing there asks a program to stop like SIGTERM does.
        yield None, lambda: None
        return
    ours, theirs = socket.socketpair()

    def copy() -> None:
        with suppress(OSError):  # The gateway is stopping.
            while chunk := os.read(0, 65536):
                theirs.sendall(chunk)
        end()

    def end() -> None:
        with suppress(OSError):
            theirs.shutdown(socket.SHUT_RDWR)

    threading.Thread(target=copy, name="bufferstop-stdin", daemon=True).start()
    with ours, ours.makefile("r", encoding="utf-8", errors="replace", newline="\n") as stdin:
        try:
            yield anyio.wrap_file(stdin), end
        finally:
            end()


def _listen(port: int) -> socket.socket:
    try:
        return socket.create_server((LOOPBACK, port))
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:  # Windows says it in other words.
            raise OSError(exc.errno, f"port {port} is already in use") from None
        raise


def _check_program(program: str) -> None:
    """Windows does not say which program it could not find."""
    if sys.platform == "win32" and shutil.which(program) is None:
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), program)


class RequireToken:
    """Refuses every request without the agent's token, before reading its body."""

    def __init__(self, app: ASGIApp, token: str) -> None:
        self._app = app
        self._expected = token.encode()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "lifespan" and not self._is_allowed(scope):
            refused = JSONResponse(
                {"error": "Invalid or missing token"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
            await refused(scope, receive, send)
            return
        await self._app(scope, receive, send)

    def _is_allowed(self, scope: Scope) -> bool:
        if scope["type"] != "http":
            return False
        given = [value for name, value in scope["headers"] if name == b"authorization"]
        if len(given) != 1:
            return False
        scheme, _, token = given[0].partition(b" ")
        return scheme.lower() == b"bearer" and hmac.compare_digest(token, self._expected)
