"""Command line: bufferstop --policy policy.yaml -- <tool server command>"""

import argparse
import asyncio
import logging
import os
import signal
import sys
from collections.abc import Coroutine
from importlib.metadata import version
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx2
from mcp import MCPError
from mcp.types import Tool
from pydantic import ValidationError

from bufferstop.api_client import ApiClient, check_url
from bufferstop.approval import MAX_TIMEOUT, MIN_TIMEOUT, ApiApprover, Approver
from bufferstop.audit import ApiAuditLog, AuditLog, JsonlAuditLog
from bufferstop.audit.chain import LogChangedError, own_key, parse_checkpoint
from bufferstop.audit.export import Exporter, read_headers
from bufferstop.audit.file import verify_file
from bufferstop.policy import Policy, PolicyEngine, PolicyError, load_policy
from bufferstop.policy.draft import draft_policy
from bufferstop.policy.known import known_server, known_url
from bufferstop.proxy import create_proxy
from bufferstop.proxy.results import check_description
from bufferstop.proxy.tool_lock import ToolLock, ToolLockError, load_lock, save_lock
from bufferstop.proxy.upstream import ListingError, split_name
from bufferstop.servers import Servers, check_names, from_options, load_servers
from bufferstop.shared import SharedMemory
from bufferstop.sign_in import sign_in
from bufferstop.stop import ApiStop, StopFile, StopSwitch
from bufferstop.text import clean, is_agent_name
from bufferstop.tokens import AGENT_TOKEN, GATEWAY_TOKEN, ConfigError, read_token
from bufferstop.transport import (
    LOOPBACK,
    UpstreamError,
    check_servers,
    connect_servers,
    describe,
    serve_agent,
)
from bufferstop.watch import report

DEFAULT_AUDIT_LOG = Path("bufferstop-audit.jsonl")
_LIST_ERRORS = (UpstreamError, MCPError, httpx2.HTTPError, ToolLockError, ValidationError)


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="bufferstop", description="Run MCP tool servers behind a security policy."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {version('bufferstop')}")
    parser.add_argument("--policy", type=Path, metavar="FILE", help="YAML policy file")
    parser.add_argument(
        "--draft-policy",
        type=Path,
        metavar="FILE",
        help="write a first policy for the server's tools to a new file, then exit",
    )
    parser.add_argument(
        "--watch",
        action="store_true",
        help="only log what the policy would block. This gives no protection",
    )
    parser.add_argument(
        "--watch-report",
        type=Path,
        metavar="FILE",
        help="sum up what --watch wrote to this audit file, then exit",
    )
    parser.add_argument(
        "--verify-log",
        type=Path,
        metavar="FILE",
        help="check whether entries of this audit file were changed or removed, then exit",
    )
    parser.add_argument(
        "--checkpoint",
        metavar="NUMBER:HASH",
        help="with --verify-log: what an earlier check printed",
    )
    parser.add_argument(
        "--audit-log",
        type=Path,
        help=f"audit file, without --api-url (default {DEFAULT_AUDIT_LOG})",
    )
    parser.add_argument(
        "--otlp-endpoint",
        metavar="URL",
        help="also send log entries to this OpenTelemetry endpoint, such as http://127.0.0.1:4318",
    )
    parser.add_argument(
        "--api-url",
        metavar="URL",
        help=f"send events and approvals to this Bufferstop API, using {GATEWAY_TOKEN}",
    )
    parser.add_argument(
        "--agent",
        type=_agent_name,
        metavar="NAME",
        help="name of the agent that uses this gateway, for the log and the approval page",
    )
    parser.add_argument(
        "--approval-timeout",
        type=_approval_timeout,
        default=120,
        metavar="SECONDS",
        help="how long to wait for a person, with --api-url (default 120)",
    )
    parser.add_argument(
        "--env",
        action="append",
        default=[],
        metavar="NAME",
        help="environment variable to pass to the tool server (repeatable)",
    )
    parser.add_argument(
        "--stop-file",
        type=Path,
        metavar="FILE",
        help="block every call while this file exists",
    )
    parser.add_argument(
        "--memory",
        type=Path,
        metavar="FOLDER",
        help="share what the session has touched with bufferstop-hook, which Claude Code runs",
    )
    parser.add_argument(
        "--tools-lock",
        type=Path,
        metavar="FILE",
        help="block tools that differ from this file",
    )
    parser.add_argument(
        "--update-lock",
        action="store_true",
        help="write the server's current tools to --tools-lock, then exit",
    )
    parser.add_argument(
        "--url", help="connect to a tool server over Streamable HTTP instead of starting one"
    )
    parser.add_argument(
        "--servers",
        type=Path,
        metavar="FILE",
        help="YAML file with several tool servers, which then share one session",
    )
    parser.add_argument(
        "--url-token-env",
        metavar="NAME",
        help="environment variable with the bearer token for --url",
    )
    parser.add_argument(
        "--sign-in",
        type=Path,
        metavar="FOLDER",
        help="use your sign-in to --url, kept in this folder. Without --policy or "
        "--draft-policy: sign in with the browser, then exit",
    )
    parser.add_argument(
        "--listen",
        type=_port,
        metavar="PORT",
        help=f"serve the agent at http://{LOOPBACK}:PORT/mcp instead of stdio, using {AGENT_TOKEN}",
    )
    parser.add_argument(
        "--sandbox",
        action="store_true",
        help="run the tool server without access to your files or the network (Linux)",
    )
    parser.add_argument(
        "--allow-read",
        type=Path,
        action="append",
        default=[],
        metavar="PATH",
        help="file or folder the sandbox may read (repeatable)",
    )
    parser.add_argument(
        "--allow-write",
        type=Path,
        action="append",
        default=[],
        metavar="PATH",
        help="file or folder the sandbox may read and change (repeatable)",
    )
    parser.add_argument(
        "--allow-network", action="store_true", help="let the sandbox use the network"
    )
    parser.add_argument("command", nargs="*", help="tool server command, after --")
    args = parser.parse_args(argv)
    modes = (args.policy, args.draft_policy, args.watch_report, args.verify_log)
    signing_in = args.sign_in is not None and not any(path is not None for path in modes)
    if sum(path is not None for path in modes) != 1 and not signing_in:
        parser.error("give one of: --policy, --draft-policy, --watch-report or --verify-log")
    if args.checkpoint is not None and args.verify_log is None:
        parser.error("--checkpoint needs --verify-log")
    if args.watch_report is not None or args.verify_log is not None:
        if args.command or args.url is not None or args.servers is not None:
            name = "--verify-log" if args.watch_report is None else "--watch-report"
            parser.error(f"{name} needs no tool server")
        return args
    if args.sign_in is not None and args.url is None and args.servers is None:
        parser.error("--sign-in needs --url or --servers")
    if args.sign_in is not None and args.url_token_env is not None:
        parser.error("use --sign-in or --url-token-env, not both")
    if signing_in and (args.watch or args.update_lock or args.listen is not None):
        parser.error("give --policy too, or only --sign-in and the server to sign in")
    if args.watch and (args.draft_policy is not None or args.update_lock):
        parser.error("--watch does not work with --draft-policy or --update-lock")
    if args.draft_policy is not None and args.tools_lock is not None:
        parser.error("write the tool lock after you have reviewed the policy")
    if args.api_url is not None and args.audit_log is not None:
        parser.error("use --audit-log or --api-url, not both")
    if args.api_url is not None and args.otlp_endpoint is not None:
        parser.error("with --api-url, give --otlp-endpoint to bufferstop-api instead")
    if sum((args.url is not None, bool(args.command), args.servers is not None)) != 1:
        parser.error("give one of: a tool server command, --url or --servers")
    if args.servers is not None and (args.env or args.url_token_env or args.sandbox):
        parser.error("with --servers, set env, token_env and sandbox for each server in the file")
    if args.url is not None and args.env:
        parser.error("--env only works with a tool server command")
    if args.url is None and args.url_token_env is not None:
        parser.error("--url-token-env needs --url")
    if args.sandbox and args.url is not None:
        parser.error("--sandbox only works with a tool server command")
    if not args.sandbox and (args.allow_read or args.allow_write or args.allow_network):
        parser.error("--allow-read, --allow-write and --allow-network need --sandbox")
    if args.memory is not None and (args.policy is None or args.update_lock):
        parser.error("--memory only works when the gateway serves an agent")
    if args.memory is not None and (args.watch or args.listen is not None):
        parser.error("--memory does not work with --watch or --listen")
    if args.update_lock and args.tools_lock is None:
        parser.error("--update-lock needs --tools-lock")
    if args.stop_file is not None and not args.stop_file.parent.is_dir():
        parser.error("the folder of --stop-file does not exist")
    return args


def _agent_name(value: str) -> str:
    if not is_agent_name(value):
        raise argparse.ArgumentTypeError(
            "must have up to 40 lower-case letters, digits and hyphens"
        )
    return value


def _port(value: str) -> int:
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("must be from 1 to 65535")
    return port


def _load_servers(args: argparse.Namespace, policy: Policy | None) -> Servers:
    """Read which servers to use, and report mistakes before anything is started."""
    servers = (
        from_options(args) if args.servers is None else load_servers(args.servers, args.sign_in)
    )
    if policy is not None:
        check_names(policy, servers)
    files = [args.policy, args.draft_policy, args.servers, args.tools_lock, args.stop_file]
    files += [args.memory, args.sign_in]
    if args.api_url is None and not args.update_lock and policy is not None:
        files.append(args.audit_log or DEFAULT_AUDIT_LOG)
    check_servers(servers, [file for file in files if file is not None])
    if args.listen is not None:
        read_token(os.environ, AGENT_TOKEN)
    return servers


def _approval_timeout(value: str) -> int:
    seconds = int(value)
    if not MIN_TIMEOUT <= seconds <= MAX_TIMEOUT:
        raise argparse.ArgumentTypeError(f"must be from {MIN_TIMEOUT} to {MAX_TIMEOUT}")
    return seconds


async def _list_tools(servers: Servers) -> list[Tool]:
    tools: list[Tool] | None = None
    failed: list[str] = []
    problem = ""
    try:
        async with connect_servers(servers) as upstream:
            tools, errors = await upstream.list_tools()
            failed = [*errors]
    except* _LIST_ERRORS as group:  # The client can wrap errors in a group.
        logging.getLogger(__name__).debug("Listing failed", exc_info=group)
        first = _first(group)
        problem = str(first if isinstance(first, UpstreamError) else UpstreamError())
    if failed:
        # Leaving its tools out would block them all, and would look like a reviewed change.
        raise ListingError(f"{describe(failed[0])} failed to list its tools")
    if tools is None:
        raise ListingError(f"the tool server failed to list its tools: {problem}")
    return tools


async def _sign_in(servers: Servers) -> None:
    for name, server in servers.items():
        if server.url is not None and server.sign_in is not None:
            url = str(check_url(server.url, "the tool server URL")[0])
            await sign_in(url, server.sign_in)
            print(f"Signed in to {describe(name)}.")


async def _draft_policy(path: Path, servers: Servers) -> None:
    tools = await _list_tools(servers)
    known = {
        name: known_server(server.command, server.env)
        if server.url is None
        else known_url(
            server.url, signed_in=server.token_env is not None or server.sign_in is not None
        )
        for name, server in servers.items()
    }
    text = draft_policy(tools, servers, {name: it for name, it in known.items() if it is not None})
    try:
        with path.open("x", encoding="utf-8") as file:
            file.write(text)
    except FileExistsError:
        raise PolicyError(f"{path} already exists, so it was left as it is") from None
    print(f"Drafted a policy for {len(tools)} tools in {path}. Review it, then use it with:")
    print(f"  --policy {path} --watch   to log what it would block, without blocking anything")
    print(f"  --policy {path}           to enforce it")


async def _update_lock(args: argparse.Namespace, policy: Policy, servers: Servers) -> None:
    engine = PolicyEngine(policy)
    tools = [tool for tool in await _list_tools(servers) if engine.is_visible(tool.name)]
    save_lock(args.tools_lock, tools)
    print(f"Locked {len(tools)} tools in {args.tools_lock}. Review the file before you use it.")
    for tool in tools:
        if check_description(tool, engine) is not None:
            print(f"Warning: {clean(tool.name)} seems to contain instructions for the agent.")


async def _serve(
    args: argparse.Namespace,
    policy: Policy,
    servers: Servers,
    lock: ToolLock | None,
    audit: AuditLog,
    approver: Approver | None = None,
    switches: tuple[StopSwitch, ...] = (),
) -> None:
    if args.stop_file is not None:
        switches = (*switches, StopFile(args.stop_file))
    found = [split_name(name, servers) for name, tool in policy.tools.items() if tool.may_ask]
    asking = {server[0] for server in found if server is not None}
    async with connect_servers(servers, asking, policy.longest_call) as upstream:
        proxy = create_proxy(
            upstream,
            PolicyEngine(policy),
            audit,
            approver,
            lock=lock,
            switches=switches,
            watch=args.watch,
            memory=None if args.memory is None else SharedMemory(args.memory),
        )
        await serve_agent(proxy, args.listen)


async def _serve_with_file(
    args: argparse.Namespace,
    policy: Policy,
    servers: Servers,
    lock: ToolLock | None,
    audit: JsonlAuditLog,
    exporter: Exporter | None,
) -> None:
    try:
        await _serve(args, policy, servers, lock, audit)
    finally:
        audit.close()
        if exporter is not None:
            exporter.close()


async def _serve_with_api(
    args: argparse.Namespace,
    policy: Policy,
    servers: Servers,
    lock: ToolLock | None,
    client: ApiClient,
    session: str,
) -> None:
    approver = ApiApprover(client, session, args.approval_timeout, agent=args.agent)
    try:
        audit = ApiAuditLog(client, session, args.agent)
        await _serve(args, policy, servers, lock, audit, approver, (ApiStop(client),))
    finally:
        await client.close()


async def _until_terminated(work: Coroutine[Any, Any, None]) -> None:
    """Treat a request to stop like Ctrl+C, so that tool servers and the log are closed properly."""
    task = asyncio.current_task()
    if sys.platform != "win32" and task is not None:
        asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, task.cancel)
    await work


def _run_once(work: Coroutine[Any, Any, None]) -> int:
    try:
        asyncio.run(work)
    except KeyboardInterrupt:
        return 130
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    # stdout carries the MCP protocol, so logs must go to stderr.
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    session = uuid4().hex
    try:
        if args.watch_report is not None:
            print(report(args.watch_report))
            return 0
        if args.verify_log is not None:
            checkpoint = parse_checkpoint(args.checkpoint) if args.checkpoint else None
            print(verify_file(args.verify_log, own_key(), checkpoint))
            return 0
        if args.draft_policy is not None:
            if args.draft_policy.exists():
                raise PolicyError(f"{args.draft_policy} already exists, so it was left as it is")
            servers = _load_servers(args, None)
            return _run_once(_draft_policy(args.draft_policy, servers))
        if args.policy is None:
            return _run_once(_sign_in(_load_servers(args, None)))
        policy = load_policy(args.policy)
        servers = _load_servers(args, policy)
        if args.update_lock:
            return _run_once(_update_lock(args, policy, servers))
        if args.memory is not None:
            SharedMemory(args.memory)  # Report a mistake before anything is started.
        if args.watch:
            print("bufferstop: watch only, nothing in the policy is enforced", file=sys.stderr)
        lock = load_lock(args.tools_lock) if args.tools_lock is not None else None
        if args.api_url is not None:
            client = ApiClient(args.api_url, read_token(os.environ, GATEWAY_TOKEN))
            run = _serve_with_api(args, policy, servers, lock, client, session)
        else:
            exporter = None
            if args.otlp_endpoint is not None:
                exporter = Exporter(args.otlp_endpoint, read_headers(os.environ))
            audit = JsonlAuditLog(
                args.audit_log or DEFAULT_AUDIT_LOG,
                session,
                watch=args.watch,
                key=own_key(),
                export=None if exporter is None else exporter.add,
                agent=args.agent,
            )
            run = _serve_with_file(args, policy, servers, lock, audit, exporter)
    except LogChangedError as exc:
        print(f"bufferstop: the log was changed: {exc}", file=sys.stderr)
        return 1
    except (PolicyError, ToolLockError, ConfigError, ListingError, OSError) as exc:
        print(f"bufferstop: {exc}", file=sys.stderr)
        return 2
    problem = ""
    try:
        asyncio.run(_until_terminated(run))
    except* KeyboardInterrupt:
        return_code = 130
    except* asyncio.CancelledError:
        return_code = 143  # What a shell reports for a program that was told to stop.
    except* OSError as failed:
        return_code, problem = 2, str(_first(failed))
    except* (UpstreamError, MCPError, httpx2.HTTPError) as failed:
        error = _first(failed)
        return_code = 2
        problem = str(error if isinstance(error, UpstreamError) else UpstreamError())
    else:
        return_code = 0
    if problem:
        print(f"bufferstop: {problem}", file=sys.stderr)
    return return_code


def _first(group: BaseExceptionGroup[Any]) -> BaseException:
    error = group.exceptions[0]
    return _first(error) if isinstance(error, BaseExceptionGroup) else error


if __name__ == "__main__":
    sys.exit(main())
