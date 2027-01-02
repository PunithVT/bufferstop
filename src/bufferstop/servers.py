"""Which tool servers the gateway starts or connects to, from the command line or a file."""

import argparse
import os
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    model_validator,
)
from yaml import YAMLError

from bufferstop.api_client import check_url
from bufferstop.policy import Policy, read_yaml
from bufferstop.proxy.upstream import ONLY_SERVER, SEPARATOR, split_name
from bufferstop.sandbox import Sandbox
from bufferstop.tokens import ConfigError


@dataclass(frozen=True)
class ServerConfig:
    """One tool server: a command to start, or a URL to connect to."""

    command: tuple[str, ...] = ()
    env: tuple[str, ...] = ()
    url: str | None = None
    token_env: str | None = None
    sandbox: Sandbox | None = None
    sign_in: Path | None = None  # The folder that holds the tokens.

    def check(self) -> None:
        """Report mistakes before anything is started. Messages never contain a value."""
        names = [*self.env, *([self.token_env] if self.token_env is not None else [])]
        if any(name.upper().startswith("BUFFERSTOP_") for name in names):
            raise ConfigError("Bufferstop's own settings cannot be passed to the tool server")
        if missing := [name for name in names if name not in os.environ]:
            raise ConfigError(f"environment variables not set: {', '.join(missing)}")
        if self.url is not None:
            check_url(self.url, "the tool server URL")
        if self.token_env is not None:
            token = os.environ[self.token_env]
            if not token or not all("!" <= char <= "~" for char in token):
                raise ConfigError(f"{self.token_env} must be ASCII characters without spaces")

    def programs(self) -> Iterator[Path]:
        """The files the server is started from, as far as the command names them."""
        for folder in os.get_exec_path() if self.command and "/" not in self.command[0] else [""]:
            if self.command and os.path.isfile(path := os.path.join(folder, self.command[0])):
                yield Path(path)
                break
        for argument in self.command[1:]:
            if argument.endswith(_CODE) and os.path.isfile(argument):
                yield Path(argument)


Servers = Mapping[str, ServerConfig]  # By name. ONLY_SERVER is one without a name.

_CODE = (".py", ".pyz", ".js", ".mjs", ".cjs", ".ts", ".sh", ".rb", ".jar")


def _expand(text: str) -> str:
    """There is no shell that would do this."""
    return os.path.expanduser(text) if text.startswith("~/") else text


_Word = Annotated[str, AfterValidator(_expand)]
_Path = Annotated[Path, AfterValidator(Path.expanduser)]
# Without an underscore, so that the separator after it is never ambiguous. Short, because
# many agents refuse tool names of more than 64 characters.
_Name = Annotated[str, StringConstraints(pattern=r"^[a-z0-9]([a-z0-9-]{0,18}[a-z0-9])?$")]


class _SandboxEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    read: tuple[_Path, ...] = ()
    write: tuple[_Path, ...] = ()
    network: bool = Field(default=False, strict=True)


class _ServerEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    command: tuple[_Word, ...] = ()
    env: tuple[str, ...] = ()
    url: str | None = None
    token_env: str | None = None
    sign_in: bool = Field(default=False, strict=True)
    sandbox: _SandboxEntry | None = None

    @model_validator(mode="after")
    def _must_fit_together(self) -> Self:
        if (self.url is None) == (not self.command):
            raise ValueError("give either a command or a url")
        if self.url is not None and (self.env or self.sandbox is not None):
            raise ValueError("env and sandbox only work with a command")
        if self.url is None and self.token_env is not None:
            raise ValueError("token_env needs a url")
        if self.sign_in and (self.url is None or self.token_env is not None):
            raise ValueError("sign_in needs a url, and no token_env")
        # An empty value is easily left behind, and would silently switch the sandbox off.
        if "sandbox" in self.model_fields_set and self.sandbox is None:
            raise ValueError("sandbox is empty: write {} to share nothing, or remove it")
        return self


class _ServersFile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: Literal[1]
    servers: dict[_Name, _ServerEntry] = Field(min_length=1)


def load_servers(path: Path, tokens: Path | None = None) -> Servers:
    """`tokens` is the folder for servers with `sign_in`."""
    try:
        entries = _ServersFile.model_validate(read_yaml(path)).servers
    except (OSError, UnicodeError, TypeError, YAMLError, ValidationError) as exc:
        raise ConfigError(f"cannot load servers {path}: {exc}") from exc
    if any(entry.sign_in for entry in entries.values()) != (tokens is not None):
        raise ConfigError("--sign-in and sign_in: true in the servers file need each other")
    return {
        name: ServerConfig(
            command=entry.command,
            env=entry.env,
            url=entry.url,
            token_env=entry.token_env,
            sandbox=None
            if entry.sandbox is None
            else Sandbox(entry.sandbox.read, entry.sandbox.write, entry.sandbox.network),
            sign_in=tokens if entry.sign_in else None,
        )
        for name, entry in entries.items()
    }


def from_options(args: argparse.Namespace) -> Servers:
    """The one server that the command line describes."""
    sandbox = None
    if args.sandbox:
        sandbox = Sandbox(tuple(args.allow_read), tuple(args.allow_write), args.allow_network)
    server = ServerConfig(
        tuple(args.command), tuple(args.env), args.url, args.url_token_env, sandbox, args.sign_in
    )
    return {ONLY_SERVER: server}


def check_names(policy: Policy, servers: Servers) -> None:
    """A tool without a server is a mistake, and its rule would silently do nothing."""
    for tool in policy.tools:
        if split_name(tool, servers) is None:
            raise ConfigError(
                f"the policy names the tool {tool!r}, which belongs to no server. Start each tool "
                f"with its server and two underscores, as in {next(iter(servers))}{SEPARATOR}tool"
            )
