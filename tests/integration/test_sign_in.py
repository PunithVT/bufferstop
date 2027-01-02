"""Browser sign-in to a tool server, with a real OAuth server and a stand-in for the browser."""

import asyncio
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

import pytest
from conftest import ROOT
from mcp import Client, StdioServerParameters
from mcp.client.stdio import stdio_client
from test_http import free_port, wait_for

SERVER = """
import secrets, sys, time
from pathlib import Path
import uvicorn
from mcp.server.auth.provider import (
    AccessToken, AuthorizationCode, RefreshToken, construct_redirect_uri)
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions
from mcp.server.mcpserver import MCPServer
from mcp.shared.auth import OAuthToken

port, folder = int(sys.argv[1]), Path(sys.argv[2])
base = f"http://127.0.0.1:{port}"

class Provider:
    clients, codes, access, refresh = {}, {}, {}, {}
    async def get_client(self, client_id): return self.clients.get(client_id)
    async def register_client(self, client): self.clients[client.client_id] = client
    async def authorize(self, client, params):
        uri = str(params.redirect_uri)
        if (folder / "decline").exists():
            return construct_redirect_uri(uri, error="access_denied", state=params.state, iss=base)
        code = AuthorizationCode(
            code=secrets.token_hex(), scopes=params.scopes or [], expires_at=time.time() + 60,
            client_id=client.client_id, code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri, resource=params.resource,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly)
        self.codes[code.code] = code
        return construct_redirect_uri(uri, code=code.code, state=params.state, iss=base)
    def issue(self, client, scopes, resource):
        access, refresh = secrets.token_hex(), secrets.token_hex()
        self.access[access] = AccessToken(
            token=access, client_id=client.client_id, scopes=scopes, resource=resource)
        self.refresh[refresh] = RefreshToken(
            token=refresh, client_id=client.client_id, scopes=scopes, resource=resource)
        return OAuthToken(access_token=access, refresh_token=refresh, expires_in=3600)
    async def load_authorization_code(self, client, code): return self.codes.get(code)
    async def exchange_authorization_code(self, client, code):
        return self.issue(client, code.scopes, code.resource)
    async def load_refresh_token(self, client, token):
        return None if (folder / "revoked").exists() else self.refresh.get(token)
    async def exchange_refresh_token(self, client, token, scopes):
        (folder / "renewed").touch()
        return self.issue(client, scopes, token.resource)
    async def load_access_token(self, token):
        if (folder / "expired").exists():
            (folder / "expired").unlink()
            self.access.clear()
        return None if (folder / "revoked").exists() else self.access.get(token)
    async def revoke_token(self, token): pass

server = MCPServer("crm", auth_server_provider=Provider(), auth=AuthSettings(
    issuer_url=base, resource_server_url=f"{base}/mcp",
    client_registration_options=ClientRegistrationOptions(enabled=True)))

@server.tool()
def read_customer(customer_id: str) -> str:
    return f"Customer {customer_id}"

uvicorn.run(server.streamable_http_app(), port=port, log_level="error")
"""
POLICY = "version: 1\ntools:\n  read_customer: {action: allow, labels: [private]}\n"


class Service:
    def __init__(self, port: int, folder: Path) -> None:
        self.url, self.folder = f"http://127.0.0.1:{port}/mcp", folder


@pytest.fixture
def service(tmp_path: Path) -> Iterator[Service]:
    port, folder = free_port(), tmp_path / "service"
    folder.mkdir()
    (tmp_path / "policy.yaml").write_text(POLICY)
    process = subprocess.Popen([sys.executable, "-c", SERVER, str(port), str(folder)])  # noqa: S603
    try:
        wait_for(port, process)
        yield Service(port, folder)
    finally:
        process.terminate()
        process.wait(10)


def command(*options: str) -> list[str]:
    return [sys.executable, "-m", "bufferstop.main", *options]


def visit(url: str) -> str:
    """What the browser does. The stand-in service agrees at once, without a page."""
    with urllib.request.urlopen(url, timeout=10) as answer:  # noqa: S310
        text: str = answer.read().decode()
        return text


def sign_in(tmp_path: Path, *options: str) -> tuple[int, str, str]:
    """Returns the exit code, the output, and the address of the sign-in page."""
    env = os.environ | {"BROWSER": "true", "NO_PROXY": "127.0.0.1"}
    process = subprocess.Popen(  # noqa: S603
        command("--sign-in", "tokens", *options),
        cwd=tmp_path, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )  # fmt: skip
    assert process.stdout is not None and process.stderr is not None
    watchdog = threading.Timer(30, process.kill)
    watchdog.start()
    page, errors = "", ""
    for line in process.stderr:
        errors += line
        if found := re.search(r"authorize the application: (\S+)", line):
            page = found[1]
            visit(page)
    output = process.stdout.read()
    watchdog.cancel()
    return process.wait(), output + errors, page


def ask(tmp_path: Path, service: Service, *steps: str) -> list[str]:
    """Calls the tool once, and once more after each step, which is a file for the service."""
    options = ["--policy", "policy.yaml", "--sign-in", "tokens", "--url", service.url]
    log = tmp_path / "gateway.log"

    async def go() -> list[str]:
        server = StdioServerParameters(
            command=sys.executable, args=command(*options)[1:], cwd=tmp_path, env=dict(os.environ)
        )
        with log.open("w") as errors:
            async with Client(stdio_client(server, errlog=errors)) as agent:
                answers = []
                for step in ("", *steps):
                    if step:
                        (service.folder / step).touch()
                    result = await agent.call_tool("read_customer", {"customer_id": "7"})
                    answers.append(result.content[0].text)
                return answers

    return asyncio.run(asyncio.wait_for(go(), 40))


def test_signing_in_once_is_enough(tmp_path: Path, service: Service) -> None:
    code, output, page = sign_in(tmp_path, "--url", service.url)
    assert code == 0 and "Signed in to the tool server." in output, output
    asked = parse_qs(urlsplit(page).query)
    assert asked["code_challenge_method"] == ["S256"] and asked["resource"] == [service.url]
    if sys.platform != "win32":
        assert (tmp_path / "tokens/oauth.sqlite3").stat().st_mode & 0o077 == 0
    # The second answer needs a new token, which takes no browser.
    assert ask(tmp_path, service, "expired") == ["Customer 7", "Customer 7"]
    assert (service.folder / "renewed").exists()


def test_a_withdrawn_sign_in_says_what_to_do(tmp_path: Path, service: Service) -> None:
    sign_in(tmp_path, "--url", service.url)
    first, second = ask(tmp_path, service, "revoked")
    assert first == "Customer 7" and "Customer" not in second
    assert "needs you to sign in" in (tmp_path / "gateway.log").read_text()


def test_the_gateway_itself_never_opens_a_sign_in_page(tmp_path: Path, service: Service) -> None:
    start = time.monotonic()
    options = ["--policy", "policy.yaml", "--sign-in", "tokens", "--url", service.url]
    done = subprocess.run(  # noqa: S603
        command(*options), cwd=tmp_path, capture_output=True, text=True, timeout=30
    )
    assert done.returncode == 2 and "needs you to sign in" in done.stderr
    assert "authorize" not in done.stderr and "Traceback" not in done.stderr
    assert time.monotonic() - start < 20


def test_declining_is_reported(tmp_path: Path, service: Service) -> None:
    (service.folder / "decline").touch()
    code, output, _ = sign_in(tmp_path, "--url", service.url)
    assert code == 2 and "it was declined" in output and "Traceback" not in output


def test_one_of_several_servers(tmp_path: Path, service: Service) -> None:
    entry = {"url": service.url, "sign_in": True}
    demo = {"command": [sys.executable, str(ROOT / "examples/demo_tools/server.py")]}
    servers = {"version": 1, "servers": {"crm": entry, "demo": demo}}
    (tmp_path / "servers.yaml").write_text(json.dumps(servers))
    code, output, _ = sign_in(tmp_path, "--servers", "servers.yaml")
    assert code == 0 and "Signed in to the tool server 'crm'." in output, output
    options = ["--sign-in", "tokens", "--servers", "servers.yaml", "--draft-policy", "new.yaml"]
    done = subprocess.run(  # noqa: S603
        command(*options), cwd=tmp_path, capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0, done.stderr
    assert "crm__read_customer" in (tmp_path / "new.yaml").read_text()


def test_other_pages_cannot_finish_a_sign_in(tmp_path: Path, service: Service) -> None:
    """A callback without the secret state of this sign-in is refused."""
    env = os.environ | {"BROWSER": "true"}
    process = subprocess.Popen(  # noqa: S603
        command("--sign-in", "tokens", "--url", service.url),
        cwd=tmp_path, env=env, text=True, stderr=subprocess.PIPE,
    )  # fmt: skip
    try:
        assert process.stderr is not None
        found = re.search(r"application: (\S+)", process.stderr.readline())
        assert found is not None
        back = parse_qs(urlsplit(found[1]).query)["redirect_uri"][0]
        with pytest.raises(HTTPError, match="404"):
            visit(f"{back}?code=stolen&state=guess")
        assert process.poll() is None
    finally:
        process.kill()
        process.wait(10)


@pytest.mark.parametrize(
    ("options", "message"),
    [
        (["--sign-in", "t"], "needs --url or --servers"),
        (["--sign-in", "t", "--", "cmd"], "needs --url or --servers"),
        (["--sign-in", "t", "--url", "https://a.example", "--url-token-env", "X"], "not both"),
        (["--sign-in", "t", "--url", "https://a.example", "--watch"], "give --policy too"),
        (["--sign-in", "t", "--url", "http://a.example"], "must use https://"),
        (["--url", "https://a.example"], "give one of"),
        (["--sign-in", "t", "--servers", "plain.yaml"], "need each other"),
        (["--policy", "policy.yaml", "--servers", "signed.yaml"], "need each other"),
    ],
)
def test_mistakes_are_reported(tmp_path: Path, options: list[str], message: str) -> None:
    (tmp_path / "policy.yaml").write_text("version: 1\ntools: {}\n")
    (tmp_path / "plain.yaml").write_text("version: 1\nservers: {a: {command: [cmd]}}\n")
    signed = "version: 1\nservers: {a: {url: 'https://a.example', sign_in: true}}\n"
    (tmp_path / "signed.yaml").write_text(signed)
    done = subprocess.run(  # noqa: S603
        command(*options), cwd=tmp_path, capture_output=True, text=True, timeout=30
    )
    assert done.returncode == 2 and message in done.stderr, done.stderr
