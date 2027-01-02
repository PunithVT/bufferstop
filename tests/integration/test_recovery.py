"""What the gateway does when a tool server crashes or hangs, and when it is told to stop."""

import asyncio
import os
import signal
import subprocess
import sys
import time
from collections.abc import Awaitable, Callable
from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters
from mcp.types import ElicitRequestFormParams, ElicitResult
from test_sandbox import PYTHON, needs_sandbox

from bufferstop.policy import load_policy
from bufferstop.proxy.time_limit import CallTimeoutError, TimeLimit

SERVER = """
import asyncio, os, signal, sys, time
from mcp.server.mcpserver import MCPServer
server = MCPServer("tools")
started = time.time_ns()
@server.tool()
def read() -> str:
    return f"{os.getpid()} {started}"
@server.tool()
def send() -> str:
    return "sent"
@server.tool()
def crash() -> str:
    os._exit(3)
@server.tool()
async def hang() -> str:
    await asyncio.sleep(3600)
if "stubborn" in sys.argv:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
server.run("stdio")
while "stubborn" in sys.argv:
    time.sleep(1)
"""
POLICY = """
version: 1
tools:
  read: {action: allow, labels: [untrusted, private]}
  send: {action: allow, labels: [external]}
  crash: {action: allow}
  hang: {action: allow, call_timeout: 1}
"""
Call = Callable[[str], Awaitable[str]]


def command(folder: Path, *server: str) -> list[str]:
    (folder / "server.py").write_text(SERVER)
    (folder / "policy.yaml").write_text(POLICY)
    options = ["--policy", str(folder / "policy.yaml"), "--audit-log", str(folder / "audit.jsonl")]
    start = [sys.executable, str(folder / "server.py"), *server]
    return [sys.executable, "-m", "bufferstop.main", *options, "--", *start]


def play(folder: Path, scenario: Callable[[Call], Awaitable[None]], *options: str) -> None:
    async def go() -> None:
        program, *args = command(folder)
        args[args.index("--") : args.index("--")] = options
        async with Client(StdioServerParameters(command=program, args=args)) as agent:

            async def call(tool: str) -> str:
                text: str = (await agent.call_tool(tool, {})).content[0].text
                return text

            await scenario(call)

    asyncio.run(asyncio.wait_for(go(), 30))


@pytest.mark.parametrize("sandbox", [False, pytest.param(True, marks=needs_sandbox)])
def test_crashed_server_starts_again_and_the_session_remembers(
    tmp_path: Path, sandbox: bool
) -> None:
    async def scenario(call: Call) -> None:
        first = await call("read")
        assert "failed" in await call("crash")
        # Otherwise a tool server could crash to clear the marks.
        assert "Blocked by Bufferstop" in await call("send")
        second = await call("read")
        assert first[0].isdigit() and second[0].isdigit() and first != second

    options = [f"--allow-read={path}" for path in (tmp_path, *PYTHON)] if sandbox else []
    play(tmp_path, scenario, *(["--sandbox", *options] if sandbox else []))


def test_call_that_takes_too_long_is_given_up(tmp_path: Path) -> None:
    async def scenario(call: Call) -> None:
        answer = await call("hang")
        assert "did not answer within 1 seconds" in answer and "may have taken effect" in answer
        assert (await call("read"))[0].isdigit()

    play(tmp_path, scenario)


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no signal that asks to stop")
@pytest.mark.parametrize("server", [[], ["stubborn"]])
@pytest.mark.parametrize(("sent", "code"), [(signal.SIGTERM, 143), (signal.SIGINT, 130)])
def test_told_to_stop_leaves_no_server_behind(
    tmp_path: Path, server: list[str], sent: signal.Signals, code: int
) -> None:
    async def go() -> None:
        # The agent keeps its end open, so only the signal can end the gateway.
        gateway = subprocess.Popen(  # noqa: S603
            command(tmp_path, *server), stdin=subprocess.PIPE, stdout=subprocess.PIPE
        )
        assert gateway.stdin is not None and gateway.stdout is not None
        try:
            gateway.stdin.write(
                b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":'
                b'"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}\n'
                b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
                b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read"}}\n'
            )
            gateway.stdin.flush()
            gateway.stdout.readline()
            answer = gateway.stdout.readline().decode()
            pid = int(answer.split('"text":"')[1].split()[0])
            os.kill(pid, 0)
            gateway.send_signal(sent)
            assert gateway.wait(15) == code
            await asyncio.sleep(0.2)
            with pytest.raises(ProcessLookupError):
                os.kill(pid, 0)
        finally:
            gateway.kill()
            gateway.wait(10)

    asyncio.run(go())


def test_time_stands_still_while_a_person_answers() -> None:
    form = ElicitRequestFormParams(message="Sure?", requested_schema={"type": "object"})

    async def person(_: ElicitRequestFormParams) -> ElicitResult:
        await asyncio.sleep(0.4)
        return ElicitResult(action="decline")

    async def go() -> None:
        limit = TimeLimit(0.2)
        ask = limit.around(person)
        async with limit.running():
            # As in the SDK, which answers questions in tasks of their own.
            await asyncio.gather(ask(form), ask(form))
        started = time.monotonic()
        with pytest.raises(CallTimeoutError):
            async with limit.running():
                await ask(form)
                await asyncio.sleep(10)
        assert 0.5 < time.monotonic() - started < 5
        await ask(form)  # An answer after the end of the call changes nothing.

    asyncio.run(go())


def test_longest_call_counts_every_tool(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text(POLICY)
    assert load_policy(path).longest_call == 600
    path.write_text(POLICY.replace("call_timeout: 1", "call_timeout: 3600"))
    assert load_policy(path).longest_call == 3600
