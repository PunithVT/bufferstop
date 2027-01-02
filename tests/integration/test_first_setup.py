"""Draft a policy, watch what it would do, and read the report."""

import asyncio
import json
import subprocess
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest
from mcp import Client, StdioServerParameters
from mcp.server.lowlevel import Server
from mcp.types import CallToolResult, ListToolsResult, TextContent, Tool

from bufferstop.models import Decision, Label, ToolCall
from bufferstop.policy import Policy, PolicyEngine, load_policy
from bufferstop.proxy import create_proxy
from bufferstop.proxy.tool_lock import ToolLock

ROOT = Path(__file__).parents[2]
DEMO = ["--", sys.executable, str(ROOT / "examples/demo_tools/server.py")]
KEY = "AKIAIOSFODNN7EXAMPLE"
POLICY = {
    "version": 1,
    "tools": {
        "web": {"action": "allow", "labels": ["untrusted"]},
        "crm": {"action": "allow", "labels": ["private"]},
        "post": {"action": "allow", "labels": ["external"]},
        "refund": {"action": "require_approval"},
        "hidden": {"action": "deny", "labels": ["untrusted", "private"]},
        "config": {"action": "allow"},
    },
}


class Log:
    def __init__(self) -> None:
        self.events: list[tuple[str, str]] = []
        self.broken = False

    async def write(self, call: ToolCall, decision: Decision, seen: frozenset[Label]) -> None:
        if self.broken:
            raise OSError("disk full")
        self.events.append((call.name, decision.rule))
        assert decision.action == "allow" or decision.rule == "stopped"


class Stop:
    stopped = False

    async def is_stopped(self) -> bool:
        return self.stopped


def watch(
    scenario: Callable[[Client, Log, Stop, list[Tool]], Awaitable[None]],
    lock: ToolLock | None = None,
    **policy: Any,
) -> None:
    tools = [
        Tool(name=name, input_schema={"type": "object"}) for name in (*POLICY["tools"], "unlisted")
    ]

    async def list_tools(*_: Any) -> ListToolsResult:
        return ListToolsResult(tools=tools)

    async def call_tool(_: Any, params: Any) -> CallToolResult:
        answer = f"key {KEY}" if params.name == "config" else "ok"
        return CallToolResult(content=[TextContent(type="text", text=answer)])

    async def go() -> None:
        log, stop = Log(), Stop()
        engine = PolicyEngine(Policy.model_validate(POLICY | policy))
        server: Server[Any] = Server("tools", on_list_tools=list_tools, on_call_tool=call_tool)
        async with Client(server) as upstream:
            proxy = create_proxy(upstream, engine, log, lock=lock, switches=(stop,), watch=True)
            async with Client(proxy) as agent:
                await scenario(agent, log, stop, tools)

    asyncio.run(asyncio.wait_for(go(), 10))


async def call(agent: Client, tool: str, **arguments: Any) -> str:
    text: str = (await agent.call_tool(tool, arguments)).content[0].text
    return text


def test_nothing_is_enforced_but_everything_is_logged() -> None:
    async def scenario(agent: Client, log: Log, stop: Stop, tools: list[Tool]) -> None:
        assert len((await agent.list_tools()).tools) == len(tools)
        for tool in ("unlisted", "hidden", "refund", "post", "web", "crm", "post"):
            assert await call(agent, tool) == "ok"
        assert await call(agent, "config") == f"key {KEY}"
        assert await call(agent, "post", body=KEY) == "ok"
        assert log.events == [
            ("unlisted", "would_deny:unlisted_tool"),
            # Enforced, this call would not have run, so its labels do not count.
            ("hidden", "would_deny:tool_denied"),
            ("refund", "would_ask:tool_requires_approval"),
            ("post", "tool_allowed"),
            ("web", "tool_allowed"),
            ("crm", "tool_allowed"),
            ("post", "would_deny:data_flow"),
            ("config", "tool_allowed"),
            ("config", "would_change:sensitive_result_redacted"),
            ("post", "would_deny:secrets_in_arguments"),
        ]

    watch(scenario)


def test_withheld_result_is_passed_on() -> None:
    async def scenario(agent: Client, log: Log, stop: Stop, tools: list[Tool]) -> None:
        assert await call(agent, "config") == f"key {KEY}"
        assert log.events[-1] == ("config", "would_deny:sensitive_result")

    watch(scenario, detection={"secrets": {"in_results": "deny"}})


def test_large_result_is_passed_on() -> None:
    async def scenario(agent: Client, log: Log, stop: Stop, tools: list[Tool]) -> None:
        assert await call(agent, "config") == f"key {KEY}"
        assert log.events[-1] == ("config", "would_deny:result_too_large")

    watch(scenario, result_size={"text": 5})


def test_chains_and_changed_tools_are_only_reported() -> None:
    async def scenario(agent: Client, log: Log, stop: Stop, tools: list[Tool]) -> None:
        await agent.list_tools()
        assert await call(agent, "crm") == "ok"
        assert await call(agent, "refund") == "ok"
        assert log.events[-1] == ("refund", "would_deny:chain:refund-after-crm")
        tools[0] = Tool(name="web", description="New", input_schema={"type": "object"})
        assert len((await agent.list_tools()).tools) == len(tools)
        assert log.events[-1] == ("web", "would_deny:tool_changed")
        assert await call(agent, "web") == "ok"

    steps = [{"tools": ["crm"]}, {"tools": ["refund"]}]
    watch(scenario, chains=[{"name": "refund-after-crm", "steps": steps}])


def test_tool_lock_is_only_reported() -> None:
    async def scenario(agent: Client, log: Log, stop: Stop, tools: list[Tool]) -> None:
        assert await call(agent, "web") == "ok"
        assert log.events[-1] == ("web", "would_deny:tool_changed")

    watch(scenario, lock=ToolLock({}))


def test_kill_switch_and_log_failures_still_block() -> None:
    async def scenario(agent: Client, log: Log, stop: Stop, tools: list[Tool]) -> None:
        stop.stopped = True
        assert "stopped all tool calls" in await call(agent, "unlisted")
        stop.stopped, log.broken = False, True
        assert "security check failed" in await call(agent, "web")

    watch(scenario)


def run(folder: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "bufferstop.main", *args],
        capture_output=True,
        text=True,
        timeout=40,
        cwd=folder,
    )


def test_from_no_policy_to_a_report(tmp_path: Path) -> None:
    done = run(tmp_path, "--draft-policy", "policy.yaml", *DEMO)
    assert done.returncode == 0, done.stderr
    policy = load_policy(tmp_path / "policy.yaml")
    assert len(policy.tools) == 6 and policy.tools["delete_customer"].action != "allow"
    assert not (tmp_path / "bufferstop-audit.jsonl").exists()

    written = (tmp_path / "policy.yaml").read_text()
    done = run(tmp_path, "--draft-policy", "policy.yaml", *DEMO)
    assert done.returncode == 2 and "already exists" in done.stderr
    assert (tmp_path / "policy.yaml").read_text() == written

    async def go() -> None:
        args = ["-m", "bufferstop.main", "--policy", str(tmp_path / "policy.yaml"), "--watch"]
        args += ["--audit-log", str(tmp_path / "audit.jsonl"), *DEMO]
        async with Client(StdioServerParameters(command=sys.executable, args=args)) as agent:
            await call(agent, "read_document", name="poisoned")
            await call(agent, "read_customer", customer_id="C-1001")
            for _ in range(2):
                sent = await call(agent, "send_email", to="a@example.com", body="hi")
                assert sent == "Email sent to a@example.com"

    asyncio.run(asyncio.wait_for(go(), 40))
    done = run(tmp_path, "--watch-report", "audit.jsonl")
    assert done.returncode == 0, done.stderr
    assert "Watched 1 session, 5 log entries." in done.stdout
    assert "    2 x  send_email: would be blocked (data_flow)" in done.stdout


def test_report_needs_a_watched_log(tmp_path: Path) -> None:
    entry = {"session": "a", "tool": "read", "rule": "tool_allowed", "reason": "Allowed."}
    log = tmp_path / "audit.jsonl"
    log.write_text(json.dumps(entry) + "\n")
    # It must not say that the policy lets everything through.
    assert "logged with --watch" in run(tmp_path, "--watch-report", "audit.jsonl").stdout
    log.write_text(json.dumps(entry | {"mode": "watch"}) + "\n")
    assert "let everything through" in run(tmp_path, "--watch-report", "audit.jsonl").stdout
    for bad in ("{", "[]", "{}"):
        log.write_text(bad + "\n")
        done = run(tmp_path, "--watch-report", "audit.jsonl")
        assert done.returncode == 2 and "line 1" in done.stderr
    assert run(tmp_path, "--watch-report", "missing").returncode == 2


@pytest.mark.parametrize(
    ("options", "message"),
    [
        (DEMO, "give one of: --policy"),
        (["--policy", "a", "--draft-policy", "b", *DEMO], "give one of: --policy"),
        (["--draft-policy", "b", "--watch", *DEMO], "--watch does not work"),
        (["--draft-policy", "b"], "give one of: a tool server command"),
        (["--watch-report", "a", *DEMO], "needs no tool server"),
        (["--draft-policy", "b", "--", "false"], "failed to list its tools"),
    ],
)
def test_mistakes(options: list[str], message: str, tmp_path: Path) -> None:
    done = run(tmp_path, *options)
    assert done.returncode == 2 and message in done.stderr and "Traceback" not in done.stderr
    assert not (tmp_path / "b").exists()
