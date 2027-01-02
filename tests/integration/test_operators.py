"""Who approved, denied or stopped: in the log, on the page and in the gateway's answer."""

import asyncio
from pathlib import Path
from typing import Any

import pytest
from conftest import GATEWAY, OPERATOR, Clock
from fastapi.testclient import TestClient
from mcp import Client
from mcp.server.mcpserver import MCPServer
from sqlalchemy import Engine
from test_api import AS_GATEWAY, AS_OPERATOR, ask

from bufferstop.api import Settings, create_app
from bufferstop.api.store import OWN_RULES, Store
from bufferstop.approval import Answer, ApprovalStatus
from bufferstop.models import Decision, Label, ToolCall
from bufferstop.policy import Policy, PolicyEngine
from bufferstop.proxy import create_proxy
from bufferstop.tokens import ConfigError

ANA, BEN = "ana-token-0123456789-0123456789-0123", "ben-token-0123456789-0123456789-0123"
ENV = {
    "BUFFERSTOP_GATEWAY_TOKEN": GATEWAY,
    "BUFFERSTOP_OPERATOR_TOKENS": f"ana={ANA}, ben={BEN}",
}


def start(engine: Engine, clock: Clock, tmp_path: Path, shared: str) -> TestClient:
    settings = Settings.from_env(ENV | {"BUFFERSTOP_OPERATOR_TOKEN": shared})
    assert ANA not in repr(settings)
    return TestClient(create_app(settings, clock, tmp_path / "missing", Store(engine, clock)))


def as_person(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_page_and_gateway_learn_who_decided(engine: Engine, clock: Clock, tmp_path: Path) -> None:
    api = start(engine, clock, tmp_path, OPERATOR)
    for headers, decision, name in (
        (as_person(ANA), "approve", "ana"),
        (as_person(BEN), "deny", "ben"),
        (AS_OPERATOR, "approve", None),
    ):
        approval = ask(api)
        url = f"/api/approvals/{approval}/decision"
        # The name comes from the token alone.
        body = {"decision": decision, "decided_by": "eve"}
        assert api.post(url, json=body, headers=headers).json()["decided_by"] == name
        seen = api.get(f"/api/gateway/approvals/{approval}", headers=AS_GATEWAY).json()
        assert seen["decided_by"] == name


def test_without_a_shared_token_only_named_people_get_in(
    engine: Engine, clock: Clock, tmp_path: Path
) -> None:
    api = start(engine, clock, tmp_path, "")
    assert api.get("/api/session", headers=as_person(ANA)).status_code == 204
    for token in ("", OPERATOR, GATEWAY):
        assert api.get("/api/session", headers=as_person(token)).status_code == 401
    assert api.get("/api/gateway/stop", headers=as_person(ANA)).status_code == 401


def test_log_says_who_stopped_all_tools(engine: Engine, clock: Clock, tmp_path: Path) -> None:
    api = start(engine, clock, tmp_path, OPERATOR)
    for headers, stopped in (
        (as_person(ANA), True),
        (as_person(BEN), True),  # It was stopped already, so Ben changed nothing.
        (as_person(BEN), False),
        (AS_OPERATOR, True),
    ):
        assert api.put("/api/stop", json={"stopped": stopped}, headers=headers).status_code == 200
    events = api.get("/api/events", headers=AS_OPERATOR).json()["items"]
    assert [(event["rule"], event["reason"]) for event in events[::-1]] == [
        ("stopped_by_person", "ana stopped all tool calls."),
        ("stop_lifted_by_person", "ben allowed tool calls again."),
        ("stopped_by_person", "A person stopped all tool calls."),
    ]
    assert "No changes found" in api.app.state.store.verify_log()  # type: ignore[attr-defined]


def test_stop_works_even_if_the_log_does_not(
    engine: Engine, clock: Clock, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(Store, "log_stop", broken)
    api = start(engine, clock, tmp_path, OPERATOR)
    assert api.put("/api/stop", json={"stopped": True}, headers=AS_OPERATOR).status_code == 200
    assert api.get("/api/gateway/stop", headers=AS_GATEWAY).json()["stopped"] is True


@pytest.mark.parametrize("rule", OWN_RULES)
def test_gateway_cannot_speak_for_the_api(api: TestClient, rule: str) -> None:
    event = {"session": "s", "tool": "t", "argument_names": [], "action": "allow", "rule": rule}
    event |= {"reason": "", "session_labels": []}
    assert api.post("/api/gateway/events", json=event, headers=AS_GATEWAY).status_code == 422


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (Answer(ApprovalStatus.APPROVED, "ana"), "Approved by ana (a person)."),
        (Answer(ApprovalStatus.DENIED, "ben"), "Denied by ben (a person)."),
        (Answer(ApprovalStatus.APPROVED), "Approved by a person."),
        (Answer(ApprovalStatus.EXPIRED), "Nobody approved the call in time."),
    ],
)
def test_gateway_logs_who_decided(answer: Answer, reason: str) -> None:

    reasons: list[str] = []

    class Log:
        async def write(self, call: ToolCall, decision: Decision, seen: frozenset[Label]) -> None:
            reasons.append(decision.reason)

    class Person:
        async def ask(self, *_: Any) -> Answer:
            return answer

    async def go() -> None:
        server = MCPServer("tools")
        server.tool(name="refund")(lambda: "done")
        policy = {"version": 1, "tools": {"refund": {"action": "require_approval"}}}
        engine = PolicyEngine(Policy.model_validate(policy))
        async with (
            Client(server) as upstream,
            Client(create_proxy(upstream, engine, Log(), Person())) as agent,
        ):
            await agent.call_tool("refund", {})

    asyncio.run(asyncio.wait_for(go(), 10))
    assert reasons[-1] == reason


@pytest.mark.parametrize(
    "value",
    [f"ana={GATEWAY}", f"ana={ANA},ben={ANA}", f"Ana={ANA}", "ana=short", f"ana={ANA},ana={BEN}"],
)
def test_bad_tokens_are_refused_without_showing_them(value: str) -> None:
    with pytest.raises(ConfigError) as caught:
        Settings.from_env(ENV | {"BUFFERSTOP_OPERATOR_TOKENS": value})
    assert ANA not in str(caught.value) and GATEWAY not in str(caught.value)
