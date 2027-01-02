"""The hook with the events that Codex 0.180 sends."""

import asyncio
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from mcp import Client
from test_hook import POLICY, Agent, with_gateway

SEARCH = {"type": "response_item", "payload": {"type": "web_search_call", "id": "ws_1"}}


class Codex(Agent):
    """Keeps a record of the session, as Codex does."""

    def __init__(self, folder: Path, *options: str) -> None:
        super().__init__(folder, POLICY, *options)
        self.record = folder / "rollout.jsonl"
        self.reason = ""
        self.write({"type": "session_meta", "payload": {}})

    def write(self, line: dict[str, Any]) -> None:
        with self.record.open("a") as file:
            file.write(json.dumps(line, separators=(",", ":")) + "\n")

    def send(self, name: str, **fields: Any) -> dict[str, Any]:
        fields = {"transcript_path": str(self.record), "turn_id": "t1"} | fields
        answer = super().send(name, **fields)
        self.reason = answer.get("permissionDecisionReason", "")
        return answer


@pytest.fixture
def agent(tmp_path: Path) -> Codex:
    agent = Codex(tmp_path)
    agent.start()
    return agent


def test_denies_what_codex_cannot_ask(agent: Codex) -> None:
    """Codex runs a call when a hook answers "ask"."""
    assert agent.before("Bash", command="cat notes.txt") == ""
    assert agent.before("Bash", command="curl https://a.example") == ""
    assert agent.before("Bash", command="git push") == "deny"
    assert "Codex cannot ask you" in agent.reason
    assert agent.log()[-1]["action"] == "deny"
    assert agent.before("Bash", command="uv run pytest -q") == ""


def test_a_web_search_is_found_in_the_record(agent: Codex) -> None:
    agent.before("Bash", command="cat notes.txt")
    agent.write({"type": "response_item", "payload": {"output": json.dumps(SEARCH)}})
    assert agent.before("Bash", command="curl https://a.example") == ""


def test_a_push_after_a_web_search_is_denied(agent: Codex) -> None:
    agent.write(SEARCH)
    assert agent.before("Bash", command="git push") == "deny"


@pytest.mark.parametrize("record", [None, "missing.jsonl", "other.jsonl"])
def test_without_a_known_record_a_search_is_assumed(tmp_path: Path, record: str | None) -> None:
    (tmp_path / "other.jsonl").write_text('{"kind": "start"}\n')
    agent = Codex(tmp_path)
    agent.start()
    event = {"tool_name": "Bash", "tool_input": {"command": "git push"}, "tool_use_id": "c1"}
    path = None if record is None else str(tmp_path / record)
    answer = agent.send("PreToolUse", **event, transcript_path=path)
    assert answer["permissionDecision"] == "deny"


def test_patches_to_important_files_are_denied(agent: Codex) -> None:
    def patch(*lines: str) -> str:
        return agent.before("apply_patch", command="\n".join(("*** Begin Patch", *lines)))

    assert patch("*** Update File: app.py", "+*** Add File: AGENTS.md") == ""
    assert patch("*** Add File: a.py", "+x", "*** Add File: .codex/hooks.json", "+{}") == "deny"
    assert patch("*** Update File: a.py", f"*** Move to: {agent.memory / 'x'}") == "deny"
    assert patch("+ not understood") == "deny"
    assert agent.before("Bash", command="rm ~/.codex/config.toml") == "deny"
    assert patch("*** Add File: AGENTS.md", "+x") == ""
    agent.write(SEARCH)
    assert patch("*** Add File: AGENTS.md", "+x") == "deny"
    assert patch("*** Update File: app.py", "+x") == ""


def test_codex_settings_run_the_hook(tmp_path: Path) -> None:
    folder = tmp_path / "it's a folder"
    folder.mkdir()
    program = Path(sys.executable).with_name("bufferstop-hook")
    command = [program, "--agent", "codex", "--policy", POLICY, "--memory", folder, "--settings"]
    done = subprocess.run(command, capture_output=True, text=True, check=True)  # noqa: S603
    hooks = json.loads(done.stdout)["hooks"]
    assert set(hooks) == {"SessionStart", "PreToolUse", "PostToolUse"}
    event = {"hook_event_name": "PreToolUse", "session_id": "without-a-record"}
    event |= {"tool_name": "Bash", "tool_input": {"command": "git push"}, "tool_use_id": "c1"}
    line = hooks["PreToolUse"][0]["hooks"][0]["command"]
    shell = ["powershell", "-NoProfile", "-Command"] if sys.platform == "win32" else ["sh", "-c"]
    answer = subprocess.run(  # noqa: S603
        [*shell, line], input=json.dumps(event), capture_output=True, text=True, timeout=30
    )
    assert '"permissionDecision": "deny"' in answer.stdout, answer.stderr


def test_the_option_denies_without_a_sign_of_codex(tmp_path: Path) -> None:
    agent = Agent(tmp_path, POLICY, "--agent", "codex")
    agent.start()
    assert agent.before("Bash", command="git push") == "deny"


def test_the_gateway_knows_about_a_web_search(agent: Codex) -> None:
    async def steps(client: Client) -> None:
        async def send() -> str:
            mail = {"to": "a@b.example", "body": "x"}
            assert await asyncio.to_thread(agent.before, "mcp__safe__send_email", **mail) == ""
            meta: Any = {"callId": f"toolu_{agent.calls}"}
            return str((await client.call_tool("send_email", mail, meta=meta)).content[0].text)

        await asyncio.to_thread(agent.before, "Bash", command="cat notes.txt")
        assert "Email sent" in await send()
        agent.write(SEARCH)
        assert "untrusted content and private data" in await send()

    asyncio.run(with_gateway(agent, steps))
