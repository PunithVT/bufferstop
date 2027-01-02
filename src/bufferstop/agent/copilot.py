"""What is different when the agent is GitHub Copilot.

Copilot has an event format made to look like Claude Code's, but some fields and names differ,
and each subagent gets a session id of its own.
"""

from collections.abc import Iterable
from typing import Any

from bufferstop.agent.codex import PATCH
from bufferstop.shared import SharedMemory

CALL_ID = "com.github.copilot/toolCallId"  # Copilot sends this with each call to a tool server.
SETTINGS = ("hooks", "mcp-config.json", "settings.json")
PROJECT_SETTINGS = ("settings.json", "settings.local.json")


def as_claude_sends(
    event: dict[str, Any], gateways: Iterable[str], memory: SharedMemory
) -> dict[str, Any]:
    """The same event in the form that Claude Code sends. Claude Code's own stay as they are."""
    event = dict(event)
    if "parent_agent_id" in event:
        # What a subagent reads reaches the agent that started it, so they share one record.
        event["session_id"] = memory.join(event["session_id"], event["parent_agent_id"])
    if event.get("source") == "new":
        event["source"] = "startup"
    if "tool_result" in event:
        event["tool_response"] = event.pop("tool_result")
    if "tool_name" not in event:
        return event
    name, given = event["tool_name"], event.get("tool_input")
    for gateway in gateways:
        if name.startswith(f"{gateway}-"):
            event["tool_name"] = f"mcp__{gateway}__{name.removeprefix(f'{gateway}-')}"
    if name == "Edit" and isinstance(given, str):
        event["tool_name"], event["tool_input"] = PATCH, {"command": given}
    elif name in ("Edit", "Read", "Write") and isinstance(given, dict) and "path" in given:
        event["tool_input"] = {"file_path": given["path"]} | given
    return event
