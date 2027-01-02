"""What the tools that are built into a coding agent do."""

import re
from typing import Any

from bufferstop.agent.codex import PATCH
from bufferstop.agent.shell import reaches_network, without_local_reads
from bufferstop.models import Label
from bufferstop.policy.destinations import is_trusted
from bufferstop.policy.schema import AgentToolsRule

_NOTHING: frozenset[Label] = frozenset()
# A tool that is not known here may be new, so nothing good is assumed about it.
_ANYTHING = frozenset({Label.UNTRUSTED, Label.PRIVATE, Label.EXTERNAL})
_PRIVATE = frozenset({Label.PRIVATE})
_LOCAL_SERVER = frozenset({Label.UNTRUSTED, Label.PRIVATE})
_SHELLS = frozenset({"Bash", "Monitor", "PowerShell"})
WRITES_FILES = frozenset({PATCH, "Edit", "MultiEdit", "NotebookEdit", "Write"})
_KNOWN: dict[str, frozenset[Label]] = {
    "WebFetch": frozenset({Label.UNTRUSTED, Label.EXTERNAL}),
    "WebSearch": frozenset({Label.UNTRUSTED}),
    "ReadNotifications": frozenset({Label.UNTRUSTED}),
    **dict.fromkeys(("Glob", "Grep", "LSP", "NotebookRead", "Read"), _PRIVATE),
    **dict.fromkeys(WRITES_FILES, _NOTHING),
    # These talk to the person, plan, or start subagents, whose own calls are checked too.
    **dict.fromkeys(
        (
            "Agent",
            "AskUserQuestion",
            "BashOutput",
            "EndConversation",
            "EnterPlanMode",
            "EnterWorktree",
            "ExitPlanMode",
            "ExitWorktree",
            "KillShell",
            "ListAgents",
            "ListMcpResourcesTool",
            "ReportFindings",
            "ScheduleWakeup",
            "Skill",
            "SubagentHandback",
            "Task",
            "TaskCreate",
            "TaskGet",
            "TaskList",
            "TaskOutput",
            "TaskStop",
            "TaskUpdate",
            "TodoWrite",
            "ToolSearch",
            "WaitForMcpServers",
        ),
        _NOTHING,
    ),
    # Codex. A subagent may have searched the web without any other call, which nothing shows.
    **dict.fromkeys(("spawn_agent", "wait_agent"), frozenset({Label.UNTRUSTED})),
    "view_image": _PRIVATE,
    **dict.fromkeys(
        (
            "close_agent",
            "create_goal",
            "get_goal",
            "list_agent_models",
            "list_mcp_resource_templates",
            "list_mcp_resources",
            "request_user_input",
            "resume_agent",
            "send_input",
            "update_goal",
            "update_plan",
        ),
        _NOTHING,
    ),
    # GitHub Copilot, which gives most of its tools the names that Claude Code uses.
    **dict.fromkeys(("lexical_code_search", "semantic_code_search"), frozenset({Label.UNTRUSTED})),
    # Earlier sessions may have read web pages.
    "session_store_sql": frozenset({Label.UNTRUSTED, Label.PRIVATE}),
    "read_bash": _PRIVATE,
    **dict.fromkeys(
        (
            "fetch_copilot_cli_documentation",
            "list_agents",
            "list_bash",
            "read_agent",
            "skill",
            "sql",
            "stop_bash",
            "tool_search_tool",
            "write_agent",
        ),
        _NOTHING,
    ),
}
_GROUP = re.compile(r"multi_agent_v\d+")  # Codex puts this before some names.


def labels_of(tool: str, arguments: dict[str, Any], rule: AgentToolsRule) -> frozenset[Label]:
    for name in (tool, _server_of(tool)):
        if name is not None and name in rule.labels:
            return rule.labels[name]
    if tool in _SHELLS:
        command = arguments.get("command")
        if not isinstance(command, str):
            return _ANYTHING
        if not reaches_network(command):
            return _PRIVATE
        # What a server on this computer returns may still come from elsewhere.
        return _ANYTHING if reaches_network(without_local_reads(command)) else _LOCAL_SERVER
    if tool == "WebFetch" and is_trusted(arguments.get("url"), rule.trusted_sites):
        return _NOTHING
    return _KNOWN.get(_GROUP.sub("", tool), _ANYTHING)


def _server_of(tool: str) -> str | None:
    """`mcp__docs` for `mcp__docs__search`, so that one line covers all tools of a server."""
    parts = tool.split("__")
    return "__".join(parts[:2]) if parts[0] == "mcp" and len(parts) > 2 else None
