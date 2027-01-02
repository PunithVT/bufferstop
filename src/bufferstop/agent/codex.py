"""What is different when the agent is OpenAI's Codex.

Its hooks look like those of Claude Code, with three differences that matter here. It runs the
call when a hook answers "ask". It changes files with patches. And it searches the web without
telling a hook, so the search is only found in the file where Codex records the session.
"""

import re
from pathlib import Path
from typing import Any

CALL_ID = "callId"  # Codex sends this with each call to a tool server.
CANNOT_ASK = "Codex cannot ask you here. If you want this, do it yourself."
EVENTS = ("SessionStart", "PreToolUse", "PostToolUse")
SETTINGS = ("config.toml", "hooks.json")
PATCH = "apply_patch"
_PATCHED = re.compile(r"^\*\*\* (?:(?:Add|Delete|Update) File|Move to): (.+?)\s*$", re.MULTILINE)
# Quotes inside a text are written as \", so a text about searching does not match.
_RECORD = re.compile(rb'"type":\s*"session_meta"')
_SEARCH = re.compile(rb'"type":\s*"web_search_call"')


def is_codex(event: dict[str, Any]) -> bool:
    """Settings made for Claude Code must not fail open when Codex runs them."""
    return "turn_id" in event


def has_searched(event: dict[str, Any]) -> bool:
    """Whether the session has searched the web. True if that cannot be known."""
    try:
        record = Path(event["transcript_path"]).read_bytes()
    except (KeyError, OSError, TypeError, ValueError):
        return True
    return _RECORD.search(record) is None or _SEARCH.search(record) is not None


def patched_files(patch: object) -> list[str]:
    return _PATCHED.findall(patch) if isinstance(patch, str) else []
