"""Files that give instructions to later sessions.

Text from a web page that ends up in one of them is read again by sessions that never saw the
page, so it would outlive the marks of this session. Claude Code asks before most changes in
`.claude`, but not before all of these.
"""

import re

_FOLDERS = "agent-memory|agents|commands|hooks|output-styles|rules|skills"
# CLAUDE.md, AGENTS.md, .claude/rules/..., ~/.claude/projects/<name>/memory/...
_NOTES = (
    r"(?:(?:CLAUDE(?:\.local)?|AGENTS(?:\.override)?|GEMINI|copilot-instructions)\.md"
    r"|\.codex[\\/](?:agents|memories|prompts|rules|skills)[\\/][^\s\"';&|]+"
    r"|\.(?:copilot|github)[\\/](?:agents|hooks|instructions|prompts|skills)[\\/][^\s\"';&|]+"
    r"|\.agents[\\/]skills[\\/][^\s\"';&|]+"
    rf"|\.claude[\\/](?:{_FOLDERS}|projects[\\/][^\\/\s]+[\\/]memory)[\\/][^\s\"';&|]+)"
)
_PATH = re.compile(rf"(?:^|[\\/]){_NOTES}$", re.IGNORECASE)
_NAMED = re.compile(rf"(?:^|[\s\\/\"'=>]){_NOTES}", re.IGNORECASE)
# A best effort, as for the network: a script could write the file unnoticed.
_WRITES = re.compile(
    r"\b(?:tee|cp|mv|ln|install|rsync|patch|dd|sed\s+-i|perl\s+-\w*i|Set-Content|Add-Content"
    r"|Out-File|Copy-Item|Move-Item)\b",
    re.IGNORECASE,
)
_SEPARATOR = re.compile(r"[;&|\n]+")


def is_note(path: str) -> bool:
    return _PATH.search(path) is not None


def writes_note(command: str) -> bool:
    for part in _SEPARATOR.split(command):
        named = _NAMED.search(part)
        if named and (">" in part[: named.start() + 1] or _WRITES.search(part)):
            return True
    return False
