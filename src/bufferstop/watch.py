"""Watch-only mode: logs what the policy would do, and sums it up afterwards."""

import json
from collections import Counter
from pathlib import Path
from typing import Any

from bufferstop.models import Action, Decision
from bufferstop.text import clean
from bufferstop.tokens import ConfigError

# The start of the rule in the log. The action is "allow", because the call did run.
WOULD_DENY, WOULD_ASK, WOULD_CHANGE = "would_deny:", "would_ask:", "would_change:"
_OUTCOMES = {
    WOULD_DENY: "would be blocked",
    WOULD_ASK: "would need approval",
    WOULD_CHANGE: "result would be changed",
}


def would(decision: Decision, *, changed: bool = False) -> Decision:
    """Turn a decision into the one to log when nothing is enforced."""
    if decision.action is Action.DENY:
        prefix = WOULD_DENY
    elif decision.action is Action.REQUIRE_APPROVAL:
        prefix = WOULD_ASK
    elif changed:
        prefix = WOULD_CHANGE
    else:
        return decision
    return Decision(
        action=Action.ALLOW,
        rule=prefix + decision.rule,
        reason=f"Watch only, {_OUTCOMES[prefix]}: {decision.reason}",
    )


def report(path: Path) -> str:
    """Sum up the watched sessions in an audit file."""
    sessions, entries = set(), 0
    counts: Counter[tuple[str, str, str]] = Counter()
    reasons: dict[tuple[str, str, str], str] = {}
    try:
        with path.open(encoding="utf-8") as file:
            for number, line in enumerate(file, 1):
                event = _read(line)
                if event is None:
                    raise ConfigError(f"line {number} of {path} is not an audit log entry")
                if event.get("mode") != "watch":
                    continue
                sessions.add(event["session"])
                entries += 1
                for prefix, outcome in _OUTCOMES.items():
                    if event["rule"].startswith(prefix):
                        key = (event["tool"], outcome, event["rule"].removeprefix(prefix))
                        counts[key] += 1
                        reasons[key] = event["reason"].partition(f"{outcome}: ")[2]
    except (OSError, UnicodeError) as exc:
        raise ConfigError(f"cannot read the audit log {path}: {exc}") from exc
    if not entries:
        return f"{path} has no calls that were logged with --watch."
    lines = [f"Watched {_count(len(sessions), 'session')}, {_count(entries, 'log entry')}."]
    if not counts:
        return "\n".join([*lines, "The policy would have let everything through."])
    lines.append("With this policy enforced:")
    for key, count in counts.most_common():
        tool, outcome, rule = key
        # The log is already free of hidden characters, but this file could be any file.
        lines += [
            "",
            f"{count:>5} x  {clean(tool)}: {outcome} ({clean(rule)})",
            f"         {clean(reasons[key], 1000)}",
        ]
    return "\n".join(lines)


def _read(line: str) -> dict[str, Any] | None:
    try:
        event = json.loads(line)
    except (ValueError, RecursionError):
        return None
    texts = ("session", "tool", "rule", "reason")
    if not isinstance(event, dict) or not all(isinstance(event.get(key), str) for key in texts):
        return None
    return event


def _count(number: int, noun: str) -> str:
    if number == 1:
        return f"1 {noun}"
    return f"{number} {noun[:-1]}ies" if noun.endswith("y") else f"{number} {noun}s"
