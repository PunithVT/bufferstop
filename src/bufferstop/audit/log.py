"""Audit logs. They record argument names but never values, which may be secret."""

from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from bufferstop.audit.file import LogFile
from bufferstop.models import Decision, Label, ToolCall
from bufferstop.text import clean, clean_names

if TYPE_CHECKING:  # The hook starts at every tool call, and does not need the web client.
    from bufferstop.api_client import ApiClient
    from bufferstop.audit.export import Emit


class AuditLog(Protocol):
    async def write(self, call: ToolCall, decision: Decision, seen: frozenset[Label]) -> None:
        """Store a decision, or raise. The proxy denies the call if this raises."""


class JsonlAuditLog:
    """Adds each decision to a file only the owner can read."""

    def __init__(
        self,
        path: Path,
        session: str,
        *,
        watch: bool = False,
        key: bytes | None = None,
        export: "Emit | None" = None,
        agent: str | None = None,
    ) -> None:
        self._session = session
        self._agent = agent
        self._mode = {"mode": "watch"} if watch else {}
        self._file = LogFile(path, key)
        self._export = export

    async def write(self, call: ToolCall, decision: Decision, seen: frozenset[Label]) -> None:
        event: dict[str, Any] = {"time": datetime.now(UTC).isoformat()} | self._mode
        event |= _event(self._session, self._agent, call, decision, seen)
        written = await self._file.append(event)
        if self._export is not None:
            self._export(written)

    def close(self) -> None:
        self._file.close()


class ApiAuditLog:
    """Sends each decision to the Bufferstop API, which adds the time."""

    def __init__(self, client: "ApiClient", session: str, agent: str | None = None) -> None:
        self._client = client
        self._session = session
        self._agent = agent

    async def write(self, call: ToolCall, decision: Decision, seen: frozenset[Label]) -> None:
        event = _event(self._session, self._agent, call, decision, seen)
        await self._client.post("/api/gateway/events", event)


def _event(
    session: str,
    agent: str | None,
    call: ToolCall,
    decision: Decision,
    seen: frozenset[Label],
) -> dict[str, Any]:
    return {
        "session": session,
        **({} if agent is None else {"agent": agent}),
        # The agent chooses these names, so odd ones must not make logging fail.
        "tool": clean(call.name),
        "argument_names": clean_names(call.arguments),
        "action": decision.action,
        "rule": decision.rule,
        "reason": clean(decision.reason, 1000),
        "session_labels": sorted(seen),
    }
