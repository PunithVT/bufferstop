"""What one agent session has touched, shared by the gateway and the agent's own hook.

It is a folder of empty files, so that separate programs can use it at the same time. A label
is only ever added. A session without a record could have read anything, so it gets both labels.
"""

import re
import time
from collections.abc import Iterable
from pathlib import Path

from bufferstop.models import Label
from bufferstop.tokens import ConfigError

REMEMBERED = frozenset({Label.UNTRUSTED, Label.PRIVATE})
_ID = re.compile(r"[A-Za-z0-9_-]{1,100}")
_DAY = 24 * 60 * 60


class SharedMemoryError(ConfigError):
    """The shared memory cannot be used."""


class SharedMemory:
    def __init__(self, folder: Path) -> None:
        self._sessions = folder / "sessions"
        self._calls = folder / "calls"
        self._agents = folder / "agents"
        try:
            for path in (folder, self._sessions, self._calls, self._agents):
                path.mkdir(mode=0o700, exist_ok=True)
        except OSError as exc:
            raise SharedMemoryError(f"cannot use the memory folder {folder}: {exc}") from exc

    def begin(self, session: str) -> None:
        """Start a record for a session that has not read anything yet."""
        (self._sessions / _checked(session)).mkdir(mode=0o700, exist_ok=True)
        self._remove_old_calls()

    def seen(self, session: str) -> frozenset[Label]:
        folder = self._sessions / _checked(session)
        if not folder.is_dir():
            self.mark(session, REMEMBERED)
        return frozenset(label for label in REMEMBERED if (folder / label).exists())

    def mark(self, session: str, labels: Iterable[Label]) -> None:
        folder = self._sessions / _checked(session)
        wanted = REMEMBERED.intersection(labels)
        if not folder.is_dir():
            wanted = REMEMBERED
            folder.mkdir(mode=0o700, exist_ok=True)
        for label in wanted:
            (folder / label).touch(mode=0o600)

    def join(self, agent: str, parent: str) -> str:
        """The session that a subagent belongs to. Its parent may be a subagent too."""
        session = self._parent_of(agent)
        if session is None:
            session = self._parent_of(parent) or parent
            # Only a name, so that another program never reads a file that is half written.
            (self._agents / f"{_checked(agent)}.{_checked(session)}").touch(mode=0o600)
        return session

    def _parent_of(self, agent: str) -> str | None:
        for path in self._agents.glob(f"{_checked(agent)}.*"):
            return path.name.partition(".")[2]
        return None

    def announce(self, call: str, session: str) -> None:
        """The hook tells the gateway which session a call to one of its tools belongs to."""
        (self._calls / _checked(call)).write_text(_checked(session), encoding="utf-8")

    def session_of(self, call: object) -> str | None:
        """The session of an announced call. Each announcement works once."""
        if not isinstance(call, str) or _ID.fullmatch(call) is None:
            return None
        path = self._calls / call
        try:
            session = path.read_text(encoding="utf-8")
            path.unlink()
        except FileNotFoundError:
            return None
        return _checked(session)

    def _remove_old_calls(self) -> None:
        """Calls that were announced and then refused are never looked up."""
        for path in self._calls.iterdir():
            try:
                if time.time() - path.stat().st_mtime > _DAY:
                    path.unlink()
            except FileNotFoundError:
                continue  # Another program was faster.


def _checked(name: str) -> str:
    if _ID.fullmatch(name) is None:
        raise SharedMemoryError("an unexpected session or call id")
    return name
