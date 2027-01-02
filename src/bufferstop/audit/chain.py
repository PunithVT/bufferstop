"""Links log entries so that a changed, moved or missing one can be found later.

Each entry holds its number, the hash of the entry before it and its own hash, which covers the
other two. Without a key, anyone who can write to the log can work out new hashes after a change.
With a key only its holder can. Removing the newest entries leaves a shorter log that is still
correct, so that is only found by comparing it with a checkpoint from a later moment.
"""

import hashlib
import hmac
import json
import os
import re
from collections.abc import Mapping
from typing import Any, NamedTuple

from bufferstop.tokens import ConfigError, read_token

AUDIT_KEY = "BUFFERSTOP_AUDIT_KEY"


class LogChangedError(Exception):
    """The log is not as Bufferstop left it, or the key is not the one it was written with."""


class Link(NamedTuple):
    """The number and hash of an entry. Kept elsewhere, it is a checkpoint."""

    seq: int
    hash: str

    def __str__(self) -> str:
        return f"{self.seq}:{self.hash}"


START = Link(0, "")


def read_key(env: Mapping[str, str]) -> bytes | None:
    return read_token(env, AUDIT_KEY).encode() if env.get(AUDIT_KEY) else None


def own_key() -> bytes | None:
    return read_key(os.environ)


def parse_checkpoint(text: str) -> Link:
    match = re.fullmatch(r"([1-9][0-9]{0,18}):([0-9a-f]{64})", text, re.ASCII)
    if match is None:
        raise ConfigError("a checkpoint is the number and hash that --verify-log printed")
    return Link(int(match[1]), match[2])


def seal(entry: dict[str, Any], last: Link, key: bytes | None) -> dict[str, Any]:
    """Add the three fields that link `entry` to the one before it."""
    linked = entry | {"seq": last.seq + 1, "prev": last.hash}
    return linked | {"hash": _digest(linked, key)}


def check_seal(entry: dict[str, Any], key: bytes | None) -> Link | None:
    """Return the entry's link, or None if its content does not match its hash."""
    content = dict(entry)
    found, seq = content.pop("hash", None), content.get("seq")
    if not isinstance(found, str) or not found.isascii() or type(seq) is not int:
        return None
    return Link(seq, found) if hmac.compare_digest(found, _digest(content, key)) else None


def _digest(content: dict[str, Any], key: bytes | None) -> str:
    data = json.dumps(content).encode()
    if key is None:
        return hashlib.sha256(data).hexdigest()
    return hmac.new(key, data, hashlib.sha256).hexdigest()


class Checker:
    """Goes through a log from its first entry to its last."""

    def __init__(self, key: bytes | None, checkpoints: tuple[Link, ...] = ()) -> None:
        self._key = key
        self._open = {*checkpoints} - {START}
        self.last = self._start = START
        self._removed: Link | None = None  # Up to here, entries were removed on purpose.

    def start_after(self, last: Link, removed: Link) -> None:
        """Begin in the middle, at the oldest entry that is left after a clean-up.

        `removed` is what the clean-up wrote into the log. Whoever calls this must `add` that
        entry too, because only that shows that it is real.
        """
        if removed.seq < last.seq or (removed.seq == last.seq and removed != last):
            raise LogChangedError("entry 1 is missing or was moved")
        self.last = self._start = last
        for checkpoint in [each for each in self._open if each.seq <= last.seq]:
            if checkpoint.seq == last.seq and checkpoint != last:
                raise LogChangedError(f"entry {last.seq} is not the one in the checkpoint")
            self._open.remove(checkpoint)
        if removed.seq > last.seq:
            self._open.add(removed)
        self._removed = removed

    def add(self, entry: dict[str, Any]) -> None:
        number = self.last.seq + 1
        link = check_seal(entry, self._key)
        if link is None:
            hint = "" if number > 1 else f". Or {AUDIT_KEY} is not the key it was written with"
            raise LogChangedError(f"entry {number} was changed{hint}")
        if link.seq != number:
            raise LogChangedError(f"entry {number} is missing or was moved")
        if entry.get("prev") != self.last.hash:
            raise LogChangedError(f"entry {number} does not follow the entry before it")
        self.last = link
        for checkpoint in [each for each in self._open if each.seq == number]:
            if checkpoint != link:
                raise LogChangedError(f"entry {number} is not the one in the checkpoint")
            self._open.remove(checkpoint)

    def finish(self) -> str:
        """Return what was found, for a person."""
        if self._open:
            newest = max(each.seq for each in self._open)
            raise LogChangedError(
                f"the log ends at entry {self.last.seq}, but it had {newest} before"
            )
        if self.last == START:
            return "The log has no entries yet."
        lines = [f"No changes found. Entries checked: {self.last.seq - self._start.seq}."]
        if self._removed is not None:
            lines.append(
                f"Entries up to {self._removed.seq} were removed on purpose, because they were "
                "old. An earlier checkpoint for one of them cannot be compared any more."
            )
        if self._key is None:
            lines.append(
                f"Checked without {AUDIT_KEY}: someone who can write to the log could have "
                "replaced all of it."
            )
        lines += [
            "To notice later if the newest entries are removed, keep this checkpoint elsewhere:",
            f"  {self.last}",
        ]
        return "\n".join(lines)
