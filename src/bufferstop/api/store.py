"""Reads and writes events and approvals."""

import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from random import Random, SystemRandom
from typing import Any
from uuid import uuid4

from sqlalchemy import Engine, Select, delete, func, select, update
from sqlalchemy.orm import Session

from bufferstop.api.database import (
    ApprovalRow,
    DrillRow,
    EventRow,
    NewestEventRow,
    StopRow,
)
from bufferstop.api.drills import alter
from bufferstop.api.schemas import (
    Approval,
    ApprovalState,
    DrillChange,
    DrillScore,
    DrillState,
    Event,
    EventPage,
    NewApproval,
    NewEvent,
    StopState,
)
from bufferstop.approval import ApprovalStatus
from bufferstop.audit.chain import (
    AUDIT_KEY,
    START,
    Checker,
    Link,
    LogChangedError,
    check_seal,
    parse_checkpoint,
    seal,
)
from bufferstop.audit.export import Emit
from bufferstop.models import Action
from bufferstop.text import clean
from bufferstop.tokens import ConfigError

MAX_PENDING_PER_SESSION = 20
# Rules of the events that the API adds itself. No gateway may send them.
ENTRIES_REMOVED = "old_entries_removed"
STOPPED = "stopped_by_person"
STOP_LIFTED = "stop_lifted_by_person"
OWN_RULES = (ENTRIES_REMOVED, STOPPED, STOP_LIFTED)
MIN_KEEP_DAYS = 31  # A day more than the drills of SCORE_PERIOD.
_REMOVE_AT_ONCE = 1000
# A drill waits this long, so that it does not appear next to the request it copies.
DRILL_DELAY = (60, 300)
# A drill that no open page has asked for by then is dropped.
DRILL_KEEP = timedelta(minutes=30)
DRILL_EVERY_WHEN_SLOWED = 3
SCORE_PERIOD = timedelta(days=30)
SLOW_SECONDS = 10.0
SLOW_PERIOD = timedelta(days=1)  # At most, if no other drill is caught before that.


class NotFoundError(Exception):
    pass


class NotPendingError(Exception):
    pass


class TooManyPendingError(Exception):
    pass


class TooSoonError(Exception):
    """After a missed drill, each request must be looked at for a while before it is approved."""


def utc_now() -> datetime:
    return datetime.now(UTC)


class Store:
    """Every approval method first expires old approvals, using the server's clock.

    Errors are raised after the transaction ends, so they never undo that.
    """

    def __init__(
        self,
        engine: Engine,
        clock: Callable[[], datetime] = utc_now,
        *,
        drill_every: int = 0,
        drill_delay: tuple[float, float] = DRILL_DELAY,
        random: Random | None = None,
        audit_key: bytes | None = None,
        export: Emit | None = None,
    ) -> None:
        self.engine = engine
        self._clock = clock
        self._drill_every = drill_every
        self._drill_delay = drill_delay
        self._random = random or SystemRandom()
        self._audit_key = audit_key
        self._export = export

    def add_event(self, event: NewEvent) -> Event:
        with Session(self.engine) as db, db.begin():
            added, sealed = self._add_event(db, event, _take_turn(db))
        if self._export is not None:
            self._export(sealed)
        return added

    def _add_event(self, db: Session, event: NewEvent, last: Link) -> tuple[Event, dict[str, Any]]:
        row = EventRow(time=self._clock(), **event.model_dump(mode="json"))
        sealed = seal(_content(row), last, self._audit_key)
        row.seq, row.prev, row.hash = sealed["seq"], sealed["prev"], sealed["hash"]
        db.add(row)
        db.execute(
            update(NewestEventRow)
            .where(NewestEventRow.id == 1)
            .values(seq=sealed["seq"], hash=sealed["hash"])
        )
        db.flush()
        return Event.model_validate(row), sealed

    def remove_old(self, days: int) -> None:
        """Remove what is older than this many days.

        First an event says which events go, so that a check of the log can tell this from an
        attack. Then they go a few at a time, so that no tool call has to wait for long. If that
        is interrupted, the next time continues.
        """
        before = self._clock() - timedelta(days=days)
        sealed = None
        with Session(self.engine) as db, db.begin():
            last = _take_turn(db)
            keep = db.scalar(
                select(EventRow.id).where(EventRow.time >= before).order_by(EventRow.id).limit(1)
            )
            old = select(EventRow).order_by(EventRow.id.desc()).limit(1)
            newest_old = db.scalar(old if keep is None else old.where(EventRow.id < keep))
            if newest_old is not None and newest_old.seq is not None and newest_old.hash:
                event = _own_event(
                    ENTRIES_REMOVED,
                    f"Entries up to {Link(newest_old.seq, newest_old.hash)} are older than "
                    f"{days} days and were removed.",
                    tool="(audit log)",
                )
                _, sealed = self._add_event(db, event, last)
            last_id = None if newest_old is None else newest_old.id
        if sealed is not None and self._export is not None:
            self._export(sealed)
        if last_id is not None:
            oldest = select(EventRow.id).where(EventRow.id <= last_id).order_by(EventRow.id)
            self._remove(EventRow, oldest)
        ended = ApprovalRow.status != ApprovalStatus.PENDING.value
        old_approvals = select(ApprovalRow.id).where(ended, ApprovalRow.created_at < before)
        self._remove(ApprovalRow, old_approvals)
        # After the approvals: without its drill, a made-up request would look like a real one.
        shown = select(ApprovalRow.id)
        old_drills = select(DrillRow.id).where(
            DrillRow.state.not_in(_OPEN), DrillRow.ends_at < before, DrillRow.id.not_in(shown)
        )
        self._remove(DrillRow, old_drills)

    def _remove(self, table: type[EventRow | ApprovalRow | DrillRow], ids: Select[Any]) -> None:
        while True:
            with Session(self.engine) as db, db.begin():
                some = db.scalars(ids.limit(_REMOVE_AT_ONCE)).all()
                db.execute(
                    delete(table)
                    .where(table.id.in_(some))
                    .execution_options(synchronize_session=False)
                )
            if len(some) < _REMOVE_AT_ONCE:
                return

    def check_newest_event(self) -> None:
        """Notice a wrong key before new events are linked to the old ones."""
        query = select(EventRow).where(EventRow.seq.is_not(None)).order_by(EventRow.id.desc())
        with Session(self.engine) as db:
            row = db.scalar(query.limit(1))
            if row is not None and check_seal(_sealed(row), self._audit_key) is None:
                raise LogChangedError(
                    f"{AUDIT_KEY} is not the key that the newest event was written with, or the "
                    "event was changed. A new or different key needs a new database"
                )

    def verify_log(self, checkpoint: Link | None = None) -> str:
        """Return a report, or raise LogChangedError."""
        older = 0
        with Session(self.engine) as db:
            # Read first, because events can be added while the others are read.
            newest = db.get_one(NewestEventRow, 1)
            checkpoints = (Link(newest.seq, newest.hash), *([checkpoint] if checkpoint else []))
            checker = Checker(self._audit_key, checkpoints)
            # Without a number it would not be checked, so anyone could have written it.
            cleanups = select(EventRow.reason).where(
                EventRow.rule == ENTRIES_REMOVED, EventRow.seq.is_not(None)
            )
            removed = max(map(_removed_up_to, db.scalars(cleanups)), default=START)
            for row in db.scalars(
                select(EventRow).order_by(EventRow.id).execution_options(yield_per=1000)
            ):
                if row.seq is None and checker.last.seq == 0:
                    older += 1
                else:
                    if checker.last == START and removed != START and (row.seq or 1) > 1:
                        checker.start_after(Link((row.seq or 1) - 1, row.prev or ""), removed)
                    checker.add(_sealed(row))
        report = checker.finish()
        if older:
            report += (
                "\nWARNING: not covered, because they are from before this check existed: "
                f"{older} events."
                "\nIf this number ever grows, the log was tampered with."
            )
        return report

    def list_events(
        self,
        limit: int,
        before: int | None,
        action: Action | None,
        tool: str | None,
        agent: str | None = None,
    ) -> EventPage:
        query = select(EventRow).order_by(EventRow.id.desc()).limit(limit + 1)
        if before is not None:
            query = query.where(EventRow.id < before)
        if action is not None:
            query = query.where(EventRow.action == action.value)
        if tool is not None:
            query = query.where(EventRow.tool == tool)
        if agent is not None:
            query = query.where(EventRow.agent == agent)
        with Session(self.engine) as db:
            items = [Event.model_validate(row) for row in db.scalars(query)]
        more = len(items) > limit
        items = items[:limit]
        return EventPage(items=items, next_before=items[-1].id if more else None)

    def get_stop(self) -> StopState:
        """Raises if the row is missing, so that the gateway blocks calls."""
        with Session(self.engine) as db:
            return StopState.model_validate(db.get_one(StopRow, 1))

    def set_stop(self, stopped: bool) -> tuple[StopState, bool]:
        """Return the state, and whether this changed it."""
        with Session(self.engine) as db, db.begin():
            # Locked, so that a stop and a restart at the same moment happen one after
            # the other and neither answers with the other's result.
            row = db.get_one(StopRow, 1, with_for_update=True)
            changed = row.stopped != stopped
            if changed:  # Pressing stop twice keeps the time of the first.
                row.stopped = stopped
                row.changed_at = self._clock()
                db.flush()
            return StopState.model_validate(row), changed

    def log_stop(self, stopped: bool, by: str | None) -> None:
        what = "stopped all tool calls" if stopped else "allowed tool calls again"
        self.add_event(
            _own_event(
                STOPPED if stopped else STOP_LIFTED,
                f"{by or 'A person'} {what}.",
                tool="(all tools)",
                action=Action.DENY if stopped else Action.ALLOW,
            )
        )

    def add_approval(self, new: NewApproval) -> ApprovalState:
        with Session(self.engine) as db, db.begin():
            if self.engine.dialect.name == "postgresql":
                # Parallel requests could otherwise all count before any of them adds.
                # SQLite already allows one writer at a time.
                db.execute(select(func.pg_advisory_xact_lock(func.hashtext(new.session))))
            now = self._expire_old(db)
            pending = db.scalar(
                select(func.count())
                .select_from(ApprovalRow)
                .where(ApprovalRow.session == new.session, _is_pending, ~_is_drill)
            )
            created = None
            if (pending or 0) < MAX_PENDING_PER_SESSION:
                row = ApprovalRow(
                    id=str(uuid4()),
                    status=ApprovalStatus.PENDING.value,
                    created_at=now,
                    expires_at=now + timedelta(seconds=new.timeout_seconds),
                    decided_at=None,
                    **new.model_dump(mode="json", exclude={"timeout_seconds"}),
                )
                db.add(row)
                db.flush()
                created = ApprovalState.model_validate(row)
                self._plan_drill(db, new, now)
        if created is None:
            raise TooManyPendingError
        return created

    def get_approval(self, approval_id: str) -> Approval:
        """For gateways, which must not learn about drills."""
        with Session(self.engine) as db, db.begin():
            self._expire_old(db)
            found = None if db.get(DrillRow, approval_id) else _find(db, approval_id)
        if found is None:
            raise NotFoundError
        return found

    def list_approvals(self, limit: int, status: ApprovalStatus | None) -> list[Approval]:
        query = select(ApprovalRow).limit(limit)
        if status is not None:
            query = query.where(ApprovalRow.status == status.value)
        if status is ApprovalStatus.PENDING:
            query = query.order_by(ApprovalRow.created_at, ApprovalRow.id)
        else:
            query = query.order_by(ApprovalRow.created_at.desc(), ApprovalRow.id.desc())
        with Session(self.engine) as db, db.begin():
            now = self._expire_old(db)
            if status is ApprovalStatus.PENDING:
                self._show_due_drills(db, now)
            items = [Approval.model_validate(row) for row in db.scalars(query)]
            self._add_drill_details(db, items)
            return items

    def decide(self, approval_id: str, status: ApprovalStatus, by: str | None = None) -> Approval:
        with Session(self.engine) as db, db.begin():
            now = self._expire_old(db)
            if status is ApprovalStatus.APPROVED and self._is_too_soon(db, approval_id, now):
                raise TooSoonError
            # One conditional update, so only one of two competing decisions can match.
            changed = db.scalars(
                update(ApprovalRow)
                .where(ApprovalRow.id == approval_id, _is_pending, ApprovalRow.expires_at > now)
                .values(
                    status=status.value,
                    decided_at=now,
                    decided_by=by,
                    arguments=None,
                    origins=None,
                )
                .returning(ApprovalRow.id)
            ).all()
            found = _find(db, approval_id)
            if found is not None and changed:
                self._score_drill(db, found, now)
        if found is None:
            raise NotFoundError
        if not changed:
            raise NotPendingError
        return found

    def withdraw(self, approval_id: str) -> Approval:
        """Close a pending approval that no call is waiting for. A decided one is kept."""
        with Session(self.engine) as db, db.begin():
            self._expire_old(db)
            db.execute(
                update(ApprovalRow)
                .where(ApprovalRow.id == approval_id, _is_pending, ~_is_drill)
                .values(status=ApprovalStatus.WITHDRAWN.value, arguments=None, origins=None)
                .execution_options(synchronize_session=False)
            )
            found = None if db.get(DrillRow, approval_id) else _find(db, approval_id)
        if found is None:
            raise NotFoundError
        return found

    def drill_score(self) -> DrillScore:
        since = self._clock() - SCORE_PERIOD
        with Session(self.engine) as db:
            counts = {
                state: db.scalar(
                    select(func.count())
                    .select_from(DrillRow)
                    .where(DrillRow.state == state.value, DrillRow.ends_at > since)
                )
                or 0
                for state in _SCORED
            }
            return DrillScore(
                enabled=self._drill_every > 0,
                caught=counts[DrillState.CAUGHT],
                missed=counts[DrillState.MISSED],
                slowed=self._is_slowed(db),
            )

    def expire_old(self) -> None:
        """Erase the arguments of overdue approvals, even if nobody asks for approvals."""
        with Session(self.engine) as db, db.begin():
            self._expire_old(db)

    def _expire_old(self, db: Session) -> datetime:
        """Expire overdue approvals and return the time that was used."""
        now = self._clock()
        db.execute(
            update(ApprovalRow)
            .where(_is_pending, ApprovalRow.expires_at <= now)
            .values(status=ApprovalStatus.EXPIRED.value, arguments=None, origins=None)
            .execution_options(synchronize_session=False)
        )
        db.execute(
            delete(DrillRow)
            .where(DrillRow.state == DrillState.PLANNED.value, DrillRow.ends_at <= now)
            .execution_options(synchronize_session=False)
        )
        db.execute(
            update(DrillRow)
            .where(DrillRow.state == DrillState.SHOWN.value, DrillRow.ends_at <= now)
            .values(state=DrillState.UNANSWERED.value, **_ERASED)
            .execution_options(synchronize_session=False)
        )
        return now

    def _plan_drill(self, db: Session, new: NewApproval, now: datetime) -> None:
        """Sometimes keep an altered copy of a request, to show it later."""
        if self._drill_every == 0:
            return
        every = self._drill_every
        if self._is_slowed(db):
            every = min(every, DRILL_EVERY_WHEN_SLOWED)  # A chance to recover soon.
        if self._random.random() * every >= 1:
            return
        # One at a time. Two gateways asking at the same moment could make two, which is harmless.
        if db.scalar(select(DrillRow.id).where(DrillRow.state.in_(_OPEN)).limit(1)) is not None:
            return
        change = alter(new.arguments, self._random)
        if change is None:
            return
        due = now + timedelta(seconds=self._random.uniform(*self._drill_delay))
        db.add(
            DrillRow(
                id=str(uuid4()),
                state=DrillState.PLANNED.value,
                due_at=due,
                ends_at=due + DRILL_KEEP,
                session=new.session,
                agent=new.agent,
                tool=new.tool,
                rule=new.rule,
                reason=new.reason,
                timeout_seconds=new.timeout_seconds,
                argument=change.argument,
                arguments=change.arguments,
                # The made-up value was never seen anywhere.
                origins=[
                    origin.model_dump(mode="json")
                    for origin in new.origins
                    if origin.argument != clean(change.argument)
                ],
                was=change.was,
                became=change.became,
            )
        )

    def _show_due_drills(self, db: Session, now: datetime) -> None:
        """Turn due drills into approvals. Only an open page asks, so somebody may be looking."""
        if self._drill_every == 0 or db.get_one(StopRow, 1).stopped:
            return
        due = select(DrillRow).where(
            DrillRow.state == DrillState.PLANNED.value, DrillRow.due_at <= now
        )
        # Locked, so that two open pages do not both add it. SQLite ignores this, but there
        # the expiry above already made this transaction the only writer.
        for drill in db.scalars(due.with_for_update(skip_locked=True)).all():
            drill.state = DrillState.SHOWN.value
            drill.ends_at = now + timedelta(seconds=drill.timeout_seconds)
            db.add(
                ApprovalRow(
                    id=drill.id,
                    session=drill.session,
                    agent=drill.agent,
                    tool=drill.tool,
                    arguments=drill.arguments,
                    origins=drill.origins,
                    rule=drill.rule,
                    reason=drill.reason,
                    status=ApprovalStatus.PENDING.value,
                    created_at=now,
                    expires_at=drill.ends_at,
                    decided_at=None,
                )
            )
        db.flush()

    def _add_drill_details(self, db: Session, items: list[Approval]) -> None:
        ended = [item.id for item in items if item.status is not ApprovalStatus.PENDING]
        query = select(DrillRow.id, DrillRow.state).where(DrillRow.id.in_(ended))
        states = {row.id: DrillState(row.state) for row in db.execute(query)}
        slowed = self._is_slowed(db)
        last = _last_decision(db) if slowed else None
        for item in items:
            if item.status is not ApprovalStatus.PENDING:
                item.drill = states.get(item.id)
            elif slowed:
                item.approve_from = _approve_from(item, last)

    def _score_drill(self, db: Session, found: Approval, now: datetime) -> None:
        """If this was a drill, record the answer and tell the approver what was wrong."""
        drill = db.get(DrillRow, found.id)
        if drill is None:
            return
        caught = found.status is ApprovalStatus.DENIED
        found.drill = DrillState.CAUGHT if caught else DrillState.MISSED
        found.drill_change = DrillChange(
            argument=drill.argument or "", was=drill.was or "", became=drill.became or ""
        )
        drill.state = found.drill.value
        drill.ends_at = now
        for column in _ERASED:
            setattr(drill, column, None)

    def _is_slowed(self, db: Session) -> bool:
        """Whether the latest drill answered in the last day was missed."""
        if self._drill_every == 0:
            return False
        latest = db.scalar(
            select(DrillRow.state)
            .where(DrillRow.state.in_([state.value for state in _SCORED]))
            .where(DrillRow.ends_at > self._clock() - SLOW_PERIOD)
            .order_by(DrillRow.ends_at.desc())
            .limit(1)
        )
        return latest == DrillState.MISSED.value

    def _is_too_soon(self, db: Session, approval_id: str, now: datetime) -> bool:
        if not self._is_slowed(db):
            return False
        found = _find(db, approval_id)
        if found is None or found.status is not ApprovalStatus.PENDING:
            return False  # Reported as such by the caller.
        return now < _approve_from(found, _last_decision(db))


def _own_event(rule: str, reason: str, *, tool: str, action: Action = Action.ALLOW) -> NewEvent:
    return NewEvent(
        session="bufferstop-api",
        tool=tool,
        argument_names=[],
        action=action,
        rule=rule,
        reason=reason,
        session_labels=[],
    )


def _take_turn(db: Session) -> Link:
    """Make other writers of events wait, and return the newest event."""
    # An update, because SQLite does not know locks for reading.
    newest = db.execute(
        update(NewestEventRow)
        .where(NewestEventRow.id == 1)
        .values(seq=NewestEventRow.seq)
        .returning(NewestEventRow.seq, NewestEventRow.hash)
    ).one()
    return Link(newest.seq, newest.hash)


def _removed_up_to(reason: str) -> Link:
    """Read what a clean-up wrote. The check of the log then shows whether it is real."""
    match = re.match(r"Entries up to (\S+) ", reason)
    try:
        return START if match is None else parse_checkpoint(match[1])
    except ConfigError:
        return START


def _content(row: EventRow) -> dict[str, Any]:
    return {
        "time": row.time.isoformat(),
        "session": row.session,
        # Left out if there is none, as in events from before agents had names.
        **({} if row.agent is None else {"agent": row.agent}),
        "tool": row.tool,
        "argument_names": row.argument_names,
        "action": row.action,
        "rule": row.rule,
        "reason": row.reason,
        "session_labels": row.session_labels,
    }


def _sealed(row: EventRow) -> dict[str, Any]:
    return _content(row) | {"seq": row.seq, "prev": row.prev, "hash": row.hash}


_is_pending = ApprovalRow.status == ApprovalStatus.PENDING.value
_is_drill = ApprovalRow.id.in_(select(DrillRow.id))
_OPEN = (DrillState.PLANNED.value, DrillState.SHOWN.value)
_SCORED = (DrillState.CAUGHT, DrillState.MISSED)
_ERASED: dict[str, None] = dict.fromkeys(("argument", "arguments", "origins", "was", "became"))


def _last_decision(db: Session) -> datetime | None:
    return db.scalar(
        select(ApprovalRow.decided_at)
        .where(ApprovalRow.decided_at.is_not(None))
        .order_by(ApprovalRow.decided_at.desc())
        .limit(1)
    )


def _approve_from(item: Approval, last_decision: datetime | None) -> datetime:
    """Some time after the request appeared and after the previous decision."""
    # A request that is only open for a short time must still be possible to approve.
    lifetime = (item.expires_at - item.created_at).total_seconds()
    wait = timedelta(seconds=min(SLOW_SECONDS, lifetime / 2))
    return max(item.created_at, last_decision or item.created_at) + wait


def _find(db: Session, approval_id: str) -> Approval | None:
    row = db.get(ApprovalRow, approval_id)
    return None if row is None else Approval.model_validate(row)
