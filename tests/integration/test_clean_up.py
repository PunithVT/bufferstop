"""Removing old entries, and that a check of the log can tell this from an attack."""

import time
from datetime import timedelta
from pathlib import Path
from random import Random

import pytest
from conftest import Clock
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from test_api import APPROVAL, AS_GATEWAY, AS_OPERATOR, EVENT
from test_event_chain import KEY, event, run

from bufferstop.api import Settings, create_app
from bufferstop.api import store as storage
from bufferstop.api.schemas import NewApproval
from bufferstop.api.store import ENTRIES_REMOVED, Store
from bufferstop.approval import ApprovalStatus
from bufferstop.audit.chain import LogChangedError, parse_checkpoint

DAY = 24 * 60 * 60


@pytest.fixture
def store(engine: Engine, clock: Clock) -> Store:
    return Store(engine, clock, audit_key=KEY.encode())


def tools(store: Store) -> list[str]:
    return [item.tool for item in store.list_events(200, None, None, None).items][::-1]


def checkpoint(store: Store) -> str:
    return next(line for line in store.verify_log().splitlines() if line.startswith("  ")).strip()


def fill(store: Store, clock: Clock) -> None:
    """Five old entries and two new ones."""
    for number in range(5):
        store.add_event(event(f"old-{number}"))
    clock.advance(40 * DAY)
    store.add_event(event("new-1"))
    store.add_event(event("new-2"))


@pytest.mark.parametrize("at_once", [2, 1000])
def test_old_entries_go_and_the_log_still_checks_out(
    store: Store, clock: Clock, monkeypatch: pytest.MonkeyPatch, at_once: int
) -> None:
    monkeypatch.setattr(storage, "_REMOVE_AT_ONCE", at_once)
    store.add_event(event("first"))
    earliest = parse_checkpoint(checkpoint(store))
    fill(store, clock)
    before = parse_checkpoint(checkpoint(store))
    store.remove_old(31)
    assert tools(store) == ["new-1", "new-2", "(audit log)"]
    report = store.verify_log(before)
    assert "Entries checked: 3." in report and "up to 6 were removed on purpose" in report
    assert "up to 6" in store.verify_log(earliest)  # It is gone, so it cannot be compared.

    store.remove_old(31)  # Nothing is left to do, so nothing is written.
    assert len(tools(store)) == 3
    clock.advance(40 * DAY)
    store.remove_old(31)
    assert tools(store) == ["(audit log)"]
    assert "Entries checked: 1." in store.verify_log()
    store.add_event(event("later"))
    assert "Entries checked: 2." in store.verify_log()
    store.check_newest_event()


def test_interrupted_clean_up_is_not_an_attack_and_is_finished(
    store: Store, engine: Engine, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    fill(store, clock)
    with monkeypatch.context() as patch:
        patch.setattr(Store, "_remove", lambda *_: None)
        store.remove_old(31)
    assert "Entries checked: 8." in store.verify_log()
    run(engine, "DELETE FROM events WHERE seq <= 2")
    assert "Entries checked: 6." in store.verify_log()
    store.remove_old(31)
    assert tools(store)[0] == "new-1"
    store.verify_log()


@pytest.mark.parametrize(
    "statement",
    [
        "DELETE FROM events WHERE seq = 6",  # One more than the clean-up said.
        "DELETE FROM events WHERE seq = 7",
        "DELETE FROM events WHERE seq = 8",  # What the clean-up said.
        "UPDATE events SET reason = replace(reason, 'up to 5:', 'up to 6:') WHERE seq = 8",
        "UPDATE events SET prev = '' WHERE seq = 6",
    ],
)
def test_attack_after_a_clean_up_is_found(
    store: Store, engine: Engine, clock: Clock, statement: str
) -> None:
    fill(store, clock)
    store.remove_old(31)
    store.add_event(event("later"))
    store.verify_log()
    run(engine, statement)
    with pytest.raises(LogChangedError):
        store.verify_log()


def test_clean_up_cannot_be_made_up(
    store: Store, engine: Engine, clock: Clock, api: TestClient
) -> None:
    fill(store, clock)
    hash_of_5 = "SELECT hash FROM events WHERE seq = 5"
    with engine.connect() as connection:
        link = connection.execute(text(hash_of_5)).scalar_one()
    reason = f"Entries up to 5:{link} are older"
    response = api.post(
        "/api/gateway/events",
        json=EVENT | {"rule": ENTRIES_REMOVED, "reason": reason},
        headers=AS_GATEWAY,
    )
    assert response.status_code == 422
    # An entry without a number looks like one from an old version, which is not checked.
    made_up = (
        "UPDATE events SET seq = NULL, prev = NULL, hash = NULL, rule = :rule, reason = :reason "
        "WHERE seq = 5"
    )
    with engine.begin() as connection:
        connection.execute(text("DELETE FROM events WHERE seq < 5"))
        connection.execute(text(made_up), {"rule": ENTRIES_REMOVED, "reason": reason})
    with pytest.raises(LogChangedError):
        store.verify_log()


def test_old_approvals_go_and_drills_stay_recognisable(engine: Engine, clock: Clock) -> None:
    store = Store(engine, clock, drill_every=1, drill_delay=(1, 1), random=Random(1))  # noqa: S311
    asked = APPROVAL | {"arguments": '{"to": "ana@example.com"}', "timeout_seconds": 3600}
    real = store.add_approval(NewApproval.model_validate(asked))
    clock.advance(2)
    items = store.list_approvals(10, ApprovalStatus.PENDING)
    assert len(items) == 2
    for item in items:
        store.decide(item.id, ApprovalStatus.DENIED)

    clock.advance(20 * DAY)
    store.remove_old(31)
    assert len(store.list_approvals(10, None)) == 2
    clock.advance(20 * DAY)
    waiting = store.add_approval(NewApproval.model_validate(asked))
    store.remove_old(31)
    assert [item.id for item in store.list_approvals(10, None)] == [waiting.id]
    assert real.id != waiting.id
    with engine.connect() as connection:
        states = connection.execute(text("SELECT state FROM drills")).scalars().all()
    assert set(states) <= {"planned"}


def test_api_removes_old_entries_when_it_starts(
    settings: Settings, clock: Clock, tmp_path: Path
) -> None:
    app = create_app(settings, clock, frontend=tmp_path / "missing", keep_days=31)
    app.state.store.add_event(event("old"))
    clock.now += timedelta(days=40)
    with TestClient(app) as api:
        for _ in range(100):
            items = api.get("/api/events", headers=AS_OPERATOR).json()["items"]
            if [item["rule"] for item in items] == [ENTRIES_REMOVED]:
                break
            time.sleep(0.02)
        else:
            raise AssertionError(items)
    app.state.engine.dispose()


def test_health_needs_no_token_and_says_little(api: TestClient, engine: Engine) -> None:
    response = api.get("/healthz")
    assert (response.status_code, response.json()) == (200, {"status": "ok"})
    run(engine, "DELETE FROM stop")
    response = api.get("/healthz")
    assert (response.status_code, response.json()) == (503, {"status": "unavailable"})
