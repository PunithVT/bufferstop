"""Linked events in the database, and what a check of them finds."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from conftest import GATEWAY, OPERATOR, ROOT, Clock, migrate
from sqlalchemy import Engine, text

from bufferstop.api import Settings, create_app
from bufferstop.api import main as server
from bufferstop.api.database import connect
from bufferstop.api.schemas import NewEvent
from bufferstop.api.settings import DATABASE_URL
from bufferstop.api.store import Store
from bufferstop.audit.chain import LogChangedError, parse_checkpoint
from bufferstop.models import Action

KEY = "audit-key-for-tests-0123456789abcdef"


def event(tool: str) -> NewEvent:
    return NewEvent(
        session="s1",
        tool=tool,
        argument_names=["ü", "to"],
        action=Action.DENY,
        rule="data_flow",
        reason="Restricted.",
        session_labels=["private"],
    )


@pytest.fixture
def store(engine: Engine, clock: Clock) -> Store:
    clock.advance(0.123456)
    return Store(engine, clock, audit_key=KEY.encode())


def run(engine: Engine, *statements: str) -> None:
    with engine.begin() as connection:
        for statement in statements:
            connection.execute(text(statement))


def test_parallel_events_form_one_chain(store: Store) -> None:
    assert "no entries yet" in store.verify_log()
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda number: store.add_event(event(f"tool-{number}")), range(40)))
    report = store.verify_log()
    assert "Entries checked: 40." in report and "WARNING" not in report
    checkpoint = parse_checkpoint(report.split()[-1])
    store.add_event(event("later"))
    assert "Entries checked: 41." in store.verify_log(checkpoint)
    store.check_newest_event()


@pytest.mark.parametrize(
    ("statement", "message"),
    [
        ("UPDATE events SET action = 'allow' WHERE seq = 2", "entry 2 was changed"),
        ("UPDATE events SET time = '2026-01-02 00:00:00' WHERE seq = 2", "entry 2 was changed"),
        ("UPDATE events SET hash = NULL WHERE seq = 2", "entry 2 was changed"),
        ("UPDATE events SET seq = NULL WHERE seq = 2", "entry 2 was changed"),
        ("UPDATE events SET seq = NULL WHERE seq = 1", "entry 1 is missing"),
        ("UPDATE events SET id = id + 1000 WHERE seq = 2", "entry 2 is missing"),
        ("DELETE FROM events WHERE seq = 2", "entry 2 is missing"),
        ("DELETE FROM events WHERE seq = 3", "ends at entry 2, but it had 3"),
        ("DELETE FROM events", "ends at entry 0, but it had 3"),
    ],
)
def test_changes_are_found(store: Store, engine: Engine, statement: str, message: str) -> None:
    for tool in ("a", "b", "c"):
        store.add_event(event(tool))
    run(engine, statement)
    with pytest.raises(LogChangedError, match=message):
        store.verify_log()


def test_rollback_needs_a_checkpoint(store: Store, engine: Engine) -> None:
    store.add_event(event("a"))
    first = parse_checkpoint(store.verify_log().split()[-1])
    store.add_event(event("b"))
    second = parse_checkpoint(store.verify_log().split()[-1])
    run(
        engine,
        "DELETE FROM events WHERE seq = 2",
        f"UPDATE newest_event SET seq = 1, hash = '{first.hash}'",  # noqa: S608
    )
    assert "Entries checked: 1." in store.verify_log()
    with pytest.raises(LogChangedError):
        store.verify_log(second)


def test_events_from_before_the_upgrade_are_reported(
    database_url: str, engine: Engine, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(DATABASE_URL, database_url)
    config = Config(ROOT / "alembic.ini")
    command.downgrade(config, "0004")
    run(
        engine,
        "INSERT INTO events (time, session, tool, argument_names, action, rule, reason, "
        "session_labels) VALUES ('2026-01-01 00:00:00', 's', 'old', '[]', 'allow', 'r', '', '[]')",
    )
    command.upgrade(config, "head")
    store = Store(engine, clock)
    store.add_event(event("new"))
    report = store.verify_log()
    assert "Entries checked: 1." in report and "existed: 1 events" in report
    assert [item.tool for item in store.list_events(10, None, None, None).items] == ["new", "old"]


def test_command_checks_the_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    url = f"sqlite:///{tmp_path / 'test.db'}"
    migrate(url)
    settings = Settings(GATEWAY, OPERATOR, url, audit_key=KEY.encode())
    assert KEY not in repr(settings)
    for name, value in {
        "BUFFERSTOP_GATEWAY_TOKEN": GATEWAY,
        "BUFFERSTOP_OPERATOR_TOKEN": OPERATOR,
        "BUFFERSTOP_AUDIT_KEY": KEY,
        DATABASE_URL: url,
    }.items():
        monkeypatch.setenv(name, value)
    started: list[Any] = []
    monkeypatch.setattr(server.uvicorn, "run", lambda *_, **__: started.append(1))
    app = create_app(settings)
    for tool in ("a", "b"):
        app.state.store.add_event(event(tool))
    app.state.engine.dispose()

    assert server.main(["--verify-log"]) == 0
    checkpoint = capsys.readouterr().out.split()[-1]
    assert server.main(["--verify-log", "--checkpoint", checkpoint]) == 0
    assert server.main(["--verify-log", "--checkpoint", "x"]) == 2
    assert server.main([]) == 0 and started

    monkeypatch.setenv("BUFFERSTOP_AUDIT_KEY", KEY[::-1])
    assert server.main([]) == 1 and len(started) == 1
    assert "is not the key" in capsys.readouterr().err

    monkeypatch.setenv("BUFFERSTOP_AUDIT_KEY", KEY)
    engine = connect(url)
    run(engine, "DELETE FROM events WHERE seq = 1")
    engine.dispose()
    assert server.main(["--verify-log"]) == 1
    assert "entry 1 is missing" in capsys.readouterr().err
