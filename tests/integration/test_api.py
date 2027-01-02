"""The HTTP API and its storage, on SQLite and, when configured, PostgreSQL."""

import json
import sqlite3
import stat
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from conftest import GATEWAY, OPERATOR, ROOT, Clock, migrate
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from bufferstop.api import Settings, create_app
from bufferstop.api.database import check_tables, connect, overwrite_erased_data
from bufferstop.api.settings import DATABASE_URL
from bufferstop.api.store import Store
from bufferstop.tokens import ConfigError

AS_GATEWAY = {"Authorization": f"Bearer {GATEWAY}"}
AS_OPERATOR = {"Authorization": f"Bearer {OPERATOR}"}
UNKNOWN = "00000000-0000-4000-8000-000000000000"
EVENT = {
    "session": "s1",
    "tool": "send_email",
    "argument_names": ["body", "to"],
    "action": "deny",
    "rule": "data_flow",
    "reason": "Restricted.",
    "session_labels": ["private", "untrusted"],
}
APPROVAL = {
    "session": "s1",
    "tool": "issue_refund",
    "arguments": '{\n  "customer_id": "C-1001"\n}',
    "rule": "tool_requires_approval",
    "reason": "Tool requires human approval.",
    "timeout_seconds": 60,
}


def add_event(api: TestClient, **changes: Any) -> None:
    response = api.post("/api/gateway/events", json=EVENT | changes, headers=AS_GATEWAY)
    assert response.status_code == 201


def ask(api: TestClient, **changes: Any) -> str:
    response = api.post("/api/gateway/approvals", json=APPROVAL | changes, headers=AS_GATEWAY)
    assert response.status_code == 201, response.text
    assert set(response.json()) == {"id", "status", "expires_at", "decided_by"}
    return response.json()["id"]


def decide(api: TestClient, approval_id: str, decision: str = "approve") -> Any:
    url = f"/api/approvals/{approval_id}/decision"
    return api.post(url, json={"decision": decision}, headers=AS_OPERATOR)


def approvals(api: TestClient, **params: Any) -> list[dict[str, Any]]:
    response = api.get("/api/approvals", params=params, headers=AS_OPERATOR)
    assert response.status_code == 200
    return response.json()["items"]


def stored_arguments(engine: Engine) -> list[str | None]:
    with engine.connect() as connection:
        return list(connection.execute(text("SELECT arguments FROM approvals")).scalars())


ROUTES = [
    ("POST", "/api/gateway/events", GATEWAY),
    ("POST", "/api/gateway/approvals", GATEWAY),
    ("GET", f"/api/gateway/approvals/{UNKNOWN}", GATEWAY),
    ("GET", "/api/session", OPERATOR),
    ("GET", "/api/approvals", OPERATOR),
    ("POST", f"/api/approvals/{UNKNOWN}/decision", OPERATOR),
    ("GET", "/api/events", OPERATOR),
    ("GET", "/api/gateway/stop", GATEWAY),
    ("GET", "/api/stop", OPERATOR),
    ("PUT", "/api/stop", OPERATOR),
    ("GET", "/api/drills", OPERATOR),
]


@pytest.mark.parametrize(("method", "path", "token"), ROUTES)
def test_each_token_works_only_on_its_own_routes(
    api: TestClient, method: str, path: str, token: str
) -> None:
    other = OPERATOR if token == GATEWAY else GATEWAY
    rejected: list[str | bytes] = [
        f"Bearer {other}",
        f"Basic {token}",
        f"Bearer {token}x",
        f"Bearer  {token}",
        token,
        "Bearer",
        "",
        "Bearer pässword".encode(),
        b"Bearer \xff\xfe",
    ]
    for value in rejected:
        # The body is not JSON either, but a caller without a token must not learn that.
        response = api.request(method, path, content="{", headers={"Authorization": value})
        assert response.status_code == 401, value
        assert response.headers["cache-control"] == "no-store"
    assert api.request(method, path).status_code == 401
    allowed = api.request(method, path, headers={"Authorization": f"Bearer {token}"})
    assert allowed.status_code != 401


def test_session_check(api: TestClient) -> None:
    response = api.get("/api/session", headers=AS_OPERATOR)
    assert (response.status_code, response.content) == (204, b"")


def test_event_round_trip(api: TestClient, clock: Clock) -> None:
    add_event(api)
    response = api.get("/api/events", headers=AS_OPERATOR)
    [item] = response.json()["items"]
    assert response.json()["next_before"] is None
    assert datetime.fromisoformat(item.pop("time")) == clock.now
    assert isinstance(item.pop("id"), int)
    assert item == EVENT | {"agent": None}


def test_event_pages_and_filters(api: TestClient) -> None:
    for number in range(5):
        add_event(api, tool=f"tool-{number}", action="allow" if number % 2 else "deny")

    def page(**params: Any) -> tuple[list[str], int | None]:
        body = api.get("/api/events", params=params, headers=AS_OPERATOR).json()
        return [item["tool"][-1] for item in body["items"]], body["next_before"]

    first, cursor = page(limit=2)
    second, cursor = page(limit=2, before=cursor)
    third, end = page(limit=2, before=cursor)
    assert (first, second, third, end) == (["4", "3"], ["2", "1"], ["0"], None)
    assert page(limit=5)[1] is None
    assert page(action="allow")[0] == ["3", "1"]
    assert page(tool="tool-2")[0] == ["2"]
    assert page(tool="tool")[0] == []
    assert page(tool="tool-2", action="allow")[0] == []


@pytest.mark.parametrize(
    "path",
    [
        "/api/events?limit=0",
        "/api/events?limit=201",
        "/api/events?before=99999999999999999999",
        "/api/events?action=nope",
        "/api/events?tool=%00",
        "/api/approvals?limit=101",
        "/api/approvals?status=nope",
    ],
)
def test_bad_queries_are_rejected(api: TestClient, path: str) -> None:
    assert api.get(path, headers=AS_OPERATOR).status_code == 422


@pytest.mark.parametrize(
    "changes",
    [
        {"timeout_seconds": 4},
        {"timeout_seconds": 3601},
        {"timeout_seconds": "60"},
        {"arguments": "secret-x" * 2501},
        {"arguments": "secret-x\x00"},
        {"arguments": "secret-x\ud800"},
        {"session": ""},
    ],
)
def test_bad_approvals_are_rejected_without_repeating_them(
    api: TestClient, changes: dict[str, Any]
) -> None:
    # json.dumps can send the lone surrogate, which the client's own encoder refuses.
    body = json.dumps(APPROVAL | changes)
    response = api.post("/api/gateway/approvals", content=body, headers=AS_GATEWAY)
    assert response.status_code == 422
    assert "secret-x" not in response.text
    assert set(response.json()["detail"][0]) == {"type", "loc", "msg"}


def test_longest_arguments_are_stored_whole(api: TestClient) -> None:
    ask(api, arguments="字" * 20_000)
    assert approvals(api)[0]["arguments"] == "字" * 20_000


@pytest.mark.parametrize(("decision", "status"), [("approve", "approved"), ("deny", "denied")])
def test_decision_is_final_and_erases_arguments(
    api: TestClient, clock: Clock, engine: Engine, decision: str, status: str
) -> None:
    approval_id = ask(api)
    [item] = approvals(api, status="pending")
    assert item["arguments"] == APPROVAL["arguments"]
    assert item["decided_at"] is None
    assert datetime.fromisoformat(item["expires_at"]) == clock.now + timedelta(seconds=60)
    clock.advance(10)

    response = decide(api, approval_id, decision)
    assert response.status_code == 200
    item = response.json()
    assert (item["status"], item["arguments"]) == (status, None)
    assert datetime.fromisoformat(item["decided_at"]) == clock.now
    assert datetime.fromisoformat(item["decided_at"]).utcoffset() == timedelta(0)
    assert approvals(api) == [item]
    assert stored_arguments(engine) == [None]
    assert decide(api, approval_id, "deny").status_code == 409

    # A decision made in time does not turn into an expiry.
    clock.advance(1000)
    state = api.get(f"/api/gateway/approvals/{approval_id}", headers=AS_GATEWAY).json()
    assert (set(state), state["status"]) == ({"id", "status", "expires_at", "decided_by"}, status)


@pytest.mark.parametrize("first_use", ["gateway", "list", "decide", "add"])
def test_expired_approval(api: TestClient, clock: Clock, engine: Engine, first_use: str) -> None:
    approval_id = ask(api)
    clock.advance(60)
    if first_use == "gateway":
        state = api.get(f"/api/gateway/approvals/{approval_id}", headers=AS_GATEWAY)
        assert state.json()["status"] == "expired"
    elif first_use == "list":
        assert approvals(api, status="pending") == []
    elif first_use == "decide":
        assert decide(api, approval_id).status_code == 409
    else:
        ask(api, session="other", arguments="{}")
    assert APPROVAL["arguments"] not in stored_arguments(engine)
    [item] = approvals(api, status="expired")
    assert (item["id"], item["arguments"], item["decided_at"]) == (approval_id, None, None)
    assert decide(api, approval_id).status_code == 409


def test_expired_arguments_are_erased_without_any_request(
    api: TestClient, clock: Clock, engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("bufferstop.api.app.EXPIRE_INTERVAL", 0.01)
    expire, failures = Store.expire_old, [RuntimeError("hunter2")]

    def fail_once(store: Store) -> None:
        if failures:
            raise failures.pop()
        expire(store)

    monkeypatch.setattr(Store, "expire_old", fail_once)
    with api:  # Runs the application's background work.
        ask(api)
        assert stored_arguments(engine) == [APPROVAL["arguments"]]
        clock.advance(60)
        deadline = time.monotonic() + 10
        while stored_arguments(engine) != [None] and time.monotonic() < deadline:
            time.sleep(0.01)
        assert stored_arguments(engine) == [None]
    assert not failures


def test_approval_can_be_decided_just_before_it_expires(api: TestClient, clock: Clock) -> None:
    approval_id = ask(api)
    clock.advance(59.999)
    assert decide(api, approval_id).status_code == 200


@pytest.mark.parametrize("approval_id", [UNKNOWN, "nope", "%00"])
def test_unknown_approval(api: TestClient, approval_id: str) -> None:
    assert decide(api, approval_id).status_code == 404
    state = api.get(f"/api/gateway/approvals/{approval_id}", headers=AS_GATEWAY)
    assert state.status_code == 404


def test_approval_order(api: TestClient, clock: Clock) -> None:
    ids = []
    for _ in range(3):
        ids.append(ask(api))
        clock.advance(1)
    assert [item["id"] for item in approvals(api, status="pending")] == ids
    assert [item["id"] for item in approvals(api)] == ids[::-1]
    assert [item["id"] for item in approvals(api, status="pending", limit=1)] == ids[:1]


def test_only_one_of_many_decisions_wins(api: TestClient) -> None:
    approval_id = ask(api)
    choices = ["approve", "deny"] * 8
    with ThreadPoolExecutor(8) as pool:
        responses = list(pool.map(lambda choice: decide(api, approval_id, choice), choices))
    assert sorted(response.status_code for response in responses) == [200] + [409] * 15
    [winner] = [response.json() for response in responses if response.status_code == 200]
    assert approvals(api) == [winner]


def test_pending_approvals_are_limited_per_session(api: TestClient, clock: Clock) -> None:
    def post(_: int) -> int:
        response = api.post("/api/gateway/approvals", json=APPROVAL, headers=AS_GATEWAY)
        return response.status_code

    with ThreadPoolExecutor(8) as pool:
        codes = sorted(pool.map(post, range(30)))
    assert codes == [201] * 20 + [429] * 10
    ask(api, session="another")
    clock.advance(60)
    ask(api)


def test_unknown_paths_and_docs(api: TestClient) -> None:
    for path in ["/docs", "/redoc", "/openapi.json", "/api", "/api/", "/api/nope", "/"]:
        response = api.get(path)
        assert response.status_code == 404
        assert response.json() == {"detail": "Not Found"}


def test_server_error_has_headers_and_no_details(api: TestClient, engine: Engine) -> None:
    with engine.begin() as connection:
        connection.execute(text("ALTER TABLE events RENAME TO moved"))
    try:
        response = api.get("/api/events", headers=AS_OPERATOR)
    finally:
        with engine.begin() as connection:
            connection.execute(text("ALTER TABLE moved RENAME TO events"))
    assert response.status_code == 500
    assert response.json() == {"detail": "Internal Server Error"}
    assert response.headers["cache-control"] == "no-store"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]


def test_page_is_served_next_to_the_api(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("the page")
    (dist / "assets/app.js").write_text("code")
    (tmp_path / "secret.txt").write_text("secret")
    settings = Settings(GATEWAY, OPERATOR, f"sqlite:///{tmp_path / 'page.db'}")
    page = TestClient(create_app(settings, frontend=dist))
    for path in ["/", "/events"]:
        response = page.get(path)
        assert response.text == "the page"
        assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["referrer-policy"] == "no-referrer"
        assert "cache-control" not in response.headers
    assert page.get("/assets/app.js").text == "code"
    assert page.get("/api/session").status_code == 401
    for path in ["/api", "/api/nope", "/assets/none.js", "/%2e%2e/secret.txt"]:
        response = page.get(path)
        assert (response.status_code, response.json()) == (404, {"detail": "Not Found"})


def test_migrations_match_the_models(
    database_url: str, engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(DATABASE_URL, database_url)
    config = Config(ROOT / "alembic.ini")
    command.check(config)
    command.downgrade(config, "base")
    with pytest.raises(ConfigError, match="--migrate"):
        check_tables(engine)
    command.upgrade(config, "0005")  # Every table exists, but a column is missing.
    with pytest.raises(ConfigError, match="--migrate"):
        check_tables(engine)
    command.upgrade(config, "head")
    check_tables(engine)
    with engine.begin() as connection:
        connection.execute(text("UPDATE alembic_version SET version_num = '9999'"))
    try:
        with pytest.raises(ConfigError, match="newer version"):
            check_tables(engine)
    finally:
        command.stamp(config, "head", purge=True)


def test_sqlite_file_is_private_and_erased(tmp_path: Path) -> None:
    path = tmp_path / "private.db"
    migrate(f"sqlite:///{path}")
    if sys.platform != "win32":  # There, the folder decides who can read a file.
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    app = create_app(Settings(GATEWAY, OPERATOR, f"sqlite:///{path}"))
    api = TestClient(app)
    approval_id = ask(api, arguments="secret-x" * 1000)
    assert b"secret-x" in path.read_bytes()
    decide(api, approval_id)
    app.state.engine.dispose()
    assert b"secret-x" not in path.read_bytes()


def test_erased_data_is_overwritten_even_if_sqlite_would_not() -> None:
    connection = sqlite3.connect(":memory:")
    connection.execute("PRAGMA secure_delete = OFF")
    overwrite_erased_data(connection, None)
    assert connection.execute("PRAGMA secure_delete").fetchone() == (1,)
    connection.close()


def test_withdrawn_approval_cannot_be_decided(api: TestClient, engine: Engine) -> None:
    approval_id = ask(api)
    url = f"/api/gateway/approvals/{approval_id}"
    assert api.delete(url, headers=AS_OPERATOR).status_code == 401
    assert api.delete(url, headers=AS_GATEWAY).json()["status"] == "withdrawn"
    assert stored_arguments(engine) == [None]
    assert decide(api, approval_id).status_code == 409
    [item] = approvals(api, status="withdrawn")
    assert (item["id"], item["decided_at"]) == (approval_id, None)


def test_withdrawing_does_not_change_a_decision(api: TestClient) -> None:
    approval_id = ask(api)
    decide(api, approval_id)
    response = api.delete(f"/api/gateway/approvals/{approval_id}", headers=AS_GATEWAY)
    assert response.json()["status"] == "approved"


def test_database_errors_do_not_contain_arguments(engine: Engine) -> None:
    with pytest.raises(Exception, match="nope") as caught, engine.connect() as connection:
        connection.execute(text("SELECT :value FROM nope"), {"value": "secret-x"})
    assert "secret-x" not in str(caught.value)


@pytest.mark.parametrize(
    "url",
    [
        "",
        "nope",
        "mysql://user:hunter2@host/db",
        "sqlite:////no/dir/x",
        "postgresql://user:hunter2/db",
        "sqlite://hunter2/x",
    ],
)
def test_bad_database_urls_are_refused_without_repeating_them(url: str) -> None:
    with pytest.raises(ConfigError) as caught:
        connect(url)
    assert "hunter2" not in str(caught.value)


def test_stop_state(api: TestClient, clock: Clock, engine: Engine) -> None:
    assert api.get("/api/gateway/stop", headers=AS_GATEWAY).json() == {
        "stopped": False,
        "changed_at": None,
    }
    pressed = clock.now
    for _ in range(2):  # The second press keeps the time of the first.
        state = api.put("/api/stop", json={"stopped": True}, headers=AS_OPERATOR).json()
        assert state["stopped"] and datetime.fromisoformat(state["changed_at"]) == pressed
        clock.advance(60)
    assert api.get("/api/gateway/stop", headers=AS_GATEWAY).json() == state
    for body in ({}, {"stopped": "no"}, {"stopped": 0}):
        assert api.put("/api/stop", json=body, headers=AS_OPERATOR).status_code == 422
    with engine.begin() as connection:
        connection.execute(text("DELETE FROM stop"))
    assert api.get("/api/gateway/stop", headers=AS_GATEWAY).status_code == 500


def test_a_stop_waits_for_a_restart_that_is_being_saved(
    engine: Engine, database_url: str, clock: Clock
) -> None:
    store = Store(engine, clock)
    store.set_stop(True)
    if engine.dialect.name != "postgresql":
        assert store.set_stop(False)[0].stopped is False
        assert store.set_stop(True)[0].stopped is True
        return
    other = connect(database_url)
    with ThreadPoolExecutor(1) as pool:
        with other.begin() as connection:
            connection.execute(text("UPDATE stop SET stopped = false"))
            pressed = pool.submit(store.set_stop, True)
            time.sleep(0.3)
            assert not pressed.done()
        assert pressed.result(5)[0].stopped is True
    other.dispose()
    assert store.get_stop().stopped is True
