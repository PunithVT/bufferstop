"""Database tables and connection. Alembic creates the tables, see migrations/."""

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from alembic.util import CommandError
from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Dialect,
    Engine,
    Index,
    Integer,
    String,
    Text,
    create_engine,
    event,
    make_url,
)
from sqlalchemy.exc import ArgumentError
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import TypeDecorator

from bufferstop.tokens import ConfigError

MIGRATIONS = Path(__file__).resolve().parent / "migrations"


class UtcDateTime(TypeDecorator[datetime]):
    """Always returns UTC times with an offset. SQLite does not store one."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        return None if value is None else value.astimezone(UTC)

    def process_result_value(self, value: Any | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        time: datetime = value
        return time.replace(tzinfo=UTC) if time.tzinfo is None else time.astimezone(UTC)


class Base(DeclarativeBase):
    pass


class EventRow(Base):
    __tablename__ = "events"
    __table_args__ = (
        Index("ix_events_action_id", "action", "id"),
        Index("ix_events_tool_id", "tool", "id"),
        Index("ix_events_agent_id", "agent", "id"),
    )

    # SQLite only numbers rows itself when the key is a plain INTEGER.
    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer(), "sqlite"), primary_key=True
    )
    time: Mapped[datetime] = mapped_column(UtcDateTime)
    session: Mapped[str] = mapped_column(String(100))
    agent: Mapped[str | None] = mapped_column(String(40))
    tool: Mapped[str] = mapped_column(String(200))
    argument_names: Mapped[list[str]] = mapped_column(JSON)
    action: Mapped[str] = mapped_column(String(20))
    rule: Mapped[str] = mapped_column(String(100))
    reason: Mapped[str] = mapped_column(Text)
    session_labels: Mapped[list[str]] = mapped_column(JSON)
    # Link each event to the one before it. Null in events from before this was added.
    seq: Mapped[int | None] = mapped_column(BigInteger)
    prev: Mapped[str | None] = mapped_column(String(64))
    hash: Mapped[str | None] = mapped_column(String(64))


class NewestEventRow(Base):
    """One row with the number and hash of the newest event. Writers lock it to take turns."""

    __tablename__ = "newest_event"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    seq: Mapped[int] = mapped_column(BigInteger)
    hash: Mapped[str] = mapped_column(String(64))


class ApprovalRow(Base):
    __tablename__ = "approvals"
    __table_args__ = (
        Index("ix_approvals_status_created_at", "status", "created_at"),
        Index("ix_approvals_session_status", "session", "status"),
        Index("ix_approvals_decided_at", "decided_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    session: Mapped[str] = mapped_column(String(100))
    agent: Mapped[str | None] = mapped_column(String(40))
    tool: Mapped[str] = mapped_column(String(200))
    # Null once the approval is decided, expired or withdrawn: the values may be sensitive.
    arguments: Mapped[str | None] = mapped_column(Text)
    origins: Mapped[list[dict[str, Any]] | None] = mapped_column(JSON(none_as_null=True))
    rule: Mapped[str] = mapped_column(String(100))
    reason: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)
    expires_at: Mapped[datetime] = mapped_column(UtcDateTime)
    decided_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    decided_by: Mapped[str | None] = mapped_column(String(40))


class DrillRow(Base):
    """A made-up request that tests the approver. Once shown, it has an approval with the same id.

    No gateway knows that id, so nothing can run when a drill is approved.
    """

    __tablename__ = "drills"
    __table_args__ = (Index("ix_drills_state_ends_at", "state", "ends_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    state: Mapped[str] = mapped_column(String(20))
    due_at: Mapped[datetime] = mapped_column(UtcDateTime)
    # When a planned drill is dropped, when a shown one expires, or when it was answered.
    ends_at: Mapped[datetime] = mapped_column(UtcDateTime)
    session: Mapped[str] = mapped_column(String(100))
    agent: Mapped[str | None] = mapped_column(String(40))
    tool: Mapped[str] = mapped_column(String(200))
    rule: Mapped[str] = mapped_column(String(100))
    reason: Mapped[str] = mapped_column(Text)
    timeout_seconds: Mapped[int] = mapped_column(Integer)
    # These can be sensitive, so they are null once the drill has ended.
    argument: Mapped[str | None] = mapped_column(Text)
    arguments: Mapped[str | None] = mapped_column(Text)
    origins: Mapped[list[dict[str, Any]] | None] = mapped_column(JSON(none_as_null=True))
    was: Mapped[str | None] = mapped_column(Text)
    became: Mapped[str | None] = mapped_column(Text)


class StopRow(Base):
    """One row that says whether all tool calls are stopped."""

    __tablename__ = "stop"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    stopped: Mapped[bool] = mapped_column(Boolean)
    changed_at: Mapped[datetime | None] = mapped_column(UtcDateTime)


def connect(url: str) -> Engine:
    """Create an engine for PostgreSQL or SQLite. Errors never contain the URL."""
    try:
        parsed = make_url(url)
    except (ArgumentError, ValueError):  # ValueError: the port is not a number.
        raise ConfigError("the database URL is not valid") from None
    if parsed.drivername in ("postgres", "postgresql"):
        parsed = parsed.set(drivername="postgresql+psycopg")
    if parsed.drivername not in ("postgresql+psycopg", "sqlite"):
        raise ConfigError("the database URL must start with postgresql:// or sqlite:///")
    sqlite = parsed.drivername == "sqlite"
    if sqlite and parsed.host:
        raise ConfigError("a SQLite URL needs three slashes, as in sqlite:///bufferstop.db")
    if sqlite and parsed.database and parsed.database != ":memory:":
        try:
            # Created here so that only the owner can read it.
            Path(parsed.database).touch(mode=0o600)
        except OSError as exc:
            raise ConfigError(f"cannot open the database file: {exc.strerror}") from None
    options = {} if sqlite else {"connect_timeout": 5}
    # Error messages would otherwise include the arguments of tool calls.
    try:
        engine = create_engine(
            parsed, hide_parameters=True, pool_pre_ping=True, connect_args=options
        )
    except ArgumentError:
        raise ConfigError("the database URL is not valid") from None
    if sqlite:
        event.listen(engine, "connect", overwrite_erased_data)
    return engine


def migrate() -> None:
    """Create or update the tables in the database that the environment names."""
    config = Config()
    # A "%" would otherwise start a reference to another setting.
    config.set_main_option("script_location", str(MIGRATIONS).replace("%", "%%"))
    try:
        command.upgrade(config, "head")
    except CommandError as exc:
        raise ConfigError(str(exc)) from None


def check_tables(engine: Engine) -> None:
    """Raise ConfigError unless the tables are the ones that this version uses."""
    scripts = ScriptDirectory(str(MIGRATIONS))
    with engine.connect() as connection:
        found = MigrationContext.configure(connection).get_current_revision()
    if found == scripts.get_current_head():
        return
    if found is not None and found not in {script.revision for script in scripts.walk_revisions()}:
        raise ConfigError("a newer version of Bufferstop has changed the database; use that one")
    raise ConfigError(
        "the database is empty or out of date; add --migrate to create or update its tables"
    )


def overwrite_erased_data(connection: Any, _: Any) -> None:
    # SQLite otherwise leaves erased arguments readable in the file.
    connection.execute("PRAGMA secure_delete = ON")
