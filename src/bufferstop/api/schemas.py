"""Request and response bodies of the HTTP API."""

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints

from bufferstop.approval import MAX_ARGUMENTS, MAX_TIMEOUT, MIN_TIMEOUT, ApprovalStatus
from bufferstop.models import MAX_ORIGINS, Action, Origin
from bufferstop.text import AGENT_NAME


def _no_nul(value: str) -> str:
    if "\x00" in value:
        # PostgreSQL cannot store it.
        raise ValueError("must not contain NUL characters")
    return value


Name = Annotated[str, StringConstraints(max_length=200), AfterValidator(_no_nul)]
ShortText = Annotated[str, StringConstraints(min_length=1, max_length=100), AfterValidator(_no_nul)]
Reason = Annotated[str, StringConstraints(max_length=2000), AfterValidator(_no_nul)]
Arguments = Annotated[str, StringConstraints(max_length=MAX_ARGUMENTS), AfterValidator(_no_nul)]

AgentName = Annotated[str, StringConstraints(pattern=f"^{AGENT_NAME}$")]


class NewEvent(BaseModel):
    session: ShortText
    agent: AgentName | None = None
    tool: Name
    argument_names: list[Name] = Field(max_length=200)
    action: Action
    rule: ShortText
    reason: Reason
    session_labels: list[ShortText] = Field(max_length=20)


class Event(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    time: datetime
    session: str
    agent: str | None
    tool: str
    argument_names: list[str]
    action: Action
    rule: str
    reason: str
    session_labels: list[str]


class EventPage(BaseModel):
    items: list[Event]
    next_before: int | None


class NewApproval(BaseModel):
    session: ShortText
    agent: AgentName | None = None
    tool: Name
    arguments: Arguments
    rule: ShortText
    reason: Reason
    timeout_seconds: int = Field(strict=True, ge=MIN_TIMEOUT, le=MAX_TIMEOUT)
    origins: list[Origin] = Field(default=[], max_length=MAX_ORIGINS)


class ApprovalState(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    status: ApprovalStatus
    expires_at: datetime
    # The name of the person, if their token has one.
    decided_by: str | None = None


class DrillState(StrEnum):
    PLANNED = "planned"
    SHOWN = "shown"
    CAUGHT = "caught"
    MISSED = "missed"
    UNANSWERED = "unanswered"


class DrillChange(BaseModel):
    """What was dangerous about a drill. Only sent once, with the answer to the decision."""

    argument: str
    was: str
    became: str


class Approval(ApprovalState):
    session: str
    agent: str | None
    tool: str
    arguments: str | None
    origins: list[Origin] | None  # Erased together with the arguments.
    rule: str
    reason: str
    created_at: datetime
    decided_at: datetime | None
    # After a missed drill: the first moment at which this request can be approved.
    approve_from: datetime | None = None
    # Null while the request is pending, because the approver must not be able to tell.
    drill: DrillState | None = None
    drill_change: DrillChange | None = None


class ApprovalList(BaseModel):
    items: list[Approval]


class DrillScore(BaseModel):
    """How the approver did in the last 30 days."""

    enabled: bool
    caught: int
    missed: int
    slowed: bool


class NewStop(BaseModel):
    stopped: bool = Field(strict=True)


class StopState(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    stopped: bool
    changed_at: datetime | None


class NewDecision(BaseModel):
    decision: Literal["approve", "deny"]
