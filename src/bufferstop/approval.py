"""Asks a person to approve a tool call through the Bufferstop API."""

import asyncio
import logging
from collections.abc import Sequence
from enum import StrEnum
from typing import NamedTuple, Protocol
from uuid import UUID

from pydantic import BaseModel, Field, ValidationError

from bufferstop.api_client import ApiClient, ApiError, ApiUnavailableError
from bufferstop.finish import finish
from bufferstop.models import Decision, Origin, ToolCall
from bufferstop.text import AGENT_NAME, clean, display_arguments

logger = logging.getLogger(__name__)

MAX_ARGUMENTS = 20_000
MIN_TIMEOUT = 5
MAX_TIMEOUT = 3600


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"
    WITHDRAWN = "withdrawn"  # The gateway stopped waiting, so the call did not run.


class Answer(NamedTuple):
    status: ApprovalStatus
    by: str | None = None  # The person's name, if the API knows it.


class ApprovalError(Exception):
    """No answer could be obtained. The message is shown to the agent."""


class Approver(Protocol):
    async def ask(
        self, call: ToolCall, decision: Decision, origins: Sequence[Origin] = ()
    ) -> Answer:
        """Wait for the final status, or raise. The proxy blocks the call if this raises."""


class _Approval(BaseModel):
    id: UUID
    status: ApprovalStatus
    decided_by: str | None = Field(default=None, pattern=f"^{AGENT_NAME}$")


class ApiApprover:
    def __init__(
        self,
        client: ApiClient,
        session: str,
        timeout: int,
        poll_interval: float = 1.0,
        grace: float = 15.0,
        agent: str | None = None,
    ) -> None:
        self._client = client
        self._session = session
        self._agent = agent
        self._timeout = timeout
        self._poll_interval = poll_interval
        self._grace = grace

    async def ask(
        self, call: ToolCall, decision: Decision, origins: Sequence[Origin] = ()
    ) -> Answer:
        arguments = display_arguments(call.arguments)
        if len(arguments) > MAX_ARGUMENTS:
            # Shortening it would hide part of the call from the approver.
            raise ApprovalError("The arguments are too long for a person to review.")
        body: dict[str, object] = {
            "session": self._session,
            "agent": self._agent,
            "tool": clean(call.name),
            "arguments": arguments,
            "rule": decision.rule,
            "reason": clean(decision.reason, 1000),
            "timeout_seconds": self._timeout,
            "origins": [origin.model_dump(mode="json") for origin in origins],
        }
        try:
            # The server decides when the approval expires. This limit is only for a
            # server that never settles it.
            async with asyncio.timeout(self._timeout + self._grace):
                return await self._wait(body)
        except (ApiError, TimeoutError, ValidationError):
            raise ApprovalError("The approval service did not give a valid answer.") from None

    async def _wait(self, body: dict[str, object]) -> Answer:
        # A request cancelled half-way could leave an approval whose id is unknown and
        # which cannot be withdrawn.
        answer = await finish(self._client.post("/api/gateway/approvals", body))
        created = _Approval.model_validate(answer)
        path = f"/api/gateway/approvals/{created.id}"
        try:
            if created.status is not ApprovalStatus.PENDING:
                raise ApiError("a new approval must be pending")
            return await self._poll(created.id, path)
        except BaseException:
            await self._withdraw(path)
            raise

    async def _poll(self, approval_id: UUID, path: str) -> Answer:
        while True:
            await asyncio.sleep(self._poll_interval)
            try:
                current = _Approval.model_validate(await self._client.get(path))
            except ApiUnavailableError:
                continue  # A short outage. The caller's time limit still applies.
            if current.id != approval_id:
                raise ApiError("answer is for another approval")
            if current.status is ApprovalStatus.WITHDRAWN:
                raise ApiError("the approval was withdrawn while waiting")
            if current.status is not ApprovalStatus.PENDING:
                return Answer(current.status, current.decided_by)

    async def _withdraw(self, path: str) -> None:
        """Take the request off the operator's page, because nobody waits for it now."""
        try:
            await finish(self._client.delete(path))
        except ApiError:
            logger.warning("Could not withdraw an approval; it stays until it expires")
