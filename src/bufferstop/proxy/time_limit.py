"""Limits how long a tool server may take for one call."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from mcp.types import ElicitRequestFormParams, ElicitResult, ErrorData

from bufferstop.proxy.questions import Ask


class CallTimeoutError(Exception):
    """The tool server took too long. The call may still have an effect."""


class TimeLimit:
    """A clock for one call that stands still while a person answers a question."""

    def __init__(self, seconds: float | None) -> None:
        self._seconds = seconds
        self._clock: asyncio.Timeout | None = None
        self._questions = 0

    @asynccontextmanager
    async def running(self) -> AsyncIterator[None]:
        try:
            async with asyncio.timeout(self._seconds) as self._clock:
                try:
                    yield
                finally:
                    clock, self._clock = self._clock, None
        except TimeoutError:
            if clock.expired():
                raise CallTimeoutError from None
            raise  # Something else took too long.

    def around(self, ask: Ask) -> Ask:
        async def timed(params: ElicitRequestFormParams) -> ElicitResult | ErrorData:
            self._questions += 1
            self._set()
            try:
                return await ask(params)
            finally:
                self._questions -= 1
                self._set()

        return timed

    def _set(self) -> None:
        # The call can end while a question is open, and then there is no clock any more.
        if self._clock is None or self._clock.expired() or self._seconds is None:
            return
        now = asyncio.get_running_loop().time()
        self._clock.reschedule(None if self._questions else now + self._seconds)
