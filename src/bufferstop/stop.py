"""The kill switch: blocks every tool call until a person lifts the stop."""

from pathlib import Path
from typing import TYPE_CHECKING, Protocol

from pydantic import BaseModel, ConfigDict, StrictBool

if TYPE_CHECKING:  # The hook starts at every tool call, and does not need the web client.
    from bufferstop.api_client import ApiClient


class StopSwitch(Protocol):
    async def is_stopped(self) -> bool:
        """Raise if this cannot be found out. The proxy blocks the call if this raises."""


class StopFile:
    """Stops all calls while a file exists. Works without the API."""

    def __init__(self, path: Path) -> None:
        self._path = path

    async def is_stopped(self) -> bool:
        try:
            self._path.lstat()
        except FileNotFoundError:
            # If the folder is gone too, nobody could create the file in an emergency.
            return not self._path.parent.is_dir()
        except OSError:
            return True
        return True


class _State(BaseModel):
    model_config = ConfigDict(frozen=True)

    stopped: StrictBool


class ApiStop:
    """Stops all calls while the operator page says so."""

    def __init__(self, client: "ApiClient") -> None:
        self._client = client

    async def is_stopped(self) -> bool:
        return _State.model_validate(await self._client.get("/api/gateway/stop")).stopped
