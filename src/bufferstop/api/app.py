"""The HTTP API: gateways send events and approvals, operators read and decide."""

import asyncio
import hmac
import logging
from collections.abc import AsyncIterator, Callable, Coroutine, Mapping
from contextlib import asynccontextmanager, suppress
from datetime import datetime
from functools import partial
from pathlib import Path
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from fastapi.staticfiles import StaticFiles
from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from bufferstop.api.database import connect
from bufferstop.api.schemas import (
    Approval,
    ApprovalList,
    ApprovalState,
    DrillScore,
    Event,
    EventPage,
    Name,
    NewApproval,
    NewDecision,
    NewEvent,
    NewStop,
    StopState,
)
from bufferstop.api.settings import Settings
from bufferstop.api.store import (
    MAX_PENDING_PER_SESSION,
    OWN_RULES,
    NotFoundError,
    NotPendingError,
    Store,
    TooManyPendingError,
    TooSoonError,
    utc_now,
)
from bufferstop.approval import ApprovalStatus
from bufferstop.audit.export import Exporter
from bufferstop.models import Action

FRONTEND = Path(__file__).resolve().parent / "page"  # Made by "npm run build".
MAX_ID = 2**63 - 1
EXPIRE_INTERVAL = 30.0  # Seconds between two searches for overdue approvals.
REMOVE_INTERVAL = 24 * 60 * 60.0

logger = logging.getLogger(__name__)

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; base-uri 'none'; object-src 'none'; "
        "form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def create_app(
    settings: Settings,
    clock: Callable[[], datetime] = utc_now,
    frontend: Path = FRONTEND,
    store: Store | None = None,
    exporter: Exporter | None = None,
    keep_days: int | None = None,
) -> FastAPI:
    """`store` replaces the one that the database and drill settings would give."""
    if store is None:
        engine = connect(settings.database_url)
        store = Store(
            engine,
            clock,
            drill_every=settings.drill_every,
            audit_key=settings.audit_key,
            export=None if exporter is None else exporter.add,
        )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        tasks = [
            asyncio.create_task(
                _regularly(store.expire_old, EXPIRE_INTERVAL, "expire old approvals")
            )
        ]
        if keep_days is not None:
            remove = partial(store.remove_old, keep_days)
            tasks.append(
                asyncio.create_task(_regularly(remove, REMOVE_INTERVAL, "remove old entries"))
            )
        yield
        for task in tasks:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task
        if exporter is not None:
            await asyncio.to_thread(exporter.close)

    app = FastAPI(
        title="Bufferstop", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan
    )
    app.state.engine = store.engine
    app.state.store = store
    app.add_middleware(_SecurityHeaders)
    app.add_exception_handler(RequestValidationError, _invalid_request)
    app.add_exception_handler(Exception, _server_error)
    app.include_router(_gateway_routes(store, settings.gateway_token, settings.agent_tokens))
    app.include_router(_operator_routes(store, settings.operator_token, settings.person_tokens))

    @app.api_route(
        "/api/{path:path}", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
    )
    def unknown_api_path(path: str) -> None:
        raise HTTPException(404, "Not Found")

    @app.get("/healthz")
    def check_health(response: Response) -> dict[str, str]:
        """For whatever restarts or monitors the API. Needs no token, so it says very little."""
        try:
            store.get_stop()  # Every tool call needs this answer.
        except Exception as exc:
            logger.error("The database does not work (%s)", type(exc).__name__)
            response.status_code = 503
            return {"status": "unavailable"}
        return {"status": "ok"}

    if frontend.is_dir():
        app.mount("/", _Frontend(directory=frontend, html=True))
    return app


async def _regularly(work: Callable[[], object], interval: float, what: str) -> None:
    """Clean up when no request does. The first time is at the start."""
    while True:
        try:
            await asyncio.to_thread(work)
        except Exception as exc:
            # Only the type: messages can quote the database URL or a query.
            logger.error("Could not %s (%s)", what, type(exc).__name__)
        await asyncio.sleep(interval)


def _gateway_routes(store: Store, shared: str, agents: Mapping[str, str]) -> APIRouter:
    router = APIRouter(prefix="/api/gateway", route_class=_require(shared, agents))

    def agent_of(request: Request, claimed: str | None) -> str | None:
        """An agent's own token decides its name. With the shared one, the gateway says it."""
        own: str | None = request.state.name
        if own is None and claimed in agents:
            raise HTTPException(403, "This agent has a token of its own")
        return own or claimed

    @router.post("/events", status_code=201)
    def add_event(event: NewEvent, request: Request) -> Event:
        if event.rule in OWN_RULES:
            # Otherwise missing entries could be made to look like a clean-up.
            raise HTTPException(422, "This rule is reserved")
        agent = agent_of(request, event.agent)
        return store.add_event(event.model_copy(update={"agent": agent}))

    @router.post("/approvals", status_code=201)
    def add_approval(approval: NewApproval, request: Request) -> ApprovalState:
        agent = agent_of(request, approval.agent)
        try:
            return store.add_approval(approval.model_copy(update={"agent": agent}))
        except TooManyPendingError:
            raise HTTPException(
                429, f"The session already has {MAX_PENDING_PER_SESSION} pending approvals"
            ) from None

    @router.get("/approvals/{approval_id}")
    def get_approval(approval_id: str) -> ApprovalState:
        try:
            found = store.get_approval(_canonical(approval_id))
        except NotFoundError:
            raise HTTPException(404, "Unknown approval") from None
        return ApprovalState.model_validate(found)

    @router.delete("/approvals/{approval_id}")
    def withdraw_approval(approval_id: str) -> ApprovalState:
        try:
            found = store.withdraw(_canonical(approval_id))
        except NotFoundError:
            raise HTTPException(404, "Unknown approval") from None
        return ApprovalState.model_validate(found)

    @router.get("/stop")
    def get_stop() -> StopState:
        return store.get_stop()

    return router


def _operator_routes(store: Store, shared: str, people: Mapping[str, str]) -> APIRouter:
    router = APIRouter(prefix="/api", route_class=_require(shared, people))

    @router.get("/session", status_code=204)
    def check_session() -> None:
        """Lets the page find out whether its token works."""

    @router.get("/stop")
    def get_stop() -> StopState:
        return store.get_stop()

    @router.put("/stop")
    def set_stop(body: NewStop, request: Request) -> StopState:
        state, changed = store.set_stop(body.stopped)
        if changed:
            try:
                store.log_stop(body.stopped, request.state.name)
            except Exception as exc:  # The stop itself must work in any case.
                logger.error("Could not log a stop or restart (%s)", type(exc).__name__)
        return state

    @router.get("/approvals")
    def list_approvals(
        status: ApprovalStatus | None = None,
        limit: Annotated[int, Query(ge=1, le=100)] = 50,
    ) -> ApprovalList:
        return ApprovalList(items=store.list_approvals(limit, status))

    @router.post("/approvals/{approval_id}/decision")
    def decide(approval_id: str, body: NewDecision, request: Request) -> Approval:
        approved = body.decision == "approve"
        status = ApprovalStatus.APPROVED if approved else ApprovalStatus.DENIED
        try:
            return store.decide(_canonical(approval_id), status, request.state.name)
        except NotFoundError:
            raise HTTPException(404, "Unknown approval") from None
        except NotPendingError:
            raise HTTPException(409, "The approval is no longer pending") from None
        except TooSoonError:
            raise HTTPException(429, "Approving is slowed down after a missed drill") from None

    @router.get("/drills")
    def get_drill_score() -> DrillScore:
        return store.drill_score()

    @router.get("/events")
    def list_events(
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        before: Annotated[int | None, Query(ge=1, le=MAX_ID)] = None,
        action: Action | None = None,
        tool: Name | None = None,
        agent: Name | None = None,
    ) -> EventPage:
        return store.list_events(limit, before, action, tool, agent)

    return router


def _require(shared: str, named: Mapping[str, str]) -> type[APIRoute]:
    """A route that checks the token before anything else, including reading the body.

    It then knows the name that the token belongs to, or None for the shared token.
    """
    expected: list[tuple[bytes, str | None]] = [
        (token.encode(), name) for name, token in named.items()
    ]
    if shared:
        expected.append((shared.encode(), None))

    class TokenRoute(APIRoute):
        def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
            handler = super().get_route_handler()

            async def check(request: Request) -> Response:
                scheme, _, given = request.headers.get("authorization", "").partition(" ")
                # Starlette decodes headers as Latin-1, so this restores the exact bytes.
                found = [
                    name
                    for token, name in expected
                    if hmac.compare_digest(given.encode("latin-1"), token)
                ]
                if scheme.lower() != "bearer" or not found:
                    raise HTTPException(
                        401, "Invalid or missing token", headers={"WWW-Authenticate": "Bearer"}
                    )
                request.state.name = found[0]
                return await handler(request)

            return check

    return TokenRoute


def _canonical(approval_id: str) -> str:
    try:
        return str(UUID(approval_id))
    except ValueError:
        raise NotFoundError from None


def _invalid_request(_: Request, exc: Exception) -> JSONResponse:
    """FastAPI's usual answer without the rejected input, which may be sensitive."""
    errors = exc.errors() if isinstance(exc, RequestValidationError) else []
    detail = [{key: error[key] for key in ("type", "loc", "msg")} for error in errors]
    return JSONResponse({"detail": detail}, status_code=422)


def _server_error(request: Request, _: Exception) -> JSONResponse:
    # This answer is made outside the middleware, so it needs its own headers.
    return JSONResponse(
        {"detail": "Internal Server Error"},
        status_code=500,
        headers=_headers_for(request.url.path),
    )


def _headers_for(path: str) -> dict[str, str]:
    if path == "/api" or path.startswith("/api/"):
        return {**SECURITY_HEADERS, "Cache-Control": "no-store"}
    return SECURITY_HEADERS


class _SecurityHeaders:
    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message).update(_headers_for(scope["path"]))
            await send(message)

        await self._app(scope, receive, send_with_headers if scope["type"] == "http" else send)


class _Frontend(StaticFiles):
    """Serves the built page, and index.html for paths the page handles itself."""

    async def get_response(self, path: str, scope: Scope) -> Response:
        try:
            return await super().get_response(path, scope)
        except StarletteHTTPException as exc:
            if exc.status_code != 404 or path == "api" or "." in Path(path).name:
                raise
            return await super().get_response("index.html", scope)
