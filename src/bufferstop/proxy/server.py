"""MCP proxy: looks like a tool server to the agent and a client to the real ones.

Only tools are proxied. Resources and prompts are not exposed, so they cannot be
used to get around the policy.
"""

import asyncio
import logging
from collections.abc import Mapping, Sequence
from typing import Any

from mcp import Client, MCPError
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.shared.exceptions import ConnectionClosedError, RequestTimeoutError
from mcp.types import (
    INTERNAL_ERROR,
    INVALID_PARAMS,
    CallToolRequestParams,
    CallToolResult,
    InputRequiredResult,
    ListToolsResult,
    PaginatedRequestParams,
    TextContent,
    Tool,
)

from bufferstop.agent import codex, copilot
from bufferstop.approval import Answer, ApprovalError, ApprovalStatus, Approver
from bufferstop.audit import AuditLog
from bufferstop.finish import finish
from bufferstop.models import Action, Decision, Label, ToolCall
from bufferstop.policy import PolicyEngine, RunningCall
from bufferstop.proxy.input_requests import INPUT_REFUSED, asked_for_input
from bufferstop.proxy.origins import Origins
from bufferstop.proxy.questions import (
    Deliver,
    HeldCalls,
    Interview,
    answer_in,
    can_ask,
    deliver_directly,
    returns_questions,
)
from bufferstop.proxy.results import check_description, check_result
from bufferstop.proxy.time_limit import CallTimeoutError, TimeLimit
from bufferstop.proxy.tool_lock import ToolLock
from bufferstop.proxy.upstream import (
    ONLY_SERVER,
    DirectUpstream,
    ListingError,
    ToolServers,
    Upstream,
)
from bufferstop.shared import SharedMemory
from bufferstop.stop import StopSwitch
from bufferstop.watch import would

logger = logging.getLogger(__name__)

_ANSWERS = {
    ApprovalStatus.APPROVED: Decision(
        action=Action.ALLOW, rule="approved_by_human", reason="Approved by a person."
    ),
    ApprovalStatus.DENIED: Decision(
        action=Action.DENY, rule="denied_by_human", reason="Denied by a person."
    ),
    ApprovalStatus.EXPIRED: Decision(
        action=Action.DENY, rule="approval_expired", reason="Nobody approved the call in time."
    ),
}
_STOPPED = Decision(
    action=Action.DENY, rule="stopped", reason="A person has stopped all tool calls."
)
_CHECK_FAILED = Decision(
    action=Action.DENY,
    rule="check_failed",
    reason="The security check failed, so the call was denied.",
)
_CHECK_CANCELLED = Decision(
    action=Action.DENY,
    rule="check_cancelled",
    reason="The agent cancelled the call before it was checked, so it did not run.",
)
_MAX_ACTIVE = 100  # Calls at the same time in one session, to limit what an agent can use up.
_TOO_MANY = Decision(
    action=Action.DENY,
    rule="too_many_calls",
    reason="Too many calls are running at once. Wait for some of them to finish.",
)
_UNANNOUNCED = Decision(
    action=Action.DENY,
    rule="hook_missing",
    reason=(
        "Bufferstop's hook in the agent did not announce this call, so it is unknown what the "
        "agent's own tools have read."
    ),
)
_CALL_ID = "claudecode/toolUseId"  # Claude Code sends this with each call.
_NOT_WAITING = Decision(
    action=Action.DENY,
    rule="question_closed",
    reason=(
        "This call does not wait for an answer any more. It may have taken effect, so check that "
        "before you call the tool again."
    ),
)
_UNFINISHED = "The call did not finish, but part of it may have taken effect."
_NO_ANSWER = (ConnectionClosedError, RequestTimeoutError)
_CANCELLED = Decision(
    action=Action.DENY,
    rule="approval_cancelled",
    reason="The agent stopped waiting for approval, so the call did not run.",
)


def create_proxy(
    upstream: Client | Upstream | ToolServers,
    engine: PolicyEngine,
    audit: AuditLog,
    approver: Approver | None = None,
    *,
    lock: ToolLock | None = None,
    switches: Sequence[StopSwitch] = (),
    watch: bool = False,
    memory: SharedMemory | None = None,
) -> Server[Any]:
    """Create a proxy for one agent session. `upstream` must already be connected.

    All tool servers share the engine, so what one server returned restricts calls to another.
    Without an approver, calls that need approval are blocked. Without a lock from a
    file, a tool is only compared with its first appearance in the session.

    With `watch`, what the policy would do is logged and not done. Only the kill switch, the
    limit on running calls, a failure of the gateway itself and a tool server that asks for
    input still stop a call.

    With `memory`, only calls that Claude Code's hook has announced can run, and both remember
    the same things about the session.
    """
    if isinstance(upstream, Client):
        upstream = DirectUpstream(upstream)
    servers = (
        upstream if isinstance(upstream, ToolServers) else ToolServers({ONLY_SERVER: upstream})
    )
    tool_lock = lock or ToolLock()
    origins = None if approver is None or watch else Origins()  # Only a person uses them.
    active = 0
    flagged: set[str] = set()  # Tools whose description was already logged.
    held = HeldCalls()
    unlogged: dict[str, Decision] = {}  # Blocked tools. Kept until the log write works.

    async def review(tools: list[Tool]) -> list[Tool]:
        """Check the tools before the agent sees them, and return the ones it may see."""
        for tool in tools:
            if not engine.is_visible(tool.name):
                continue
            problem = tool_lock.check(tool)
            if problem is not None:
                unlogged[tool.name] = engine.block(tool.name, problem)
        await finish(log_findings(tools))
        if watch:
            return tools
        return [tool for tool in tools if engine.is_visible(tool.name)]

    async def log_findings(tools: list[Tool]) -> None:
        for name, decision in list(unlogged.items()):
            logged = would(decision) if watch else decision
            await audit.write(ToolCall(name=name, arguments={}), logged, engine.seen)
            unlogged.pop(name, None)
        for tool in tools:
            if not engine.is_visible(tool.name):
                continue
            seen = engine.seen
            found = check_description(tool, engine)
            if origins is not None:
                origins.saw_description(tool, untrusted=found is not None)
            if found is not None and tool.name not in flagged:
                await audit.write(ToolCall(name=tool.name, arguments={}), found, seen)
                flagged.add(tool.name)

    async def fetch_and_review() -> list[Tool]:
        tools, failed = await servers.list_tools()
        for name, exc in failed.items():
            _log_failure(f"Could not list the tools of {name or 'the tool server'}", exc)
        if failed and not tools:
            raise ListingError("no tool server gave a list")
        return await review(tools)

    async def ensure_checked(call: ToolCall) -> str | None:
        """An agent can call a tool without listing it first. Return a reason to refuse."""
        if (
            not tool_lock.strict
            or tool_lock.has_checked(call.name)
            or not engine.is_visible(call.name)
        ):
            return None
        try:
            if await _is_stopped(switches):
                await _log_denial(call, _STOPPED)
                return _STOPPED.reason
            await review(await servers.list_from(call.name))
        except asyncio.CancelledError:
            await _log_denial(call, _CHECK_CANCELLED)
            raise
        if not tool_lock.has_checked(call.name):
            engine.block(call.name, "The tool server does not list this tool.")
        return None

    async def _log_denial(call: ToolCall, decision: Decision) -> None:
        try:
            await finish(audit.write(call, decision, engine.seen))
        except Exception as exc:
            _log_failure("Could not log a denied call", exc)

    async def late_refusal(call: ToolCall, running: RunningCall) -> Decision | None:
        """Writing the log and connecting take time. What happened meanwhile must still count."""
        try:
            if watch and running.counted:
                late = engine.blocked(call.name) or engine.completed_since(running)
                if late is not None:
                    await finish(audit.write(call, would(late), engine.seen))
            if await _is_stopped(switches):
                refusal: Decision | None = _STOPPED
            elif watch:
                refusal = None
            else:
                refusal = engine.blocked(call.name) or engine.completed_since(running)
        except Exception as exc:
            _log_failure("Last check failed; denying the call", exc)
            refusal = _CHECK_FAILED
        if refusal is not None:
            await _log_denial(call, refusal)
        return refusal

    async def list_tools(
        _: ServerRequestContext[Any], params: PaginatedRequestParams | None
    ) -> ListToolsResult:
        # All pages are returned at once. A cursor is text chosen by the agent, so passing
        # it on would let the agent send data to the server around the policy.
        if params is not None and params.cursor is not None:
            raise MCPError(INVALID_PARAMS, "Unknown cursor.")
        try:
            tools = await fetch_and_review()
        except Exception as exc:
            if not isinstance(exc, ListingError):  # Logged for each server already.
                _log_failure("Could not list and check the tools", exc)
            raise MCPError(INTERNAL_ERROR, "The tools could not be listed and checked.") from None
        # A new result, because the server's other fields were not checked.
        return ListToolsResult(tools=tools)

    async def call_tool(
        ctx: ServerRequestContext[Any], params: CallToolRequestParams
    ) -> CallToolResult | InputRequiredResult:
        nonlocal active
        call = ToolCall(name=params.name, arguments=params.arguments or {})
        if params.request_state is not None:
            # The rest of a call that was checked when it started.
            resumed = await held.resume(
                call, params.request_state, answer_in(params.input_responses)
            )
            if resumed is None:
                await _log_denial(call, _NOT_WAITING)
            return resumed or _blocked(_NOT_WAITING.reason)
        if active >= _MAX_ACTIVE:
            await _log_denial(call, _TOO_MANY)
            return _blocked(_TOO_MANY.reason)

        async def run(deliver: Deliver | None) -> CallToolResult:
            meta: Mapping[str, Any] = params.meta or {}
            names = (_CALL_ID, codex.CALL_ID, copilot.CALL_ID)
            call_id = next((meta[name] for name in names if name in meta), None)
            return await check_and_forward(call, call_id, deliver)

        def ended() -> None:
            nonlocal active
            active -= 1

        active += 1
        can_answer = engine.may_ask(call.name) and can_ask(ctx)
        if can_answer and returns_questions(ctx):
            return await held.start(call, run, ended)
        try:
            return await run(deliver_directly(ctx) if can_answer else None)
        finally:
            ended()

    async def stopped() -> Decision | None:
        return _STOPPED if await _is_stopped(switches) else None

    async def check_and_forward(
        call: ToolCall, call_id: object, deliver: Deliver | None
    ) -> CallToolResult:
        try:
            if memory is not None:
                session = memory.session_of(call_id)
                if session is None:
                    await _log_denial(call, _UNANNOUNCED)
                    return _blocked(_UNANNOUNCED.reason)
                engine.share(memory, session)
            outcome: RunningCall | str | None = await ensure_checked(call)
            if outcome is None:
                outcome = await _authorize(call, engine, audit, approver, switches, origins, watch)
        except Exception as exc:
            _log_failure("Security check failed; denying the call", exc)
            await _log_denial(call, _CHECK_FAILED)
            return _blocked(_CHECK_FAILED.reason)
        if isinstance(outcome, str):
            return _blocked(outcome)

        async def log(decision: Decision) -> None:
            await finish(audit.write(call, decision, engine.seen))

        interview = Interview(call, deliver, engine, log, stopped, watch)
        seconds = engine.call_timeout(call.name)
        limit = TimeLimit(None if watch else seconds)
        ask = limit.around(interview.ask) if engine.may_ask(call.name) else None
        may_still_run = False
        try:
            async with servers.connected(call.name) as send:
                # Nothing may be awaited between this check and sending the call.
                refused = await late_refusal(call, outcome)
                if refused is not None:
                    return _blocked(refused.reason)
                engine.record_sent(outcome)
                may_still_run = True  # Until the server answers, even if the agent gives up.
                async with limit.running():
                    result = await send(call.arguments, ask)
                may_still_run = False
        except CallTimeoutError:
            logger.warning("A tool server took longer than %d seconds for a call", seconds)
            return _error(f"The tool did not answer within {seconds} seconds. {_UNFINISHED}")
        except Exception as exc:
            if isinstance(exc, MCPError) and not isinstance(exc, _NO_ANSWER):
                may_still_run = False
            if interview.refused is not None:
                return _blocked(f"{interview.refused.reason} {_UNFINISHED}")
            if asked_for_input(exc):
                await _log_denial(call, INPUT_REFUSED)
                return _blocked(INPUT_REFUSED.reason)
            _log_failure("Tool server failed", exc)
            return _error("The tool server failed to complete the call.")
        finally:
            if not may_still_run:
                engine.record_end(outcome)

        if not outcome.counted:
            return result
        try:
            seen = engine.seen
            checked, decision = check_result(call.name, result, engine)
            if not watch:
                result = checked
            elif decision is not None:
                decision = would(decision, changed=checked is not result)
            if decision is not None:
                await finish(audit.write(call, decision, seen))
        except Exception as exc:
            _log_failure("Result check failed; withholding the result", exc)
            return _blocked("The tool ran, but its result could not be checked and was withheld.")
        if decision is not None and decision.action is Action.DENY:
            return _blocked(decision.reason)
        if origins is not None:
            detected = decision is not None and decision.rule == "injection_in_result"
            untrusted = detected or Label.UNTRUSTED in engine.labels(call.name)
            origins.saw_result(call.name, result, untrusted=untrusted)
        return result

    return Server(
        "bufferstop",
        on_list_tools=list_tools,
        on_call_tool=call_tool,
        # Otherwise the SDK lists the server's tools before each HTTP call, even a stopped one.
        get_tool_input_schema=lambda _: None,
    )


async def _authorize(
    call: ToolCall,
    engine: PolicyEngine,
    audit: AuditLog,
    approver: Approver | None,
    switches: Sequence[StopSwitch],
    origins: Origins | None,
    watch: bool,
) -> RunningCall | str:
    """Return the recorded call if it may run, or the reason it may not."""
    number = 0 if origins is None else origins.saw_call(call.arguments)
    decision, running = await _settle(call, engine, audit, switches, None, watch)
    if decision.action is Action.REQUIRE_APPROVAL:
        if approver is None:
            return f"Approval required: {decision.reason}"
        try:
            seen_in = [] if origins is None else origins.trace(call.arguments, number)
            answer = _answer(await approver.ask(call, decision, seen_in))
        except ApprovalError as exc:
            answer = Decision(action=Action.DENY, rule="approval_failed", reason=str(exc))
        except asyncio.CancelledError:
            try:
                await _settle(call, engine, audit, switches, (decision, _CANCELLED))
            except Exception as exc:
                _log_failure("Could not log a cancelled approval", exc)
            raise
        decision, running = await _settle(call, engine, audit, switches, (decision, answer))
    return decision.reason if running is None else running


async def _settle(
    call: ToolCall,
    engine: PolicyEngine,
    audit: AuditLog,
    switches: Sequence[StopSwitch],
    approval: tuple[Decision, Decision] | None,
    watch: bool = False,
) -> tuple[Decision, RunningCall | None]:
    """Decide with the session as it is now, and log the decision. Record the call if allowed.

    An allowed call's labels are recorded with no await after the decision. Otherwise a parallel
    call could be judged while the log is being written, without knowing about this one.
    If logging then fails, the labels stay: that can only make the session stricter.
    """

    async def decide_and_log() -> tuple[Decision, RunningCall | None]:
        stopped = await _is_stopped(switches)
        seen = engine.seen
        decision = _STOPPED if stopped else engine.evaluate(call)
        if approval is not None:
            decision = _apply_answer(*approval, decision)
        running = None
        if watch and not stopped and decision.action is Action.DENY:
            decision, running = would(decision), engine.let_through(call)
        elif watch and not stopped:
            # Take it that a person would approve. Otherwise later findings would be missed.
            decision, running = would(decision), engine.record(call)
        elif decision.action is Action.ALLOW:
            running = engine.record(call)
        await audit.write(call, decision, seen)
        return decision, running

    # An agent could otherwise cancel its request to keep a denied call out of the log.
    return await finish(decide_and_log())


async def _is_stopped(switches: Sequence[StopSwitch]) -> bool:
    for switch in switches:
        if await switch.is_stopped():
            return True
    return False


def _answer(given: Answer) -> Decision:
    decision = _ANSWERS[given.status]
    if given.by is None or given.status is ApprovalStatus.EXPIRED:
        return decision
    return decision.model_copy(
        update={"reason": decision.reason.replace("a person", f"{given.by} (a person)")}
    )


def _apply_answer(asked: Decision, answer: Decision, current: Decision) -> Decision:
    """Combine the person's answer with the policy, which may have changed its mind."""
    if answer.action is not Action.ALLOW:
        return answer
    if current.action is Action.DENY:
        return current
    if current.action is Action.REQUIRE_APPROVAL and current != asked:
        return Decision(
            action=Action.DENY,
            rule="approval_outdated",
            reason="The session changed while waiting, so the approval no longer applies.",
        )
    return answer


def _log_failure(what: str, exc: Exception) -> None:
    # Only the type: messages and tracebacks can quote what a tool was sent or returned.
    logger.error("%s (%s)", what, type(exc).__name__)


def _blocked(reason: str) -> CallToolResult:
    return _error(f"Blocked by Bufferstop. {reason}")


def _error(text: str) -> CallToolResult:
    return CallToolResult(content=[TextContent(type="text", text=text)], is_error=True)
