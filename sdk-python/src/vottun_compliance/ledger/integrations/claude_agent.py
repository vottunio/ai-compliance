"""Ledger integration for the Claude Agent SDK (`pip install "vottun-compliance[claude-agent]"`, Python 3.10+).

The hook points are the SDK's hook callbacks (`ClaudeAgentOptions(hooks=...)`): UserPromptSubmit, PreToolUse,
PostToolUse, PostToolUseFailure and Stop. Model calls do not go through hooks: pass the messages of the stream to
`record_message()` to record them::

    from claude_agent_sdk import ClaudeAgentOptions, ClaudeSDKClient
    from vottun_compliance.ledger.integrations.claude_agent import LedgerClaudeHooks

    ledger = LedgerClaudeHooks(ledger_client, actor="agent:support", record_messages=True)
    async with ClaudeSDKClient(options=ClaudeAgentOptions(hooks=ledger.hooks())) as claude:
        await claude.query("...")
        try:
            async for message in claude.receive_response():
                ledger.record_message(message)
        finally:
            ledger.finish_open_runs()  # a stream that ended early (error, interrupt, break) still closes its run

Mapping:
- a run is one turn of a session: UserPromptSubmit -> agent.run_started; the run ends with agent.run_finished at the
  stream's ResultMessage as soon as record_message() is in use (it comes after every AssistantMessage of the turn,
  so a message the stream delivers after the Stop hook still belongs to its run), and at the Stop hook when
  record_message() is never called. record_messages=True switches to the ResultMessage from the start: without it,
  a first turn whose Stop hook runs before the first record_message() call ends at Stop, and a message that then
  finds no open run is logged (a warning, no content), never dropped in silence. A run that stopped but whose
  ResultMessage never came (aborted query, a break out of the loop, an error) ends when the session's next
  UserPromptSubmit starts a new run; a prompt that arrives while the run is still working (not stopped) keeps it.
  A turn that ends before its Stop hook (an error, an interrupt, a break out of the loop) leaves its run open:
  call finish_open_runs() in a `finally` around the `async for` over the stream, so that the run is finished
  (agent.run_finished, session.closed) and the next prompt starts a new one;
- PreToolUse + PostToolUse -> agent.tool_called (args: tool_input; result: tool_response; duration from PreToolUse to
  PostToolUse, matched by tool_use_id); PostToolUseFailure -> agent.tool_called with is_error and result_ref null;
- AssistantMessage -> agent.model_called (`model`, `usage.input_tokens` / `usage.output_tokens`), once per API
  message (the stream may split one message into several AssistantMessages with the same message_id).

trace_id: the session id is a UUID that spans many turns, so each run gets a new W3C trace id. parent_ref: a tool
call made inside a subagent has the subagent's `agent_id` as parent; a model call made inside a subagent has the
message's `parent_tool_use_id` (the Agent tool call that started the subagent). Ids outside the parent_ref rule are
replaced by their SHA-256.

Veto: with on_failure="block", PreToolUse asks `client.raise_if_unavailable()` and, if the Ledger is unavailable
(the server refused for good), answers `permissionDecision: "deny"`, the SDK's documented way for a hook to block a
tool call (raising would block only on a matcher with on_failure="block", and would hide the reason from Claude).
Any other Ledger failure is logged and the hook returns {} as if it had not been there.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from ._core import Recorder, logger, pick

__all__ = ["LedgerClaudeHooks"]

_DENY_REASON = (
    "The Vottun AI Ledger cannot record tool calls right now, and this agent is configured to run a tool only when "
    "its call is recorded (on_failure=\"block\")."
)


class LedgerClaudeHooks:
    """Claude Agent SDK hook callbacks that record Ledger events. Never raises into the agent."""

    def __init__(self, client: Any, *, actor: str = "agent:claude-agent", capture_content: bool = False,
                 record_messages: bool = False, on_event: Optional[Callable[[str, str, str], Any]] = None):
        self._rec = Recorder(client, framework="claude-agent", actor=actor, capture_content=capture_content,
                             on_event=on_event)
        # True from the start, or from the first record_message() call: runs then end at the ResultMessage
        self._record_messages = bool(record_messages)
        self._pending: Dict[str, float] = {}  # tool_use_id -> when PreToolUse fired

    def hooks(self) -> Dict[str, List[Any]]:
        """The `hooks` option of ClaudeAgentOptions, with these callbacks on every tool (imports claude_agent_sdk)."""
        from claude_agent_sdk import HookMatcher

        return {
            "UserPromptSubmit": [HookMatcher(hooks=[self.user_prompt_submit])],
            "PreToolUse": [HookMatcher(hooks=[self.pre_tool_use])],
            "PostToolUse": [HookMatcher(hooks=[self.post_tool_use])],
            "PostToolUseFailure": [HookMatcher(hooks=[self.post_tool_use_failure])],
            "Stop": [HookMatcher(hooks=[self.stop])],
        }

    # -- hook callbacks (input_data, tool_use_id, context) -> output -------------------

    async def user_prompt_submit(self, input_data: Any, tool_use_id: Any = None, context: Any = None) -> dict:
        try:
            key = pick(input_data, "session_id")
            run = self._rec.run_for(key)
            if run is not None and run.stopped:
                # the agent stopped but the stream's ResultMessage never came (aborted query, a break out of the
                # loop, an error): that run ends now, exactly as at its normal end, and the new turn gets its own
                self._rec.finish_run(key)
            # a new run; or, while the agent is still working (not stopped), the same run goes on
            self._rec.start_run(key)
        except Exception as exc:  # noqa: BLE001
            self._rec.log_failure("handle UserPromptSubmit", exc)
        return {}

    async def pre_tool_use(self, input_data: Any, tool_use_id: Any = None, context: Any = None) -> dict:
        try:
            key = pick(input_data, "session_id")
            run = self._rec.run_for(key) or self._rec.start_run(key)
            run.stopped = False  # a tool call after Stop (another Stop hook blocked it): the turn goes on
            call_id = pick(input_data, "tool_use_id") or tool_use_id
            with self._rec.lock:
                self._pending[call_id] = self._rec.now()
            refused = self._rec.veto()
            if refused is not None:
                with self._rec.lock:
                    self._pending.pop(call_id, None)
                logger.error("ledger: on_failure=\"block\" and the Ledger is unavailable (%s: %s): the claude-agent "
                             "integration denies the tool call", refused.__class__.__name__, refused)
                return {"hookSpecificOutput": {
                    "hookEventName": "PreToolUse", "permissionDecision": "deny",
                    "permissionDecisionReason": _DENY_REASON,
                }}
        except Exception as exc:  # noqa: BLE001
            self._rec.log_failure("handle PreToolUse", exc)
        return {}

    async def post_tool_use(self, input_data: Any, tool_use_id: Any = None, context: Any = None) -> dict:
        self._tool_done(input_data, tool_use_id, failed=False)
        return {}

    async def post_tool_use_failure(self, input_data: Any, tool_use_id: Any = None, context: Any = None) -> dict:
        self._tool_done(input_data, tool_use_id, failed=True)
        return {}

    async def stop(self, input_data: Any, tool_use_id: Any = None, context: Any = None) -> dict:
        try:
            key = pick(input_data, "session_id")
            if self._record_messages:
                run = self._rec.run_for(key)
                if run is not None:
                    run.stopped = True  # the ResultMessage of the stream ends it
            else:
                self._rec.finish_run(key)
        except Exception as exc:  # noqa: BLE001
            self._rec.log_failure("handle Stop", exc)
        return {}

    def _tool_done(self, input_data: Any, tool_use_id: Any, *, failed: bool) -> None:
        try:
            key = pick(input_data, "session_id")
            call_id = pick(input_data, "tool_use_id") or tool_use_id
            with self._rec.lock:
                started = self._pending.pop(call_id, None)
            run = self._rec.run_for(key) or self._rec.start_run(key)
            duration = pick(input_data, "duration_ms")  # the TypeScript SDK reports it; otherwise measured here
            if not isinstance(duration, int) or isinstance(duration, bool):
                duration = self._rec.ms_since(started)
            self._rec.tool_called(
                run, tool_name=pick(input_data, "tool_name"), args=pick(input_data, "tool_input"),
                result=None if failed else pick(input_data, "tool_response"), has_result=not failed,
                is_error=failed, duration_ms=duration, parent=pick(input_data, "agent_id"),
            )
        except Exception as exc:  # noqa: BLE001
            self._rec.log_failure("handle PostToolUse", exc)

    def finish_open_runs(self, *, is_error: bool = False) -> None:
        """Finish every run of this instance that is still open (agent.run_finished, then session.closed), as the
        normal end does. Call it in a `finally` around the `async for` over the stream: a turn that ended before
        its Stop hook or its ResultMessage (an error, an interrupt, a break) then does not stay open and does not
        take the next turn's events. With no open run it does nothing. Never raises."""
        try:
            with self._rec.lock:
                self._pending.clear()  # tool calls of those runs that will never report back
            self._rec.finish_all(is_error=is_error)
        except Exception as exc:  # noqa: BLE001 - a Ledger failure never breaks the agent
            self._rec.log_failure("finish the open runs", exc)

    # -- the message stream ---------------------------------------------------------

    def record_message(self, message: Any) -> None:
        """Record what a message of the stream says: an AssistantMessage is a model call (agent.model_called); a
        ResultMessage ends the run when record_messages=True. Other messages are ignored. Never raises."""
        self._record_messages = True  # from now on a run ends at the ResultMessage, not at the Stop hook
        try:
            self._message(message)
        except Exception as exc:  # noqa: BLE001
            self._rec.log_failure("record a message", exc)

    def _message(self, message: Any) -> None:
        session_id = pick(message, "session_id")
        run = self._rec.run_for(session_id) if session_id else self._rec.only_run()
        if _is_result(message):
            if run is None:
                logger.warning("ledger: the claude-agent integration got a ResultMessage but no run is open (it "
                               "ended at the Stop hook before the first record_message() call; pass "
                               "record_messages=True to avoid it)")
            else:
                self._rec.finish_run(run.key, is_error=bool(pick(message, "is_error")))
            return
        model = pick(message, "model")
        if not isinstance(model, str) or not hasattr(message, "content"):
            return  # not an AssistantMessage
        if run is None:
            logger.warning("ledger: the claude-agent integration got an AssistantMessage but no run is open, so its "
                           "model call is not recorded (a run that ended at the Stop hook before the first "
                           "record_message() call; pass record_messages=True to avoid it)")
            return
        message_id = pick(message, "message_id")
        if message_id:
            with self._rec.lock:
                if message_id in run.seen:
                    return
                run.seen.add(message_id)
        usage = pick(message, "usage")
        self._rec.model_called(run, model=model, input_tokens=pick(usage, "input_tokens"),
                               output_tokens=pick(usage, "output_tokens"),
                               parent=pick(message, "parent_tool_use_id"))


def _is_result(message: Any) -> bool:
    """claude_agent_sdk.ResultMessage: it has `subtype`, `is_error`, `num_turns` and `session_id`."""
    return all(hasattr(message, name) for name in ("subtype", "is_error", "num_turns", "session_id"))
