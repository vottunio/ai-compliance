"""Ledger integration for the OpenAI Agents SDK (`pip install "vottun-compliance[openai-agents]"`, Python 3.10+).

The hook point is a tracing processor (`agents.add_trace_processor`), which receives every trace and span::

    from agents import add_trace_processor
    from vottun_compliance.ledger.integrations.openai_agents import LedgerTracingProcessor

    add_trace_processor(LedgerTracingProcessor(ledger_client, actor="agent:pricing"))

Mapping:
- trace start / end -> agent.run_started / agent.run_finished (is_error when an agent span ended with an error);
- function span -> agent.tool_called (args: the span's JSON `input` parsed to an object when it is one; result: its
  `output`; is_error: the span has an `error`; duration measured from on_span_start to on_span_end). The SDK fills
  `input` / `output` only with trace data on (`RunConfig.trace_include_sensitive_data`, env
  `OPENAI_AGENTS_TRACE_INCLUDE_SENSITIVE_DATA`, on by default): without them `args_ref` / `result_ref` are null and
  the processor logs a warning once (a tool that returns None also gives a null `result_ref`). To keep that data
  from OpenAI's own exporter, install this processor alone: `set_trace_processors([LedgerTracingProcessor(...)])`.
  With tracing disabled (`set_tracing_disabled(True)`, `RunConfig.tracing_disabled`) the SDK calls no processor, so
  nothing reaches the Ledger either;
- generation span -> agent.model_called (`model`, `usage.input_tokens` / `usage.output_tokens`); response span ->
  agent.model_called (`response.model` and the span's `usage`; without trace data, `trace_include_sensitive_data`
  off, the SDK keeps no response and `model` is null).

trace_id: the SDK's trace ids are "trace_" + 32 hex; those 32 hex are the Ledger trace_id, so both show the same
id. A custom trace id that is not hex gets a new W3C trace id (shared by the whole run). parent_ref: the span's
`parent_id` ("span_" + 24 hex, kept as is; any id outside the parent_ref rule is replaced by its SHA-256).

Veto: the Agents SDK calls trace processors as observers (its default provider catches their exceptions and goes
on), so a processor cannot veto a tool call. With on_failure="block" and the Ledger unavailable the processor logs
that it cannot veto and the tool call goes ahead; a Ledger failure is logged and never reaches the agent.

`force_flush()` uploads what is pending (`client.flush()`); `shutdown()` ends the runs still open
(agent.run_finished, then session.closed). The LedgerClient is yours: close it yourself afterwards.
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Callable, Dict, Optional

from ._core import Recorder, logger, pick

try:  # the framework's interface when it is installed; the processor also works without it (duck typing)
    from agents.tracing import TracingProcessor as _ProcessorBase
except Exception:  # noqa: BLE001 - not installed, or a Python version it does not support
    _ProcessorBase = object  # type: ignore[assignment,misc]

__all__ = ["LedgerTracingProcessor"]

_NO_DATA_WARNING = (
    "ledger: the OpenAI Agents SDK handed over a function span without its input or output (it keeps them only with "
    "trace_include_sensitive_data on): agent.tool_called is recorded with a null args_ref / result_ref"
)


def _args(raw: Any) -> Any:
    """A function span's input is the JSON text of the arguments: the object it holds, or the text as is."""
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except ValueError:
            return raw
        if isinstance(parsed, dict):
            return parsed
    return raw


def _iso_ms(started: Any, ended: Any) -> Optional[int]:
    try:
        delta = datetime.fromisoformat(str(ended)) - datetime.fromisoformat(str(started))
    except (TypeError, ValueError):
        return None
    return max(0, int(round(delta.total_seconds() * 1000)))


class LedgerTracingProcessor(_ProcessorBase):  # type: ignore[misc,valid-type]
    """An OpenAI Agents SDK TracingProcessor that records Ledger events. Never raises into the agent."""

    def __init__(self, client: Any, *, actor: str = "agent:openai-agents", capture_content: bool = False,
                 on_event: Optional[Callable[[str, str, str], Any]] = None):
        self._rec = Recorder(client, framework="openai-agents", actor=actor, capture_content=capture_content,
                             on_event=on_event)
        self._starts: Dict[str, float] = {}

    def on_trace_start(self, trace: Any) -> None:
        try:
            self._rec.start_run(trace.trace_id, trace.trace_id)
        except Exception as exc:  # noqa: BLE001
            self._rec.log_failure("handle on_trace_start", exc)

    def on_trace_end(self, trace: Any) -> None:
        try:
            self._rec.finish_run(trace.trace_id)
        except Exception as exc:  # noqa: BLE001
            self._rec.log_failure("handle on_trace_end", exc)

    def on_span_start(self, span: Any) -> None:
        try:
            if getattr(span.span_data, "type", None) != "function":
                return
            with self._rec.lock:
                self._starts[span.span_id] = self._rec.now()
            refused = self._rec.veto()
            if refused is not None:
                logger.error(
                    "ledger: on_failure=\"block\" and the Ledger is unavailable (%s: %s), but an OpenAI Agents SDK "
                    "trace processor cannot veto a tool call: the call goes ahead", refused.__class__.__name__, refused)
        except Exception as exc:  # noqa: BLE001
            self._rec.log_failure("handle on_span_start", exc)

    def on_span_end(self, span: Any) -> None:
        try:
            self._span_end(span)
        except Exception as exc:  # noqa: BLE001
            self._rec.log_failure("handle on_span_end", exc)

    def _span_end(self, span: Any) -> None:
        data = span.span_data
        kind = getattr(data, "type", None)
        if kind not in ("function", "generation", "response", "agent"):
            return
        # a processor added while a trace was already running still records that trace's spans
        run = self._rec.run_for(span.trace_id) or self._rec.start_run(span.trace_id, span.trace_id)
        error = getattr(span, "error", None)
        if kind == "agent":
            if error:
                run.error = True
            return
        if kind == "function":
            with self._rec.lock:
                started = self._starts.pop(span.span_id, None)
            raw_input, output = getattr(data, "input", None), getattr(data, "output", None)
            # the SDK fills input / output only with trace_include_sensitive_data on: without them the refs are null
            has_args, has_result = raw_input is not None, output is not None
            if not has_args or (not has_result and not error):
                self._rec.warn_once("no-span-data", _NO_DATA_WARNING)
            duration = self._rec.ms_since(started) if started is not None else _iso_ms(
                getattr(span, "started_at", None), getattr(span, "ended_at", None))
            self._rec.tool_called(
                run, tool_name=getattr(data, "name", None), args=_args(raw_input), result=output,
                has_args=has_args, has_result=has_result, is_error=bool(error), duration_ms=duration,
                parent=span.parent_id,
            )
            return
        if kind == "generation":
            model, usage = getattr(data, "model", None), getattr(data, "usage", None)
        else:  # response
            response = getattr(data, "response", None)
            model = getattr(response, "model", None)
            usage = getattr(data, "usage", None) or getattr(response, "usage", None)
        self._rec.model_called(run, model=model, input_tokens=pick(usage, "input_tokens"),
                               output_tokens=pick(usage, "output_tokens"), parent=span.parent_id)

    def force_flush(self) -> None:
        try:
            self._rec.client.flush()
        except Exception as exc:  # noqa: BLE001
            self._rec.log_failure("flush the Ledger client", exc)

    def shutdown(self) -> None:
        """End every run still open (agent.run_finished, then session.closed), as the Claude Agent hook does when it
        stops. Close your LedgerClient yourself afterwards: its close() uploads what is pending. Never raises."""
        try:
            self._rec.finish_all()
        except Exception as exc:  # noqa: BLE001 - a processor never breaks the agent
            self._rec.log_failure("finish the open runs at shutdown", exc)
