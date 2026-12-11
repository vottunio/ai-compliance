"""What the three framework integrations share: the event mapping, the refs, the trace and the failure policy.

One run of an agent is one Ledger session (one chain, closed with session.closed when the run ends) and one W3C
trace id. Every event carries `payload["trace"] = {"trace_id", "parent_ref"?}`, so the SDK derives its links from
the payload exactly as the server does.

- agent.run_started   {"framework"}
- agent.run_finished  {"framework", "is_error", "duration_ms"}
- agent.tool_called   {"tool_name", "args_ref", "result_ref", "is_error", "duration_ms"}
                      (+ {"args", "result"} only with capture_content=True; they stay in the local payload)
- agent.model_called  {"model", "input_tokens", "output_tokens"}

`args_ref` / `result_ref` are the SHA-256 of the canonical JSON (the SDK's canonical module) of the value the
framework hands over, after `jsonable()`: canonical JSON refuses decimals and anything that is not JSON, so a
decimal (and an integer beyond +-(2^53 - 1)) becomes its ECMAScript number text, bytes their hex, a tuple a list, a
set a sorted list, a pydantic model / dataclass its fields and anything else str(). Plain JSON values hash the same
in the Python and the TypeScript SDK. `result_ref` is null when the tool raised and produced no result, and
`args_ref` / `result_ref` are null when the framework does not hand the arguments / the result over.

`on_event(event_id, event_type, trace_id)`, when given, is called after each event is recorded (to keep the ids,
e.g. to erase captured content later; `client.events_by_trace(trace_id)` finds them in the store too).

A Ledger failure never breaks the agent: every error is caught and logged on the `vottun_compliance.ledger` logger
(class name, and the message of the SDK's own errors, which never carry a payload or a key), whatever the client's
`on_failure` says. The one exception is the veto: with on_failure="block", where a framework lets a hook veto a tool
call, the integration asks `client.raise_if_unavailable()` before the call and vetoes it (see each module).
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import logging
import math
import re
import secrets
import threading
import time
import uuid
from decimal import Decimal
from typing import Any, Callable, Dict, Mapping, Optional

from ..canonical import canonical_bytes
from ..envelope import check_actor, new_trace_id

logger = logging.getLogger("vottun_compliance.ledger")

MAX_SAFE_INTEGER = 2**53 - 1  # the integers both SDKs hold exactly
_HEX32 = re.compile(r"[0-9a-fA-F]{32}")
_PREFIXED_TRACE = re.compile(r"trace_([0-9a-fA-F]{32})")  # OpenAI Agents SDK: "trace_" + uuid4().hex
_UUID_TEXT = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_PARENT_REF = re.compile(r"[A-Za-z0-9._:-]{1,100}")  # the SDK's and the server's parent_ref rule
_SURROGATE = re.compile("[\ud800-\udfff]")
_MAX_DEPTH = 64


# ---------------------------------------------------------------------------
# refs
# ---------------------------------------------------------------------------

def _number_text(value: float) -> str:
    """ECMAScript Number::toString (what String(x) gives in JavaScript), from Python's shortest repr digits."""
    if math.isnan(value):
        return "NaN"
    if math.isinf(value):
        return "Infinity" if value > 0 else "-Infinity"
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    parts = Decimal(repr(abs(value))).as_tuple()
    full = "".join(str(d) for d in parts.digits)
    n = len(full) + int(parts.exponent)  # value = 0.<digits> x 10^n
    digits = full.rstrip("0") or "0"
    k = len(digits)
    if k <= n <= 21:
        text = digits + "0" * (n - k)
    elif 0 < n <= 21:
        text = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        text = "0." + "0" * (-n) + digits
    else:
        exponent = n - 1
        text = digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + ("+" if exponent >= 0 else "-") + str(abs(exponent))
    return sign + text


def _key(key: Any) -> str:
    if isinstance(key, str):
        return _SURROGATE.sub("�", key)
    if key is None or isinstance(key, bool):
        return json.dumps(key)
    if isinstance(key, float):
        return _number_text(key)
    return str(key)


def jsonable(value: Any, _depth: int = 0, _path: set[int] | None = None) -> Any:
    """`value` as JSON that canonical JSON accepts (see the module docstring). Never raises.

    A container met again on the current path (it holds itself) is "[circular]", like the TypeScript SDK; the same
    object reached twice by different paths is written out twice. Without this, a list holding itself twice would
    double at every level up to the depth limit and hang the agent."""
    if _depth > _MAX_DEPTH:
        return "[too deep]"
    if value is None or isinstance(value, (bool, str, int, float, bytes, bytearray, uuid.UUID)):
        return _jsonable_value(value, _depth, _path)
    path = _path if _path is not None else set()
    if id(value) in path:
        return "[circular]"
    path.add(id(value))
    try:
        return _jsonable_value(value, _depth, path)
    finally:
        path.discard(id(value))


def _jsonable_value(value: Any, _depth: int, _path: set[int] | None) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        return _SURROGATE.sub("�", value)  # a lone surrogate has no UTF-8 encoding
    if isinstance(value, int):
        return value if abs(value) <= MAX_SAFE_INTEGER else str(value)
    if isinstance(value, float):
        if math.isfinite(value) and value.is_integer() and abs(value) <= MAX_SAFE_INTEGER:
            return int(value)  # JavaScript has one number type: 3.0 is the integer 3 there
        return _number_text(value)
    if isinstance(value, Mapping):
        return {_key(k): jsonable(v, _depth + 1, _path) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [jsonable(v, _depth + 1, _path) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted((jsonable(v, _depth + 1, _path) for v in value), key=canonical_bytes)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, uuid.UUID):
        return str(value)
    try:
        dump = getattr(value, "model_dump", None)  # pydantic v2
        if callable(dump):
            return jsonable(dump(mode="json"), _depth + 1, _path)
        if dataclasses.is_dataclass(value) and not isinstance(value, type):
            return jsonable(dataclasses.asdict(value), _depth + 1, _path)
        return _SURROGATE.sub("�", str(value))
    except Exception:  # noqa: BLE001 - a value that cannot even be printed still gets a ref
        return "[unprintable %s]" % type(value).__name__


def content_ref(value: Any) -> str:
    """SHA-256 (hex) of the canonical JSON of `jsonable(value)`: the args_ref / result_ref of a tool call."""
    return hashlib.sha256(canonical_bytes(jsonable(value))).hexdigest()


# ---------------------------------------------------------------------------
# trace ids and parent refs
# ---------------------------------------------------------------------------

def framework_trace_id(value: Any) -> Optional[str]:
    """The framework's trace id as a W3C trace id (32 lowercase hex, not all zeros), or None if it is not one.

    Accepted: 32 hex; the OpenAI Agents SDK's "trace_" + 32 hex (the 32 hex); a UUID or its canonical text (its 32
    hex: LangChain run ids). Anything else (a custom alphanumeric id, all zeros) is None: the run gets a new id.
    """
    candidate: Optional[str] = None
    if isinstance(value, uuid.UUID):
        candidate = value.hex
    elif isinstance(value, str):
        prefixed = _PREFIXED_TRACE.fullmatch(value)
        if _HEX32.fullmatch(value):
            candidate = value.lower()
        elif prefixed:
            candidate = prefixed.group(1).lower()
        elif _UUID_TEXT.fullmatch(value):
            candidate = value.replace("-", "").lower()
    if candidate is None or candidate == "0" * 32:
        return None
    return candidate


def normalise_parent_ref(value: Any) -> Optional[str]:
    """A framework id as a parent_ref (`^[A-Za-z0-9._:-]{1,100}$`): kept as is when it follows the rule, otherwise
    "sha256:" + the SHA-256 hex of its UTF-8 text (deterministic, so the same parent always gives the same ref, and
    an id with spaces, '@' or other characters never reaches the links). None or "" give None."""
    if value is None:
        return None
    text = value if isinstance(value, str) else str(value)
    if text == "":
        return None
    if _PARENT_REF.fullmatch(text):
        return text
    return "sha256:" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def count(value: Any) -> Optional[int]:
    """A token count as a non-negative integer, or None."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if isinstance(value, int) and 0 <= value <= MAX_SAFE_INTEGER:
        return value
    return None


def pick(obj: Any, name: str) -> Any:
    """obj[name] for a mapping, obj.name otherwise (frameworks hand over both)."""
    if obj is None:
        return None
    if isinstance(obj, Mapping):
        return obj.get(name)
    return getattr(obj, name, None)


# ---------------------------------------------------------------------------
# runs
# ---------------------------------------------------------------------------

class Run:
    """One run of the agent: its trace id, its Ledger session and when it started."""

    __slots__ = ("key", "trace_id", "session", "started", "error", "stopped", "seen")

    def __init__(self, key: Any, trace_id: str, started: float):
        self.key = key
        self.trace_id = trace_id
        self.session: Any = None
        self.started = started
        self.error = False
        self.stopped = False
        self.seen: set = set()


class Recorder:
    """Turns a framework's callbacks into Ledger events. Thread-safe; never raises from its recording methods."""

    def __init__(self, client: Any, *, framework: str, actor: str, capture_content: bool,
                 on_event: Optional[Callable[[str, str, str], Any]] = None,
                 monotonic: Callable[[], float] = time.monotonic):
        if not callable(getattr(client, "session", None)):
            raise ValueError("client must be a LedgerClient")
        check_actor(actor)
        if not isinstance(capture_content, bool):
            raise ValueError("capture_content must be True or False")
        if on_event is not None and not callable(on_event):
            raise ValueError("on_event must be a function (event_id, event_type, trace_id) or None")
        self.client = client
        self.framework = framework
        self.actor = actor
        self.capture_content = capture_content
        self.on_event = on_event
        self.lock = threading.RLock()
        self._monotonic = monotonic
        self._runs: Dict[Any, Run] = {}
        self._warned: set = set()

    # -- time and the veto --------------------------------------------------------

    def now(self) -> float:
        return self._monotonic()

    def ms_since(self, started: Optional[float]) -> Optional[int]:
        if started is None:
            return None
        return max(0, int(round((self._monotonic() - started) * 1000)))

    @property
    def blocking(self) -> bool:
        return getattr(self.client, "on_failure", "continue") == "block"

    def veto(self) -> Optional[BaseException]:
        """With on_failure="block": the LedgerUnavailable the client raises now (the server refused for good), or
        None. Never raises; with on_failure="continue" it does not even ask."""
        if not self.blocking:
            return None
        from ..client import LedgerUnavailable

        try:
            self.client.raise_if_unavailable()
        except LedgerUnavailable as exc:
            return exc
        except Exception as exc:  # noqa: BLE001 - a broken check never vetoes
            self.log_failure("check the Ledger before a tool call", exc)
        return None

    def log_failure(self, what: str, exc: BaseException) -> None:
        from ..client import LedgerError

        detail = (": " + str(exc)) if isinstance(exc, LedgerError) else ""
        logger.error("ledger: the %s integration could not %s (%s%s); the agent goes on",
                     self.framework, what, exc.__class__.__name__, detail)

    def warn_once(self, key: str, message: str) -> None:
        """Log `message` (never content) once per integration instance."""
        with self.lock:
            if key in self._warned:
                return
            self._warned.add(key)
        logger.warning(message)

    # -- runs ---------------------------------------------------------------------

    def run_for(self, key: Any) -> Optional[Run]:
        with self.lock:
            return self._runs.get(key)

    def only_run(self) -> Optional[Run]:
        with self.lock:
            return next(iter(self._runs.values())) if len(self._runs) == 1 else None

    def start_run(self, key: Any, framework_trace: Any = None) -> Run:
        """The run under `key`, started now (agent.run_started) unless it is already open."""
        with self.lock:
            run = self._runs.get(key)
            if run is not None:
                return run
            run = Run(key, framework_trace_id(framework_trace) or new_trace_id(), self._monotonic())
            self._runs[key] = run
        try:
            # unique per run even when a framework reuses a trace id: a closed session never takes events again
            run.session = self.client.session("%s:%s:%s" % (self.framework, run.trace_id, secrets.token_hex(4)))
        except Exception as exc:  # noqa: BLE001
            self.log_failure("open a Ledger session for the run", exc)
        self.record(run, "agent.run_started", {"framework": self.framework})
        return run

    def finish_all(self, *, is_error: bool = False) -> None:
        """finish_run for every open run (agent.run_finished, then session.closed)."""
        with self.lock:
            keys = list(self._runs)
        for key in keys:
            self.finish_run(key, is_error=is_error)

    def finish_run(self, key: Any, *, is_error: bool = False) -> None:
        """agent.run_finished, then session.closed. Nothing if the run is not open."""
        with self.lock:
            run = self._runs.pop(key, None)
        if run is None:
            return
        self.record(run, "agent.run_finished", {
            "framework": self.framework, "is_error": bool(is_error or run.error),
            "duration_ms": self.ms_since(run.started),
        })
        if run.session is not None:
            try:
                run.session.close()
            except Exception as exc:  # noqa: BLE001
                self.log_failure("close the run's Ledger session", exc)

    # -- events -------------------------------------------------------------------

    def tool_called(self, run: Run, *, tool_name: Any, args: Any, result: Any, has_result: bool, is_error: bool,
                    duration_ms: Optional[int], parent: Any, has_args: bool = True) -> None:
        """`has_args` / `has_result` False: the framework gave no arguments / no result, and the ref is null (a hash
        of nothing would look like a real content hash)."""
        try:
            payload: Dict[str, Any] = {
                "tool_name": tool_name if isinstance(tool_name, str) and tool_name else "unknown",
                "args_ref": content_ref(args) if has_args else None,
                "result_ref": content_ref(result) if has_result else None,
                "is_error": bool(is_error),
                "duration_ms": duration_ms if isinstance(duration_ms, int) and duration_ms >= 0 else None,
            }
            if self.capture_content:  # local payload only: never in the links, the logs or the upload
                payload["args"] = jsonable(args) if has_args else None
                payload["result"] = jsonable(result) if has_result else None
        except Exception as exc:  # noqa: BLE001
            self.log_failure("build agent.tool_called", exc)
            return
        self.record(run, "agent.tool_called", payload, parent)

    def model_called(self, run: Run, *, model: Any, input_tokens: Any, output_tokens: Any, parent: Any) -> None:
        payload = {
            "model": model if isinstance(model, str) and model else None,
            "input_tokens": count(input_tokens),
            "output_tokens": count(output_tokens),
        }
        self.record(run, "agent.model_called", payload, parent)

    def record(self, run: Run, event_type: str, payload: Dict[str, Any], parent: Any = None) -> None:
        if run.session is None:
            return  # the session could not be opened; that was logged
        try:
            trace: Dict[str, Any] = {"trace_id": run.trace_id}
            parent_ref = normalise_parent_ref(parent)
            if parent_ref is not None:
                trace["parent_ref"] = parent_ref
            event_id = run.session.record(event_type, dict(payload, trace=trace), actor=self.actor)
        except Exception as exc:  # noqa: BLE001 - a Ledger failure never breaks the agent
            self.log_failure("record %s" % event_type, exc)
            return
        if self.on_event is not None:
            try:
                self.on_event(event_id, event_type, run.trace_id)
            except Exception as exc:  # noqa: BLE001 - nor does the caller's on_event
                self.log_failure("run on_event for %s" % event_type, exc)
