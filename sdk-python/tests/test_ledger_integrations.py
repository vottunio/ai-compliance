"""Integrations of the Ledger capture SDK with agent frameworks (Task 44).

Every test runs once per framework (OpenAI Agents SDK tracing processor, Claude Agent SDK hooks, LangChain
callbacks) against SIMULATED framework objects that copy the shapes the frameworks document: no framework is
installed, nothing touches the network and no model is called. The Ledger client is a real LedgerClient on a local
store behind tests/ledger_fake_server.py (httpx.MockTransport), except where a test needs a client that fails.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import sqlite3
import subprocess
import sys
import types
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from ledger_fake_server import FakeLedgerServer
from vottun_compliance.ledger.canonical import canonical_bytes
from vottun_compliance.ledger.client import LedgerClient, LedgerUnavailable, init_store
from vottun_compliance.ledger.integrations import content_ref
from vottun_compliance.ledger.integrations._core import framework_trace_id, normalise_parent_ref
from vottun_compliance.ledger.integrations.claude_agent import LedgerClaudeHooks
from vottun_compliance.ledger.integrations.langchain import LedgerCallbackHandler
from vottun_compliance.ledger.integrations.openai_agents import LedgerTracingProcessor

ROOT = Path(__file__).resolve().parent.parent
ACTIVATION_ID = "3f1c2a9e-5b7d-4c11-9e2f-0a1b2c3d4e5f"
BASE = "https://ledger.invalid"  # never the production URL, even behind MockTransport
SYSTEM = "agent-pricing"
FRAMEWORKS = ["openai-agents", "claude-agent", "langchain"]
W3C = re.compile(r"[0-9a-f]{32}")
PARENT_RULE = re.compile(r"[A-Za-z0-9._:-]{1,100}")

SECRET_ARG = "SECRET-ARG-7f3a9c"
SECRET_RESULT = "SECRET-RESULT-b81e2d"
ARGS = {"sku": SECRET_ARG, "qty": 2}
RESULT = {"price_cents": 1999, "note": SECRET_RESULT}
NESTED_ARGS = {"amount_cents": 1999, "to": "EUR"}
NESTED_RESULT = "1999 EUR"
MODEL = "model-x-2026"
INPUT_TOKENS, OUTPUT_TOKENS = 11, 7
TOOL_KEYS = {"tool_name", "args_ref", "result_ref", "is_error", "duration_ms", "trace"}


def sha(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


# ---------------------------------------------------------------------------
# the scenario every framework plays
# ---------------------------------------------------------------------------

@dataclass
class Call:
    name: str
    args: Any
    result: Any = None
    raises: bool = False
    children: List["Call"] = field(default_factory=list)


@dataclass
class RunInfo:
    framework_trace: Optional[str] = None  # the trace id the integration must reuse (None: it must make one)
    parent_of: Dict[str, Optional[str]] = field(default_factory=dict)  # expected parent_ref of each tool call
    result_seen: Dict[str, Any] = field(default_factory=dict)  # the result value the framework hands over
    executed: List[str] = field(default_factory=list)  # tool bodies that actually ran
    vetoed: List[str] = field(default_factory=list)
    raised: List[BaseException] = field(default_factory=list)


def lookup(children=()) -> Call:
    return Call("lookup_price", ARGS, RESULT, children=list(children))


def nested() -> Call:
    return Call("convert", NESTED_ARGS, NESTED_RESULT)


# -- OpenAI Agents SDK: the objects a TracingProcessor receives (agents.tracing Trace / Span / *SpanData) ------

@dataclass
class OATrace:
    trace_id: str
    name: str = "Agent workflow"


@dataclass
class OASpan:
    trace_id: str
    span_id: str
    parent_id: Optional[str]
    span_data: Any
    error: Optional[dict] = None
    started_at: Optional[str] = None
    ended_at: Optional[str] = None


@dataclass
class OAAgentData:
    name: str
    type: str = "agent"


@dataclass
class OAFunctionData:
    name: str
    input: Optional[str]
    output: Any = None
    mcp_data: Any = None
    type: str = "function"


@dataclass
class OAUsage:
    input_tokens: int
    output_tokens: int


@dataclass
class OAResponse:
    id: str
    model: str
    usage: OAUsage


@dataclass
class OAResponseData:
    response: Optional[OAResponse] = None
    input: Any = None
    usage: Optional[dict] = None
    type: str = "response"


@dataclass
class OAGenerationData:
    model: Optional[str] = None
    usage: Optional[dict] = None
    input: Any = None
    output: Any = None
    model_config: Any = None
    type: str = "generation"


def span_id() -> str:
    return "span_" + uuid.uuid4().hex[:24]  # agents.tracing DefaultTraceProvider.gen_span_id


class OpenAIDriver:
    framework = "openai-agents"

    def make(self, client, **kw):
        return LedgerTracingProcessor(client, **kw)

    def run(self, processor, calls: List[Call]) -> RunInfo:
        info = RunInfo()
        hex_id = uuid.uuid4().hex
        trace = OATrace("trace_" + hex_id)  # DefaultTraceProvider.gen_trace_id
        info.framework_trace = hex_id
        processor.on_trace_start(trace)
        agent = OASpan(trace.trace_id, span_id(), None, OAAgentData("pricing"))
        processor.on_span_start(agent)
        response = OASpan(trace.trace_id, span_id(), agent.span_id, OAResponseData(
            response=OAResponse("resp_1", MODEL, OAUsage(INPUT_TOKENS, OUTPUT_TOKENS)),
            usage={"requests": 1, "input_tokens": INPUT_TOKENS, "output_tokens": OUTPUT_TOKENS, "total_tokens": 18},
        ))
        processor.on_span_start(response)
        processor.on_span_end(response)
        for call in calls:
            self._call(processor, trace, agent.span_id, call, info)
        processor.on_span_end(agent)
        processor.on_trace_end(trace)
        return info

    def _call(self, processor, trace, parent: str, call: Call, info: RunInfo) -> None:
        span = OASpan(trace.trace_id, span_id(), parent, OAFunctionData(call.name, json.dumps(call.args)))
        info.parent_of[call.name] = parent
        processor.on_span_start(span)
        info.executed.append(call.name)
        for child in call.children:
            self._call(processor, trace, span.span_id, child, info)
        if call.raises:
            span.error = {"message": "Error running tool", "data": {"error": "boom"}}
        else:
            span.span_data.output = call.result
            info.result_seen[call.name] = call.result
        processor.on_span_end(span)


# -- Claude Agent SDK: hook callbacks (input_data, tool_use_id, context) and the AssistantMessage stream ---------

@dataclass
class CAAssistantMessage:
    content: list
    model: str
    parent_tool_use_id: Optional[str] = None
    usage: Optional[dict] = None
    message_id: Optional[str] = None
    session_id: Optional[str] = None


class ClaudeDriver:
    framework = "claude-agent"

    def make(self, client, **kw):
        return LedgerClaudeHooks(client, **kw)

    def run(self, hooks, calls: List[Call]) -> RunInfo:
        info = RunInfo()
        asyncio.run(self._run(hooks, calls, info))
        return info

    @staticmethod
    def _base(session_id: str) -> dict:
        return {"session_id": session_id, "transcript_path": "/tmp/transcript.jsonl", "cwd": "/srv/agent"}

    async def _run(self, hooks, calls, info: RunInfo) -> None:
        sid = str(uuid.uuid4())
        out = await hooks.user_prompt_submit({**self._base(sid), "hook_event_name": "UserPromptSubmit",
                                              "prompt": "price the SKU"}, None, {"signal": None})
        assert out == {}
        message = CAAssistantMessage(
            content=[], model=MODEL, message_id="msg_01", session_id=sid,
            usage={"input_tokens": INPUT_TOKENS, "output_tokens": OUTPUT_TOKENS, "cache_read_input_tokens": 0},
        )
        hooks.record_message(message)
        hooks.record_message(message)  # one API message arrives as one AssistantMessage per content block
        for call in calls:
            await self._call(hooks, sid, None, call, info)
        out = await hooks.stop({**self._base(sid), "hook_event_name": "Stop", "stop_hook_active": False},
                               None, {"signal": None})
        assert out == {}
        # record_message() is in use, so the stream's ResultMessage (after every message of the turn) ends the run
        hooks.record_message(CAResultMessage("success", 1500, False, 2, sid))

    async def _call(self, hooks, sid: str, agent_id: Optional[str], call: Call, info: RunInfo) -> None:
        tool_use_id = "toolu_01" + uuid.uuid4().hex[:20]
        data = {**self._base(sid), "tool_name": call.name, "tool_input": call.args, "tool_use_id": tool_use_id}
        if agent_id is not None:
            data.update(agent_id=agent_id, agent_type="general-purpose")
        info.parent_of[call.name] = agent_id
        out = await hooks.pre_tool_use({**data, "hook_event_name": "PreToolUse"}, tool_use_id, {"signal": None})
        decision = (out.get("hookSpecificOutput") or {}).get("permissionDecision")
        if decision == "deny":
            info.vetoed.append(call.name)
            return
        assert out == {}
        info.executed.append(call.name)
        sub_agent = "a" + uuid.uuid4().hex[:16]  # the subagent this tool call starts (the Agent tool)
        for child in call.children:
            await self._call(hooks, sid, sub_agent, child, info)
        if call.raises:
            out = await hooks.post_tool_use_failure({**data, "hook_event_name": "PostToolUseFailure",
                                                     "error": "boom"}, tool_use_id, {"signal": None})
        else:
            info.result_seen[call.name] = call.result
            out = await hooks.post_tool_use({**data, "hook_event_name": "PostToolUse",
                                             "tool_response": call.result}, tool_use_id, {"signal": None})
        assert out == {}


# -- LangChain: BaseCallbackHandler methods, called the way langchain_core's handle_event calls them ------------

def lc_handle(handler, event: str, *args, **kwargs) -> None:
    """langchain_core.callbacks.manager.handle_event for one handler: an exception is logged and swallowed,
    unless handler.raise_error, which re-raises it to the caller (BaseTool.run calls on_tool_start before the try
    that runs the tool, so a raise there means the tool never runs)."""
    try:
        getattr(handler, event)(*args, **kwargs)
    except NotImplementedError:
        pass
    except Exception:
        if handler.raise_error:
            raise


@dataclass
class LCAIMessage:
    content: str
    usage_metadata: Optional[dict] = None
    response_metadata: dict = field(default_factory=dict)


@dataclass
class LCChatGeneration:
    message: LCAIMessage
    text: str = ""


@dataclass
class LCLLMResult:
    generations: list
    llm_output: Optional[dict] = None


@dataclass
class LCToolMessage:
    content: Any
    tool_call_id: str
    name: str = ""
    status: str = "success"
    type: str = "tool"


class LangChainDriver:
    framework = "langchain"

    def make(self, client, **kw):
        return LedgerCallbackHandler(client, **kw)

    def run(self, handler, calls: List[Call]) -> RunInfo:
        info = RunInfo()
        root = uuid.uuid4()
        info.framework_trace = root.hex
        lc_handle(handler, "on_chain_start", {"name": "AgentExecutor"}, {"input": "price the SKU"},
                  run_id=root, parent_run_id=None, tags=[], metadata={})
        llm = uuid.uuid4()
        lc_handle(handler, "on_chat_model_start", {"name": "ChatModel"}, [[]], run_id=llm, parent_run_id=root,
                  tags=[], metadata={"ls_model_name": MODEL}, invocation_params={"model": MODEL})
        result = LCLLMResult(generations=[[LCChatGeneration(LCAIMessage(
            "calling lookup_price", usage_metadata={"input_tokens": INPUT_TOKENS, "output_tokens": OUTPUT_TOKENS,
                                                    "total_tokens": 18},
            response_metadata={"model_name": MODEL},
        ))]])
        lc_handle(handler, "on_llm_end", result, run_id=llm, parent_run_id=root)
        for call in calls:
            try:
                self._call(handler, root, call, info)
            except LedgerUnavailable as exc:  # the veto surfaced from on_tool_start: the tool did not run
                info.raised.append(exc)
        lc_handle(handler, "on_chain_end", {"output": "done"}, run_id=root, parent_run_id=None)
        return info

    def _call(self, handler, parent: uuid.UUID, call: Call, info: RunInfo) -> None:
        run_id = uuid.uuid4()
        info.parent_of[call.name] = str(parent)
        try:
            lc_handle(handler, "on_tool_start", {"name": call.name, "description": "a tool"}, str(call.args),
                      run_id=run_id, parent_run_id=parent, tags=[], metadata={}, inputs=call.args,
                      tool_call_id="call_" + run_id.hex[:8])
        except LedgerUnavailable:
            info.vetoed.append(call.name)
            raise
        info.executed.append(call.name)
        for child in call.children:
            self._call(handler, run_id, child, info)
        if call.raises:
            lc_handle(handler, "on_tool_error", RuntimeError("boom"), run_id=run_id, parent_run_id=parent)
        else:
            # BaseTool._format_output: a tool call id makes a ToolMessage; non-text content is stringified
            content = call.result if isinstance(call.result, str) else json.dumps(call.result)
            info.result_seen[call.name] = content
            lc_handle(handler, "on_tool_end", LCToolMessage(content, "call_" + run_id.hex[:8], call.name),
                      run_id=run_id, parent_run_id=parent)


DRIVERS = {"openai-agents": OpenAIDriver(), "claude-agent": ClaudeDriver(), "langchain": LangChainDriver()}


# ---------------------------------------------------------------------------
# fixtures and helpers
# ---------------------------------------------------------------------------

@pytest.fixture
def api_key() -> str:
    return "vtn_live_" + os.urandom(16).hex()


@pytest.fixture
def server(api_key) -> FakeLedgerServer:
    return FakeLedgerServer(api_key, ACTIVATION_ID)


@pytest.fixture
def store_path(tmp_path, api_key, server) -> str:
    path = str(tmp_path / "ledger.db")
    init_store(api_key, ACTIVATION_ID, path, base_url=BASE, transport=server.transport)
    return path


@pytest.fixture
def make(api_key, server, store_path):
    clients = []

    def factory(**kw):
        kw.setdefault("transport", server.transport)
        kw.setdefault("base_url", BASE)
        kw.setdefault("background", False)
        client = LedgerClient(kw.pop("api_key", api_key), ACTIVATION_ID, SYSTEM, store_path, **kw)
        clients.append(client)
        return client

    yield factory
    for c in clients:
        c.close()


def stored(path: str) -> List[dict]:
    """The events in the local store, in the order they were written (heartbeats left out)."""
    con = sqlite3.connect(path)
    try:
        rows = con.execute("SELECT event_type, envelope, payload, links FROM events ORDER BY id").fetchall()
    finally:
        con.close()
    return [
        {"type": t, "envelope": json.loads(e), "payload": json.loads(p) if p else None,
         "links": json.loads(lk) if lk else None}
        for t, e, p, lk in rows if t != "system.heartbeat"
    ]


def agent_events(path: str) -> List[dict]:
    return [e for e in stored(path) if e["type"].startswith("agent.")]


def store_bytes(path: str) -> bytes:
    return b"".join(Path(path + suffix).read_bytes() for suffix in ("", "-wal", "-shm") if os.path.exists(path + suffix))


def tool_events(path: str) -> Dict[str, dict]:
    return {e["payload"]["tool_name"]: e for e in agent_events(path) if e["type"] == "agent.tool_called"}


def ledger_log(caplog) -> str:
    return "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("vottun_compliance"))


# ---------------------------------------------------------------------------
# the six tests of the brief (Step 1)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_tool_call_becomes_agent_tool_called(framework, make, store_path):
    driver = DRIVERS[framework]
    integration = driver.make(make(), actor="agent:pricing")
    info = driver.run(integration, [lookup(), Call("explode", {"why": "test"}, raises=True)])
    assert info.executed == ["lookup_price", "explode"]

    events = agent_events(store_path)
    assert [e["type"] for e in events] == [
        "agent.run_started", "agent.model_called", "agent.tool_called", "agent.tool_called", "agent.run_finished",
    ]
    tools = tool_events(store_path)
    ok, failed = tools["lookup_price"]["payload"], tools["explode"]["payload"]
    for payload in (ok, failed):
        assert set(payload) == TOOL_KEYS
        assert isinstance(payload["duration_ms"], int) and not isinstance(payload["duration_ms"], bool)
        assert payload["duration_ms"] >= 0
        assert re.fullmatch(r"[0-9a-f]{64}", payload["args_ref"])
    assert ok["is_error"] is False and re.fullmatch(r"[0-9a-f]{64}", ok["result_ref"])
    assert failed["is_error"] is True and failed["result_ref"] is None  # the tool raised: no result to hash

    model = next(e for e in events if e["type"] == "agent.model_called")["payload"]
    assert {k: v for k, v in model.items() if k != "trace"} == {
        "model": MODEL, "input_tokens": INPUT_TOKENS, "output_tokens": OUTPUT_TOKENS,
    }
    finished = events[-1]["payload"]
    assert finished["framework"] == framework and isinstance(finished["duration_ms"], int)
    for e in events:
        assert e["envelope"]["actor"] == "agent:pricing"
        assert e["links"]["trace_id"] == e["payload"]["trace"]["trace_id"]  # links derived from payload.trace
    # one run is one session: its chain is closed with the count of its events
    closed = [e for e in stored(store_path) if e["type"] == "session.closed"]
    assert len(closed) == 1 and closed[0]["envelope"]["session_ref"] == events[0]["envelope"]["session_ref"]
    assert closed[0]["envelope"]["seq"] == len(events) + 1


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_args_and_results_are_hashed_not_stored(framework, make, store_path, server, caplog):
    caplog.set_level(logging.DEBUG, logger="vottun_compliance")
    driver = DRIVERS[framework]
    client = make()
    info = driver.run(driver.make(client), [lookup()])

    payload = tool_events(store_path)["lookup_price"]["payload"]
    assert payload["args_ref"] == sha(ARGS) == content_ref(ARGS)
    assert payload["result_ref"] == sha(info.result_seen["lookup_price"])
    assert "args" not in payload and "result" not in payload
    blob = store_bytes(store_path)
    for secret in (SECRET_ARG, SECRET_RESULT):
        assert secret.encode() not in blob
        assert secret not in ledger_log(caplog)
    assert client.flush() > 0
    assert SECRET_ARG not in json.dumps(server.sent_items) and SECRET_RESULT not in json.dumps(server.sent_items)


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_run_shares_one_trace_id(framework, make, store_path):
    driver = DRIVERS[framework]
    integration = driver.make(make())
    first = driver.run(integration, [lookup(), nested()])
    split = len(agent_events(store_path))
    second = driver.run(integration, [lookup()])

    events = agent_events(store_path)
    runs = [events[:split], events[split:]]
    trace_ids = []
    for run, info in zip(runs, (first, second)):
        ids = {e["payload"]["trace"]["trace_id"] for e in run} | {e["links"]["trace_id"] for e in run}
        assert len(ids) == 1, ids
        (trace_id,) = ids
        assert W3C.fullmatch(trace_id) and trace_id != "0" * 32
        if info.framework_trace is not None:  # the framework's own trace id, as a W3C trace id
            assert trace_id == info.framework_trace
        trace_ids.append(trace_id)
        assert len({e["envelope"]["session_ref"] for e in run}) == 1
    assert trace_ids[0] != trace_ids[1]
    assert runs[0][0]["envelope"]["session_ref"] != runs[1][0]["envelope"]["session_ref"]


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_nested_tool_call_sets_parent_ref(framework, make, store_path):
    driver = DRIVERS[framework]
    info = driver.run(driver.make(make()), [lookup(children=[nested()])])
    assert info.executed == ["lookup_price", "convert"]

    tools = tool_events(store_path)
    inner, outer = tools["convert"], tools["lookup_price"]
    expected = info.parent_of["convert"]
    assert expected is not None and PARENT_RULE.fullmatch(expected)
    assert inner["payload"]["trace"]["parent_ref"] == expected
    assert inner["links"]["parent_ref"] == expected
    assert outer["payload"]["trace"].get("parent_ref") == info.parent_of["lookup_price"]
    assert outer["links"]["parent_ref"] == info.parent_of["lookup_price"]
    assert inner["payload"]["trace"]["trace_id"] == outer["payload"]["trace"]["trace_id"]


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_capture_content_off_by_default(framework, make, store_path, server, caplog, tmp_path):
    caplog.set_level(logging.DEBUG, logger="vottun_compliance")
    driver = DRIVERS[framework]
    client = make()
    driver.run(driver.make(client), [lookup()])
    default = tool_events(store_path)["lookup_price"]["payload"]
    assert set(default) == TOOL_KEYS
    assert SECRET_ARG.encode() not in store_bytes(store_path)

    info = driver.run(driver.make(client, capture_content=True), [Call("quote", ARGS, RESULT)])
    captured = tool_events(store_path)["quote"]
    assert set(captured["payload"]) == TOOL_KEYS | {"args", "result"}
    assert captured["payload"]["args"] == ARGS
    assert captured["payload"]["result"] == info.result_seen["quote"]
    assert captured["payload"]["args_ref"] == sha(ARGS)  # the refs do not change with capture_content
    # the text stays in the local payload: never in the links, the logs or what is uploaded
    assert set(captured["links"]) <= {"trace_id", "parent_ref", "artifact_ref", "subject_ref", "verdict"}
    assert SECRET_ARG not in json.dumps(captured["links"])
    assert SECRET_ARG not in ledger_log(caplog) and SECRET_RESULT not in ledger_log(caplog)
    client.flush()
    assert SECRET_ARG not in json.dumps(server.sent_items) and SECRET_RESULT not in json.dumps(server.sent_items)


class BrokenSession:
    def __init__(self, exc: BaseException):
        self.exc = exc

    def record(self, *a, **kw):
        raise self.exc

    def close(self):
        raise self.exc


class BrokenClient:
    """A LedgerClient whose store or server is failing; raise_if_unavailable says nothing (the veto test covers it)."""

    def __init__(self, exc: BaseException, on_failure: str = "continue", session_fails: bool = False):
        self.exc = exc
        self.on_failure = on_failure
        self.session_fails = session_fails

    def session(self, session_id: str):
        if self.session_fails:
            raise self.exc
        return BrokenSession(self.exc)

    def raise_if_unavailable(self) -> None:
        return None


FAILURES = {
    "store unavailable (block)": lambda make: BrokenClient(
        LedgerUnavailable("an event could not be written to the local store"), on_failure="block"),
    "unexpected error": lambda make: BrokenClient(RuntimeError("disk on fire")),
    "session cannot open": lambda make: BrokenClient(sqlite3.OperationalError("database is locked"), session_fails=True),
    "client closed": lambda make: _closed(make()),
}


def _closed(client: LedgerClient) -> LedgerClient:
    client.close()
    return client


@pytest.mark.parametrize("failure", list(FAILURES))
@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_ledger_failure_never_breaks_agent(framework, failure, make, caplog):
    caplog.set_level(logging.DEBUG, logger="vottun_compliance")
    driver = DRIVERS[framework]
    integration = driver.make(FAILURES[failure](make), capture_content=True)
    info = driver.run(integration, [lookup(children=[nested()]), Call("explode", {}, raises=True)])
    # the agent ran every tool, no hook raised and no tool call was vetoed
    assert info.executed == ["lookup_price", "convert", "explode"]
    assert info.vetoed == [] and info.raised == []
    errors = [r for r in caplog.records if r.name == "vottun_compliance.ledger" and r.levelno >= logging.WARNING]
    assert errors, "a failing Ledger must be logged"
    text = ledger_log(caplog)
    assert SECRET_ARG not in text and SECRET_RESULT not in text


# ---------------------------------------------------------------------------
# beyond the six: veto, normalisation, helpers, imports
# ---------------------------------------------------------------------------

class UnavailableClient(BrokenClient):
    """on_failure="block" and the Ledger refused for good: raise_if_unavailable raises."""

    def __init__(self):
        super().__init__(LedgerUnavailable("the Ledger refused the upload (401 api_key_invalid)"), on_failure="block")

    def raise_if_unavailable(self) -> None:
        raise self.exc


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_block_mode_vetoes_the_tool_call_where_the_framework_allows_it(framework, caplog):
    caplog.set_level(logging.DEBUG, logger="vottun_compliance")
    driver = DRIVERS[framework]
    info = driver.run(driver.make(UnavailableClient()), [lookup()])
    if framework == "claude-agent":  # PreToolUse answers permissionDecision "deny": the tool never runs
        assert info.vetoed == ["lookup_price"] and info.executed == []
    elif framework == "langchain":  # raise_error=True: on_tool_start raises before BaseTool runs the tool
        assert info.vetoed == ["lookup_price"] and info.executed == []
        assert len(info.raised) == 1 and isinstance(info.raised[0], LedgerUnavailable)
    else:  # a tracing processor observes and cannot veto: the tool runs and the refusal is logged
        assert info.executed == ["lookup_price"] and info.vetoed == []
        assert "cannot veto" in ledger_log(caplog)


@pytest.mark.parametrize("framework", ["claude-agent", "langchain"])
def test_block_mode_veto_with_a_real_client_the_server_refused(framework, make, store_path):
    client = make(on_failure="block", api_key="vtn_live_wrong")
    client.session("before").record("decision.proposed", {"n": 1}, actor="agent:pricing")
    with pytest.raises(LedgerUnavailable):
        client.flush()  # 401: refused for good
    with pytest.raises(LedgerUnavailable):
        client.raise_if_unavailable()
    driver = DRIVERS[framework]
    info = driver.run(driver.make(client), [lookup()])
    assert info.vetoed == ["lookup_price"] and info.executed == []


def test_continue_mode_never_vetoes(make):
    client = make(api_key="vtn_live_wrong")  # on_failure="continue"
    client.session("before").record("decision.proposed", {"n": 1}, actor="agent:pricing")
    client.flush()
    client.raise_if_unavailable()  # nothing to raise in "continue"
    for framework in ("claude-agent", "langchain"):
        info = DRIVERS[framework].run(DRIVERS[framework].make(client), [lookup()])
        assert info.executed == ["lookup_price"] and info.vetoed == []


def test_framework_ids_are_normalised():
    hex_id = "4bf92f3577b34da6a3ce929d0e0e4736"
    assert framework_trace_id(hex_id) == hex_id
    assert framework_trace_id(hex_id.upper()) == hex_id
    assert framework_trace_id("trace_" + hex_id) == hex_id  # OpenAI Agents SDK: trace_ + 32 hex
    assert framework_trace_id(uuid.UUID(hex_id)) == hex_id  # LangChain run ids are UUIDs
    assert framework_trace_id(str(uuid.UUID(hex_id))) == hex_id
    assert framework_trace_id("0" * 32) is None
    assert framework_trace_id("trace_" + "0" * 32) is None
    assert framework_trace_id("trace_myWorkflowRun2026xyzABCDEFGHIJKL") is None  # alphanumeric, not hex
    assert framework_trace_id(None) is None and framework_trace_id(42) is None

    for ok in ("span_0123456789abcdef01234567", "toolu_01AbC", str(uuid.UUID(hex_id)), "a.b:c-d_e"):
        assert normalise_parent_ref(ok) == ok
    assert normalise_parent_ref(uuid.UUID(hex_id)) == str(uuid.UUID(hex_id))
    for bad in ("agent 7", "user@example.com", "x" * 101, "tab\there", "ñandú"):
        ref = normalise_parent_ref(bad)
        assert ref == "sha256:" + hashlib.sha256(bad.encode()).hexdigest()
        assert PARENT_RULE.fullmatch(ref)
    assert normalise_parent_ref(None) is None and normalise_parent_ref("") is None


def test_content_ref_is_the_same_in_python_and_typescript():
    # the same vectors are in sdk-typescript/tests/ledgerIntegrations.test.ts
    assert content_ref({"sku": "A-1", "qty": 2}) == sha({"qty": 2, "sku": "A-1"})
    assert content_ref("hello") == sha("hello")
    assert content_ref(None) == sha(None)
    # decimals and integers beyond 2^53 - 1 are hashed as their ECMAScript number text (canonical JSON refuses them)
    assert content_ref({"x": 1.5, "y": 3.0, "z": [1e21, 1e-7, 0.000001, -0.0, 2**60]}) == sha(
        {"x": "1.5", "y": 3, "z": ["1e+21", "1e-7", "0.000001", 0, "1152921504606846976"]})
    assert content_ref(float("nan")) == sha("NaN")
    assert content_ref((1, 2)) == sha([1, 2])
    assert content_ref(b"\x00\xff") == sha("00ff")
    assert content_ref("lone \ud800 surrogate") == sha("lone � surrogate")
    vector = {"price": 19.99, "items": [{"sku": "A-1", "qty": 2}], "ok": True, "note": None}
    # {"items":[{"qty":2,"sku":"A-1"}],"note":null,"ok":true,"price":"19.99"}
    assert content_ref(vector) == "87d27aa2def159a43f820cfc5ed240cfb5f6faf9ea107ee32ee193b4c4254589"
    # a container that holds itself is "[circular]" where it comes back (on the current path only); the same
    # object shared twice, not a cycle, is written out twice
    loop = {"name": "loop"}
    loop["self"] = loop
    assert content_ref(loop) == sha({"name": "loop", "self": "[circular]"})
    twice = []
    twice.append(twice)
    twice.append(twice)  # without cycle detection this doubles at every level: hangs the host agent
    assert content_ref(twice) == sha(["[circular]", "[circular]"])
    shared = {"k": 1}
    assert content_ref({"a": shared, "b": [shared]}) == sha({"a": {"k": 1}, "b": [{"k": 1}]})


def test_openai_generation_span_and_response_span_without_data(make, store_path):
    processor = LedgerTracingProcessor(make())
    trace = OATrace("trace_" + uuid.uuid4().hex)
    processor.on_trace_start(trace)
    generation = OASpan(trace.trace_id, span_id(), None, OAGenerationData(
        model="gpt-chat-test", usage={"input_tokens": 5, "output_tokens": 3}))
    no_data = OASpan(trace.trace_id, span_id(), None, OAResponseData(
        response=None, usage={"requests": 1, "input_tokens": 9, "output_tokens": 4, "total_tokens": 13}))
    for span in (generation, no_data):
        processor.on_span_start(span)
        processor.on_span_end(span)
    processor.on_trace_end(trace)
    models = [e["payload"] for e in agent_events(store_path) if e["type"] == "agent.model_called"]
    assert [{k: v for k, v in m.items() if k != "trace"} for m in models] == [
        {"model": "gpt-chat-test", "input_tokens": 5, "output_tokens": 3},
        {"model": None, "input_tokens": 9, "output_tokens": 4},  # include_data off: the SDK keeps no response
    ]


@dataclass
class CAResultMessage:  # claude_agent_sdk.ResultMessage (the fields the integration reads)
    subtype: str
    duration_ms: int
    is_error: bool
    num_turns: int
    session_id: str


def test_claude_record_messages_ends_the_run_with_the_result_message(make, store_path):
    """The stream may hand over the turn's last AssistantMessage after the Stop hook ran: with record_messages=True
    it still belongs to its run, which ends with the ResultMessage."""
    hooks = LedgerClaudeHooks(make(), record_messages=True)
    base = ClaudeDriver._base("9b2f6d0e-1c4a-4e8b-a7d3-5f6e7a8b9c0d")
    sid = base["session_id"]

    async def turn() -> None:
        await hooks.user_prompt_submit({**base, "hook_event_name": "UserPromptSubmit", "prompt": "hi"}, None, {})
        data = {**base, "tool_name": "Read", "tool_input": {"file_path": "/srv/a.txt"}, "tool_use_id": "toolu_01A"}
        await hooks.pre_tool_use({**data, "hook_event_name": "PreToolUse"}, "toolu_01A", {})
        await hooks.post_tool_use({**data, "hook_event_name": "PostToolUse", "tool_response": "text"}, "toolu_01A", {})
        await hooks.stop({**base, "hook_event_name": "Stop", "stop_hook_active": False}, None, {})

    asyncio.run(turn())
    assert [e["type"] for e in agent_events(store_path)] == ["agent.run_started", "agent.tool_called"]
    hooks.record_message(CAAssistantMessage(content=[], model=MODEL, message_id="msg_last", session_id=sid,
                                            usage={"input_tokens": 3, "output_tokens": 2}))
    hooks.record_message(CAResultMessage("success", 1200, False, 2, sid))
    events = agent_events(store_path)
    assert [e["type"] for e in events] == [
        "agent.run_started", "agent.tool_called", "agent.model_called", "agent.run_finished",
    ]
    assert len({e["payload"]["trace"]["trace_id"] for e in events}) == 1
    assert events[-1]["payload"]["is_error"] is False


def test_langchain_keeps_the_tree_across_retrievers_and_closes_runs_with_an_unseen_parent(make, store_path):
    handler = LedgerCallbackHandler(make())
    root, retriever, tool_run = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    lc_handle(handler, "on_chain_start", {}, {}, run_id=root, parent_run_id=None)
    lc_handle(handler, "on_retriever_start", {}, "query", run_id=retriever, parent_run_id=root)
    lc_handle(handler, "on_tool_start", {"name": "rerank"}, "{}", run_id=tool_run, parent_run_id=retriever, inputs={})
    lc_handle(handler, "on_tool_end", "ok", run_id=tool_run, parent_run_id=retriever)
    lc_handle(handler, "on_retriever_end", [], run_id=retriever, parent_run_id=root)
    lc_handle(handler, "on_chain_end", {}, run_id=root, parent_run_id=None)
    # a handler given to one model: LangChain reports a parent it never saw
    unseen, llm = uuid.uuid4(), uuid.uuid4()
    lc_handle(handler, "on_llm_start", {}, ["hi"], run_id=llm, parent_run_id=unseen, metadata={"ls_model_name": MODEL})
    lc_handle(handler, "on_llm_end", LCLLMResult(generations=[[LCChatGeneration(LCAIMessage("hi"))]]),
              run_id=llm, parent_run_id=unseen)

    events = agent_events(store_path)
    assert [e["type"] for e in events] == [
        "agent.run_started", "agent.tool_called", "agent.run_finished",
        "agent.run_started", "agent.model_called", "agent.run_finished",
    ]
    assert events[1]["payload"]["trace"] == {"trace_id": root.hex, "parent_ref": str(retriever)}
    assert events[4]["payload"]["trace"] == {"trace_id": llm.hex, "parent_ref": str(unseen)}
    assert events[4]["payload"]["model"] == MODEL
    assert len([e for e in stored(store_path) if e["type"] == "session.closed"]) == 2  # both runs are closed


# ---------------------------------------------------------------------------
# fix round 1: tool data the SDK withholds, messages after Stop, erasing what a run captured
# ---------------------------------------------------------------------------

def test_openai_tool_spans_without_sensitive_data_get_null_refs_and_one_warning(make, store_path, caplog):
    """trace_include_sensitive_data off: the SDK leaves FunctionSpanData.input / .output as None."""
    caplog.set_level(logging.DEBUG, logger="vottun_compliance")
    processor = LedgerTracingProcessor(make(), capture_content=True)
    trace = OATrace("trace_" + uuid.uuid4().hex)
    processor.on_trace_start(trace)
    for name in ("lookup_price", "convert", "quote"):
        span = OASpan(trace.trace_id, span_id(), None, OAFunctionData(name, None, None))
        processor.on_span_start(span)
        processor.on_span_end(span)
    processor.on_trace_end(trace)
    tools = tool_events(store_path)
    assert set(tools) == {"lookup_price", "convert", "quote"}
    for event in tools.values():
        payload = event["payload"]
        assert payload["args_ref"] is None and payload["result_ref"] is None  # never a hash of nothing
        assert payload["args"] is None and payload["result"] is None and payload["is_error"] is False
    warnings = [r for r in caplog.records if r.name == "vottun_compliance.ledger" and r.levelno == logging.WARNING
                and "trace_include_sensitive_data" in r.getMessage()]
    assert len(warnings) == 1  # once per processor, not once per call


def test_claude_last_message_read_after_stop_is_recorded_once_record_message_is_used(make, store_path):
    hooks = LedgerClaudeHooks(make())  # default: record_messages=False
    base = ClaudeDriver._base(str(uuid.uuid4()))
    sid = base["session_id"]

    async def turn() -> None:
        await hooks.user_prompt_submit({**base, "hook_event_name": "UserPromptSubmit", "prompt": "hi"}, None, {})
        hooks.record_message(CAAssistantMessage(content=[], model=MODEL, message_id="msg_1", session_id=sid,
                                                usage={"input_tokens": 5, "output_tokens": 1}))
        data = {**base, "tool_name": "Read", "tool_input": {"file_path": "/srv/a.txt"}, "tool_use_id": "toolu_01B"}
        await hooks.pre_tool_use({**data, "hook_event_name": "PreToolUse"}, "toolu_01B", {})
        await hooks.post_tool_use({**data, "hook_event_name": "PostToolUse", "tool_response": "text"}, "toolu_01B", {})
        await hooks.stop({**base, "hook_event_name": "Stop", "stop_hook_active": False}, None, {})

    asyncio.run(turn())
    # the stream hands over the turn's last message after the Stop hook ran: it still belongs to the run
    hooks.record_message(CAAssistantMessage(content=[], model=MODEL, message_id="msg_2", session_id=sid,
                                            usage={"input_tokens": 9, "output_tokens": 3}))
    hooks.record_message(CAResultMessage("success", 900, False, 2, sid))
    assert [e["type"] for e in agent_events(store_path)] == [
        "agent.run_started", "agent.model_called", "agent.tool_called", "agent.model_called", "agent.run_finished",
    ]


def test_claude_message_with_no_open_run_is_logged_not_dropped_in_silence(make, store_path, caplog):
    caplog.set_level(logging.DEBUG, logger="vottun_compliance")
    hooks = LedgerClaudeHooks(make())
    base = ClaudeDriver._base(str(uuid.uuid4()))

    async def turn() -> None:  # the Stop hook runs before the first record_message() call
        await hooks.user_prompt_submit({**base, "hook_event_name": "UserPromptSubmit", "prompt": "hi"}, None, {})
        await hooks.stop({**base, "hook_event_name": "Stop", "stop_hook_active": False}, None, {})

    asyncio.run(turn())
    hooks.record_message(CAAssistantMessage(content=[], model=MODEL, message_id="msg_9",
                                            session_id=base["session_id"], usage={"input_tokens": 1}))
    assert [e["type"] for e in agent_events(store_path)] == ["agent.run_started", "agent.run_finished"]
    lines = [r.getMessage() for r in caplog.records if r.name == "vottun_compliance.ledger"
             and r.levelno == logging.WARNING]
    assert any("AssistantMessage but no run is open" in line for line in lines), lines
    assert all(MODEL not in line for line in lines)  # no content in the log


async def _claude_tool(hooks, base: dict, name: str) -> None:
    tool_use_id = "toolu_01" + uuid.uuid4().hex[:20]
    data = {**base, "tool_name": name, "tool_input": {"n": 1}, "tool_use_id": tool_use_id}
    assert await hooks.pre_tool_use({**data, "hook_event_name": "PreToolUse"}, tool_use_id, {}) == {}
    await hooks.post_tool_use({**data, "hook_event_name": "PostToolUse", "tool_response": "ok"}, tool_use_id, {})


@pytest.mark.parametrize("mode", ["record_messages=True", "record_message() in use"])
def test_claude_stopped_run_without_result_message_ends_when_the_next_turn_starts(mode, make, store_path):
    hooks = LedgerClaudeHooks(make(), record_messages=(mode == "record_messages=True"))
    base = ClaudeDriver._base(str(uuid.uuid4()))
    sid = base["session_id"]
    prompt = {**base, "hook_event_name": "UserPromptSubmit", "prompt": "hi"}
    stop = {**base, "hook_event_name": "Stop", "stop_hook_active": False}

    async def turns() -> None:
        await hooks.user_prompt_submit(prompt, None, {})
        hooks.record_message(CAAssistantMessage(content=[], model=MODEL, message_id="msg_a", session_id=sid))
        await _claude_tool(hooks, base, "first_turn_tool")
        await hooks.stop(stop, None, {})
        # the stream ends without its ResultMessage (aborted query, a break out of the loop, an error)
        await hooks.user_prompt_submit(prompt, None, {})
        await _claude_tool(hooks, base, "second_turn_tool")
        await hooks.stop(stop, None, {})

    asyncio.run(turns())
    hooks.record_message(CAResultMessage("success", 700, False, 1, sid))
    events = agent_events(store_path)
    assert [e["type"] for e in events] == [
        "agent.run_started", "agent.model_called", "agent.tool_called", "agent.run_finished",
        "agent.run_started", "agent.tool_called", "agent.run_finished",
    ]
    first, second = events[:4], events[4:]
    first_trace = {e["payload"]["trace"]["trace_id"] for e in first}
    second_trace = {e["payload"]["trace"]["trace_id"] for e in second}
    assert len(first_trace) == 1 and len(second_trace) == 1 and first_trace != second_trace
    assert len({e["envelope"]["session_ref"] for e in first}) == 1
    assert {e["envelope"]["session_ref"] for e in first}.isdisjoint({e["envelope"]["session_ref"] for e in second})
    assert tool_events(store_path)["second_turn_tool"]["payload"]["trace"]["trace_id"] in second_trace
    closed = [e["envelope"]["session_ref"] for e in stored(store_path) if e["type"] == "session.closed"]
    assert closed == [first[0]["envelope"]["session_ref"], second[0]["envelope"]["session_ref"]]


def test_claude_prompt_while_the_run_is_still_working_keeps_the_run(make, store_path):
    hooks = LedgerClaudeHooks(make(), record_messages=True)
    base = ClaudeDriver._base(str(uuid.uuid4()))
    prompt = {**base, "hook_event_name": "UserPromptSubmit", "prompt": "and also..."}
    stop = {**base, "hook_event_name": "Stop", "stop_hook_active": False}

    async def turn() -> None:
        await hooks.user_prompt_submit(prompt, None, {})
        await _claude_tool(hooks, base, "before_the_prompt")
        await hooks.user_prompt_submit(prompt, None, {})  # a prompt sent while the agent works: same run
        await _claude_tool(hooks, base, "after_the_prompt")
        await hooks.stop(stop, None, {})
        await _claude_tool(hooks, base, "after_a_blocked_stop")  # another Stop hook made Claude go on
        await hooks.user_prompt_submit(prompt, None, {})  # the run is working again, not stopped: same run
        await hooks.stop({**stop, "stop_hook_active": True}, None, {})

    asyncio.run(turn())
    hooks.record_message(CAResultMessage("success", 700, False, 3, base["session_id"]))
    events = agent_events(store_path)
    assert [e["type"] for e in events] == [
        "agent.run_started", "agent.tool_called", "agent.tool_called", "agent.tool_called", "agent.run_finished",
    ]
    assert len({e["payload"]["trace"]["trace_id"] for e in events}) == 1
    assert len([e for e in stored(store_path) if e["type"] == "session.closed"]) == 1


@pytest.mark.parametrize("record_messages", [False, True])
def test_claude_finish_open_runs_closes_a_turn_that_ended_before_stop(record_messages, make, store_path):
    hooks = LedgerClaudeHooks(make(), record_messages=record_messages)
    base = ClaudeDriver._base(str(uuid.uuid4()))
    prompt = {**base, "hook_event_name": "UserPromptSubmit", "prompt": "hi"}

    async def broken_turn() -> None:  # the documented pattern: finish_open_runs() in a finally around the stream
        try:
            await hooks.user_prompt_submit(prompt, None, {})
            await _claude_tool(hooks, base, "before_the_error")
            raise RuntimeError("the stream broke before Stop")
        finally:
            hooks.finish_open_runs()

    with pytest.raises(RuntimeError):
        asyncio.run(broken_turn())
    first = agent_events(store_path)
    assert [e["type"] for e in first] == ["agent.run_started", "agent.tool_called", "agent.run_finished"]
    assert [e["envelope"]["session_ref"] for e in stored(store_path) if e["type"] == "session.closed"] == [
        first[0]["envelope"]["session_ref"]]

    async def next_turn() -> None:
        await hooks.user_prompt_submit(prompt, None, {})
        await _claude_tool(hooks, base, "next_turn_tool")
        await hooks.stop({**base, "hook_event_name": "Stop", "stop_hook_active": False}, None, {})

    asyncio.run(next_turn())
    hooks.record_message(CAResultMessage("success", 500, False, 1, base["session_id"]))
    second = agent_events(store_path)[3:]
    assert [e["type"] for e in second] == ["agent.run_started", "agent.tool_called", "agent.run_finished"]
    assert len({e["payload"]["trace"]["trace_id"] for e in second}) == 1
    assert second[0]["payload"]["trace"]["trace_id"] != first[0]["payload"]["trace"]["trace_id"]
    assert second[0]["envelope"]["session_ref"] != first[0]["envelope"]["session_ref"]


def test_claude_finish_open_runs_is_a_no_op_without_open_runs_and_never_raises(make, store_path, caplog):
    client = make()
    hooks = LedgerClaudeHooks(client)
    hooks.finish_open_runs()  # nothing open
    assert stored(store_path) == []
    DRIVERS["claude-agent"].run(hooks, [lookup()])
    count = len(stored(store_path))
    hooks.finish_open_runs()  # every run already ended at its result message
    hooks.finish_open_runs(is_error=True)
    assert len(stored(store_path)) == count

    caplog.set_level(logging.DEBUG, logger="vottun_compliance")
    broken = LedgerClaudeHooks(BrokenClient(LedgerUnavailable("the store is gone"), on_failure="block"))
    asyncio.run(broken.user_prompt_submit({**ClaudeDriver._base("s-1"), "hook_event_name": "UserPromptSubmit",
                                           "prompt": "hi"}, None, {}))
    broken.finish_open_runs()  # its record and close fail: logged, never raised (ruling 3)
    assert "could not record agent.run_finished" in ledger_log(caplog)
    assert "could not close the run's Ledger session" in ledger_log(caplog)


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_captured_content_of_a_run_can_be_erased(framework, make, store_path, tmp_path):
    from vottun_compliance.ledger.verify import verify_receipt

    seen = []
    client = make()
    driver = DRIVERS[framework]
    driver.run(driver.make(client, capture_content=True, on_event=lambda *event: seen.append(event)), [lookup()])
    events = agent_events(store_path)
    trace_id = events[0]["payload"]["trace"]["trace_id"]
    assert [t for _, _, t in seen] == [trace_id] * len(events)
    assert [et for _, et, _ in seen] == [e["type"] for e in events]
    ids = client.events_by_trace(trace_id)
    assert ids == [event_id for event_id, _, _ in seen] == [e["envelope"]["event_id"] for e in events]
    assert SECRET_ARG.encode() in store_bytes(store_path)  # captured, locally

    client.flush()
    tool_id = next(eid for eid, et, _ in seen if et == "agent.tool_called")
    before = verify_receipt(client.get_receipt(tool_id))
    assert before.ok and {s.name: s.status for s in before.steps}["content"] == "pass"
    assert all(client.erase(event_id) for event_id in ids)
    for path in tmp_path.iterdir():  # the text is gone from the files on disk
        assert SECRET_ARG.encode() not in path.read_bytes() and SECRET_RESULT.encode() not in path.read_bytes()
    for event_id in ids:
        receipt = client.get_receipt(event_id)
        report = verify_receipt(receipt)
        assert receipt["payload"] == {"erased": True} and report.ok
        assert {s.name: s.status for s in report.steps}["content"] == "unavailable"


def test_events_by_trace_checks_the_id_and_a_failing_on_event_is_only_logged(make, store_path, caplog):
    client = make()
    with pytest.raises(ValueError):
        client.events_by_trace("not-a-trace")
    assert client.events_by_trace("4bf92f3577b34da6a3ce929d0e0e4736") == []

    def broken(*event):
        raise RuntimeError("the caller's bug")

    caplog.set_level(logging.DEBUG, logger="vottun_compliance")
    info = DRIVERS["langchain"].run(LedgerCallbackHandler(client, on_event=broken), [lookup()])
    assert info.executed == ["lookup_price"] and len(agent_events(store_path)) == 4
    assert "could not run on_event" in ledger_log(caplog)
    with pytest.raises(ValueError):
        LedgerCallbackHandler(client, on_event="not callable")


def test_claude_hooks_helper_builds_the_matchers(make, monkeypatch):
    @dataclass
    class HookMatcher:  # claude_agent_sdk.HookMatcher
        matcher: Optional[str] = None
        hooks: list = field(default_factory=list)
        timeout: Optional[float] = None
        on_failure: Optional[str] = None

    fake = types.ModuleType("claude_agent_sdk")
    fake.HookMatcher = HookMatcher
    monkeypatch.setitem(sys.modules, "claude_agent_sdk", fake)
    hooks = LedgerClaudeHooks(make())
    config = hooks.hooks()
    assert set(config) == {"UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolUseFailure", "Stop"}
    assert config["PreToolUse"][0].hooks == [hooks.pre_tool_use]
    assert config["PostToolUseFailure"][0].hooks == [hooks.post_tool_use_failure]
    assert all(isinstance(m[0], HookMatcher) and m[0].matcher is None for m in config.values())


def test_integrations_check_the_actor_and_the_client(make):
    with pytest.raises(ValueError):
        LedgerTracingProcessor(make(), actor="someone@example.com")
    with pytest.raises(ValueError):
        LedgerClaudeHooks(object())
    assert LedgerCallbackHandler(make()).raise_error is False
    assert LedgerCallbackHandler(make(on_failure="block")).raise_error is True


def test_importing_the_sdk_imports_no_framework_and_no_integration():
    code = (
        "import sys\n"
        "import vottun_compliance, vottun_compliance.ledger\n"
        "from vottun_compliance.ledger import LedgerClient, verify_receipt\n"
        "loaded = [m for m in sys.modules if m.split('.')[0] in ('agents', 'claude_agent_sdk', 'langchain_core')"
        " or m.startswith('vottun_compliance.ledger.integrations')]\n"
        "assert not loaded, loaded\n"
        "import vottun_compliance.ledger.integrations as i\n"
        "assert not [m for m in sys.modules if m.startswith('vottun_compliance.ledger.integrations.')"
        " and m.rsplit('.', 1)[1] in ('openai_agents', 'claude_agent', 'langchain')]\n"
    )
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    result = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr


def test_python_39_syntax_for_the_integration_modules():
    """The base package supports Python 3.9: the integration modules must at least import there (their frameworks
    need 3.10+, so on 3.9 they only report that the framework is missing)."""
    import ast

    folder = ROOT / "src" / "vottun_compliance" / "ledger" / "integrations"
    for path in folder.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), feature_version=(3, 9))
        assert any(isinstance(n, ast.ImportFrom) and n.module == "__future__" for n in tree.body), path.name


def test_openai_shutdown_finishes_open_runs(make, store_path):
    """Final fix 27: shutdown() ends every run still open (agent.run_finished, then session.closed), as the Claude
    Agent hook does at its end; it never raises into the agent."""
    processor = LedgerTracingProcessor(make())
    trace = OATrace("trace_" + uuid.uuid4().hex)
    processor.on_trace_start(trace)  # the trace never ends before the process stops
    processor.shutdown()
    types = [e["type"] for e in stored(store_path)]
    assert "agent.run_finished" in types and "session.closed" in types
    processor.shutdown()  # twice: nothing more, no error
    assert [e["type"] for e in stored(store_path)] == types
