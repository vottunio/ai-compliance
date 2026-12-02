# AI Ledger: agent framework integrations

The capture SDKs (`vottun-compliance` 0.3.0 for Python, `@vottunio/ai-compliance` 0.4.0 for TypeScript) ship one integration per agent framework. Each one turns the framework's run, tool and model callbacks into Ledger events, signed on your servers by your `LedgerClient`. The events go to the same local store as the rest of the client's events, and the same upload sends them.

| Framework | Python (extra) | TypeScript (optional peer dependency) |
|---|---|---|
| OpenAI Agents SDK | `vottun_compliance.ledger.integrations.openai_agents.LedgerTracingProcessor` (`[openai-agents]`) | `LedgerTracingProcessor` (`@openai/agents`) |
| Claude Agent SDK | `vottun_compliance.ledger.integrations.claude_agent.LedgerClaudeHooks` (`[claude-agent]`) | `LedgerClaudeHooks` (`@anthropic-ai/claude-agent-sdk`) |
| LangChain | `vottun_compliance.ledger.integrations.langchain.LedgerCallbackHandler` (`[langchain]`) | `createLedgerCallbacks` (`@langchain/core`) |

Importing the SDK never imports a framework. In Python each integration module imports its framework only when you import that module. In TypeScript the integrations import no framework at all: they follow the shapes each framework documents, and the frameworks are optional peer dependencies.

## What is recorded

All three integrations produce the same events. One run of the agent is one Ledger session (one chain, closed with `session.closed`) and one W3C trace id.

| Event | Payload |
|---|---|
| `agent.run_started` | `{"framework"}` |
| `agent.run_finished` | `{"framework", "is_error", "duration_ms"}` |
| `agent.tool_called` | `{"tool_name", "args_ref", "result_ref", "is_error", "duration_ms"}`, plus `{"args", "result"}` only with `capture_content=True` |
| `agent.model_called` | `{"model", "input_tokens", "output_tokens"}` |

Every payload also carries `"trace": {"trace_id", "parent_ref"?}`. The SDK derives the event's links from it, exactly as the server does.

- **`args_ref` / `result_ref`** are the SHA-256 of the canonical JSON of the value the framework hands over. The hash uses the SDK's canonical module, after one normalisation step. Canonical JSON refuses decimals and anything that is not JSON, so these values are converted first:
  - a decimal, an integer beyond ±(2^53 − 1) or a bigint: its ECMAScript number text (`String(x)`);
  - bytes: hex;
  - a set: a sorted list;
  - a model, dataclass or object: its fields.

  Plain JSON values give the same ref in Python and TypeScript (shared vectors in both test suites). Call `content_ref(value)` / `contentRef(value)` to recompute a ref. `result_ref` is `null` when the tool raised and produced no result. `args_ref` / `result_ref` are also `null` when the framework does not hand the arguments / the result over (the OpenAI Agents SDK without sensitive data in its traces, see below): a hash of nothing would look like a real content hash.
- **`model`, `input_tokens`, `output_tokens`** are `null` when the framework does not report them.
- **`trace_id`**: the framework's trace id when it is a W3C trace id, or carries one, otherwise a new one (`new_trace_id()`). Every event of the run uses the same id:
  - OpenAI Agents SDK: its trace id is `trace_` + 32 hex, and those 32 hex are used.
  - LangChain: the root run's UUID, as 32 hex (the id LangSmith shows).
  - Claude Agent SDK: a new id for each turn, because its session id spans many turns.
- **`parent_ref`** is the parent span id. Ids that break the `parent_ref` rule (`^[A-Za-z0-9._:-]{1,100}$`) are replaced by `sha256:` + the SHA-256 hex of the id. The replacement is deterministic, and spaces, `@` and other characters never reach the links.
  - OpenAI Agents SDK: the span's `parent_id`.
  - LangChain: the run's `parent_run_id`.
  - Claude Agent SDK, tool calls: the subagent's `agent_id` (tool calls of the main agent have no parent).
  - Claude Agent SDK, model calls inside a subagent: the message's `parent_tool_use_id`.
- **`capture_content=False`** (`captureContent: false`) is the default. With `True`, the arguments and results also go into the local payload. That payload stays on your servers and can be erased (see "Erasing what a run captured"). The text never goes into the links, the logs or the upload.

### Erasing what a run captured

Every event of a run carries the run's `trace_id`. To erase what one run captured, list the run's events in the local store and erase each one:

```python
for event_id in client.events_by_trace(trace_id):   # TS: client.eventsByTrace(traceId)
    client.erase(event_id)                            # drops the local payload and salt
```

Each event stays in the log and its receipt still verifies; only the content is reported as `unavailable`.

To keep the ids as they are recorded, pass `on_event=` (TS: `onEvent`) to the integration. It is called with `(event_id, event_type, trace_id)` after each event is recorded. A callback that raises is caught and logged; it never reaches the agent.

The `trace_id` is in each event's payload (`payload["trace"]["trace_id"]`). For the OpenAI Agents SDK and LangChain it is also the framework's own trace id (see `trace_id` above).

### Failures and the veto

A Ledger failure never breaks the agent. Every error is caught and logged, whatever the client's `on_failure` says:

- Python: on the `vottun_compliance.ledger` logger.
- TypeScript: on `options.logger` (default `console`).

A log line carries the error's class name, plus the message of the SDK's own errors. Those messages never carry a payload or a key.

The one exception is `on_failure="block"`. Where the framework lets a hook veto a tool call, the integration first asks `client.raise_if_unavailable()` / `client.raiseIfUnavailable()`. If the server has refused for good, the integration vetoes the call:

| Framework | Block mode |
|---|---|
| OpenAI Agents SDK | **No veto.** Trace processors are observers: the Python SDK catches their exceptions and goes on, and the JS SDK awaits them without a try/catch. The processor logs that it cannot veto, and the call goes ahead. |
| Claude Agent SDK | `PreToolUse` answers `permissionDecision: "deny"` with a reason Claude sees. This is the SDK's documented way to block a tool call. Raising would block only on a matcher with `on_failure="block"`, and would hide the reason. |
| LangChain | The handler sets `raise_error = True` (TS: `raiseError` / `awaitHandlers`), and `on_tool_start` raises `LedgerUnavailable`. LangChain re-raises the error of a `raise_error` handler and calls `on_tool_start` before the tool runs, so the tool does not run and the error reaches your code. The Python handler is synchronous on purpose: LangChain swallows the errors of async callbacks even with `raise_error`. |

The veto covers a server that refused for good: an unknown or revoked key, 401/403, the Ledger addon off, or an event rejected for good. A local store that cannot be written is only detected when the event is written, after the tool ran. That failure is logged.

## Install

```bash
pip install "vottun-compliance[openai-agents]"   # or [claude-agent], [langchain]; the frameworks need Python 3.10+
npm install @vottunio/ai-compliance better-sqlite3 @openai/agents   # or @anthropic-ai/claude-agent-sdk, @langchain/core
```

Create the store and register your key once (`vottun-ledger init --activation-id ... --store ...`, or `initStore()` in TypeScript), as described in the repository README ("Capture SDK").

## OpenAI Agents SDK

Python:

```python
import os
from agents import Agent, Runner, set_trace_processors
from vottun_compliance.ledger import LedgerClient
from vottun_compliance.ledger.integrations.openai_agents import LedgerTracingProcessor

client = LedgerClient(os.environ["VOTTUN_LEDGER_API_KEY"], "3f1c2a9e-...", "agent-pricing", "/var/lib/myagent/ledger.db")
set_trace_processors([LedgerTracingProcessor(client, actor="agent:pricing")])   # replaces OpenAI's exporter

agent = Agent(name="pricing", instructions="...", tools=[lookup_price])
result = Runner.run_sync(agent, "Price SKU A-1")
client.close()                                                                 # uploads what is pending
```

TypeScript:

```ts
import { Agent, run, setTraceProcessors } from "@openai/agents";
import { LedgerClient, LedgerTracingProcessor } from "@vottunio/ai-compliance";

const client = new LedgerClient({ apiKey: process.env.VOTTUN_LEDGER_API_KEY!, activationId: "3f1c2a9e-...", systemSlug: "agent-pricing", storePath: "/var/lib/myagent/ledger.db" });
setTraceProcessors([new LedgerTracingProcessor(client, { actor: "agent:pricing" })]); // replaces OpenAI's exporter
const result = await run(new Agent({ name: "pricing", instructions: "...", tools: [lookupPrice] }), "Price SKU A-1");
await client.close();
```

Function spans become `agent.tool_called`. Generation and response spans become `agent.model_called`.

**Tool refs need sensitive data in the traces.** The SDK puts a tool call's arguments and result in its function span only when traces include sensitive data:

- Python: `RunConfig.trace_include_sensitive_data`, or the environment variable `OPENAI_AGENTS_TRACE_INCLUDE_SENSITIVE_DATA`;
- TypeScript: `traceIncludeSensitiveData`.

It is on by default. With it off, `args_ref` and `result_ref` are `null`, and the processor logs one warning. A tool that returns `None` (in JS, `""`) also gives a `null` `result_ref`.

`set_trace_processors([...])` / `setTraceProcessors([...])` installs the Ledger processor alone. It replaces the SDK's default exporter, so the arguments and results in those spans never go to OpenAI; they reach only your local store, and only as hashes unless `capture_content=True`. Use `add_trace_processor` / `addTraceProcessor` instead only if you also want OpenAI's trace dashboard. That exporter then sends the same span data to OpenAI.

**Disabled tracing silences the Ledger too.** With `set_tracing_disabled(True)` / `setTracingDisabled(true)`, or `RunConfig.tracing_disabled`, the SDK creates no spans and calls no processor. Nothing reaches the Ledger.

A response span carries the model name only when tracing includes data (in JS, `_response`). Python still reports the tokens from the span's `usage`.

## Claude Agent SDK

Python:

```python
from claude_agent_sdk import ClaudeAgentOptions, ClaudeSDKClient
from vottun_compliance.ledger.integrations.claude_agent import LedgerClaudeHooks

ledger = LedgerClaudeHooks(client, actor="agent:support", record_messages=True)
async with ClaudeSDKClient(options=ClaudeAgentOptions(hooks=ledger.hooks())) as claude:
    await claude.query("Summarise the open tickets")
    try:
        async for message in claude.receive_response():
            ledger.record_message(message)    # model calls; the ResultMessage ends the run
    finally:
        ledger.finish_open_runs()             # a stream that ended early still closes its run
```

TypeScript:

```ts
import { query } from "@anthropic-ai/claude-agent-sdk";
import { LedgerClaudeHooks } from "@vottunio/ai-compliance";

const ledger = new LedgerClaudeHooks(client, { actor: "agent:support", recordMessages: true });
try {
  for await (const message of query({ prompt: "Summarise the open tickets", options: { hooks: ledger.hooks() } })) {
    ledger.recordMessage(message);
  }
} finally {
  ledger.finishOpenRuns(); // a stream that ended early still closes its run
}
```

`hooks()` registers `UserPromptSubmit` (run start), `PreToolUse` / `PostToolUse` / `PostToolUseFailure` (tool calls, matched by `tool_use_id`) and `Stop` (run end) for every tool. If you build your own matchers, use the callbacks directly: `pre_tool_use`, `post_tool_use`, ... (TS: `preToolUse`, ...). Hooks do not expose model calls. Pass the messages of the stream to `record_message()` to record them, once per API message id.

When does a run end?

- Once `record_message()` has been called on the instance, at the stream's result message. It comes after every assistant message of the turn, so a message the stream delivers after the `Stop` hook still belongs to its run.
- If `record_message()` is never called, at the `Stop` hook.
- `record_messages=True` (TS: `recordMessages: true`) uses the result message from the very first turn. Without it, the first turn can still end at `Stop`, if the `Stop` hook runs before your loop reads the first message.

An assistant message or a result message that arrives with no open run is not recorded, but it is logged as a warning (without its content). It is never dropped in silence.

A run whose `Stop` hook fired but whose result message never came (an aborted query, a `break` out of the loop, an error) ends when the session's next `UserPromptSubmit` starts a new turn. It gets its `agent.run_finished` and its `session.closed` at that point, and the new turn gets a new trace id. A prompt that arrives while the agent is still working (before `Stop`) keeps the current run.

A turn that ends before its `Stop` hook (an error, an interrupt, a `break` out of the loop) leaves its run open. That is why the examples call `finish_open_runs()` (TS `finishOpenRuns()`) in a `finally` around the stream loop. It finishes every run of the instance that is still open, exactly as the normal end does (`agent.run_finished`, then `session.closed`), and the next prompt starts a new run with a new trace id. Pass `is_error=True` (TS `finishOpenRuns(true)`) from an error handler to mark those runs as failed. With no open run it does nothing, and it never raises into the agent.

## LangChain

Python:

```python
from vottun_compliance.ledger.integrations.langchain import LedgerCallbackHandler

handler = LedgerCallbackHandler(client, actor="agent:research")
agent.invoke({"messages": [("user", "Find the latest filings")]}, config={"callbacks": [handler]})
```

TypeScript:

```ts
import { createLedgerCallbacks } from "@vottunio/ai-compliance";

const callbacks = createLedgerCallbacks(client, { actor: "agent:research" });
await agent.invoke({ messages: [{ role: "user", content: "Find the latest filings" }] }, { callbacks: [callbacks] });
```

Pass the handler at request time (`config={"callbacks": [...]}`) so that every child run reports to it. A run is a root LangChain run: one with no `parent_run_id`, such as the chain, graph or agent you invoke.

In TypeScript the integration is a plain methods object (LangChain's `CallbackHandlerMethods`), not a class. LangChain wraps it with `BaseCallbackHandler.fromMethods`, which copies own properties only. The object has no `name`, so LangChain does not treat it as a full handler instance.

## Step 0: hook points checked on 19/11/2026

Each hook point below was checked against the framework's current documentation and source on 19/11/2026. The floors are those versions. For libraries at 1.x and above (`langchain-core`, `@langchain/core`), the floor is the 1.x line: the callback API is stable public API there. For 0.x libraries, where a minor or patch release may change the API, the floor is the exact version checked. Older versions were not checked.

| Framework | Hook point used | Floor (Python / TS) | As the plan describes? |
|---|---|---|---|
| OpenAI Agents SDK | Tracing processor: `add_trace_processor` / `addTraceProcessor`, with `on_trace_start/end` and `on_span_start/end` (function, generation, response and agent spans) | `openai-agents>=0.25.0,<1` (Python ≥ 3.10) / `@openai/agents>=0.22.0 <1` | Yes. Deviation: a processor cannot veto (see "Failures and the veto"). |
| Claude Agent SDK | Hooks `PreToolUse` and `PostToolUse` for tools, plus `PostToolUseFailure` (failed tools), `UserPromptSubmit` and `Stop` (run boundaries). Model calls come from the message stream (`AssistantMessage.model` / `.usage`), because no hook exposes them. | `claude-agent-sdk>=0.2.185,<1` (Python ≥ 3.10) / `@anthropic-ai/claude-agent-sdk>=0.3.328 <1` | Tools: yes. Added: the run and model hook points the plan does not name, with the same mapping. The veto uses the documented `permissionDecision: "deny"`. |
| LangChain | Callbacks: `BaseCallbackHandler` with `on_chain_*`, `on_chat_model_start` / `on_llm_start` / `on_llm_end`, `on_tool_start` / `on_tool_end` / `on_tool_error`, and `raise_error` (TS: a `CallbackHandlerMethods` object, `handle*`, `raiseError`) | `langchain-core>=1.0.0` (1.0 needs Python ≥ 3.10, 1.8 needs ≥ 3.11) / `@langchain/core>=1.0.0` (Node ≥ 20) | Yes. In TS, `handleChainStart` receives `parentRunId` fourth, the position the CallbackManager passes and LangChain's own tracer reads. The declaration in `callbacks/base.ts` lists it eighth. |

What each source confirmed (all accessed 19/11/2026):

**OpenAI Agents SDK, Python**
- [Tracing guide](https://openai.github.io/openai-agents-python/tracing/): `add_trace_processor` adds a processor and `set_trace_processors` replaces the default ones. Trace ids are `trace_<32_alphanumeric>`. Processors are independent observers, and the default provider catches their exceptions.
- [TracingProcessor](https://openai.github.io/openai-agents-python/ref/tracing/processor_interface/): the methods `on_trace_start`, `on_trace_end`, `on_span_start`, `on_span_end`, `shutdown` and `force_flush`.
- [Span data](https://openai.github.io/openai-agents-python/ref/tracing/span_data/): `FunctionSpanData` (`name`, `input: str`, `output`), `GenerationSpanData` (`model`, `usage`) and `ResponseSpanData` (`response`, `usage`).
- [Spans](https://openai.github.io/openai-agents-python/ref/tracing/spans/): `trace_id`, `span_id`, `parent_id`, `error`, `started_at` and `ended_at`.
- Source [provider.py](https://github.com/openai/openai-agents-python/blob/main/src/agents/tracing/provider.py): ids are `trace_` + `uuid4().hex` and `span_` + 24 hex. `SynchronousMultiTracingProcessor` logs a processor's exception and goes on.
- Source [openai_responses.py](https://github.com/openai/openai-agents-python/blob/main/src/agents/models/openai_responses.py) and [usage.py](https://github.com/openai/openai-agents-python/blob/main/src/agents/usage.py): a response span always carries `usage` (`input_tokens`, `output_tokens`), but carries `response` only when `tracing.include_data()`.
- Source `agents/run_internal/tool_execution.py` (0.25.0, read in the installed package during the fix round on 19/11/2026): it sets the function span's `input` and `output` only `if self.config.trace_include_sensitive_data`. A run with `config.tracing_disabled`, or with no current trace, creates no function span at all.
- [PyPI](https://pypi.org/project/openai-agents/): 0.25.0, released 18/11/2026, requires Python ≥ 3.10.

**OpenAI Agents SDK, TypeScript**
- [TracingProcessor](https://openai.github.io/openai-agents-js/openai/agents/interfaces/tracingprocessor/): `onTraceStart`, `onTraceEnd`, `onSpanStart`, `onSpanEnd`, `shutdown(timeout?)` and `forceFlush`, each returning `Promise<void>`.
- Source [processor.ts](https://github.com/openai/openai-agents-js/blob/main/packages/agents-core/src/tracing/processor.ts): `MultiTracingProcessor` awaits each processor with no try/catch.
- Source [spans.ts](https://github.com/openai/openai-agents-js/blob/main/packages/agents-core/src/tracing/spans.ts): the `FunctionSpanData` output is a string. `ResponseSpanData` has `response_id` and `_response`.
- Source [utils.ts](https://github.com/openai/openai-agents-js/blob/main/packages/agents-core/src/tracing/utils.ts): `generateTraceId` and `generateSpanId`.
- Source [traces.ts](https://github.com/openai/openai-agents-js/blob/main/packages/agents-core/src/tracing/traces.ts): the Trace class.
- Source [openaiResponsesModel.ts](https://github.com/openai/openai-agents-js/blob/main/packages/agents-openai/src/openaiResponsesModel.ts): `_response` is set only with `tracing === true`.
- Source `agents-core` `dist/runner/toolExecution.js` and `dist/tracing/createSpans.js` (0.22.0, installed package, 19/11/2026): the function span's `input` and `output` are set only `if (deps.runner.config.traceIncludeSensitiveData)`, and otherwise stay at their default, `''`.
- npm: `@openai/agents` 0.22.0.

**Claude Agent SDK**
- [Hooks](https://code.claude.com/docs/en/agent-sdk/hooks): the events and which SDK has each one (`PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `UserPromptSubmit`, `Stop`; `SessionStart` / `SessionEnd` exist only in TypeScript). It also documents:
  - the callback inputs: `tool_use_id` correlates the Pre and Post events, and `agent_id` is set inside a subagent;
  - that `permissionDecision: "deny"` blocks the call;
  - that a callback that throws lets the action go ahead unless the matcher has `on_failure: "block"`.
- [Python reference](https://code.claude.com/docs/en/agent-sdk/python): `HookEvent`, `HookMatcher(matcher, hooks, timeout, on_failure)`, the hook input types, `AssistantMessage(model, usage, message_id, parent_tool_use_id, session_id)` and `ResultMessage`.
- [TypeScript reference](https://code.claude.com/docs/en/agent-sdk/typescript): `HookCallback`, `HookCallbackMatcher`, `BaseHookInput` (with `agent_id`), `PostToolUseHookInput.duration_ms`, `SyncHookJSONOutput` and `SDKAssistantMessage` (`message: BetaMessage`, `parent_tool_use_id`).
- [PyPI](https://pypi.org/project/claude-agent-sdk/): 0.2.185, released 19/11/2026, Python ≥ 3.10. npm: `@anthropic-ai/claude-agent-sdk` 0.3.328.

**LangChain, Python**
- [BaseCallbackHandler reference](https://reference.langchain.com/python/langchain-core/callbacks/base/BaseCallbackHandler).
- Source [callbacks/base.py](https://github.com/langchain-ai/langchain/blob/master/libs/core/langchain_core/callbacks/base.py): the signatures (`run_id`, `parent_run_id`, `inputs`), plus `raise_error` and `run_inline`.
- Source [callbacks/manager.py](https://github.com/langchain-ai/langchain/blob/master/libs/core/langchain_core/callbacks/manager.py): `handle_event` re-raises when `raise_error`, and swallows the errors of coroutine callbacks.
- Source [tools/base.py](https://github.com/langchain-ai/langchain/blob/master/libs/core/langchain_core/tools/base.py): `on_tool_start` is called before the `try` that runs the tool, and with a tool call id the output is a `ToolMessage`.
- [Messages](https://docs.langchain.com/oss/python/langchain/messages): `usage_metadata`.
- [PyPI](https://pypi.org/project/langchain-core/): 1.8.3, released 18/11/2026, needs Python ≥ 3.11. 1.0.0 needs ≥ 3.10.

**LangChain, TypeScript**
- [handleToolStart reference](https://reference.langchain.com/javascript/langchain-core/callbacks/base/BaseCallbackHandler/handleToolStart).
- Source [callbacks/base.ts](https://github.com/langchain-ai/langchainjs/blob/main/libs/langchain-core/src/callbacks/base.ts): `fromMethods` copies the methods with `Object.assign`, and `raiseError` implies `awaitHandlers`.
- Source [callbacks/manager.ts](https://github.com/langchain-ai/langchainjs/blob/main/libs/langchain-core/src/callbacks/manager.ts): the `Callbacks` type, `ensureHandler`, the argument order of each call, and the re-throw when `raiseError`.
- Source [tools/index.ts](https://github.com/langchain-ai/langchainjs/blob/main/libs/langchain-core/src/tools/index.ts): `handleToolStart` runs before the try.
- Source [tracers/base.ts](https://github.com/langchain-ai/langchainjs/blob/main/libs/langchain-core/src/tracers/base.ts): `handleChainStart(chain, inputs, runId, parentRunId, ...)`.
- npm: `@langchain/core` 1.4.2, Node ≥ 20.

## Tests

The SDK tests (`sdk-python/tests/test_ledger_integrations.py` and `sdk-typescript/tests/ledgerIntegrations.test.ts`) run each case once per framework. They use simulated framework objects with the documented shapes, behind a real `LedgerClient` and the fake Ledger server. No framework is installed, nothing touches the network and no model is called.

During Task 44 a separate smoke check ran outside the repository, against the real frameworks, with a fake model and a fake Ledger client:

- `openai-agents` 0.25.0 and `langchain-core` 1.7.7 on Python 3.10;
- `@openai/agents-core` 0.22.0 and `@langchain/core` 1.4.2 on Node 22, plus a `tsc` check of `ledger.hooks()` against the real `Options` type of `@anthropic-ai/claude-agent-sdk` 0.3.328.

The Claude Agent SDK was not run: it needs its CLI and an API key.
