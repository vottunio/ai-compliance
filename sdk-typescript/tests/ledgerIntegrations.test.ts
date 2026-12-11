/**
 * Integrations of the Ledger capture SDK with agent frameworks (Task 44), the port of
 * sdk-python/tests/test_ledger_integrations.py.
 *
 * Every test runs once per framework (OpenAI Agents SDK tracing processor, Claude Agent SDK hooks, LangChain
 * callbacks) against SIMULATED framework objects that copy the shapes the frameworks document: no framework is
 * installed, nothing touches the network and no model is called. The Ledger client is a real LedgerClient on a local
 * store behind tests/fake-server.ts, except where a test needs a client that fails.
 */
import { after, test } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";

import {
  LedgerClient,
  LedgerError,
  LedgerUnavailable,
  LedgerUsageError,
  LedgerTracingProcessor,
  LedgerClaudeHooks,
  createLedgerCallbacks,
  contentRef,
  initStore,
} from "../src/index.js";
import type { LedgerClientOptions } from "../src/index.js";
import { canonicalString } from "../src/ledger/canonical.js";
import { frameworkTraceId, normaliseParentRef } from "../src/ledger/integrations/core.js";
import { FakeLedgerServer } from "./fake-server.js";
import { verifyReceipt } from "./verify-receipt.js";

const requireHere = createRequire(import.meta.url);
const Database = requireHere("better-sqlite3");

let realNetworkCalls = 0;
globalThis.fetch = (async () => {
  realNetworkCalls += 1;
  throw new Error("a test tried to use the real network");
}) as typeof fetch;
after(() => assert.equal(realNetworkCalls, 0, "a test used the real network"));

const ACTIVATION_ID = "3f1c2a9e-5b7d-4c11-9e2f-0a1b2c3d4e5f";
const BASE = "https://ledger.invalid";
const SYSTEM = "agent-pricing";
const FRAMEWORKS = ["openai-agents", "claude-agent", "langchain"] as const;
type Framework = (typeof FRAMEWORKS)[number];
const W3C = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const PARENT_RULE = /^[A-Za-z0-9._:-]{1,100}$/;

const SECRET_ARG = "SECRET-ARG-7f3a9c";
const SECRET_RESULT = "SECRET-RESULT-b81e2d";
const ARGS = { sku: SECRET_ARG, qty: 2 };
const RESULT = { price_cents: 1999, note: SECRET_RESULT };
const NESTED_ARGS = { amount_cents: 1999, to: "EUR" };
const NESTED_RESULT = "1999 EUR";
const MODEL = "model-x-2026";
const INPUT_TOKENS = 11;
const OUTPUT_TOKENS = 7;
const TOOL_KEYS = ["args_ref", "duration_ms", "is_error", "result_ref", "tool_name", "trace"];

const sha = (value: unknown) => createHash("sha256").update(canonicalString(value), "utf8").digest("hex");
const hex = (n: number) => randomBytes(Math.ceil(n / 2)).toString("hex").slice(0, n);

class MemoryLogger {
  lines: string[] = [];
  warn = (message: string) => void this.lines.push("WARN " + message);
  error = (message: string) => void this.lines.push("ERROR " + message);
  get text(): string {
    return this.lines.join("\n");
  }
}

// ---------------------------------------------------------------------------
// the scenario every framework plays
// ---------------------------------------------------------------------------

interface Call {
  name: string;
  args: unknown;
  result?: unknown;
  raises?: boolean;
  children?: Call[];
}

interface RunInfo {
  frameworkTrace: string | null;
  parentOf: Record<string, string | null>;
  resultSeen: Record<string, unknown>;
  executed: string[];
  vetoed: string[];
  raised: unknown[];
}

const newInfo = (): RunInfo => ({ frameworkTrace: null, parentOf: {}, resultSeen: {}, executed: [], vetoed: [], raised: [] });
const lookup = (children: Call[] = []): Call => ({ name: "lookup_price", args: ARGS, result: RESULT, children });
const nested = (): Call => ({ name: "convert", args: NESTED_ARGS, result: NESTED_RESULT });

interface IntegrationOptions {
  actor?: string;
  captureContent?: boolean;
  logger?: MemoryLogger;
  onEvent?: (eventId: string, eventType: string, traceId: string) => void;
}

interface Driver {
  make(client: unknown, options?: IntegrationOptions): any;
  run(integration: any, calls: Call[]): Promise<RunInfo>;
}

// -- OpenAI Agents SDK: what a TracingProcessor receives (@openai/agents-core Trace / Span / SpanData) ----------

const spanId = () => "span_" + randomUUID().replace(/-/g, "").slice(0, 24); // generateSpanId

class OpenAIDriver implements Driver {
  make(client: unknown, options: IntegrationOptions = {}) {
    return new LedgerTracingProcessor(client as LedgerClient, options);
  }

  async run(processor: LedgerTracingProcessor, calls: Call[]): Promise<RunInfo> {
    const info = newInfo();
    const traceHex = randomUUID().replace(/-/g, "");
    const trace = { type: "trace", traceId: "trace_" + traceHex, name: "Agent workflow", groupId: null }; // generateTraceId
    info.frameworkTrace = traceHex;
    await processor.onTraceStart(trace);
    const agent = { traceId: trace.traceId, spanId: spanId(), parentId: null, spanData: { type: "agent", name: "pricing" }, error: null };
    await processor.onSpanStart(agent);
    const response = {
      traceId: trace.traceId, spanId: spanId(), parentId: agent.spanId, error: null,
      spanData: { type: "response", response_id: "resp_1", _response: { id: "resp_1", model: MODEL, usage: { input_tokens: INPUT_TOKENS, output_tokens: OUTPUT_TOKENS } } },
    };
    await processor.onSpanStart(response);
    await processor.onSpanEnd(response);
    for (const call of calls) await this.call(processor, trace.traceId, agent.spanId, call, info);
    await processor.onSpanEnd(agent);
    await processor.onTraceEnd(trace);
    return info;
  }

  private async call(processor: LedgerTracingProcessor, traceId: string, parent: string, call: Call, info: RunInfo) {
    const span: any = {
      traceId, spanId: spanId(), parentId: parent, error: null,
      spanData: { type: "function", name: call.name, input: JSON.stringify(call.args), output: "" },
    };
    info.parentOf[call.name] = parent;
    await processor.onSpanStart(span);
    info.executed.push(call.name);
    for (const child of call.children ?? []) await this.call(processor, traceId, span.spanId, child, info);
    if (call.raises) {
      span.error = { message: "Error running tool", data: { error: "boom" } };
    } else {
      // FunctionSpanData.output is a string in the JavaScript SDK
      span.spanData.output = typeof call.result === "string" ? call.result : JSON.stringify(call.result);
      info.resultSeen[call.name] = span.spanData.output;
    }
    await processor.onSpanEnd(span);
  }
}

// -- Claude Agent SDK: HookCallback(input, toolUseID, { signal }) and the SDKMessage stream ----------------------

const signal = () => ({ signal: new AbortController().signal });
const claudeBase = (sessionId: string) => ({ session_id: sessionId, transcript_path: "/tmp/transcript.jsonl", cwd: "/srv/agent" });

class ClaudeDriver implements Driver {
  make(client: unknown, options: IntegrationOptions & { recordMessages?: boolean } = {}) {
    return new LedgerClaudeHooks(client as LedgerClient, options);
  }

  async run(hooks: LedgerClaudeHooks, calls: Call[]): Promise<RunInfo> {
    const info = newInfo();
    const sid = randomUUID();
    assert.deepEqual(await hooks.userPromptSubmit({ ...claudeBase(sid), hook_event_name: "UserPromptSubmit", prompt: "price the SKU" }, undefined, signal()), {});
    const message = {
      type: "assistant", uuid: randomUUID(), session_id: sid, parent_tool_use_id: null,
      message: { id: "msg_01", model: MODEL, usage: { input_tokens: INPUT_TOKENS, output_tokens: OUTPUT_TOKENS, cache_read_input_tokens: 0 } },
    };
    hooks.recordMessage(message);
    hooks.recordMessage({ ...message, uuid: randomUUID() }); // one API message, one SDKAssistantMessage per content block
    for (const call of calls) await this.call(hooks, sid, null, call, info);
    assert.deepEqual(await hooks.stop({ ...claudeBase(sid), hook_event_name: "Stop", stop_hook_active: false }, undefined, signal()), {});
    // recordMessage() is in use, so the stream's result message (after every message of the turn) ends the run
    hooks.recordMessage({ type: "result", subtype: "success", is_error: false, num_turns: 2, session_id: sid });
    return info;
  }

  private async call(hooks: LedgerClaudeHooks, sid: string, agentId: string | null, call: Call, info: RunInfo) {
    const toolUseId = "toolu_01" + hex(20);
    const data: Record<string, unknown> = { ...claudeBase(sid), tool_name: call.name, tool_input: call.args, tool_use_id: toolUseId };
    if (agentId !== null) Object.assign(data, { agent_id: agentId, agent_type: "general-purpose" });
    info.parentOf[call.name] = agentId;
    const out: any = await hooks.preToolUse({ ...data, hook_event_name: "PreToolUse" }, toolUseId, signal());
    if (out.hookSpecificOutput?.permissionDecision === "deny") {
      info.vetoed.push(call.name);
      return;
    }
    assert.deepEqual(out, {});
    info.executed.push(call.name);
    const subAgent = "a" + hex(16);
    for (const child of call.children ?? []) await this.call(hooks, sid, subAgent, child, info);
    let done: unknown;
    if (call.raises) {
      done = await hooks.postToolUseFailure({ ...data, hook_event_name: "PostToolUseFailure", error: "boom" }, toolUseId, signal());
    } else {
      info.resultSeen[call.name] = call.result;
      done = await hooks.postToolUse({ ...data, hook_event_name: "PostToolUse", tool_response: call.result }, toolUseId, signal());
    }
    assert.deepEqual(done, {});
  }
}

// -- LangChain: a CallbackHandlerMethods object, called the way @langchain/core's CallbackManager calls it -------

/** CallbackManager for one handler: BaseCallbackHandler.fromMethods copies the methods object (Object.assign) and
 * each call is caught and logged, unless handler.raiseError, which re-throws to the caller (StructuredTool.call runs
 * handleToolStart before the try that runs the tool). Arguments in the order the manager passes them. */
async function lcHandle(handler: any, event: string, ...args: unknown[]): Promise<void> {
  const wrapped = Object.assign({ raiseError: false, awaitHandlers: false }, handler);
  try {
    await wrapped[event]?.(...args);
  } catch (error) {
    if (wrapped.raiseError) throw error;
  }
}

class LangChainDriver implements Driver {
  make(client: unknown, options: IntegrationOptions = {}) {
    return createLedgerCallbacks(client as LedgerClient, options);
  }

  async run(handler: any, calls: Call[]): Promise<RunInfo> {
    const info = newInfo();
    const root = randomUUID();
    info.frameworkTrace = root.replace(/-/g, "");
    // handleChainStart(chain, inputs, runId, parentRunId, tags, metadata, runType, runName, extra)
    await lcHandle(handler, "handleChainStart", { lc: 1, type: "not_implemented", id: ["AgentExecutor"] }, { input: "price the SKU" }, root, undefined, [], {}, undefined, "AgentExecutor");
    const llm = randomUUID();
    // handleChatModelStart(llm, messages, runId, parentRunId, extraParams, tags, metadata, runName)
    await lcHandle(handler, "handleChatModelStart", { lc: 1, type: "not_implemented", id: ["ChatModel"] }, [[]], llm, root, { invocation_params: { model: MODEL } }, [], { ls_model_name: MODEL });
    const output = {
      generations: [[{ text: "calling lookup_price", message: { content: "calling lookup_price", usage_metadata: { input_tokens: INPUT_TOKENS, output_tokens: OUTPUT_TOKENS, total_tokens: 18 }, response_metadata: { model_name: MODEL } } }]],
    };
    await lcHandle(handler, "handleLLMEnd", output, llm, root, []);
    for (const call of calls) {
      try {
        await this.call(handler, root, call, info);
      } catch (error) {
        info.raised.push(error); // the veto surfaced from handleToolStart: the tool did not run
      }
    }
    await lcHandle(handler, "handleChainEnd", { output: "done" }, root, undefined, []);
    return info;
  }

  private async call(handler: any, parent: string, call: Call, info: RunInfo): Promise<void> {
    const runId = randomUUID();
    info.parentOf[call.name] = parent;
    const toolCallId = "call_" + runId.slice(0, 8);
    try {
      // handleToolStart(tool, input, runId, parentRunId, tags, metadata, runName, toolCallId)
      await lcHandle(handler, "handleToolStart", { lc: 1, type: "not_implemented", id: ["DynamicStructuredTool"], name: call.name }, JSON.stringify(call.args), runId, parent, [], {}, undefined, toolCallId);
    } catch (error) {
      info.vetoed.push(call.name);
      throw error;
    }
    info.executed.push(call.name);
    for (const child of call.children ?? []) await this.call(handler, runId, child, info);
    if (call.raises) {
      await lcHandle(handler, "handleToolError", new Error("boom"), runId, parent, []);
    } else {
      const content = typeof call.result === "string" ? call.result : JSON.stringify(call.result);
      info.resultSeen[call.name] = content;
      const message = { type: "tool", content, tool_call_id: toolCallId, name: call.name, status: "success", lc_direct_tool_output: true };
      await lcHandle(handler, "handleToolEnd", message, runId, parent, []);
    }
  }
}

const DRIVERS: Record<Framework, Driver> = {
  "openai-agents": new OpenAIDriver(),
  "claude-agent": new ClaudeDriver(),
  langchain: new LangChainDriver(),
};

// ---------------------------------------------------------------------------
// fixtures and helpers
// ---------------------------------------------------------------------------

interface Ctx {
  storePath: string;
  server: FakeLedgerServer;
  logger: MemoryLogger;
  make: (options?: Partial<LedgerClientOptions>) => LedgerClient;
}

async function withLedger(fn: (t: Ctx) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), "vottun-ledger-int-"));
  const apiKey = "vtn_live_" + randomBytes(16).toString("hex");
  const server = new FakeLedgerServer(apiKey, ACTIVATION_ID);
  const storePath = join(dir, "ledger.db");
  const logger = new MemoryLogger();
  const clients: LedgerClient[] = [];
  try {
    await initStore({ apiKey, activationId: ACTIVATION_ID, storePath, baseUrl: BASE, fetch: server.fetch, logger });
    const make = (o: Partial<LedgerClientOptions> = {}): LedgerClient => {
      const client = new LedgerClient({
        apiKey, activationId: ACTIVATION_ID, systemSlug: SYSTEM, storePath, baseUrl: BASE, fetch: server.fetch, logger, ...o, background: false,
      });
      clients.push(client);
      return client;
    };
    await fn({ storePath, server, logger, make });
  } finally {
    for (const c of clients) await c.close();
    assert.deepEqual(server.unexpected, [], "the fake server itself failed");
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
}

interface Stored {
  type: string;
  envelope: any;
  payload: any;
  links: any;
}

function stored(path: string): Stored[] {
  const db = new Database(path, { readonly: true });
  try {
    return db.prepare("SELECT event_type, envelope, payload, links FROM events ORDER BY id").all()
      .filter((r: any) => r.event_type !== "system.heartbeat")
      .map((r: any) => ({
        type: r.event_type, envelope: JSON.parse(r.envelope), payload: r.payload ? JSON.parse(r.payload) : null,
        links: r.links ? JSON.parse(r.links) : null,
      }));
  } finally {
    db.close();
  }
}

const agentEvents = (path: string) => stored(path).filter((e) => e.type.startsWith("agent."));
const toolEvents = (path: string) => Object.fromEntries(agentEvents(path).filter((e) => e.type === "agent.tool_called").map((e) => [e.payload.tool_name, e]));
const storeBytes = (path: string) => Buffer.concat(["", "-wal", "-shm"].filter((s) => existsSync(path + s)).map((s) => readFileSync(path + s)));
const keysOf = (o: object) => Object.keys(o).sort();
const withoutTrace = (p: Record<string, unknown>) => Object.fromEntries(Object.entries(p).filter(([k]) => k !== "trace"));

// ---------------------------------------------------------------------------
// the six tests of the brief (Step 1)
// ---------------------------------------------------------------------------

for (const framework of FRAMEWORKS) {
  const driver = DRIVERS[framework];

  test(`tool call becomes agent tool called [${framework}]`, () => withLedger(async ({ storePath, make }) => {
    const info = await driver.run(driver.make(make(), { actor: "agent:pricing" }), [lookup(), { name: "explode", args: { why: "test" }, raises: true }]);
    assert.deepEqual(info.executed, ["lookup_price", "explode"]);
    const events = agentEvents(storePath);
    assert.deepEqual(events.map((e) => e.type), ["agent.run_started", "agent.model_called", "agent.tool_called", "agent.tool_called", "agent.run_finished"]);
    const tools = toolEvents(storePath);
    const ok = tools.lookup_price.payload;
    const failed = tools.explode.payload;
    for (const payload of [ok, failed]) {
      assert.deepEqual(keysOf(payload), TOOL_KEYS);
      assert.ok(Number.isSafeInteger(payload.duration_ms) && payload.duration_ms >= 0);
      assert.match(payload.args_ref, HEX64);
    }
    assert.equal(ok.is_error, false);
    assert.match(ok.result_ref, HEX64);
    assert.equal(failed.is_error, true);
    assert.equal(failed.result_ref, null); // the tool raised: no result to hash
    const model = events.find((e) => e.type === "agent.model_called")!.payload;
    assert.deepEqual(withoutTrace(model), { model: MODEL, input_tokens: INPUT_TOKENS, output_tokens: OUTPUT_TOKENS });
    const finished = events[events.length - 1].payload;
    assert.equal(finished.framework, framework);
    assert.ok(Number.isSafeInteger(finished.duration_ms));
    for (const e of events) {
      assert.equal(e.envelope.actor, "agent:pricing");
      assert.equal(e.links.trace_id, e.payload.trace.trace_id); // links derived from payload.trace
    }
    const closed = stored(storePath).filter((e) => e.type === "session.closed");
    assert.equal(closed.length, 1);
    assert.equal(closed[0].envelope.session_ref, events[0].envelope.session_ref);
    assert.equal(closed[0].envelope.seq, events.length + 1);
  }));

  test(`args and results are hashed not stored [${framework}]`, () => withLedger(async ({ storePath, make, server, logger }) => {
    const client = make();
    const info = await driver.run(driver.make(client, { logger }), [lookup()]);
    const payload = toolEvents(storePath).lookup_price.payload;
    assert.equal(payload.args_ref, sha(ARGS));
    assert.equal(payload.args_ref, contentRef(ARGS));
    assert.equal(payload.result_ref, sha(info.resultSeen.lookup_price));
    assert.ok(!("args" in payload) && !("result" in payload));
    const blob = storeBytes(storePath);
    for (const secret of [SECRET_ARG, SECRET_RESULT]) {
      assert.ok(!blob.includes(Buffer.from(secret)), `${secret} reached the store`);
      assert.ok(!logger.text.includes(secret));
    }
    assert.ok((await client.flush()) > 0);
    const sent = JSON.stringify(server.sentItems);
    assert.ok(!sent.includes(SECRET_ARG) && !sent.includes(SECRET_RESULT));
  }));

  test(`run shares one trace id [${framework}]`, () => withLedger(async ({ storePath, make }) => {
    const integration = driver.make(make());
    const first = await driver.run(integration, [lookup(), nested()]);
    const split = agentEvents(storePath).length;
    const second = await driver.run(integration, [lookup()]);
    const events = agentEvents(storePath);
    const runs = [events.slice(0, split), events.slice(split)];
    const traceIds: string[] = [];
    runs.forEach((run, i) => {
      const info = [first, second][i];
      const ids = new Set([...run.map((e) => e.payload.trace.trace_id), ...run.map((e) => e.links.trace_id)]);
      assert.equal(ids.size, 1, [...ids].join(","));
      const [traceId] = [...ids];
      assert.match(traceId, W3C);
      assert.notEqual(traceId, "0".repeat(32));
      if (info.frameworkTrace !== null) assert.equal(traceId, info.frameworkTrace);
      traceIds.push(traceId);
      assert.equal(new Set(run.map((e) => e.envelope.session_ref)).size, 1);
    });
    assert.notEqual(traceIds[0], traceIds[1]);
    assert.notEqual(runs[0][0].envelope.session_ref, runs[1][0].envelope.session_ref);
  }));

  test(`nested tool call sets parent ref [${framework}]`, () => withLedger(async ({ storePath, make }) => {
    const info = await driver.run(driver.make(make()), [lookup([nested()])]);
    assert.deepEqual(info.executed, ["lookup_price", "convert"]);
    const tools = toolEvents(storePath);
    const inner = tools.convert;
    const outer = tools.lookup_price;
    const expected = info.parentOf.convert;
    assert.ok(expected !== null && PARENT_RULE.test(expected));
    assert.equal(inner.payload.trace.parent_ref, expected);
    assert.equal(inner.links.parent_ref, expected);
    assert.equal(outer.payload.trace.parent_ref ?? null, info.parentOf.lookup_price);
    assert.equal(outer.links.parent_ref, info.parentOf.lookup_price);
    assert.equal(inner.payload.trace.trace_id, outer.payload.trace.trace_id);
  }));

  test(`capture content off by default [${framework}]`, () => withLedger(async ({ storePath, make, server, logger }) => {
    const client = make();
    await driver.run(driver.make(client, { logger }), [lookup()]);
    assert.deepEqual(keysOf(toolEvents(storePath).lookup_price.payload), TOOL_KEYS);
    assert.ok(!storeBytes(storePath).includes(Buffer.from(SECRET_ARG)));

    const info = await driver.run(driver.make(client, { captureContent: true, logger }), [{ name: "quote", args: ARGS, result: RESULT }]);
    const captured = toolEvents(storePath).quote;
    assert.deepEqual(keysOf(captured.payload), [...TOOL_KEYS, "args", "result"].sort());
    assert.deepEqual(captured.payload.args, ARGS);
    assert.deepEqual(captured.payload.result, info.resultSeen.quote);
    assert.equal(captured.payload.args_ref, sha(ARGS));
    for (const key of Object.keys(captured.links)) assert.ok(["trace_id", "parent_ref", "artifact_ref", "subject_ref", "verdict"].includes(key));
    assert.ok(!JSON.stringify(captured.links).includes(SECRET_ARG));
    assert.ok(!logger.text.includes(SECRET_ARG) && !logger.text.includes(SECRET_RESULT));
    await client.flush();
    const sent = JSON.stringify(server.sentItems);
    assert.ok(!sent.includes(SECRET_ARG) && !sent.includes(SECRET_RESULT));
  }));
}

class BrokenClient {
  constructor(readonly error: unknown, readonly onFailure: "continue" | "block" = "continue", readonly sessionFails = false) {}

  session(): { record(): string; close(): void } {
    if (this.sessionFails) throw this.error;
    return {
      record: () => {
        throw this.error;
      },
      close: () => {
        throw this.error;
      },
    };
  }

  raiseIfUnavailable(): void {}
}

const FAILURES: Record<string, (make: Ctx["make"]) => unknown | Promise<unknown>> = {
  "store unavailable (block)": () => new BrokenClient(new LedgerUnavailable("an event could not be written to the local store"), "block"),
  "unexpected error": () => new BrokenClient(new Error("disk on fire")),
  "session cannot open": () => new BrokenClient(Object.assign(new Error("database is locked"), { code: "SQLITE_BUSY" }), "continue", true),
  "client closed": async (make) => {
    const client = make();
    await client.close();
    return client;
  },
};

for (const framework of FRAMEWORKS) {
  for (const failure of Object.keys(FAILURES)) {
    test(`ledger failure never breaks agent [${framework}, ${failure}]`, () => withLedger(async ({ make }) => {
      const driver = DRIVERS[framework];
      const logger = new MemoryLogger();
      const integration = driver.make(await FAILURES[failure](make), { captureContent: true, logger });
      const info = await driver.run(integration, [lookup([nested()]), { name: "explode", args: {}, raises: true }]);
      assert.deepEqual(info.executed, ["lookup_price", "convert", "explode"]);
      assert.deepEqual(info.vetoed, []);
      assert.deepEqual(info.raised, []);
      assert.ok(logger.lines.some((l) => l.startsWith("ERROR ") || l.startsWith("WARN ")), "a failing Ledger must be logged");
      assert.ok(!logger.text.includes(SECRET_ARG) && !logger.text.includes(SECRET_RESULT));
    }));
  }
}

// ---------------------------------------------------------------------------
// beyond the six: veto, normalisation, parity with Python
// ---------------------------------------------------------------------------

class UnavailableClient extends BrokenClient {
  constructor() {
    super(new LedgerUnavailable("the Ledger refused the upload (401 api_key_invalid)"), "block");
  }

  override raiseIfUnavailable(): void {
    throw this.error;
  }
}

for (const framework of FRAMEWORKS) {
  test(`block mode vetoes the tool call where the framework allows it [${framework}]`, async () => {
    const driver = DRIVERS[framework];
    const logger = new MemoryLogger();
    const info = await driver.run(driver.make(new UnavailableClient(), { logger }), [lookup()]);
    if (framework === "claude-agent") { // PreToolUse answers permissionDecision "deny": the tool never runs
      assert.deepEqual(info.vetoed, ["lookup_price"]);
      assert.deepEqual(info.executed, []);
    } else if (framework === "langchain") { // raiseError: handleToolStart throws before StructuredTool runs the tool
      assert.deepEqual(info.vetoed, ["lookup_price"]);
      assert.deepEqual(info.executed, []);
      assert.equal(info.raised.length, 1);
      assert.ok(info.raised[0] instanceof LedgerUnavailable);
    } else { // a tracing processor observes and cannot veto
      assert.deepEqual(info.executed, ["lookup_price"]);
      assert.deepEqual(info.vetoed, []);
      assert.match(logger.text, /cannot veto/);
    }
  });
}

for (const framework of ["claude-agent", "langchain"] as const) {
  test(`block mode veto with a real client the server refused [${framework}]`, () => withLedger(async ({ make }) => {
    const client = make({ onFailure: "block", apiKey: "vtn_live_wrong" });
    client.session("before").record("decision.proposed", { n: 1 }, { actor: "agent:pricing" });
    await assert.rejects(client.flush(), LedgerUnavailable); // 401: refused for good
    assert.throws(() => client.raiseIfUnavailable(), LedgerUnavailable);
    const driver = DRIVERS[framework];
    const info = await driver.run(driver.make(client, { logger: new MemoryLogger() }), [lookup()]);
    assert.deepEqual(info.vetoed, ["lookup_price"]);
    assert.deepEqual(info.executed, []);
  }));
}

test("continue mode never vetoes", () => withLedger(async ({ make }) => {
  const client = make({ apiKey: "vtn_live_wrong" });
  client.session("before").record("decision.proposed", { n: 1 }, { actor: "agent:pricing" });
  await client.flush();
  client.raiseIfUnavailable(); // nothing to throw in "continue"
  assert.equal(client.onFailure, "continue");
  for (const framework of ["claude-agent", "langchain"] as const) {
    const info = await DRIVERS[framework].run(DRIVERS[framework].make(client, { logger: new MemoryLogger() }), [lookup()]);
    assert.deepEqual(info.executed, ["lookup_price"]);
    assert.deepEqual(info.vetoed, []);
  }
}));

test("framework ids are normalised", () => {
  const id = "4bf92f3577b34da6a3ce929d0e0e4736";
  const dashed = "4bf92f35-77b3-4da6-a3ce-929d0e0e4736";
  assert.equal(frameworkTraceId(id), id);
  assert.equal(frameworkTraceId(id.toUpperCase()), id);
  assert.equal(frameworkTraceId("trace_" + id), id); // OpenAI Agents SDK: trace_ + 32 hex
  assert.equal(frameworkTraceId(dashed), id); // LangChain run ids are UUIDs
  assert.equal(frameworkTraceId("0".repeat(32)), null);
  assert.equal(frameworkTraceId("trace_" + "0".repeat(32)), null);
  assert.equal(frameworkTraceId("trace_myWorkflowRun2026xyzABCDEFGHIJKL"), null);
  assert.equal(frameworkTraceId(undefined), null);
  assert.equal(frameworkTraceId(42), null);
  for (const ok of ["span_0123456789abcdef01234567", "toolu_01AbC", dashed, "a.b:c-d_e"]) assert.equal(normaliseParentRef(ok), ok);
  for (const bad of ["agent 7", "user@example.com", "x".repeat(101), "tab\there", "ñandú"]) {
    const ref = normaliseParentRef(bad);
    assert.equal(ref, "sha256:" + createHash("sha256").update(bad, "utf8").digest("hex"));
    assert.match(ref!, PARENT_RULE);
  }
  assert.equal(normaliseParentRef(null), null);
  assert.equal(normaliseParentRef(""), null);
});

test("content ref is the same in python and typescript", () => {
  // the same vectors are in sdk-python/tests/test_ledger_integrations.py
  assert.equal(contentRef({ sku: "A-1", qty: 2 }), sha({ qty: 2, sku: "A-1" }));
  assert.equal(contentRef("hello"), sha("hello"));
  assert.equal(contentRef(null), sha(null));
  assert.equal(
    contentRef({ x: 1.5, y: 3.0, z: [1e21, 1e-7, 0.000001, -0, 2n ** 60n, 2 ** 60] }),
    sha({ x: "1.5", y: 3, z: ["1e+21", "1e-7", "0.000001", 0, "1152921504606846976", "1152921504606847000"] }),
  );
  assert.equal(contentRef(NaN), sha("NaN"));
  assert.equal(contentRef(Uint8Array.of(0x00, 0xff)), sha("00ff"));
  assert.equal(contentRef("lone \ud800 surrogate"), sha("lone � surrogate"));
  const vector = { price: 19.99, items: [{ sku: "A-1", qty: 2 }], ok: true, note: null };
  // {"items":[{"qty":2,"sku":"A-1"}],"note":null,"ok":true,"price":"19.99"}
  assert.equal(contentRef(vector), "87d27aa2def159a43f820cfc5ed240cfb5f6faf9ea107ee32ee193b4c4254589");
  // a container that holds itself is "[circular]" where it comes back (on the current path only); the same
  // object shared twice, not a cycle, is written out twice
  const loop: Record<string, unknown> = { name: "loop" };
  loop.self = loop;
  assert.equal(contentRef(loop), sha({ name: "loop", self: "[circular]" }));
  const twice: unknown[] = [];
  twice.push(twice, twice);
  assert.equal(contentRef(twice), sha(["[circular]", "[circular]"]));
  const shared = { k: 1 };
  assert.equal(contentRef({ a: shared, b: [shared] }), sha({ a: { k: 1 }, b: [{ k: 1 }] }));
});

test("openai generation span and response span without data", () => withLedger(async ({ storePath, make }) => {
  const processor = new LedgerTracingProcessor(make());
  const traceId = "trace_" + randomUUID().replace(/-/g, "");
  await processor.onTraceStart({ traceId, name: "w" });
  const generation = { traceId, spanId: spanId(), parentId: null, error: null, spanData: { type: "generation", model: "gpt-chat-test", usage: { input_tokens: 5, output_tokens: 3 } } };
  const noData = { traceId, spanId: spanId(), parentId: null, error: null, spanData: { type: "response", response_id: "resp_2" } };
  for (const span of [generation, noData]) {
    await processor.onSpanStart(span);
    await processor.onSpanEnd(span);
  }
  await processor.onTraceEnd({ traceId, name: "w" });
  const models = agentEvents(storePath).filter((e) => e.type === "agent.model_called").map((e) => withoutTrace(e.payload));
  assert.deepEqual(models, [
    { model: "gpt-chat-test", input_tokens: 5, output_tokens: 3 },
    { model: null, input_tokens: null, output_tokens: null }, // tracing without data: the SDK keeps no _response
  ]);
}));

test("claude record messages ends the run with the result message", () => withLedger(async ({ storePath, make }) => {
  const hooks = new LedgerClaudeHooks(make(), { recordMessages: true });
  const sid = "9b2f6d0e-1c4a-4e8b-a7d3-5f6e7a8b9c0d";
  const base = claudeBase(sid);
  await hooks.userPromptSubmit({ ...base, hook_event_name: "UserPromptSubmit", prompt: "hi" }, undefined, signal());
  const data = { ...base, tool_name: "Read", tool_input: { file_path: "/srv/a.txt" }, tool_use_id: "toolu_01A" };
  await hooks.preToolUse({ ...data, hook_event_name: "PreToolUse" }, "toolu_01A", signal());
  await hooks.postToolUse({ ...data, hook_event_name: "PostToolUse", tool_response: "text", duration_ms: 42 }, "toolu_01A", signal());
  await hooks.stop({ ...base, hook_event_name: "Stop", stop_hook_active: false }, undefined, signal());
  assert.deepEqual(agentEvents(storePath).map((e) => e.type), ["agent.run_started", "agent.tool_called"]);
  assert.equal(toolEvents(storePath).Read.payload.duration_ms, 42); // the TypeScript SDK reports duration_ms
  hooks.recordMessage({ type: "assistant", session_id: sid, parent_tool_use_id: null, message: { id: "msg_last", model: MODEL, usage: { input_tokens: 3, output_tokens: 2 } } });
  hooks.recordMessage({ type: "result", subtype: "success", is_error: false, num_turns: 2, session_id: sid });
  const events = agentEvents(storePath);
  assert.deepEqual(events.map((e) => e.type), ["agent.run_started", "agent.tool_called", "agent.model_called", "agent.run_finished"]);
  assert.equal(new Set(events.map((e) => e.payload.trace.trace_id)).size, 1);
  assert.equal(events[events.length - 1].payload.is_error, false);
}));

test("langchain keeps the tree across retrievers and closes runs with an unseen parent", () => withLedger(async ({ storePath, make }) => {
  const callbacks = createLedgerCallbacks(make());
  const [root, retriever, toolRun, unseen, llm] = [randomUUID(), randomUUID(), randomUUID(), randomUUID(), randomUUID()];
  await lcHandle(callbacks, "handleChainStart", {}, {}, root, undefined);
  await lcHandle(callbacks, "handleRetrieverStart", {}, "query", retriever, root);
  await lcHandle(callbacks, "handleToolStart", { name: "rerank" }, "{}", toolRun, retriever);
  await lcHandle(callbacks, "handleToolEnd", "ok", toolRun, retriever);
  await lcHandle(callbacks, "handleRetrieverEnd", [], retriever, root);
  await lcHandle(callbacks, "handleChainEnd", {}, root, undefined);
  // callbacks given to one model: LangChain reports a parent they never saw
  await lcHandle(callbacks, "handleLLMStart", {}, ["hi"], llm, unseen, {}, [], { ls_model_name: MODEL });
  await lcHandle(callbacks, "handleLLMEnd", { generations: [[{ text: "hi", message: { content: "hi" } }]] }, llm, unseen);
  const events = agentEvents(storePath);
  assert.deepEqual(events.map((e) => e.type), [
    "agent.run_started", "agent.tool_called", "agent.run_finished", "agent.run_started", "agent.model_called", "agent.run_finished",
  ]);
  assert.deepEqual(events[1].payload.trace, { trace_id: root.replace(/-/g, ""), parent_ref: retriever });
  assert.deepEqual(events[4].payload.trace, { trace_id: llm.replace(/-/g, ""), parent_ref: unseen });
  assert.equal(events[4].payload.model, MODEL);
  assert.equal(stored(storePath).filter((e) => e.type === "session.closed").length, 2); // both runs are closed
}));

// ---------------------------------------------------------------------------
// fix round 1: tool data the SDK withholds, messages after Stop, erasing what a run captured
// ---------------------------------------------------------------------------

test("openai tool spans without sensitive data get null refs and one warning", () => withLedger(async ({ storePath, make }) => {
  // traceIncludeSensitiveData off: createFunctionSpan leaves input and output as ""
  const logger = new MemoryLogger();
  const processor = new LedgerTracingProcessor(make(), { captureContent: true, logger });
  const traceId = "trace_" + randomUUID().replace(/-/g, "");
  await processor.onTraceStart({ traceId, name: "w" });
  for (const name of ["lookup_price", "convert", "quote"]) {
    const span = { traceId, spanId: spanId(), parentId: null, error: null, spanData: { type: "function", name, input: "", output: "" } };
    await processor.onSpanStart(span);
    await processor.onSpanEnd(span);
  }
  await processor.onTraceEnd({ traceId, name: "w" });
  const tools = toolEvents(storePath);
  assert.deepEqual(Object.keys(tools).sort(), ["convert", "lookup_price", "quote"]);
  for (const event of Object.values(tools) as Stored[]) {
    assert.equal(event.payload.args_ref, null); // never a hash of nothing
    assert.equal(event.payload.result_ref, null);
    assert.equal(event.payload.args, null);
    assert.equal(event.payload.result, null);
    assert.equal(event.payload.is_error, false);
  }
  assert.equal(logger.lines.filter((l) => l.startsWith("WARN ") && l.includes("traceIncludeSensitiveData")).length, 1);
}));

test("claude last message read after stop is recorded once recordMessage is used", () => withLedger(async ({ storePath, make }) => {
  const hooks = new LedgerClaudeHooks(make()); // default: recordMessages false
  const sid = randomUUID();
  const base = claudeBase(sid);
  await hooks.userPromptSubmit({ ...base, hook_event_name: "UserPromptSubmit", prompt: "hi" }, undefined, signal());
  hooks.recordMessage({ type: "assistant", session_id: sid, parent_tool_use_id: null, message: { id: "msg_1", model: MODEL, usage: { input_tokens: 5, output_tokens: 1 } } });
  const data = { ...base, tool_name: "Read", tool_input: { file_path: "/srv/a.txt" }, tool_use_id: "toolu_01B" };
  await hooks.preToolUse({ ...data, hook_event_name: "PreToolUse" }, "toolu_01B", signal());
  await hooks.postToolUse({ ...data, hook_event_name: "PostToolUse", tool_response: "text" }, "toolu_01B", signal());
  await hooks.stop({ ...base, hook_event_name: "Stop", stop_hook_active: false }, undefined, signal());
  // the stream hands over the turn's last message after the Stop hook ran: it still belongs to the run
  hooks.recordMessage({ type: "assistant", session_id: sid, parent_tool_use_id: null, message: { id: "msg_2", model: MODEL, usage: { input_tokens: 9, output_tokens: 3 } } });
  hooks.recordMessage({ type: "result", subtype: "success", is_error: false, num_turns: 2, session_id: sid });
  assert.deepEqual(agentEvents(storePath).map((e) => e.type), [
    "agent.run_started", "agent.model_called", "agent.tool_called", "agent.model_called", "agent.run_finished",
  ]);
}));

test("claude message with no open run is logged not dropped in silence", () => withLedger(async ({ storePath, make }) => {
  const logger = new MemoryLogger();
  const hooks = new LedgerClaudeHooks(make(), { logger });
  const sid = randomUUID();
  const base = claudeBase(sid);
  // the Stop hook runs before the first recordMessage() call
  await hooks.userPromptSubmit({ ...base, hook_event_name: "UserPromptSubmit", prompt: "hi" }, undefined, signal());
  await hooks.stop({ ...base, hook_event_name: "Stop", stop_hook_active: false }, undefined, signal());
  hooks.recordMessage({ type: "assistant", session_id: sid, parent_tool_use_id: null, message: { id: "msg_9", model: MODEL, usage: { input_tokens: 1 } } });
  assert.deepEqual(agentEvents(storePath).map((e) => e.type), ["agent.run_started", "agent.run_finished"]);
  assert.ok(logger.lines.some((l) => l.startsWith("WARN ") && l.includes("assistant message but no run is open")), logger.text);
  assert.ok(!logger.text.includes(MODEL)); // no content in the log
}));

async function claudeTool(hooks: LedgerClaudeHooks, base: Record<string, unknown>, name: string): Promise<void> {
  const toolUseId = "toolu_01" + hex(20);
  const data = { ...base, tool_name: name, tool_input: { n: 1 }, tool_use_id: toolUseId };
  assert.deepEqual(await hooks.preToolUse({ ...data, hook_event_name: "PreToolUse" }, toolUseId, signal()), {});
  await hooks.postToolUse({ ...data, hook_event_name: "PostToolUse", tool_response: "ok" }, toolUseId, signal());
}

for (const mode of ["recordMessages: true", "recordMessage() in use"]) {
  test(`claude stopped run without result message ends when the next turn starts [${mode}]`, () => withLedger(async ({ storePath, make }) => {
    const hooks = new LedgerClaudeHooks(make(), { recordMessages: mode === "recordMessages: true" });
    const sid = randomUUID();
    const base = claudeBase(sid);
    const prompt = { ...base, hook_event_name: "UserPromptSubmit", prompt: "hi" };
    const stop = { ...base, hook_event_name: "Stop", stop_hook_active: false };
    await hooks.userPromptSubmit(prompt, undefined, signal());
    hooks.recordMessage({ type: "assistant", session_id: sid, parent_tool_use_id: null, message: { id: "msg_a", model: MODEL } });
    await claudeTool(hooks, base, "first_turn_tool");
    await hooks.stop(stop, undefined, signal());
    // the stream ends without its result message (aborted query, a break out of the loop, an error)
    await hooks.userPromptSubmit(prompt, undefined, signal());
    await claudeTool(hooks, base, "second_turn_tool");
    await hooks.stop(stop, undefined, signal());
    hooks.recordMessage({ type: "result", subtype: "success", is_error: false, num_turns: 1, session_id: sid });
    const events = agentEvents(storePath);
    assert.deepEqual(events.map((e) => e.type), [
      "agent.run_started", "agent.model_called", "agent.tool_called", "agent.run_finished",
      "agent.run_started", "agent.tool_called", "agent.run_finished",
    ]);
    const first = events.slice(0, 4);
    const second = events.slice(4);
    const firstTrace = new Set(first.map((e) => e.payload.trace.trace_id));
    const secondTrace = new Set(second.map((e) => e.payload.trace.trace_id));
    assert.equal(firstTrace.size, 1);
    assert.equal(secondTrace.size, 1);
    assert.notEqual([...firstTrace][0], [...secondTrace][0]);
    assert.equal(new Set(first.map((e) => e.envelope.session_ref)).size, 1);
    assert.ok(second.every((e) => e.envelope.session_ref !== first[0].envelope.session_ref));
    const closed = stored(storePath).filter((e) => e.type === "session.closed").map((e) => e.envelope.session_ref);
    assert.deepEqual(closed, [first[0].envelope.session_ref, second[0].envelope.session_ref]);
  }));
}

test("claude prompt while the run is still working keeps the run", () => withLedger(async ({ storePath, make }) => {
  const hooks = new LedgerClaudeHooks(make(), { recordMessages: true });
  const sid = randomUUID();
  const base = claudeBase(sid);
  const prompt = { ...base, hook_event_name: "UserPromptSubmit", prompt: "and also..." };
  const stop = { ...base, hook_event_name: "Stop", stop_hook_active: false };
  await hooks.userPromptSubmit(prompt, undefined, signal());
  await claudeTool(hooks, base, "before_the_prompt");
  await hooks.userPromptSubmit(prompt, undefined, signal()); // a prompt sent while the agent works: same run
  await claudeTool(hooks, base, "after_the_prompt");
  await hooks.stop(stop, undefined, signal());
  await claudeTool(hooks, base, "after_a_blocked_stop"); // another Stop hook made Claude go on
  await hooks.userPromptSubmit(prompt, undefined, signal()); // the run is working again, not stopped: same run
  await hooks.stop({ ...stop, stop_hook_active: true }, undefined, signal());
  hooks.recordMessage({ type: "result", subtype: "success", is_error: false, num_turns: 3, session_id: sid });
  const events = agentEvents(storePath);
  assert.deepEqual(events.map((e) => e.type), [
    "agent.run_started", "agent.tool_called", "agent.tool_called", "agent.tool_called", "agent.run_finished",
  ]);
  assert.equal(new Set(events.map((e) => e.payload.trace.trace_id)).size, 1);
  assert.equal(stored(storePath).filter((e) => e.type === "session.closed").length, 1);
}));

for (const recordMessages of [false, true]) {
  test(`claude finishOpenRuns closes a turn that ended before stop [recordMessages: ${recordMessages}]`, () => withLedger(async ({ storePath, make }) => {
    const hooks = new LedgerClaudeHooks(make(), { recordMessages });
    const sid = randomUUID();
    const base = claudeBase(sid);
    const prompt = { ...base, hook_event_name: "UserPromptSubmit", prompt: "hi" };
    // the documented pattern: finishOpenRuns() in a finally around the stream
    await assert.rejects(async () => {
      try {
        await hooks.userPromptSubmit(prompt, undefined, signal());
        await claudeTool(hooks, base, "before_the_error");
        throw new Error("the stream broke before Stop");
      } finally {
        hooks.finishOpenRuns();
      }
    }, /the stream broke before Stop/);
    const first = agentEvents(storePath);
    assert.deepEqual(first.map((e) => e.type), ["agent.run_started", "agent.tool_called", "agent.run_finished"]);
    assert.deepEqual(stored(storePath).filter((e) => e.type === "session.closed").map((e) => e.envelope.session_ref), [first[0].envelope.session_ref]);

    await hooks.userPromptSubmit(prompt, undefined, signal());
    await claudeTool(hooks, base, "next_turn_tool");
    await hooks.stop({ ...base, hook_event_name: "Stop", stop_hook_active: false }, undefined, signal());
    hooks.recordMessage({ type: "result", subtype: "success", is_error: false, num_turns: 1, session_id: sid });
    const second = agentEvents(storePath).slice(3);
    assert.deepEqual(second.map((e) => e.type), ["agent.run_started", "agent.tool_called", "agent.run_finished"]);
    assert.equal(new Set(second.map((e) => e.payload.trace.trace_id)).size, 1);
    assert.notEqual(second[0].payload.trace.trace_id, first[0].payload.trace.trace_id);
    assert.notEqual(second[0].envelope.session_ref, first[0].envelope.session_ref);
  }));
}

test("claude finishOpenRuns is a no-op without open runs and never throws", () => withLedger(async ({ storePath, make }) => {
  const hooks = new LedgerClaudeHooks(make());
  hooks.finishOpenRuns(); // nothing open
  assert.deepEqual(stored(storePath), []);
  await DRIVERS["claude-agent"].run(hooks, [lookup()]);
  const count = stored(storePath).length;
  hooks.finishOpenRuns(); // every run already ended at its result message
  hooks.finishOpenRuns(true);
  assert.equal(stored(storePath).length, count);

  const logger = new MemoryLogger();
  const broken = new LedgerClaudeHooks(new BrokenClient(new LedgerUnavailable("the store is gone"), "block") as unknown as LedgerClient, { logger });
  await broken.userPromptSubmit({ ...claudeBase("s-1"), hook_event_name: "UserPromptSubmit", prompt: "hi" }, undefined, signal());
  assert.doesNotThrow(() => broken.finishOpenRuns()); // its record and close fail: logged, never thrown (ruling 3)
  assert.match(logger.text, /could not record agent\.run_finished/);
  assert.match(logger.text, /could not close the run's Ledger session/);
}));

for (const framework of FRAMEWORKS) {
  test(`captured content of a run can be erased [${framework}]`, () => withLedger(async ({ storePath, make }) => {
    const seen: [string, string, string][] = [];
    const client = make();
    const driver = DRIVERS[framework];
    const integration = driver.make(client, { captureContent: true, onEvent: (...event: [string, string, string]) => void seen.push(event) });
    await driver.run(integration, [lookup()]);
    const events = agentEvents(storePath);
    const traceId = events[0].payload.trace.trace_id;
    assert.deepEqual(seen.map((e) => e[2]), events.map(() => traceId));
    assert.deepEqual(seen.map((e) => e[1]), events.map((e) => e.type));
    const ids = client.eventsByTrace(traceId);
    assert.deepEqual(ids, seen.map((e) => e[0]));
    assert.deepEqual(ids, events.map((e) => e.envelope.event_id));
    assert.ok(storeBytes(storePath).includes(Buffer.from(SECRET_ARG))); // captured, locally

    await client.flush();
    const toolId = seen.find((e) => e[1] === "agent.tool_called")![0];
    const before = await client.getReceipt(toolId);
    const report = verifyReceipt(before);
    assert.ok(report.ok);
    assert.equal(report.status("content"), "pass");
    for (const id of ids) assert.equal(client.erase(id), true);
    const blob = storeBytes(storePath); // the text is gone from the files on disk
    assert.ok(!blob.includes(Buffer.from(SECRET_ARG)) && !blob.includes(Buffer.from(SECRET_RESULT)));
    for (const id of ids) {
      const receipt = await client.getReceipt(id);
      assert.deepEqual(receipt.payload, { erased: true });
      const erased = verifyReceipt(receipt);
      assert.ok(erased.ok);
      assert.equal(erased.status("content"), "unavailable");
    }
    assert.deepEqual((await client.getReceipt(toolId)).event, before.event);
  }));
}

test("events by trace checks the id and a failing onEvent is only logged", () => withLedger(async ({ storePath, make }) => {
  const client = make();
  assert.throws(() => client.eventsByTrace("not-a-trace"), LedgerUsageError);
  assert.deepEqual(client.eventsByTrace("4bf92f3577b34da6a3ce929d0e0e4736"), []);
  const logger = new MemoryLogger();
  const callbacks = createLedgerCallbacks(client, { logger, onEvent: () => { throw new Error("the caller's bug"); } });
  const info = await DRIVERS.langchain.run(callbacks, [lookup()]);
  assert.deepEqual(info.executed, ["lookup_price"]);
  assert.equal(agentEvents(storePath).length, 4);
  assert.match(logger.text, /could not run onEvent/);
  assert.throws(() => createLedgerCallbacks(client, { onEvent: "not a function" as unknown as () => void }), LedgerUsageError);
}));

test("claude hooks helper builds the matchers", () => withLedger(async ({ make }) => {
  const hooks = new LedgerClaudeHooks(make());
  const config = hooks.hooks();
  assert.deepEqual(Object.keys(config).sort(), ["PostToolUse", "PostToolUseFailure", "PreToolUse", "Stop", "UserPromptSubmit"]);
  assert.deepEqual(config.PreToolUse, [{ hooks: [hooks.preToolUse] }]);
  assert.deepEqual(config.PostToolUseFailure, [{ hooks: [hooks.postToolUseFailure] }]);
}));

test("langchain callbacks object is what fromMethods copies", () => withLedger(async ({ make }) => {
  const methods = createLedgerCallbacks(make());
  assert.ok(!("name" in methods), "with a name LangChain would take it for a BaseCallbackHandler instance");
  for (const key of ["handleChainStart", "handleToolStart", "handleToolEnd", "handleToolError", "handleLLMEnd"]) {
    assert.ok(Object.prototype.hasOwnProperty.call(methods, key), key); // Object.assign copies own properties only
  }
  assert.equal(methods.raiseError, false);
  assert.equal(createLedgerCallbacks(make({ onFailure: "block" })).raiseError, true);
  assert.equal(createLedgerCallbacks(make({ onFailure: "block" })).awaitHandlers, true);
}));

test("integrations check the actor and the client", () => withLedger(async ({ make }) => {
  assert.throws(() => new LedgerTracingProcessor(make(), { actor: "someone@example.com" }), LedgerUsageError);
  assert.throws(() => new LedgerClaudeHooks({} as LedgerClient), LedgerUsageError);
  assert.ok(new LedgerError("x") instanceof Error);
}));

test("the integration modules import no framework", () => {
  const folder = join(process.cwd(), "src", "ledger", "integrations");
  for (const file of readdirSync(folder)) {
    const text = readFileSync(join(folder, file), "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
    for (const pkg of ["@openai/agents", "@anthropic-ai/claude-agent-sdk", "@langchain/core"]) {
      assert.ok(!new RegExp(`(from|import\\()\\s*["']${pkg}`).test(text), `${file} imports ${pkg}`);
    }
  }
});

test("openai shutdown finishes open runs", () => withLedger(async ({ storePath, make }) => {
  // final fix 27: shutdown() ends every run still open (agent.run_finished, then session.closed); never rejects
  const processor = new LedgerTracingProcessor(make());
  const traceId = "trace_" + randomUUID().replace(/-/g, "");
  await processor.onTraceStart({ traceId, name: "w" }); // the trace never ends before the process stops
  await processor.shutdown();
  const types = stored(storePath).map((e) => e.type);
  assert.ok(types.includes("agent.run_finished") && types.includes("session.closed"), types.join(","));
  await processor.shutdown(); // twice: nothing more, no error
  assert.deepEqual(stored(storePath).map((e) => e.type), types);
}));
