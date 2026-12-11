/**
 * What the three framework integrations share: the event mapping, the refs, the trace and the failure policy. A port
 * of the Python SDK's `vottun_compliance.ledger.integrations._core` (Task 44).
 *
 * One run of an agent is one Ledger session (one chain, closed with session.closed when the run ends) and one W3C
 * trace id. Every event carries `payload.trace = { trace_id, parent_ref? }`, so the SDK derives its links from the
 * payload exactly as the server does.
 *
 * - agent.run_started   { framework }
 * - agent.run_finished  { framework, is_error, duration_ms }
 * - agent.tool_called   { tool_name, args_ref, result_ref, is_error, duration_ms }
 *                       (+ { args, result } only with captureContent: true; they stay in the local payload)
 * - agent.model_called  { model, input_tokens, output_tokens }
 *
 * `args_ref` / `result_ref` are the SHA-256 of the canonical JSON (the SDK's canonical module) of the value the
 * framework hands over, after `jsonable()`: canonical JSON refuses decimals and anything that is not JSON, so a
 * decimal (and an integer beyond +-(2^53 - 1), and a bigint) becomes its number text (`String(x)`), bytes their hex,
 * a Set a sorted array, a Map an object, a Date its ISO text, an object with toJSON() what it returns, and an object
 * its own enumerable properties (undefined, functions and symbols are dropped, as JSON.stringify drops them). Plain
 * JSON values hash the same here and in the Python SDK. `result_ref` is null when the tool raised and produced no
 * result, and `args_ref` / `result_ref` are null when the framework does not hand the arguments / the result over.
 * `onEvent(eventId, eventType, traceId)`, when given, is called after each event is recorded.
 *
 * A Ledger failure never breaks the agent: every error is caught and logged (options.logger, default console: the
 * class name, and the message of the SDK's own errors, which never carry a payload or a key), whatever the client's
 * onFailure says. The one exception is the veto: with onFailure "block", where a framework lets a hook veto a tool
 * call, the integration asks `client.raiseIfUnavailable()` before the call and vetoes it (see each module).
 */
import { createHash, randomBytes } from "node:crypto";
import { canonicalString, compareCodePoints, type JsonValue } from "../canonical.js";
import { checkActor, newTraceId } from "../envelope.js";
import { describeError, LedgerError, LedgerUnavailable, LedgerUsageError } from "../errors.js";
import type { LedgerLogger } from "../client.js";

const HEX32 = /^[0-9a-fA-F]{32}$/;
const PREFIXED_TRACE = /^trace_([0-9a-fA-F]{32})$/; // OpenAI Agents SDK: "trace_" + 32 hex
const UUID_TEXT = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const PARENT_REF = /^[A-Za-z0-9._:-]{1,100}$/; // the SDK's and the server's parent_ref rule
const LONE_SURROGATES = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;
const MAX_DEPTH = 64;

/** The part of a LedgerSession the integrations use. */
export interface LedgerSessionLike {
  record(eventType: string, payload: Record<string, unknown>, options: { actor: string }): string;
  close(): void;
}

/** The part of a LedgerClient the integrations use (a LedgerClient fits). */
export interface LedgerClientLike {
  session(sessionId: string): LedgerSessionLike;
  readonly onFailure?: "continue" | "block";
  raiseIfUnavailable?(): void;
  flush?(): Promise<number>;
}

/** Options every integration takes. */
export interface IntegrationOptions {
  /** The pseudonymous actor of the events (default `agent:<framework>`). */
  actor?: string;
  /** Put the tool arguments and results in the local payload too (default false). They never leave the store. */
  captureContent?: boolean;
  /** Where Ledger failures are logged (default console); never with a payload or a key. */
  logger?: LedgerLogger;
  /** Called after each event is recorded, with its id, type and trace id (to keep the ids, e.g. to erase captured
   * content later; `client.eventsByTrace(traceId)` finds them in the store too). A throw is caught and logged. */
  onEvent?: (eventId: string, eventType: string, traceId: string) => void;
}

// ---------------------------------------------------------------------------
// refs
// ---------------------------------------------------------------------------

const wellFormed = (text: string): string => text.replace(LONE_SURROGATES, "�");

function jsonableNumber(value: number): JsonValue {
  return Number.isSafeInteger(value) ? (Object.is(value, -0) ? 0 : value) : String(value);
}

/** `value` as JSON that canonical JSON accepts (see the module comment). Never throws. */
export function jsonable(value: unknown, depth = 0, seen: Set<object> = new Set()): JsonValue {
  if (depth > MAX_DEPTH) return "[too deep]";
  if (value === null || value === undefined) return null;
  switch (typeof value) {
    case "boolean":
      return value;
    case "string":
      return wellFormed(value);
    case "number":
      return jsonableNumber(value);
    case "bigint":
      return Number.isSafeInteger(Number(value)) ? Number(value) : value.toString();
    case "object":
      break;
    default: // function, symbol
      return null;
  }
  const obj = value as object;
  if (seen.has(obj)) return "[circular]";
  seen.add(obj);
  try {
    if (Array.isArray(obj)) return obj.map((v) => (v === undefined || typeof v === "function" || typeof v === "symbol" ? null : jsonable(v, depth + 1, seen)));
    if (ArrayBuffer.isView(obj)) return Buffer.from(obj.buffer, obj.byteOffset, obj.byteLength).toString("hex");
    if (obj instanceof ArrayBuffer) return Buffer.from(obj).toString("hex");
    if (obj instanceof Date) return Number.isNaN(obj.getTime()) ? null : obj.toISOString();
    if (obj instanceof Map) {
      const out: Record<string, JsonValue> = {};
      for (const [k, v] of obj) out[wellFormed(typeof k === "string" ? k : String(k))] = jsonable(v, depth + 1, seen);
      return out;
    }
    if (obj instanceof Set) {
      return [...obj].map((v) => jsonable(v, depth + 1, seen)).sort((a, b) => compareCodePoints(canonicalString(a), canonicalString(b)));
    }
    const toJSON = (obj as { toJSON?: unknown }).toJSON;
    if (typeof toJSON === "function") return jsonable(toJSON.call(obj), depth + 1, seen);
    const out: Record<string, JsonValue> = {};
    for (const [k, v] of Object.entries(obj)) {
      if (v === undefined || typeof v === "function" || typeof v === "symbol") continue;
      out[wellFormed(k)] = jsonable(v, depth + 1, seen);
    }
    return out;
  } catch {
    return "[unprintable]";
  } finally {
    seen.delete(obj);
  }
}

/** SHA-256 (hex) of the canonical JSON of `jsonable(value)`: the args_ref / result_ref of a tool call. */
export function contentRef(value: unknown): string {
  return createHash("sha256").update(canonicalString(jsonable(value)), "utf8").digest("hex");
}

// ---------------------------------------------------------------------------
// trace ids and parent refs
// ---------------------------------------------------------------------------

/**
 * The framework's trace id as a W3C trace id (32 lowercase hex, not all zeros), or null if it is not one. Accepted:
 * 32 hex; the OpenAI Agents SDK's "trace_" + 32 hex (the 32 hex); a UUID in its canonical text (its 32 hex:
 * LangChain run ids). Anything else (a custom alphanumeric id, all zeros) is null: the run gets a new id.
 */
export function frameworkTraceId(value: unknown): string | null {
  if (typeof value !== "string") return null;
  let candidate: string | null = null;
  const prefixed = PREFIXED_TRACE.exec(value);
  if (HEX32.test(value)) candidate = value.toLowerCase();
  else if (prefixed) candidate = prefixed[1].toLowerCase();
  else if (UUID_TEXT.test(value)) candidate = value.replace(/-/g, "").toLowerCase();
  return candidate === null || candidate === "0".repeat(32) ? null : candidate;
}

/** A framework id as a parent_ref (`^[A-Za-z0-9._:-]{1,100}$`): kept as is when it follows the rule, otherwise
 * "sha256:" + the SHA-256 hex of its UTF-8 text (deterministic; an id with spaces, '@' or other characters never
 * reaches the links). null, undefined or "" give null. */
export function normaliseParentRef(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  const text = typeof value === "string" ? value : String(value);
  if (text === "") return null;
  if (PARENT_REF.test(text)) return text;
  return "sha256:" + createHash("sha256").update(text, "utf8").digest("hex");
}

/** A token count as a non-negative safe integer, or null. */
export function count(value: unknown): number | null {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : null;
}

/** obj[name] when obj is an object, else undefined. */
export function pick(obj: unknown, name: string): unknown {
  return obj !== null && typeof obj === "object" ? (obj as Record<string, unknown>)[name] : undefined;
}

// ---------------------------------------------------------------------------
// runs
// ---------------------------------------------------------------------------

/** One run of the agent: its trace id, its Ledger session and when it started. */
export interface Run {
  key: unknown;
  traceId: string;
  session: LedgerSessionLike | null;
  started: number;
  error: boolean;
  stopped: boolean;
  seen: Set<string>;
}

/** Turns a framework's callbacks into Ledger events. Never throws from its recording methods. */
export class Recorder {
  readonly client: LedgerClientLike;
  readonly framework: string;
  readonly actor: string;
  readonly captureContent: boolean;
  readonly logger: LedgerLogger;
  readonly onEvent: ((eventId: string, eventType: string, traceId: string) => void) | undefined;
  private readonly runs = new Map<unknown, Run>();
  private readonly monotonic: () => number;
  private readonly warned = new Set<string>();

  constructor(client: unknown, framework: string, options: IntegrationOptions & { defaultActor: string; monotonic?: () => number }) {
    if (client === null || typeof client !== "object" || typeof (client as { session?: unknown }).session !== "function") {
      throw new LedgerUsageError("client must be a LedgerClient");
    }
    const actor = options.actor ?? options.defaultActor;
    checkActor(actor);
    const captureContent = options.captureContent ?? false;
    if (typeof captureContent !== "boolean") throw new LedgerUsageError("captureContent must be true or false");
    this.client = client as LedgerClientLike;
    this.framework = framework;
    this.actor = actor;
    this.captureContent = captureContent;
    this.logger = options.logger ?? console;
    this.monotonic = options.monotonic ?? (() => performance.now());
    if (options.onEvent !== undefined && typeof options.onEvent !== "function") {
      throw new LedgerUsageError("onEvent must be a function (eventId, eventType, traceId) or undefined");
    }
    this.onEvent = options.onEvent;
  }

  // -- time and the veto ----------------------------------------------------------

  now(): number {
    return this.monotonic();
  }

  msSince(started: number | undefined | null): number | null {
    if (started === undefined || started === null) return null;
    return Math.max(0, Math.round(this.monotonic() - started));
  }

  get blocking(): boolean {
    return this.client.onFailure === "block";
  }

  /** With onFailure "block": the LedgerUnavailable the client throws now (the server refused for good), or null.
   * Never throws; with onFailure "continue" it does not even ask. */
  veto(): LedgerUnavailable | null {
    if (!this.blocking) return null;
    try {
      if (typeof this.client.raiseIfUnavailable !== "function") throw new LedgerError("the client has no raiseIfUnavailable()");
      this.client.raiseIfUnavailable();
    } catch (error) {
      if (error instanceof LedgerUnavailable) return error;
      this.logFailure("check the Ledger before a tool call", error);
    }
    return null;
  }

  logFailure(what: string, error: unknown): void {
    const detail = error instanceof LedgerError ? `: ${error.message}` : "";
    try {
      this.logger.error(`ledger: the ${this.framework} integration could not ${what} (${describeError(error)}${detail}); the agent goes on`);
    } catch {
      // a broken logger must not break the agent either
    }
  }

  /** Log `message` (never content) once per integration instance. */
  warnOnce(key: string, message: string): void {
    if (this.warned.has(key)) return;
    this.warned.add(key);
    try {
      this.logger.warn(message);
    } catch {
      // a broken logger must not break the agent
    }
  }

  // -- runs -----------------------------------------------------------------------

  runFor(key: unknown): Run | undefined {
    return this.runs.get(key);
  }

  onlyRun(): Run | undefined {
    return this.runs.size === 1 ? [...this.runs.values()][0] : undefined;
  }

  /** The run under `key`, started now (agent.run_started) unless it is already open. */
  startRun(key: unknown, frameworkTrace?: unknown): Run {
    const open = this.runs.get(key);
    if (open !== undefined) return open;
    const run: Run = {
      key, traceId: frameworkTraceId(frameworkTrace) ?? newTraceId(), session: null, started: this.monotonic(),
      error: false, stopped: false, seen: new Set(),
    };
    this.runs.set(key, run);
    try {
      // unique per run even when a framework reuses a trace id: a closed session never takes events again
      run.session = this.client.session(`${this.framework}:${run.traceId}:${randomBytes(4).toString("hex")}`);
    } catch (error) {
      this.logFailure("open a Ledger session for the run", error);
    }
    this.record(run, "agent.run_started", { framework: this.framework });
    return run;
  }

  /** agent.run_finished, then session.closed. Nothing if the run is not open. */
  /** finishRun for every open run (agent.run_finished, then session.closed). */
  finishAll(isError = false): void {
    for (const key of [...this.runs.keys()]) this.finishRun(key, isError);
  }

  finishRun(key: unknown, isError = false): void {
    const run = this.runs.get(key);
    if (run === undefined) return;
    this.runs.delete(key);
    this.record(run, "agent.run_finished", {
      framework: this.framework, is_error: Boolean(isError || run.error), duration_ms: this.msSince(run.started),
    });
    if (run.session !== null) {
      try {
        run.session.close();
      } catch (error) {
        this.logFailure("close the run's Ledger session", error);
      }
    }
  }

  // -- events -----------------------------------------------------------------------

  /** `hasArgs` / `hasResult` false: the framework gave no arguments / no result, and the ref is null (a hash of
   * nothing would look like a real content hash). */
  toolCalled(run: Run, call: {
    toolName: unknown; args: unknown; result: unknown; hasArgs?: boolean; hasResult: boolean; isError: boolean; durationMs: number | null;
    parent: unknown;
  }): void {
    let payload: Record<string, unknown>;
    try {
      payload = {
        tool_name: typeof call.toolName === "string" && call.toolName !== "" ? call.toolName : "unknown",
        args_ref: call.hasArgs === false ? null : contentRef(call.args),
        result_ref: call.hasResult ? contentRef(call.result) : null,
        is_error: Boolean(call.isError),
        duration_ms: typeof call.durationMs === "number" && Number.isSafeInteger(call.durationMs) && call.durationMs >= 0 ? call.durationMs : null,
      };
      if (this.captureContent) { // local payload only: never in the links, the logs or the upload
        payload.args = call.hasArgs === false ? null : jsonable(call.args);
        payload.result = call.hasResult ? jsonable(call.result) : null;
      }
    } catch (error) {
      this.logFailure("build agent.tool_called", error);
      return;
    }
    this.record(run, "agent.tool_called", payload, call.parent);
  }

  modelCalled(run: Run, call: { model: unknown; inputTokens: unknown; outputTokens: unknown; parent: unknown }): void {
    this.record(run, "agent.model_called", {
      model: typeof call.model === "string" && call.model !== "" ? call.model : null,
      input_tokens: count(call.inputTokens),
      output_tokens: count(call.outputTokens),
    }, call.parent);
  }

  record(run: Run, eventType: string, payload: Record<string, unknown>, parent?: unknown): void {
    if (run.session === null) return; // the session could not be opened; that was logged
    try {
      const trace: Record<string, string> = { trace_id: run.traceId };
      const parentRef = normaliseParentRef(parent);
      if (parentRef !== null) trace.parent_ref = parentRef;
      const eventId = run.session.record(eventType, { ...payload, trace }, { actor: this.actor });
      if (this.onEvent !== undefined) {
        try {
          this.onEvent(eventId, eventType, run.traceId);
        } catch (error) { // nor does the caller's onEvent
          this.logFailure(`run onEvent for ${eventType}`, error);
        }
      }
    } catch (error) { // a Ledger failure never breaks the agent
      this.logFailure(`record ${eventType}`, error);
    }
  }
}
