/**
 * Ledger integration for the OpenAI Agents SDK (`@openai/agents`, an optional peer dependency). The hook point is a
 * tracing processor (`addTraceProcessor`), which receives every trace and span:
 *
 * ```ts
 * import { addTraceProcessor } from "@openai/agents";
 * import { LedgerTracingProcessor } from "@vottunio/ai-compliance";
 * addTraceProcessor(new LedgerTracingProcessor(ledgerClient, { actor: "agent:pricing" }));
 * ```
 *
 * Mapping (the same as the Python SDK's `LedgerTracingProcessor`):
 * - trace start / end -> agent.run_started / agent.run_finished (is_error when an agent span ended with an error);
 * - function span -> agent.tool_called (args: the span's JSON `input` parsed to an object when it is one; result:
 *   its `output`, a string in this SDK; is_error: the span has an `error`; duration from onSpanStart to onSpanEnd).
 *   The SDK fills `input` / `output` only with trace data on (`traceIncludeSensitiveData`, on by default; both stay
 *   ""): without them `args_ref` / `result_ref` are null and the processor logs a warning once (a tool whose output
 *   is "" also gives a null `result_ref`). To keep that data from OpenAI's own exporter, install this processor
 *   alone: `setTraceProcessors([new LedgerTracingProcessor(...)])`. With tracing disabled (`setTracingDisabled(true)`)
 *   the SDK calls no processor, so nothing reaches the Ledger either;
 * - generation span -> agent.model_called (`model`, `usage.input_tokens` / `usage.output_tokens`); response span ->
 *   agent.model_called (`_response.model` and `_response.usage`, which the SDK keeps only when tracing includes
 *   data; otherwise model and tokens are null).
 *
 * trace_id: the SDK's trace ids are "trace_" + 32 hex; those 32 hex are the Ledger trace_id. A custom trace id that
 * is not hex gets a new W3C trace id. parent_ref: the span's `parentId` ("span_" + 24 hex, kept as is; any id
 * outside the parent_ref rule is replaced by its SHA-256).
 *
 * Veto: a trace processor observes; it cannot veto a tool call. With onFailure "block" and the Ledger unavailable
 * it logs that it cannot veto and the call goes ahead. Its methods never reject: the SDK's MultiTracingProcessor
 * awaits each processor without a try/catch, so a rejection would reach the agent. forceFlush() uploads what is
 * pending (client.flush()); shutdown() ends the runs still open (agent.run_finished, session.closed): close your
 * LedgerClient yourself afterwards.
 */
import { pick, Recorder, type IntegrationOptions, type LedgerClientLike } from "./core.js";

const NO_DATA_WARNING = "ledger: the OpenAI Agents SDK handed over a function span without its input or output (it keeps "
  + "them only with traceIncludeSensitiveData on): agent.tool_called is recorded with a null args_ref / result_ref";

/** What this processor reads from a Trace of @openai/agents-core. */
export interface OpenAITraceLike {
  traceId: string;
  name?: string;
}

/** What this processor reads from a Span of @openai/agents-core. */
export interface OpenAISpanLike {
  traceId: string;
  spanId: string;
  parentId?: string | null;
  spanData: { type: string; [field: string]: unknown };
  error?: unknown;
  startedAt?: string | null;
  endedAt?: string | null;
}

function parseArgs(raw: unknown): unknown {
  if (typeof raw !== "string") return raw;
  try {
    const parsed = JSON.parse(raw);
    return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : raw;
  } catch {
    return raw;
  }
}

function isoMs(started: unknown, ended: unknown): number | null {
  const a = typeof started === "string" ? Date.parse(started) : NaN;
  const b = typeof ended === "string" ? Date.parse(ended) : NaN;
  return Number.isNaN(a) || Number.isNaN(b) ? null : Math.max(0, Math.round(b - a));
}

/** An OpenAI Agents SDK TracingProcessor that records Ledger events. Never rejects. */
export class LedgerTracingProcessor {
  private readonly rec: Recorder;
  private readonly starts = new Map<string, number>();

  constructor(client: LedgerClientLike, options: IntegrationOptions = {}) {
    this.rec = new Recorder(client, "openai-agents", { ...options, defaultActor: "agent:openai-agents" });
  }

  async onTraceStart(trace: OpenAITraceLike): Promise<void> {
    try {
      this.rec.startRun(trace.traceId, trace.traceId);
    } catch (error) {
      this.rec.logFailure("handle onTraceStart", error);
    }
  }

  async onTraceEnd(trace: OpenAITraceLike): Promise<void> {
    try {
      this.rec.finishRun(trace.traceId);
    } catch (error) {
      this.rec.logFailure("handle onTraceEnd", error);
    }
  }

  async onSpanStart(span: OpenAISpanLike): Promise<void> {
    try {
      if (span.spanData?.type !== "function") return;
      this.starts.set(span.spanId, this.rec.now());
      const refused = this.rec.veto();
      if (refused !== null) {
        this.rec.logger.error(
          `ledger: onFailure "block" and the Ledger is unavailable (${refused.name}: ${refused.message}), but an OpenAI `
          + "Agents SDK trace processor cannot veto a tool call: the call goes ahead",
        );
      }
    } catch (error) {
      this.rec.logFailure("handle onSpanStart", error);
    }
  }

  async onSpanEnd(span: OpenAISpanLike): Promise<void> {
    try {
      this.spanEnd(span);
    } catch (error) {
      this.rec.logFailure("handle onSpanEnd", error);
    }
  }

  private spanEnd(span: OpenAISpanLike): void {
    const data = span.spanData;
    const kind = data?.type;
    if (kind !== "function" && kind !== "generation" && kind !== "response" && kind !== "agent") return;
    // a processor added while a trace was already running still records that trace's spans
    const run = this.rec.runFor(span.traceId) ?? this.rec.startRun(span.traceId, span.traceId);
    const error = span.error ?? null;
    if (kind === "agent") {
      if (error) run.error = true;
      return;
    }
    if (kind === "function") {
      const started = this.starts.get(span.spanId);
      this.starts.delete(span.spanId);
      const output = data.output;
      // the SDK fills input / output only with traceIncludeSensitiveData on (both stay ""): then the refs are null
      const hasArgs = data.input !== undefined && data.input !== null && data.input !== "";
      const hasOutput = output !== undefined && output !== null && output !== "";
      if (!hasArgs || (!hasOutput && !error)) this.rec.warnOnce("no-span-data", NO_DATA_WARNING);
      this.rec.toolCalled(run, {
        toolName: data.name, args: parseArgs(data.input), result: output, hasArgs, hasResult: hasOutput,
        isError: Boolean(error), durationMs: started !== undefined ? this.rec.msSince(started) : isoMs(span.startedAt, span.endedAt),
        parent: span.parentId,
      });
      return;
    }
    let model: unknown;
    let usage: unknown;
    if (kind === "generation") {
      model = data.model;
      usage = data.usage;
    } else {
      const response = data._response;
      model = pick(response, "model");
      usage = data.usage ?? pick(response, "usage");
    }
    this.rec.modelCalled(run, {
      model, inputTokens: pick(usage, "input_tokens"), outputTokens: pick(usage, "output_tokens"), parent: span.parentId,
    });
  }

  async forceFlush(): Promise<void> {
    try {
      await this.rec.client.flush?.();
    } catch (error) {
      this.rec.logFailure("flush the Ledger client", error);
    }
  }

  /** Nothing to do: close your LedgerClient yourself (its close() uploads what is pending). */
  /** Ends every run still open (agent.run_finished, then session.closed). Close your LedgerClient yourself
   * afterwards: its close() uploads what is pending. Never rejects. */
  async shutdown(_timeout?: number): Promise<void> {
    try {
      this.rec.finishAll();
    } catch (error) {
      this.rec.logFailure("finish the open runs at shutdown", error);
    }
  }
}
