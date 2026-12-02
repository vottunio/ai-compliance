/**
 * Ledger integration for LangChain.js (`@langchain/core` 1.x, an optional peer dependency). The hook point is a
 * callback handler, given as a methods object (LangChain's `CallbackHandlerMethods`): pass it at request time so that
 * every child run (model, tools, nested chains) reports to it.
 *
 * ```ts
 * import { createLedgerCallbacks } from "@vottunio/ai-compliance";
 * const callbacks = createLedgerCallbacks(ledgerClient, { actor: "agent:research" });
 * await agent.invoke({ messages: [...] }, { callbacks: [callbacks] });
 * ```
 *
 * Why a methods object and not a class: LangChain wraps an object without `name` with `BaseCallbackHandler
 * .fromMethods`, which copies its OWN properties (`Object.assign`), so the methods are own properties (closures) and
 * the object has no `name` (with one, LangChain would use it as a full BaseCallbackHandler instance).
 *
 * Mapping (the same as the Python SDK's `LedgerCallbackHandler`):
 * - a run is a root LangChain run (no parentRunId): its start -> agent.run_started, its end -> agent.run_finished
 *   (is_error on handle*Error). A run whose parent the object never saw (given to one component instead of at
 *   request time) is a run of its own; retrievers record nothing but keep the tree;
 * - handleToolStart + handleToolEnd -> agent.tool_called (args: the input text, parsed to an object when it is JSON of
 *   one; result: the ToolMessage's content, or the output itself; is_error: handleToolError, or a ToolMessage with
 *   status "error"); handleToolError -> agent.tool_called with is_error and result_ref null; tool name: runName, else
 *   the serialized tool's name / kwargs.name, else the last part of its id (a class name);
 * - handleLLMEnd -> agent.model_called (`model`: the message's response_metadata model_name/model, else llmOutput,
 *   else the ls_model_name metadata or invocation_params of the start callback; tokens: the messages'
 *   usage_metadata, else llmOutput.tokenUsage promptTokens / completionTokens).
 *
 * Argument order: the positions CallbackManager passes at run time. For handleChainStart that is (chain, inputs,
 * runId, parentRunId, tags, metadata, runType, runName, extra), as LangChain's own BaseTracer reads it; the
 * declaration in @langchain/core's callbacks/base.ts lists runType fourth and parentRunId eighth, which is not what
 * the manager passes.
 *
 * trace_id: the root run's runId (a UUID) as 32 hex. parent_ref: parentRunId (a UUID, within the parent_ref rule).
 *
 * Veto: with onFailure "block" the object has `raiseError: true` (and `awaitHandlers: true`) and handleToolStart
 * throws LedgerUnavailable when `client.raiseIfUnavailable()` says the Ledger is unavailable: the manager re-throws a
 * raiseError handler's error and StructuredTool.call runs handleToolStart before the tool, so the tool does not run.
 * Every other Ledger failure is caught and logged in every mode.
 */
import { pick, Recorder, type IntegrationOptions, type LedgerClientLike, type Run } from "./core.js";

/** The callbacks object: LangChain's CallbackHandlerMethods plus raiseError / awaitHandlers. */
export interface LedgerCallbackMethods {
  raiseError: boolean;
  awaitHandlers: boolean;
  handleChainStart(chain: unknown, inputs: unknown, runId: string, parentRunId?: string, ...rest: unknown[]): void;
  handleChainEnd(outputs: unknown, runId: string, parentRunId?: string, ...rest: unknown[]): void;
  handleChainError(error: unknown, runId: string, parentRunId?: string, ...rest: unknown[]): void;
  handleRetrieverStart(retriever: unknown, query: string, runId: string, parentRunId?: string, ...rest: unknown[]): void;
  handleRetrieverEnd(documents: unknown, runId: string, parentRunId?: string, ...rest: unknown[]): void;
  handleRetrieverError(error: unknown, runId: string, parentRunId?: string, ...rest: unknown[]): void;
  handleLLMStart(llm: unknown, prompts: unknown, runId: string, parentRunId?: string, extraParams?: Record<string, unknown>, tags?: string[], metadata?: Record<string, unknown>, runName?: string): void;
  handleChatModelStart(llm: unknown, messages: unknown, runId: string, parentRunId?: string, extraParams?: Record<string, unknown>, tags?: string[], metadata?: Record<string, unknown>, runName?: string): void;
  handleLLMEnd(output: unknown, runId: string, parentRunId?: string, ...rest: unknown[]): void;
  handleLLMError(error: unknown, runId: string, parentRunId?: string, ...rest: unknown[]): void;
  handleToolStart(tool: unknown, input: string, runId: string, parentRunId?: string, tags?: string[], metadata?: Record<string, unknown>, runName?: string, toolCallId?: string): void;
  handleToolEnd(output: unknown, runId: string, parentRunId?: string, ...rest: unknown[]): void;
  handleToolError(error: unknown, runId: string, parentRunId?: string, ...rest: unknown[]): void;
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

function toolName(tool: unknown, runName: unknown): unknown {
  if (typeof runName === "string" && runName !== "") return runName;
  const name = pick(tool, "name") ?? pick(pick(tool, "kwargs"), "name");
  if (typeof name === "string" && name !== "") return name;
  const id = pick(tool, "id");
  return Array.isArray(id) && id.length > 0 ? id[id.length - 1] : undefined;
}

function isToolMessage(value: unknown): boolean {
  const type = pick(value, "type");
  const getType = pick(value, "_getType");
  return (type === "tool" || (typeof getType === "function" && (getType as () => unknown).call(value) === "tool"))
    && pick(value, "content") !== undefined && pick(value, "tool_call_id") !== undefined;
}

/** [model, inputTokens, outputTokens] of an LLMResult. */
function modelAndUsage(output: unknown): [unknown, number | null, number | null] {
  let model: unknown;
  let input: number | null = null;
  let outputTokens: number | null = null;
  const generations = pick(output, "generations");
  for (const batch of Array.isArray(generations) ? generations : []) {
    for (const generation of Array.isArray(batch) ? batch : []) {
      const message = pick(generation, "message");
      const meta = pick(message, "response_metadata");
      model ??= pick(meta, "model_name") ?? pick(meta, "model");
      const usage = pick(message, "usage_metadata");
      if (usage) {
        input = (input ?? 0) + (Number(pick(usage, "input_tokens")) || 0);
        outputTokens = (outputTokens ?? 0) + (Number(pick(usage, "output_tokens")) || 0);
      }
    }
  }
  const llmOutput = pick(output, "llmOutput");
  model ??= pick(llmOutput, "model_name") ?? pick(llmOutput, "model");
  if (input === null && outputTokens === null) {
    const usage = pick(llmOutput, "tokenUsage") ?? pick(llmOutput, "token_usage");
    const i = pick(usage, "promptTokens") ?? pick(usage, "input_tokens") ?? pick(usage, "prompt_tokens");
    const o = pick(usage, "completionTokens") ?? pick(usage, "output_tokens") ?? pick(usage, "completion_tokens");
    input = typeof i === "number" ? i : null;
    outputTokens = typeof o === "number" ? o : null;
  }
  return [model, input, outputTokens];
}

/** A LangChain.js callbacks object that records Ledger events. Throws only the block-mode veto of a tool call. */
export function createLedgerCallbacks(client: LedgerClientLike, options: IntegrationOptions = {}): LedgerCallbackMethods {
  const rec = new Recorder(client, "langchain", { ...options, defaultActor: "agent:langchain" });
  const roots = new Map<string, string>(); // runId -> the runId of its root run (the Ledger run key)
  const tools = new Map<string, { started: number; name: unknown; args: unknown }>();
  const models = new Map<string, unknown>(); // model runId -> the model named at its start

  // a run without parent starts a Ledger run, and so does a run whose parent this object never saw (given to one
  // component instead of at request time): that run is a Ledger run of its own, with the unseen parent as parent_ref
  const enter = (runId: string, parentRunId?: string): Run => {
    const root = parentRunId ? (roots.get(parentRunId) ?? runId) : runId;
    roots.set(runId, root);
    return rec.runFor(root) ?? rec.startRun(root, root);
  };
  const leave = (runId: string): [string, Run | undefined] => {
    const root = roots.get(runId) ?? runId;
    roots.delete(runId);
    return [root, rec.runFor(root)];
  };
  const closeIfRoot = (runId: string, root: string, isError: boolean) => {
    if (runId === root) rec.finishRun(root, isError);
  };
  const guard = (what: string, fn: () => void) => {
    try {
      fn();
    } catch (error) { // a Ledger failure never breaks the agent
      rec.logFailure(`handle ${what}`, error);
    }
  };
  const endPlain = (runId: string, isError: boolean) => {
    const [root] = leave(runId);
    closeIfRoot(runId, root, isError);
  };
  const modelStart = (runId: string, parentRunId: string | undefined, extraParams: unknown, metadata: unknown) => {
    enter(runId, parentRunId);
    const params = pick(extraParams, "invocation_params");
    const hint = pick(metadata, "ls_model_name") ?? pick(params, "model") ?? pick(params, "model_name") ?? pick(params, "modelName");
    models.set(runId, typeof hint === "string" ? hint : undefined);
  };
  const toolEnd = (output: unknown, runId: string, parentRunId: string | undefined, raised: boolean) => {
    const [root, run] = leave(runId);
    const started = tools.get(runId);
    tools.delete(runId);
    let isError = raised;
    let result = output;
    let name = started?.name;
    if (!raised && isToolMessage(output)) {
      result = pick(output, "content");
      isError = pick(output, "status") === "error";
      name ??= pick(output, "name");
    }
    if (run !== undefined) {
      rec.toolCalled(run, {
        toolName: name, args: started?.args, result, hasResult: !raised, isError, durationMs: rec.msSince(started?.started),
        parent: parentRunId,
      });
    }
    closeIfRoot(runId, root, isError);
  };

  return {
    raiseError: rec.blocking, // only the veto in handleToolStart ever throws
    awaitHandlers: rec.blocking, // LangChain awaits a raiseError handler anyway
    handleChainStart: (_chain, _inputs, runId, parentRunId) => guard("handleChainStart", () => void enter(runId, parentRunId)),
    handleChainEnd: (_outputs, runId) => guard("handleChainEnd", () => endPlain(runId, false)),
    handleChainError: (_error, runId) => guard("handleChainError", () => endPlain(runId, true)),
    // retrievers record nothing but are part of the run tree
    handleRetrieverStart: (_retriever, _query, runId, parentRunId) => guard("handleRetrieverStart", () => void enter(runId, parentRunId)),
    handleRetrieverEnd: (_documents, runId) => guard("handleRetrieverEnd", () => endPlain(runId, false)),
    handleRetrieverError: (_error, runId) => guard("handleRetrieverError", () => endPlain(runId, true)),
    handleLLMStart: (_llm, _prompts, runId, parentRunId, extraParams, _tags, metadata) =>
      guard("handleLLMStart", () => modelStart(runId, parentRunId, extraParams, metadata)),
    handleChatModelStart: (_llm, _messages, runId, parentRunId, extraParams, _tags, metadata) =>
      guard("handleChatModelStart", () => modelStart(runId, parentRunId, extraParams, metadata)),
    handleLLMEnd: (output, runId, parentRunId) => guard("handleLLMEnd", () => {
      const [root, run] = leave(runId);
      const hint = models.get(runId);
      models.delete(runId);
      if (run !== undefined) {
        const [model, inputTokens, outputTokens] = modelAndUsage(output);
        rec.modelCalled(run, { model: model ?? hint, inputTokens, outputTokens, parent: parentRunId });
      }
      closeIfRoot(runId, root, false);
    }),
    handleLLMError: (_error, runId) => guard("handleLLMError", () => {
      models.delete(runId);
      endPlain(runId, true);
    }),
    handleToolStart: (tool, input, runId, parentRunId, _tags, _metadata, runName) => {
      let refused = null;
      try {
        enter(runId, parentRunId);
        tools.set(runId, { started: rec.now(), name: toolName(tool, runName), args: parseArgs(input) });
        refused = rec.veto();
      } catch (error) {
        rec.logFailure("handle handleToolStart", error);
        return;
      }
      if (refused !== null) { // the veto: LangChain re-throws it (raiseError) before the tool runs
        tools.delete(runId);
        const root = roots.get(runId) ?? runId;
        roots.delete(runId);
        if (root === runId) rec.finishRun(root, true);
        rec.logger.error(
          `ledger: onFailure "block" and the Ledger is unavailable (${refused.name}: ${refused.message}): the langchain integration stops the tool call`,
        );
        throw refused;
      }
    },
    handleToolEnd: (output, runId, parentRunId) => guard("handleToolEnd", () => toolEnd(output, runId, parentRunId, false)),
    handleToolError: (_error, runId, parentRunId) => guard("handleToolError", () => toolEnd(null, runId, parentRunId, true)),
  };
}
