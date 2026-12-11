/**
 * Ledger integration for the Claude Agent SDK (`@anthropic-ai/claude-agent-sdk`, an optional peer dependency). The
 * hook points are the SDK's hook callbacks (`options.hooks`): UserPromptSubmit, PreToolUse, PostToolUse,
 * PostToolUseFailure and Stop. Model calls do not go through hooks: pass the messages of the stream to
 * `recordMessage()` to record them.
 *
 * ```ts
 * import { query } from "@anthropic-ai/claude-agent-sdk";
 * import { LedgerClaudeHooks } from "@vottunio/ai-compliance";
 * const ledger = new LedgerClaudeHooks(ledgerClient, { actor: "agent:support", recordMessages: true });
 * try {
 *   for await (const message of query({ prompt: "...", options: { hooks: ledger.hooks() } })) ledger.recordMessage(message);
 * } finally {
 *   ledger.finishOpenRuns(); // a stream that ended early (error, interrupt, break) still closes its run
 * }
 * ```
 *
 * Mapping (the same as the Python SDK's `LedgerClaudeHooks`):
 * - a run is one turn of a session: UserPromptSubmit -> agent.run_started; the run ends with agent.run_finished at the
 *   stream's result message as soon as recordMessage() is in use (it comes after every assistant message of the
 *   turn, so a message the stream delivers after the Stop hook still belongs to its run), and at the Stop hook when
 *   recordMessage() is never called. recordMessages: true switches to the result message from the start: without
 *   it, a first turn whose Stop hook runs before the first recordMessage() call ends at Stop, and a message that
 *   then finds no open run is logged (a warning, no content), never dropped in silence. A run that stopped but whose
 *   result message never came (aborted query, a break out of the loop, an error) ends when the session's next
 *   UserPromptSubmit starts a new run; a prompt that arrives while the run is still working (not stopped) keeps it.
 *   A turn that ends before its Stop hook (an error, an interrupt, a break out of the loop) leaves its run open:
 *   call finishOpenRuns() in a `finally` around the `for await` over the stream, so that the run is finished
 *   (agent.run_finished, session.closed) and the next prompt starts a new one;
 * - PreToolUse + PostToolUse -> agent.tool_called (args: tool_input; result: tool_response; duration: the hook's
 *   duration_ms when present, else measured from PreToolUse, matched by tool_use_id); PostToolUseFailure ->
 *   agent.tool_called with is_error and result_ref null;
 * - an assistant message -> agent.model_called (`message.model`, `message.usage.input_tokens` / `output_tokens`),
 *   once per API message id (the stream may split one API message into several assistant messages).
 *
 * trace_id: a new W3C trace id per run (the session id is a UUID that spans many turns). parent_ref: a tool call made
 * inside a subagent has the subagent's `agent_id`; a model call made inside a subagent has the message's
 * `parent_tool_use_id` (the Agent tool call that started it). Ids outside the parent_ref rule are replaced by their
 * SHA-256.
 *
 * Veto: with onFailure "block", PreToolUse asks `client.raiseIfUnavailable()` and, if the Ledger is unavailable,
 * answers `permissionDecision: "deny"`, the SDK's documented way for a hook to block a tool call (throwing would block
 * only on a matcher with onFailure "block", and would hide the reason from Claude). Any other Ledger failure is
 * logged and the hook returns {} as if it were not there. The callbacks never reject.
 */
import { pick, Recorder, type IntegrationOptions, type LedgerClientLike } from "./core.js";

const DENY_REASON = "The Vottun AI Ledger cannot record tool calls right now, and this agent is configured to run a tool "
  + 'only when its call is recorded (onFailure "block").';

/** The output of a hook callback (a SyncHookJSONOutput of the Claude Agent SDK): {} or a PreToolUse deny. */
export interface LedgerHookOutput {
  hookSpecificOutput?: { hookEventName: "PreToolUse"; permissionDecision: "deny"; permissionDecisionReason: string };
}

/** A Claude Agent SDK HookCallback: (input, toolUseID, { signal }) => Promise<output>. */
export type LedgerHookCallback = (input: unknown, toolUseID?: string, options?: unknown) => Promise<LedgerHookOutput>;

export interface LedgerClaudeHooksOptions extends IntegrationOptions {
  /** True when every message of the stream goes to recordMessage(): each run then ends with the result message from
   * the very first turn (otherwise that starts with the first recordMessage() call). */
  recordMessages?: boolean;
}

/** Claude Agent SDK hook callbacks that record Ledger events. */
export class LedgerClaudeHooks {
  private readonly rec: Recorder;
  // true from the start (option), or from the first recordMessage() call: runs then end at the result message
  private recordMessages: boolean;
  private readonly pending = new Map<unknown, number>();

  constructor(client: LedgerClientLike, options: LedgerClaudeHooksOptions = {}) {
    this.rec = new Recorder(client, "claude-agent", { ...options, defaultActor: "agent:claude-agent" });
    this.recordMessages = Boolean(options.recordMessages);
  }

  /** The `hooks` option of the SDK's query options, with these callbacks on every tool. */
  hooks(): Record<"UserPromptSubmit" | "PreToolUse" | "PostToolUse" | "PostToolUseFailure" | "Stop", { hooks: LedgerHookCallback[] }[]> {
    return {
      UserPromptSubmit: [{ hooks: [this.userPromptSubmit] }],
      PreToolUse: [{ hooks: [this.preToolUse] }],
      PostToolUse: [{ hooks: [this.postToolUse] }],
      PostToolUseFailure: [{ hooks: [this.postToolUseFailure] }],
      Stop: [{ hooks: [this.stop] }],
    };
  }

  // -- hook callbacks (arrow functions: they keep `this` wherever the SDK calls them) --------------------------

  readonly userPromptSubmit: LedgerHookCallback = async (input) => {
    try {
      const key = pick(input, "session_id");
      // the agent stopped but the stream's result message never came (aborted query, a break out of the loop, an
      // error): that run ends now, exactly as at its normal end, and the new turn gets its own
      if (this.rec.runFor(key)?.stopped) this.rec.finishRun(key);
      this.rec.startRun(key); // a new run; or, while the agent is still working (not stopped), the same run goes on
    } catch (error) {
      this.rec.logFailure("handle UserPromptSubmit", error);
    }
    return {};
  };

  readonly preToolUse: LedgerHookCallback = async (input, toolUseID) => {
    try {
      const key = pick(input, "session_id");
      const run = this.rec.runFor(key) ?? this.rec.startRun(key);
      run.stopped = false; // a tool call after Stop (another Stop hook blocked it): the turn goes on
      const callId = pick(input, "tool_use_id") ?? toolUseID;
      this.pending.set(callId, this.rec.now());
      const refused = this.rec.veto();
      if (refused !== null) {
        this.pending.delete(callId);
        this.rec.logger.error(
          `ledger: onFailure "block" and the Ledger is unavailable (${refused.name}: ${refused.message}): the claude-agent integration denies the tool call`,
        );
        return { hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: DENY_REASON } };
      }
    } catch (error) {
      this.rec.logFailure("handle PreToolUse", error);
    }
    return {};
  };

  readonly postToolUse: LedgerHookCallback = async (input, toolUseID) => {
    this.toolDone(input, toolUseID, false);
    return {};
  };

  readonly postToolUseFailure: LedgerHookCallback = async (input, toolUseID) => {
    this.toolDone(input, toolUseID, true);
    return {};
  };

  readonly stop: LedgerHookCallback = async (input) => {
    try {
      const key = pick(input, "session_id");
      if (this.recordMessages) {
        const run = this.rec.runFor(key);
        if (run !== undefined) run.stopped = true; // the result message of the stream ends it
      } else {
        this.rec.finishRun(key);
      }
    } catch (error) {
      this.rec.logFailure("handle Stop", error);
    }
    return {};
  };

  private toolDone(input: unknown, toolUseID: string | undefined, failed: boolean): void {
    try {
      const key = pick(input, "session_id");
      const callId = pick(input, "tool_use_id") ?? toolUseID;
      const started = this.pending.get(callId);
      this.pending.delete(callId);
      const run = this.rec.runFor(key) ?? this.rec.startRun(key);
      const reported = pick(input, "duration_ms"); // the TypeScript SDK reports it
      this.rec.toolCalled(run, {
        toolName: pick(input, "tool_name"), args: pick(input, "tool_input"),
        result: failed ? null : pick(input, "tool_response"), hasResult: !failed, isError: failed,
        durationMs: typeof reported === "number" && Number.isSafeInteger(reported) ? reported : this.rec.msSince(started),
        parent: pick(input, "agent_id"),
      });
    } catch (error) {
      this.rec.logFailure("handle PostToolUse", error);
    }
  }

  /** Finish every run of this instance that is still open (agent.run_finished, then session.closed), as the normal
   * end does. Call it in a `finally` around the `for await` over the stream: a turn that ended before its Stop hook or
   * its result message (an error, an interrupt, a break) then does not stay open and does not take the next turn's
   * events. With no open run it does nothing. Never throws. */
  finishOpenRuns(isError = false): void {
    try {
      this.pending.clear(); // tool calls of those runs that will never report back
      this.rec.finishAll(isError);
    } catch (error) { // a Ledger failure never breaks the agent
      this.rec.logFailure("finish the open runs", error);
    }
  }

  // -- the message stream ---------------------------------------------------------

  /** Record what a message of the stream says: an assistant message is a model call (agent.model_called); a result
   * message ends the run when recordMessages is true. Other messages are ignored. Never throws. */
  recordMessage(message: unknown): void {
    this.recordMessages = true; // from now on a run ends at the result message, not at the Stop hook
    try {
      const type = pick(message, "type");
      const sessionId = pick(message, "session_id");
      const run = sessionId ? this.rec.runFor(sessionId) : this.rec.onlyRun();
      if (type === "result") {
        if (run === undefined) {
          this.rec.logger.warn("ledger: the claude-agent integration got a result message but no run is open (it ended at "
            + "the Stop hook before the first recordMessage() call; pass recordMessages: true to avoid it)");
        } else {
          this.rec.finishRun(run.key, Boolean(pick(message, "is_error")));
        }
        return;
      }
      if (type !== "assistant") return;
      if (run === undefined) {
        this.rec.logger.warn("ledger: the claude-agent integration got an assistant message but no run is open, so its model "
          + "call is not recorded (a run that ended at the Stop hook before the first recordMessage() call; pass "
          + "recordMessages: true to avoid it)");
        return;
      }
      const api = pick(message, "message"); // the Anthropic API message (BetaMessage)
      const id = pick(api, "id");
      if (typeof id === "string" && id !== "") {
        if (run.seen.has(id)) return;
        run.seen.add(id);
      }
      const usage = pick(api, "usage");
      this.rec.modelCalled(run, {
        model: pick(api, "model"), inputTokens: pick(usage, "input_tokens"), outputTokens: pick(usage, "output_tokens"),
        parent: pick(message, "parent_tool_use_id"),
      });
    } catch (error) {
      this.rec.logFailure("record a message", error);
    }
  }
}
