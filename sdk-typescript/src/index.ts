export { VottunComplianceClient } from "./client.js";
export type {
  VottunCertifyRequest,
  VottunWrapRequest,
  VottunDetectInput,
} from "./client.js";
export type {
  AnchorMode,
  CompositionIngredient,
  IngredientDisclosureMode,
  MarkingMode,
  ProductConfiguration,
  VottunCompositionRecord,
  VottunDetectResponse,
  VottunWrapResponse,
} from "./types.js";

// AI Ledger capture SDK (Node 18+; the local store needs the optional package better-sqlite3)
export { LedgerClient, LedgerSession, initStore, newTraceId } from "./ledger/client.js";
export type {
  InitStoreOptions,
  InitStoreResult,
  LedgerClientOptions,
  LedgerFetch,
  LedgerFetchResponse,
  LedgerLogger,
  LedgerReceipt,
  RecordOptions,
} from "./ledger/client.js";
export { mandateRef } from "./ledger/envelope.js";
export type { Envelope, LedgerLinks, Mandate, ResolvedLinks, Verdict } from "./ledger/envelope.js";
export {
  LedgerError,
  LedgerNotInitialized,
  LedgerUnavailable,
  LedgerUsageError,
  ReceiptNotFound,
  ReceiptNotReady,
} from "./ledger/errors.js";

// AI Ledger framework integrations (Task 44). They import no framework: each framework is an optional peer
// dependency, and these objects follow the shapes the frameworks document (see examples/ledger-agents/README.md).
export { LedgerTracingProcessor } from "./ledger/integrations/openaiAgents.js";
export type { OpenAISpanLike, OpenAITraceLike } from "./ledger/integrations/openaiAgents.js";
export { LedgerClaudeHooks } from "./ledger/integrations/claudeAgent.js";
export type { LedgerClaudeHooksOptions, LedgerHookCallback, LedgerHookOutput } from "./ledger/integrations/claudeAgent.js";
export { createLedgerCallbacks } from "./ledger/integrations/langchain.js";
export type { LedgerCallbackMethods } from "./ledger/integrations/langchain.js";
export { contentRef } from "./ledger/integrations/core.js";
export type { IntegrationOptions, LedgerClientLike, LedgerSessionLike } from "./ledger/integrations/core.js";
