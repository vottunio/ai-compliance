/**
 * Worker for the "concurrent writers never share a seq" test: its own LedgerClient on the shared store file, records
 * `count` events into one session as fast as it can and reports what was logged. It never reaches a network: its
 * fetch fails, and the global fetch is replaced too.
 */
import { parentPort, workerData } from "node:worker_threads";
import { LedgerClient } from "../src/index.js";

const offline = async (): Promise<never> => {
  throw new TypeError("offline");
};
globalThis.fetch = offline as unknown as typeof fetch;

const { storePath, apiKey, activationId, sessionId, count, worker } = workerData as {
  storePath: string; apiKey: string; activationId: string; sessionId: string; count: number; worker: number;
};
const errors: string[] = [];
const logger = { warn: () => undefined, error: (message: string) => void errors.push(message) };
const client = new LedgerClient({
  apiKey, activationId, systemSlug: "agent-pricing", storePath, baseUrl: "https://ledger.invalid", background: false,
  onFailure: "block", fetch: offline, logger,
});
const ids: string[] = [];
let thrown = "";
try {
  const session = client.session(sessionId);
  for (let i = 0; i < count; i++) ids.push(session.record("agent.tool_called", { worker, i }, { actor: "agent:pricing" }));
} catch (error) {
  thrown = `${(error as Error).name}: ${(error as Error).message}`;
}
await client.close({ timeoutMs: 1000 });
parentPort!.postMessage({ ids, errors: errors.filter((e) => !e.includes("could not reach the Ledger")), thrown });
