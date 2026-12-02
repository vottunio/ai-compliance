# Vottun AI Compliance (EU AI Act Art. 50)

Open-source toolkit for certifying, watermarking, detecting and verifying AI-generated content.

> **Developer documentation.** For product configurations **A / B / C / D** (marking × anchor matrix), full request/response payloads, auth channel gating, error catalogue and the `PATCH /v1/tenant-config` field reference, see [`docs-site/docs/configurations.md`](docs-site/docs/configurations.md).

This repository includes:

- Smart contract ABI under `contracts/` (backend uses this)
- Python SDK under `sdk-python/`
- TypeScript SDK under `sdk-typescript/`
- MCP server tools under `mcp-server/`

## Backend API

The SDKs/MCP server call the backend API endpoints:

- `POST https://app.aiact50.com/api/v1/certify`
- `POST https://app.aiact50.com/api/v1/batch`
- `GET  https://app.aiact50.com/api/v1/verify/{id_or_hash}`
- `POST https://app.aiact50.com/api/v1/detect`
- `GET  https://app.aiact50.com/api/v1/certs/{cert_id}` (requires `X-API-Key`)
- `GET  https://app.aiact50.com/api/v1/certs` (requires `X-API-Key`)

### Auth modes

The SDK supports three auth modes (in priority order):

| Mode | Config | How it works |
|---|---|---|
| **SaaS** (API key) | `apiKey` / `AIACT50_API_KEY` | Sends `X-API-Key` header. Mainnet, unlimited per tier. |
| **x402 pay-per-use** | `privateKey` / `AIACT50_PRIVATE_KEY` | Auto-signs USDC payment on Base L2 when server returns 402. No API key or subscription needed. |
| **Testnet** (free) | No config | 10 free ops per IP. Base Sepolia. No registration. |

#### x402 pay-per-use (agent-to-agent payments)

For autonomous agents that need to certify content without a subscription:

```python
# Python — requires: pip install eth-account
client = VottunComplianceClient(private_key="0xYOUR_WALLET_PRIVATE_KEY")
result = client.certify_content(content="Hello", ai_system="my-agent")
# Automatically pays 0.005 USDC per certify on Base Sepolia (testnet)
```

```typescript
// TypeScript — requires: npm install @coinbase/x402
const client = new VottunComplianceClient({ privateKey: "0xYOUR_WALLET_PRIVATE_KEY" });
const result = await client.certifyContent({ content: "Hello", ai_system: "my-agent" });
// Automatically pays 0.005 USDC per certify on Base Sepolia (testnet)
```

The SDK handles the full x402 flow automatically: request → 402 response → sign ERC-3009 payment → retry with payment header → done.

## Networks

Today every operation runs on **Base Sepolia** (`eip155:84532`), the only network where the registry contract is deployed. The free testnet channel (no key, 10 ops per IP) is always Sepolia, even after mainnet is enabled. The paid channels (SaaS API key and x402) use the backend's `PROVENANCE_NETWORK`; it stays `eip155:84532` until Base mainnet (`eip155:8453`) is enabled, which also needs `BASE_MAINNET_RPC_URL` and `CONTENT_REGISTRY_ADDRESS_MAINNET` (the backend refuses to start in production if mainnet is named without them). Each certificate is verified on the network stored with it, so certificates issued on Sepolia stay `valid` after the switch.

## AI Ledger: event schema and receipt verification

- [`schema/`](schema/) holds the JSON Schema of the AI-usage events recorded by the Ledger (`ai-usage-event.v1.json`) and a README explaining each field. Events carry hashes, counts and data classes, never message text, titles or file names.
- [`LEDGER_KEYS.md`](LEDGER_KEYS.md) lists the public Ed25519 keys that sign Ledger receipts and explains how to verify a receipt with the `vottun-ledger` CLI from `sdk-python/`.

### Capture SDK (Python, `vottun-compliance` 0.3.2)

Your agents record their events on **your** servers: the SDK signs each event with your own Ed25519 key, keeps the payload and its salt in a local SQLite file, and sends Vottun only the signed envelope (hashes, sequence, actor pseudonym), its signature and its links. Vottun never sees the payload, the salt or your private key. Python 3.9+.

**1. Create the store and register your key** (once per activation and machine). The API key needs the `ledger:write` permission and is read only from the environment, never from an argument:

```bash
export VOTTUN_LEDGER_API_KEY=...            # never written to the store, the key file or the logs
vottun-ledger init --activation-id 3f1c2a9e-... --store /var/lib/myagent/ledger.db
```

This writes the emitter key to `/var/lib/myagent/ledger.db.key` (`--key-file` to choose another path) with mode `0600`, registers its public key (`POST /api/v1/ledger/keys`) and prints its `key_id`. Running it again reuses the key (registering it again is a no-op), so a failed registration is simply retried. On Windows the POSIX mode does not apply: `init` removes the inherited ACL and grants read/write to the current user only (`icacls`); if that fails it logs a warning and you should restrict the file yourself. Keep the store on a local disk (it uses SQLite WAL mode).

**2. Record events:**

```python
import os
from vottun_compliance.ledger import LedgerClient, new_trace_id

client = LedgerClient(os.environ["VOTTUN_LEDGER_API_KEY"], "3f1c2a9e-...", "agent-pricing", "/var/lib/myagent/ledger.db",
                      on_failure="continue")          # or "block"
trace_id = new_trace_id()                              # W3C trace id, shared by the agents of one task
with client.session("order-42") as run:                # closing emits session.closed with {"event_count": n}
    run.record("agent.run_started", {"input_sha256": "...", "trace": {"trace_id": trace_id}}, actor="agent:pricing")
    event_id = run.record("artifact.produced", {"artifact_ref": "<sha256 of the output>", "media_type": "application/json",
                                                "size_bytes": 2048, "trace": {"trace_id": trace_id, "parent_ref": "span-2"}},
                          actor="agent:pricing")
    run.record("decision.reviewed", {"subject_ref": "<sha256 of the output>", "verdict": "approved"},
               actor="user:usr_0123456789abcdef")
client.flush()
receipt = client.get_receipt(event_id)                 # server receipt + local payload and salt (ReceiptNotReady
                                                       # until the event is uploaded and a checkpoint covers it)
client.close()
```

- `record()` signs, writes to the store and returns the `event_id` without waiting for the network. A background thread uploads batches of up to 500 to `POST /api/v1/ledger/events`, retries by `event_id` (an event the server already holds counts as done) and honours `Retry-After`. Events survive a restart and upload later. `client.flush()` uploads now and returns how many events the server confirmed.
- A `system.heartbeat` goes out every `heartbeat_seconds` (300 by default; the Ledger reports a missing heartbeat after 15 minutes). After `n` events, `close()` writes `session.closed` with `seq = n + 1`: the server reads that seq to check that none of the session's events is missing.
- Actors are pseudonyms: a short token such as `agent:pricing`, and a person only as `user:usr_` + 16 hex. Payload numbers must be integers (no decimals).
- **Links** (trace and artifact references, outside the signed envelope) are taken from the payload exactly as the server takes them: `payload["trace"]` gives `trace_id`/`parent_ref`, and `artifact.produced` (`artifact_ref`, `media_type`, `size_bytes`) and `decision.reviewed` (`subject_ref`, `verdict`, `changed_artifact_ref` only when the verdict is `changed`) must follow the artifact contract. An explicit `links=` that contradicts the payload is a `ValueError`; for other event types explicit links are sent after validation. Hashes are of generated content, never of personal identifiers.
- `on_failure="continue"` (default): `record()` raises only for usage errors (unknown event type, decimals, a non-pseudonymous actor, links that break the contract); upload problems are logged on the `vottun_compliance.ledger` logger (never the API key, never a payload) and retried. **If the event cannot be written to the local store** (disk full, a locked or unwritable file), it is logged and **lost**: there is no other copy to retry from. Use `on_failure="block"` when every event must either be recorded or stop the action. `on_failure="block"`: `record()` raises `LedgerUnavailable` when the event cannot be written to the local store, or after the server refused for good (unknown or revoked key, 401/403, Ledger addon off, an event rejected with a code a retry cannot fix). A network that is down, a 5xx or a 429 never make it raise. Events the server rejected for good stay in the store and are not sent again.
- `client.get_receipt(event_id)` returns the server's receipt (which has no payload) plus `payload: {"salt", "data"}` from the store, so `verify_receipt(receipt)` / `vottun-ledger verify` checks the content and the links too. `client.erase(event_id)` deletes the local payload and salt (right to erasure); the event stays in the log and its receipt still verifies, with the content reported as `unavailable`.
- The private key is read only to sign (`record`, `close`, heartbeats): `flush()`, `get_receipt()` and `erase()` work on a store whose key file is missing, and signing there raises `LedgerNotInitialized` (a `ValueError`) naming the file. If the Ledger **revokes** your emitter key, a store is never re-keyed: create a new store for new events (`vottun-ledger init --store <a new path>`) and keep the old store and its key file, so `erase()` and `get_receipt()` keep working on the events already recorded there.
- `mandate.granted` is not recorded with `record()` (the server takes it only through `POST /api/v1/ledger/mandates`, together with the mandate); `envelope.mandate_ref(mandate)` computes the `mandate_ref` an event cites.

### Capture SDK (TypeScript, `@vottunio/ai-compliance` 0.4.0)

The same capture SDK for Node 18+: same events, same rules, same bytes, and the same store format, so a store and key file created by either SDK open in the other. Crypto is `node:crypto` only (Ed25519, SHA-256). The local store uses [`better-sqlite3`](https://www.npmjs.com/package/better-sqlite3), an **optional peer dependency**: npm does not install it with the SDK, so install it next to it (`npm install @vottunio/ai-compliance better-sqlite3`); without it, `new LedgerClient(...)` and `initStore(...)` throw an error that names the package. npm picks a `better-sqlite3` release that supports your Node version (11.x on Node 18, 12.x on Node 20, 13.x on Node 22+). The published package holds only the build output (`dist/`), the README and the license.

```ts
import { LedgerClient, initStore, newTraceId } from "@vottunio/ai-compliance";

const apiKey = process.env.VOTTUN_LEDGER_API_KEY!; // ledger:write; never written to the store, the key file or the logs
const activationId = "3f1c2a9e-...";
const storePath = "/var/lib/myagent/ledger.db";

// once per activation and machine: creates the store, writes the emitter key to <storePath>.key (mode 0600; on
// Windows the ACL is cut down to the current user with icacls) and registers it. Re-running it is a no-op.
await initStore({ apiKey, activationId, storePath });

const client = new LedgerClient({ apiKey, activationId, systemSlug: "agent-pricing", storePath, onFailure: "continue" });
const traceId = newTraceId();
const run = client.session("order-42");
let eventId = "";
try {
  run.record("agent.run_started", { input_sha256: "...", trace: { trace_id: traceId } }, { actor: "agent:pricing" });
  eventId = run.record("artifact.produced", { artifact_ref: "<sha256 of the output>", media_type: "application/json",
    size_bytes: 2048, trace: { trace_id: traceId, parent_ref: "span-2" } }, { actor: "agent:pricing" });
  run.record("decision.reviewed", { subject_ref: "<sha256 of the output>", verdict: "approved" },
    { actor: "user:usr_0123456789abcdef" });
} finally {
  run.close();                                       // session.closed with seq n + 1 and {"event_count": n}
}
await client.flush();
const receipt = await client.getReceipt(eventId);   // server receipt + local payload and salt
await client.close();
```

Everything in the Python section above applies (heartbeats, batches of 500, idempotent retries, `Retry-After`, links derived from the payload, `onFailure`, erase, the key read only to sign, what to do with a revoked key). What differs:

- `record()`, `session.close()` and `erase()` are synchronous; `initStore()`, `flush()`, `getReceipt()` and `client.close()` return promises. Uploads run on timers of the event loop (no thread) that do not keep the process alive: `await client.close()` (or `flush()`) before the process exits. Whatever is not uploaded stays in the store and goes on the next run.
- Usage errors throw `LedgerUsageError` (Python's `ValueError`); `LedgerNotInitialized` is one of them. `LedgerUnavailable`, `ReceiptNotFound` and `ReceiptNotReady` are as in Python. All extend `LedgerError`.
- Payload numbers must be integers within ±(2^53 − 1), the integers JavaScript holds exactly. `undefined`, `bigint`, `Date`, `Map` and class instances are refused rather than dropped or converted, so the canonical JSON is byte for byte the one Python and the server compute.
- Problems are logged to `options.logger` (default `console`), never with the API key or a payload. `options.fetch` takes any fetch-compatible function (default: the global `fetch`).
- Link fields and receipts keep the wire names (`trace_id`, `artifact_ref`, `leaf_hash`, ...). The TypeScript package has no verifier and no CLI: verify receipts with `vottun-ledger verify` from `sdk-python/` (a receipt the TypeScript SDK produced passes it), and `initStore()` is the equivalent of `vottun-ledger init` (either works on the same store).
- `mandateRef(mandate)` computes the `mandate_ref` an event cites.

### Agent framework integrations (OpenAI Agents SDK, Claude Agent SDK, LangChain)

Both SDKs turn an agent framework's run, tool and model callbacks into Ledger events (`agent.run_started`, `agent.run_finished`, `agent.tool_called` with `args_ref` / `result_ref` hashes, `agent.model_called` with the model and token counts), one session and one W3C trace id per run:

- OpenAI Agents SDK: a tracing processor, `LedgerTracingProcessor` (`add_trace_processor` / `addTraceProcessor`).
- Claude Agent SDK: hook callbacks, `LedgerClaudeHooks` (`hooks()` for the options, `record_message()` / `recordMessage()` for model calls, and `finish_open_runs()` / `finishOpenRuns()` in a `finally` around the stream loop, so that a stream that ends early still closes its run).
- LangChain: a callback handler, `LedgerCallbackHandler` in Python and `createLedgerCallbacks` in TypeScript.

Python: `pip install "vottun-compliance[openai-agents]"` (or `[claude-agent]`, `[langchain]`; the frameworks need Python 3.10+), and import from `vottun_compliance.ledger.integrations.<framework>`. TypeScript: the frameworks are optional peer dependencies and the integrations are exported from the package root. Arguments and results are hashed, never stored, unless you pass `capture_content=True` (then they stay in the local payload only; `client.events_by_trace(trace_id)` + `client.erase(event_id)` erase what a run captured, and `on_event=` hands you each event id as it is recorded). With the OpenAI Agents SDK, tool refs need sensitive data in its traces (otherwise they are null): install the processor with `set_trace_processors([...])` so that data goes to your store and not to OpenAI's exporter. A Ledger failure never breaks the agent; with `on_failure="block"` the Claude Agent SDK and LangChain integrations veto a tool call while the server refuses the events (a tracing processor cannot veto). Mapping, examples and the hook points checked for each framework: [`examples/ledger-agents/README.md`](examples/ledger-agents/README.md).

### MCP proxy (`mcp-proxy/`, `@vottunio/ledger-mcp-proxy` 0.1.0, not published yet)

`vottun-mcp-proxy` sits between any MCP client and a real MCP server over stdio:

```
VOTTUN_LEDGER_API_KEY=... vottun-mcp-proxy --activation-id ID --system-slug SLUG --store PATH -- <server command> [args...]
```

- **Relay**: it relays every message both ways byte for byte.
- **Recording**: it records one `agent.tool_called` per `tools/call`, with payload `{"server", "tool_name", "args_ref", "result_ref", "is_error", "duration_ms", "trace"}`. Arguments and results are hashed, never stored or uploaded. `tool_name` is `"unknown"` when the call names no tool (missing or empty `params.name`). The actor is `mcp:<server name>`; `trace` is `{trace_id, parent_ref}` from `params._meta.traceparent` when it is a valid W3C one, else `{trace_id}`, the proxy run's own trace id.
- **API key**: only from the environment.
- **Failures**: a Ledger failure never blocks or alters the relay.

Usage, the event, the guarantees and the MCP facts checked: [`mcp-proxy/README.md`](mcp-proxy/README.md).

## Watermark engine note

The watermark algorithm runs **server-side**. The SDK is an API client (it does not implement the watermark engine locally).
In `POST /v1/certify`, send `watermark=true` (default) to request server-side watermarking.

## Getting started

### Python

```bash
pip install vottun-compliance
```

```python
from vottun_compliance import VottunComplianceClient
print(VottunComplianceClient().certify_content(content="Hello world", ai_system="gpt-4o", watermark=True))
```

### TypeScript

```ts
import { VottunComplianceClient } from "@vottunio/ai-compliance";

const client = new VottunComplianceClient(); // free testnet mode

const res = await client.certifyContent({
  content: "Hello world",
  ai_system: "gpt-4o",
  watermark: true // server-side watermarking (default)
});
console.log(res);
```

## Local testing (localhost:8000)

Assuming `vottun-ai-backend` is running at `http://localhost:8000`.

### Python SDK

```bash
cd sdk-python
python3 -m pip install -r requirements.txt
python3 -m pip install -e .
```

```bash
python3 -c "
from vottun_compliance import VottunComplianceClient
client = VottunComplianceClient(base_url='http://localhost:8000/api')
cert = client.certify_content(content='Hello world', ai_system='gpt-4o', watermark=True)
cid = cert.get('cert_id') or cert.get('certificate_id')
print('cert:', cert)
print('verify:', client.verify_certificate(cid))
"
```

### TypeScript SDK

```bash
cd sdk-typescript
npm install
npm run build
```

```bash
cd sdk-typescript && node --input-type=module -e "
import { VottunComplianceClient } from './dist/index.js';
const client = new VottunComplianceClient({ baseUrl: 'http://localhost:8000/api' });
const cert = await client.certifyContent({ content: 'Hello world', ai_system: 'gpt-4o', watermark: true });
const cid = cert.cert_id ?? cert.certificate_id;
const verify = await client.verifyCertificate(cid);
console.log('cert:', cert);
console.log('verify:', verify);
"
```

## MCP server

The MCP server exposes tools:

- `certify_content`
- `verify_certificate`
- `detect_watermark`
- `get_certificate`

See `mcp-server/README.md`.

### MCP server run (localhost:8000)

```bash
cd mcp-server
npm install
AIACT50_API_BASE_URL=http://localhost:8000/api npm run start
```

Optional env vars:

```bash
# SaaS mode (API key):
AIACT50_API_BASE_URL=http://localhost:8000/api AIACT50_API_KEY=YOUR_API_KEY npm run start

# x402 pay-per-use mode (wallet private key, requires: npm install @coinbase/x402):
AIACT50_API_BASE_URL=http://localhost:8000/api AIACT50_PRIVATE_KEY=0xYOUR_KEY npm run start
```

Testing `certify_content` / `verify_certificate` / `detect_watermark` is done via any MCP-capable client (Cursor, Claude Desktop, etc.) calling those tool names.

