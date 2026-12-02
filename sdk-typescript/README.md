# Vottun AI Compliance TypeScript SDK

## Install

This is a workspace package. In a real publish workflow, you would install `@vottunio/ai-compliance`.

## Usage (free testnet mode)

```ts
import { VottunComplianceClient } from "@vottunio/ai-compliance";

const client = new VottunComplianceClient();

const res = await client.certifyContent({
  content: "Hello world",
  ai_system: "gpt-4o"
});

console.log(res);
```

## Usage (paid/mainnet mode)

```ts
const client = new VottunComplianceClient({ apiKey: "YOUR_API_KEY" });

const cert = await client.certifyContent({
  content: "Hello world",
  ai_system: "gpt-4o"
});

const detail = await client.getCertificate(cert.certificate_id ?? cert.cert_id);
console.log(detail);
```

## API base URL

Default: `https://app.aiact50.com/api` (endpoints are under `/v1/*`).

## Runtime requirement

Default implementation uses `fetch` (Node 18+).

## Local testing (localhost:8000)

Assuming `vottun-ai-backend` is running at `http://localhost:8000`.

```bash
cd ..
cd sdk-typescript
npm install
npm run build
```

```bash
node --input-type=module -e "
import { VottunComplianceClient } from './dist/index.js';
const client = new VottunComplianceClient({ baseUrl: 'http://localhost:8000/api' });
const cert = await client.certifyContent({ content: 'Hello world', ai_system: 'gpt-4o', watermark: true });
const cid = cert.cert_id ?? cert.certificate_id;
const verify = await client.verifyCertificate(cid);
console.log('cert:', cert);
console.log('verify:', verify);
"
```


## AI Ledger capture SDK

`LedgerClient` records your agents' events on your own servers: it signs each event with your Ed25519 key, keeps the payload and its salt in a local SQLite store and sends Vottun only the signed envelope, its signature and its links. It needs Node 18+ and `better-sqlite3`, an optional peer dependency that you install yourself: `npm install @vottunio/ai-compliance better-sqlite3`.

```ts
import { LedgerClient, initStore } from "@vottunio/ai-compliance";

await initStore({ apiKey, activationId, storePath: "/var/lib/myagent/ledger.db" }); // once: key + registration
const client = new LedgerClient({ apiKey, activationId, systemSlug: "agent-pricing", storePath: "/var/lib/myagent/ledger.db" });
const eventId = client.session("order-42").record("agent.run_started", { step: 1 }, { actor: "agent:pricing" });
await client.flush();
console.log(await client.getReceipt(eventId));
await client.close();
```

See the repository README ("Capture SDK (TypeScript)") for the full guide.

### Agent framework integrations

`LedgerTracingProcessor` (OpenAI Agents SDK), `LedgerClaudeHooks` (Claude Agent SDK) and `createLedgerCallbacks` (LangChain.js) turn a framework's run, tool and model callbacks into Ledger events. The frameworks are optional peer dependencies (`@openai/agents`, `@anthropic-ai/claude-agent-sdk`, `@langchain/core`); this package imports none of them. See [`examples/ledger-agents/README.md`](../examples/ledger-agents/README.md).

## Tests

```bash
npm install
npm test        # compiles src + tests to build/ and runs them with node:test; no network
```
