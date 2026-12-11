# Vottun AI Compliance MCP Server

MCP server (`vottun-ai-compliance-mcp`) with 16 tools: 11 for AI Act Article 50 content certification and 5 for the
AI Ledger. Every tool carries a `title` and `readOnlyHint` / `destructiveHint` annotations.

## AIACT50 tools (`https://app.aiact50.com/api`)

| Tool | Endpoint | Auth |
| --- | --- | --- |
| `certify_content` | `POST /v1/certify` | API key or x402 |
| `certify_batch` | `POST /v1/batch` | API key or x402 |
| `verify_certificate` | `GET /v1/verify/{id_or_hash}` | public |
| `detect_watermark` | `POST /v1/detect` | public |
| `wrap_content` | `POST /v1/wrap` | testnet cap, API key or x402 |
| `get_composition_record` | `GET /v1/composition/{cert_id}` | |
| `get_inclusion_proof` | `GET /v1/audit/inclusion-proof/{cert_id}` | API key |
| `get_audit_coverage` | `GET /v1/audit/coverage` | API key |
| `sample_audit` | `POST /v1/audit/sampling` | API key |
| `audit_export` | `GET /v1/audit/export` | API key |
| `get_certificate` | `GET /v1/certs/{cert_id}` | API key |

## AI Ledger tools (`https://app.aiact50.com`)

| Tool | Endpoint | Needs |
| --- | --- | --- |
| `record_decision` | `POST /api/v1/ledger/decisions` | Ledger API key with `ledger:write` |
| `get_receipt` | `GET /api/v1/ledger/receipts/{event_id}` | Ledger API key (`ledger:read`) |
| `verify_receipt` | runs locally (fetches `GET /api/v1/ledger/public-keys`, public) | nothing with a receipt; the key with an `event_id` |
| `check_mandate` | `POST /api/v1/ledger/mandates/check` | Ledger API key (`ledger:read`) |
| `get_control_coverage` | `GET /api/v1/compliance/coverage` | see the note below |

- `record_decision`: a person approved, rejected or changed something (its SHA-256) in ServiceNow, Jira, Teams, Slack
  or an API; Vottun signs it as a `decision.reviewed` event. Idempotent by `(source, external_ref)`.
- `get_receipt`: the receipt of one event (envelope, signatures, checkpoint, inclusion proof, anchor, links), without
  payload.
- `verify_receipt`: the receipt verifier of the Python SDK (`vottun-ledger verify`) ported to JavaScript
  (`ledger_verify.js`): same steps, step names, statuses (`pass` / `fail` / `not_checked` / `unavailable`) and details.
  `key_trust` compares the receipt's keys with every key Vottun publishes (in use and retired), fetched or passed as
  `public_keys`; `trusted_key_ids` adds your own (a log in client mode is signed with your emitter key, which Vottun
  never publishes). `rpc_url` checks an on-chain anchor, in the local server only. Pass the receipt as JSON text to keep
  big integers and decimals exact.
- `check_mandate`: whether an action is inside the current mandate of an AI system (read only).
- `get_control_coverage`: per control of ISO/IEC 42001, the AI Act or NIST AI RMF, whether the Ledger holds evidence.
  On the current Ledger server this route accepts only a dashboard login (JWT, role `compliance_officer`, `admin` or
  `super_admin`), so a Ledger API key gets a 401; the tool says so.

Refusals of the Ledger come back as tool errors (`isError: true`) with `structuredContent: {error, message, status}`,
`error` being the Ledger's code (`receipt_not_ready`, `missing_permission`, `validation_error`...). A missing key is
`missing_api_key`, a missing activation `missing_activation_id`: nothing is sent.

### API key and activation

- **Local (stdio, `npx -y vottun-ai-compliance-mcp`)**: environment variables, read once at start.
  - `VOTTUN_LEDGER_API_KEY`: the Ledger API key (sent as `X-API-Key`).
  - `VOTTUN_ACTIVATION_ID`: the activation (uuid).
  - `VOTTUN_LEDGER_BASE_URL` (optional): default `https://app.aiact50.com`; https only (plain http only for
    `localhost` / `127.0.0.1`).
- **Remote (Streamable HTTP, `https://mcp.aiact50.com/mcp`)**: per request, from the headers of each MCP request.
  - `X-API-Key: <key>` (or `Authorization: Bearer <key>`).
  - `X-Activation-Id: <uuid>`.
  - The server keeps no key between requests or sessions, never logs one and never returns one. Its Ledger base URL
    comes only from its own `VOTTUN_LEDGER_BASE_URL`.
- In both, a tool argument `activation_id` overrides the activation for that call (the Ledger checks it belongs to the
  key's client).

Example (Claude Desktop / any stdio client):

```json
{
  "mcpServers": {
    "aiact50": {
      "command": "npx",
      "args": ["-y", "vottun-ai-compliance-mcp"],
      "env": {
        "VOTTUN_LEDGER_API_KEY": "<your Ledger API key>",
        "VOTTUN_ACTIVATION_ID": "<your activation uuid>"
      }
    }
  }
}
```

## Run (stdio / local clients)

```bash
cd mcp-server
npm install
npm run start
```

## Run (Streamable HTTP)

```bash
cd mcp-server
npm install
PORT=3001 npm run start:http
```

MCP endpoint: `http://localhost:3001/mcp` (`GET`, `POST`, `DELETE` for Streamable HTTP sessions). `ALLOWED_HOSTS`
(comma separated) lists the accepted `Host` names (default `localhost,127.0.0.1,[::1]`).

## Environment variables

- `AIACT50_API_BASE_URL` (optional) default: `https://app.aiact50.com/api`
- `AIACT50_API_KEY` (optional, but required for `get_certificate` and the audit tools)
- `AIACT50_PRIVATE_KEY` (optional) wallet private key for x402 pay-per-use mode (requires `@coinbase/x402`)
- `SMITHERY_API_KEY` (optional alias used by `smithery.yaml`, mapped as API key)
- `VOTTUN_LEDGER_API_KEY`, `VOTTUN_ACTIVATION_ID`, `VOTTUN_LEDGER_BASE_URL`: AI Ledger tools (stdio; see above)
- `PORT`, `ALLOWED_HOSTS`: HTTP server

## Tests

```bash
cd mcp-server
npm test
```

- `test/ledger_verify.test.js`: the JS verifier against the Python one on the receipts of
  `test/fixtures/ledger_cross_check.json` (built with the Python SDK's test helpers by
  `py -3.10 test/fixtures/make_ledger_fixtures.py`; `--check` re-runs Python on them), plus the shared vectors.
- `test/ledger_tools.test.js`: each Ledger tool with a mocked fetch (URL, method, `X-API-Key`, body, errors).
- `test/remote_sessions.test.js`: two remote sessions with different keys at the same time.
- `test/start.test.js`: starts `node index.js` and `node server.js` and lists the 16 tools.
