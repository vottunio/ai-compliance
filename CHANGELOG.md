# Changelog

## Unreleased: Ledger phase 3 final fix wave (sdk-python 0.3.2 published on PyPI on 2026-12-03; sdk-typescript 0.4.0 and ledger-mcp-proxy 0.1.0 not published yet)

### Changed (can refuse what was accepted before)
- Base URL: both SDKs (`init_store` / `initStore`, `LedgerClient`), `vottun-ledger init --base-url` and the proxy's
  `--base-url` refuse a base URL that is not `https`; plain `http` only for `localhost` / `127.0.0.1`. The TypeScript
  SDK sends `redirect: "error"` (a redirect would carry the API key elsewhere); the Python SDK never followed redirects.
- `system_slug` follows the server's slug pattern (`^[a-z0-9][a-z0-9_-]{0,49}$`), refused locally before signing,
  as the server now refuses it.
- Python: payload integers beyond +-(2^53 - 1) are refused, as the TypeScript SDK already did.

### Fixed
- Python `jsonable` (tool args/results refs) detects cycles: a container met again on its own path is `"[circular]"`,
  like TypeScript (a list holding itself twice used to grow exponentially and hang the agent). Shared vector extended.
- `training.completed` is recordable, and `decision.reviewed` accepts `source` / `external_ref`, as the server does.
- OpenAI Agents processors: `shutdown()` ends the runs still open (`agent.run_finished`, then `session.closed`).
- Proxy: the same Ledger failure (e.g. a missing key file, seen on the first call) is logged once; repeats are counted
  and logged at exit.

### Packaging
- `prepublishOnly` cleans `dist/` before building (both TS packages); 0.x framework peers/extras get a `<1` ceiling;
  the usage-event schema declares `$schema` and `$id`; `sdk-python/build/` removed.

## mcp-server 0.4.0 (not published yet)

### Added: AI Ledger tools
- Five tools next to the 11 AIACT50 ones (16 in all):
  - `record_decision` -> `POST /api/v1/ledger/decisions` (`ledger:write`): a human decision taken in another system,
    signed by Vottun as `decision.reviewed`; idempotent by `(source, external_ref)`.
  - `get_receipt` -> `GET /api/v1/ledger/receipts/{event_id}?activationId=...`.
  - `verify_receipt`: verifies a receipt locally. New module `ledger_verify.js`, a port of the Python SDK's
    `verify_receipt` (`verify.py`, `canonical.py`, `merkle.py`): same steps, step names, statuses and details, Ed25519 /
    ECDSA P-256 / HMAC from `node:crypto`, no new dependency. Key trust against `GET /api/v1/ledger/public-keys`
    (fetched without the API key, cached 5 minutes) or the `public_keys` given; `trusted_key_ids` adds more;
    `rpc_url` (local server only) checks an on-chain anchor. A receipt given as JSON text keeps big integers and
    decimals exact, like Python's `json.loads`; duplicate keys are refused, like `vottun-ledger verify`.
  - `check_mandate` -> `POST /api/v1/ledger/mandates/check` (read only).
  - `get_control_coverage` -> `GET /api/v1/compliance/coverage`. That route accepts only a dashboard JWT on the
    current server: an API key gets a 401, which the tool explains.
- API key and activation: stdio reads `VOTTUN_LEDGER_API_KEY`, `VOTTUN_ACTIVATION_ID` and `VOTTUN_LEDGER_BASE_URL`
  (https only; plain http only for localhost). The remote server reads `X-API-Key` (or `Authorization: Bearer`) and
  `X-Activation-Id` from each request: no key is kept between requests or sessions, logged or returned. In both, an
  `activation_id` argument overrides the activation. Redirects are refused (the key would follow them).
- Errors: the Ledger's refusals become tool errors (`isError: true`, `structuredContent: {error, message, status}`);
  a missing key or activation is `missing_api_key` / `missing_activation_id` and sends nothing.

### Changed
- Every tool (the 11 existing ones too) has a `title` and `readOnlyHint` / `destructiveHint` annotations.
- The server reports its package version (was a fixed `0.1.0`).
- `server.js` builds its app with the new `http_app.js` (same routes and behaviour) and logs the port it really
  listens on.

### Packaging and tests
- `files` in package.json: the package ships only the server modules, `SKILL.md` and `README.md` (not the tests).
- `mcp-server/.gitattributes` keeps the JS files LF on checkout (`core.autocrlf=true` would put a CR in the `#!` line of
  `index.js` and break `npx` on Linux and macOS).
- `npm test` (`node:test`): the JS verifier against the Python one on 89 receipts built with the Python SDK's test
  helpers (`test/fixtures/make_ledger_fixtures.py`), each tool with a mocked fetch, two remote sessions with different
  keys at the same time, and a real start of `index.js` and `server.js` listing the 16 tools.

## ledger-mcp-proxy 0.1.0 (not published yet)

### Added — MCP proxy for the AI Ledger (Ledger v2, Task 33)
- New package `mcp-proxy/` (`@vottunio/ledger-mcp-proxy`, executable `vottun-mcp-proxy`, ESM, Node 18+).
  - Usage: `vottun-mcp-proxy --activation-id ID --system-slug SLUG --store PATH -- <server command> [args...]`.
  - It launches the real MCP server as a child process (no shell) and relays stdio both ways byte for byte, in the order the chunks arrive.
  - The server's stderr goes to the proxy's stderr. The server's exit code is the proxy's.
  - SIGINT and SIGTERM are forwarded. End of input closes the server's stdin.
- One `agent.tool_called` per `tools/call` request–response pair, matched by JSON-RPC id (strings and numbers, any order):
  - Payload: `{"server", "tool_name", "args_ref", "result_ref", "is_error", "duration_ms", "trace"}`. The refs come from the SDK's `contentRef()`.
  - Actor: `mcp:<serverInfo.name>`, cut down to the actor charset, or `mcp:proxy`.
  - Trace: from a valid W3C `params._meta.traceparent`, otherwise one trace per proxy run.
  - A call never answered before the server closes is recorded with `is_error: true` and `result_ref: null`.
  - Nothing else is recorded: not `tools/list`, `resources/*`, `prompts/*` or notifications. Arguments and results are only hashed.
- The API key comes only from `VOTTUN_LEDGER_API_KEY`:
  - `--api-key` and unknown arguments are refused without echoing their values;
  - the key is removed from the server's environment.
- The Ledger never blocks or alters the relay:
  - the proxy inspects copies of the traffic, after forwarding them;
  - Ledger errors are logged with the prefix `vottun-mcp-proxy: `, without content or key;
  - a Ledger that cannot start (no key, no store, no `better-sqlite3`) gives one warning, and the relay goes on.
- Tests (`node:test`, no network): a real child MCP server (`tests/fake-mcp-server.ts`) and the SDK's fake Ledger server. They compare the bytes on both sides of the proxy.
- `mcp-proxy/README.md` records the MCP facts checked on 2026-11-19, with sources: spec 2026-07-28 stdio framing, `_meta.traceparent`, where `serverInfo` lives, and the W3C Trace Context rules.

### Notes
- `"private": true` and `"license": "UNLICENSED"` until the legal review. Publishing (Apache-2.0) is a later step.
- It depends on `@vottunio/ai-compliance` `^0.4.0`, which must be published first.

## sdk-python 0.3.2 (published on PyPI on 2026-12-03, the first PyPI release)

### Added: verifier: anchors of batched checkpoints (Ledger v2, Task 10)
- A receipt's `anchor` is now validated instead of being reported as "arrives in Phase 2". Shape (exact fields):
  `{batch_id, network, chain_id, tx_hash, block_number, batch_root, batch_proof: {leaf_index, tree_size, path},
  timestamp_token, timestamp_qualified}`. The four network fields are all null (timestamp-only anchor) or all set;
  `timestamp_token` and `timestamp_qualified` are both null or both set; an anchor has a transaction or a token.
  A malformed anchor is a `format` failure.
- Offline: `batch_proof` must lead `leaf_hash(canonical JSON of the receipt's checkpoint object)` to `batch_root`
  (RFC 6962, same helpers as the receipt's own proof). If not, the `anchor` step fails and the receipt fails.
- `--rpc URL` (`verify_receipt(..., rpc_url=...)`): for an anchor on a chain, the RPC's chain id must be
  `chain_id`, the transaction `tx_hash` must be mined in `block_number` and not reverted, it must emit
  `RootAnchored(batch_id)` with `batch_root`, and the contract's `rootOf(batch_id)` must return `batch_root`.
  `--anchor-contract ADDRESS` (`anchor_contract=`) additionally requires that contract to be the emitter; without it
  the step says the contract was not compared with the one Vottun publishes. An RPC that cannot be queried leaves
  the step `not_checked`. The RPC URL is never printed.
- `VerifyReport.anchor`: `ok` | `failed` | `not_checked`. Without `--rpc`, and for timestamp-only anchors, the step is
  `not_checked` (after the batch proof passed). The RFC 3161 token is not checked (its imprint is SHA-256 of the 32
  bytes of `batch_root`).
- The only network code of the verifier is the JSON-RPC call inside `verify._rpc_call` (httpx, imported there), used
  only with `--rpc` and an anchor on a chain.
- `SDK_VERSION` and `pyproject.toml`: 0.3.1 -> 0.3.2.

### Compatibility
- 0.3.1 and older accept any object in `anchor` without checking it (step `not_checked`), so receipts with an anchor
  still verify there; they just do not check the anchor. 0.3.2 rejects a malformed anchor that older versions let
  through. Receipts without an anchor (`"anchor": null`) report exactly the same steps as before.

## sdk-python 0.3.1 (not published yet)

### Added: verifier: consistency proofs and audit-pack checkpoints (Ledger v2, Task 18)
- `vottun_compliance.ledger.merkle.verify_consistency(old_size, new_size, old_root, new_root, proof)`: RFC 6962 / RFC 9162 consistency verification (pure stdlib plus `canonical.node_hash`; Python 3.9 compatible).
- `verify_checkpoints(checkpoints, keys)` and the command `vottun-ledger verify-checkpoints <checkpoints.json> --keys <public_keys.json>`: checks each checkpoint's log-key Ed25519 signature (same rule as the receipt's `checkpoint_signature`), that the key is a published, non-revoked `log` key, one log with growing tree sizes, and the consistency proof from the first to the last checkpoint. Prints one line per step and `RESULT: ok` or `RESULT: FAILED`; exit code 0 or 1. With fewer than two checkpoints the signatures are checked and `consistency` is `not_checked`.
- `SDK_VERSION` and `pyproject.toml`: 0.3.0 -> 0.3.1.

## sdk-python 0.3.0 and sdk-typescript 0.4.0 (not published yet)

### Added — verifier: signed approvals (Ledger v2, Task 17)
- `verify_receipt` adds an `approval` step to `mandate.approved` receipts whose payload is a passkey approval (`mandate_ref`, `nonce`, `approver`, `passkey_public_key`, `algorithm`, `credential_id`, `authenticator_data`, `client_data_json`, `signature`; binary values in base64url without padding, the key as SubjectPublicKeyInfo DER). It checks, without Vottun, that the approver's passkey (ES256 on P-256, or EdDSA on Ed25519) signed `authenticator_data || SHA-256(client_data_json)`, that the user-present and user-verified flags are set, that `client_data_json` is a `webauthn.get` whose `challenge` is base64url(SHA-256(mandate_ref || nonce)), and that the payload's `mandate_ref` and `approver` are the event's `mandate_ref` and `actor`.
- `VerifyReport.approval`: `ok`, `failed` (the step fails, so the receipt fails) or `not_checked` (no payload, content erased, a payload that fails its commitment or is not a passkey approval, or any other event type).
- Receipts of every other event type report the same steps as before.

### Added — AI Ledger integrations with agent frameworks (Ledger v2, Task 44)
- One integration per framework, in both SDKs, with the same mapping: run start/end -> `agent.run_started` / `agent.run_finished`; tool call -> `agent.tool_called` `{"tool_name", "args_ref", "result_ref", "is_error", "duration_ms"}`; model call -> `agent.model_called` `{"model", "input_tokens", "output_tokens"}`. One Ledger session and one W3C trace id per run (the framework's when it is one or carries one: OpenAI's `trace_` + 32 hex, LangChain's root run UUID; otherwise `new_trace_id()`), `parent_ref` = the parent span id (ids outside the `parent_ref` rule become `sha256:` + their SHA-256). The trace goes in `payload["trace"]`, so the links are derived as the server derives them.
  - OpenAI Agents SDK: `LedgerTracingProcessor`, a tracing processor (`add_trace_processor` / `addTraceProcessor`).
  - Claude Agent SDK: `LedgerClaudeHooks`, hook callbacks (`UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `Stop`) plus `record_message()` / `recordMessage()` for the model calls of the message stream.
  - LangChain: `LedgerCallbackHandler` (Python, a `BaseCallbackHandler`) and `createLedgerCallbacks` (TypeScript, a `CallbackHandlerMethods` object).
- `args_ref` / `result_ref`: SHA-256 of the canonical JSON (the SDK's canonical module) of the framework's value after a normalisation that canonical JSON accepts (decimals as their ECMAScript number text); plain JSON values give the same ref in Python and TypeScript. `content_ref()` / `contentRef()` recompute a ref. `capture_content=False` by default; with `True` the arguments and results go into the local payload only (never the links, the logs or the upload).
- A Ledger failure never breaks the agent: errors are caught and logged whatever `on_failure` says. With `on_failure="block"`, the Claude Agent SDK integration denies the tool call (`permissionDecision: "deny"`) and the LangChain one raises `LedgerUnavailable` from `on_tool_start` (`raise_error`), so the tool does not run, while the server refuses the events; an OpenAI Agents SDK trace processor cannot veto and logs it.
- `LedgerClient.raise_if_unavailable()` / `raiseIfUnavailable()` (the veto check: raises `LedgerUnavailable` in block mode when `record()` would refuse because the server refused for good) and `on_failure` / `onFailure` readable on the client.
- `examples/ledger-agents/README.md`: one example per framework and the hook points checked against each framework's documentation on 2026-11-19, with sources and the minimum versions.
- Tests: `sdk-python/tests/test_ledger_integrations.py` and `sdk-typescript/tests/ledgerIntegrations.test.ts`, each case once per framework with simulated framework objects (no framework installed, no network, no model call).
- `on_event(event_id, event_type, trace_id)` (TS `onEvent`) on the integrations, called after each event is recorded (a callback that raises is caught and logged), and `LedgerClient.events_by_trace(trace_id)` / `eventsByTrace(traceId)`: the local event ids of a trace, in recording order, so that `erase()` can erase what a run captured.
- Review fixes before release:
  - OpenAI Agents SDK: a function span without input or output (traces without sensitive data) gives null `args_ref` / `result_ref` and one warning per processor, instead of a constant hash of nothing.
  - Claude Agent SDK: once `record_message()` is in use, a run ends at the stream's result message, not at the Stop hook, so the turn's last model call is not lost. A message with no open run is logged.
  - Claude Agent SDK: a stopped run whose result message never came is finished at the session's next UserPromptSubmit, and a run still working is kept. `finish_open_runs()` / `finishOpenRuns()`, called in a `finally` around the stream loop, finishes the runs of a stream that ended early.

### Changed
- sdk-python 0.2.0 -> 0.3.0: extras `[openai-agents]` (`openai-agents>=0.25.0`), `[claude-agent]` (`claude-agent-sdk>=0.2.185`) and `[langchain]` (`langchain-core>=1.0.0`), each only on Python >= 3.10 (what the frameworks need); the base package still runs on Python 3.9 and imports no framework.
- sdk-typescript 0.3.0 -> 0.4.0: `@openai/agents` (>= 0.22.0), `@anthropic-ai/claude-agent-sdk` (>= 0.3.328) and `@langchain/core` (>= 1.0.0) as optional peer dependencies; the integrations import none of them.
- sdk-typescript packaging (from the Task 43 review): `better-sqlite3` moves from `optionalDependencies` to an optional peer dependency (install it yourself: `npm install better-sqlite3`; it stays a devDependency for the tests), and `files` publishes only `dist/`, `README.md` and `LICENSE` (a copy of the repository's MIT license now sits in `sdk-typescript/`).
- License unchanged: MIT.

## sdk-typescript 0.3.0 (not published yet)

### Added — AI Ledger capture SDK (Ledger v2, Task 43)
- `LedgerClient`, the TypeScript port of the Python capture SDK (Task 13) with the same surface in camelCase: `new LedgerClient({ apiKey, activationId, systemSlug, storePath, baseUrl?, onFailure?, heartbeatSeconds? })`, `client.session(id)`, `session.record(eventType, payload, { actor, mandateRef?, links? })` (synchronous, returns the `event_id`), `session.close()` (emits `session.closed` with `seq = n + 1` and `{"event_count": n}`), `client.flush()`, `client.getReceipt(id)`, `client.erase(id)`, `client.close()`, `newTraceId()`, `mandateRef(mandate)`.
- `initStore({ apiKey, activationId, storePath, keyPath? })`: the equivalent of `vottun-ledger init` (store, emitter key in a 0600 PKCS8 PEM file, ACL cut down with `icacls` on Windows, key registration). Store schema and key file are the Python SDK's: a store made by either SDK opens in the other.
- Signs on the client's servers with `node:crypto` Ed25519 and uploads only envelopes, signatures and links (batches of 500 from a background loop of timers, idempotent retries by `event_id`, `Retry-After`, `system.heartbeat` every `heartbeatSeconds`); payload and salt stay in the local store. `onFailure` "continue" / "block" as in Python.
- Canonical JSON with the Python and backend bytes (keys sorted by code point, Python's escapes); decimals, integers beyond ±(2^53 − 1) and non-JSON values (`undefined`, `bigint`, `Date`, class instances) are refused.
- Links derived from the payload like the backend's `links_from_payload`; explicit links that contradict it are refused before anything is stored.
- Errors: `LedgerError`, `LedgerUsageError` (Python's `ValueError`), `LedgerUnavailable`, `LedgerNotInitialized`, `ReceiptNotFound`, `ReceiptNotReady`.
- `src/ledger/` (`client.ts`, `store.ts`, `envelope.ts`, `canonical.ts`, `merkle.ts`, `errors.ts`), exported from `src/index.ts` next to `VottunComplianceClient` (unchanged).
- Tests: `npm test` (built-in `node:test`, compiled to `build/`): the shared vectors (`tests/vectors/ledger_v1_vectors.json`, byte-identical to the backend fixture), a port of the Python fake Ledger server, the round trip, concurrent writers on one store, no real network.

### Changed
- Version 0.2.1 → 0.3.0 (license unchanged: MIT). `engines.node >= 18`.
- `better-sqlite3` (`^11 || ^12 || ^13`) in `optionalDependencies`; `@types/node` 18 in `devDependencies` (the sources compile against the Node 18 API). No new runtime dependency.

## sdk-python 0.2.0 (not published yet)

### Added — AI Ledger capture SDK (Ledger v2, Task 13)
- `vottun_compliance.ledger.LedgerClient`: signs events with the client company's own Ed25519 key, stores them (payload and salt included) in a local SQLite file and uploads only envelopes, signatures and links to the Ledger external API (`/api/v1/ledger/events`) from a background thread: batches of up to 500, idempotent retries by `event_id`, `Retry-After` honoured, `system.heartbeat` every `heartbeat_seconds`.
- `client.session(id)` with `record(...) -> event_id` and `close()` (emits `session.closed` with `seq = n + 1` and `{"event_count": n}`); `client.flush()`, `client.get_receipt(event_id)` (server receipt + local payload and salt, checkable with `verify_receipt`), `client.erase(event_id)`; `new_trace_id()`.
- `on_failure="continue"` (logs and retries) or `"block"` (`LedgerUnavailable` when the local store fails or the server refused for good).
- Links derived from the payload exactly like the backend (`payload["trace"]`, artifact contract of `artifact.produced` / `decision.reviewed`); explicit links that contradict the payload are refused before anything is stored.
- `vottun-ledger init --activation-id ID --store PATH`: creates the store, writes the emitter key with mode 0600 (on Windows the ACL is reduced to the current user with `icacls`) and registers it; the API key comes only from `VOTTUN_LEDGER_API_KEY`. The CLI never echoes unrecognised arguments.
- The emitter key is read only to sign: `flush()`, `get_receipt()` and `erase()` work on a store whose key file is missing. A revoked key is never replaced in an existing store: the message says to create a new store and keep the old key file.
- `ledger/envelope.py` (envelope v1, commitment, `log_ref`, `session_ref`, `mandate_ref`, links rules) and `ledger/store.py` (SQLite store).

### Changed
- Version 0.1.0 → 0.2.0 (license unchanged: MIT).
- `tests/vectors/ledger_v1_vectors.json` is byte-identical to the backend fixture again (the working copy had CRLF line endings; same content and same git blob).
- The verifier's no-network import test skips `client.py`, the one module that talks to the network; a new test checks that the verifier modules never import it at module level.

## Unreleased

### Changed — PR review (wrap auth + multipart x402 + list filters)
- **sdk-typescript**: `requestMultipart()` now retries on 402 with x402 signing (same as `request()`); `wrapContent()` allows testnet without credentials (matches `certifyContent`)
- **sdk-python**: `wrap_content()` allows testnet without credentials; `list_certificates()` gains `configuration` / `marking_mode` / `anchor_mode` filters
- **mcp-server**: `wrap_content` description documents testnet cap + production auth; multipart requests support x402 retry
- Removed committed `.DS_Store` (already in `.gitignore`)

### Added — Phase 4 audit (SDK)
- **sdk-typescript** / **sdk-python**: `getAuditCoverage`, `sampleAudit`, `auditExport`, `getInclusionProof`

### Added — AI Act 50 Phase 3 (SDK + MCP)
- **sdk-typescript**: `wrapContent()`, unified `detect()`, `getCompositionRecord()`; Phase 3 types (`marking_mode`, `anchor_mode`, `ingredients`, `VottunDetectResponse`, etc.)
- **sdk-python**: `wrap_content()`, `detect()` (text or image), `get_composition_record()`; explicit `ingredients` / config params on `certify_content`
- **mcp-server**: `wrap_content` tool, `get_composition_record` tool; `certify_content` gains `ingredients` + config fields; `detect_watermark` supports image base64 + Phase 3 response fields

### Added

### Added
- Sprint 3 framework integration examples (LangChain, CrewAI/AutoGen skeleton, LangGraph).
- CI workflow for SDK build/compile checks.
- MCP server dependency fix (`zod`).
- Listing/documentation templates scaffold under `docs/` (Sprint 3 prep).

