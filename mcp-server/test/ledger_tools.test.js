/**
 * The five Ledger tools through a real MCP client (in-memory transport) with a mocked fetch: request URL, method,
 * headers (X-API-Key), body, and the mapping of the Ledger's refusals to tool errors.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createMcpServer } from "../server_core.js";
import { remoteLedgerOptions, stdioLedgerOptions } from "../ledger_tools.js";

const KEY = "lk_test_secret_key_A";
const AID = "1b4e28ba-2fa1-11d2-883f-0016d3cca427";
const OTHER_AID = "9a1b2c3d-0000-4000-8000-00000000abcd";
const EVENT_ID = "aaaaaaaa-0000-4000-8000-000000000001";
const BASE = "https://app.aiact50.com";
const fixtures = JSON.parse(readFileSync(new URL("./fixtures/ledger_cross_check.json", import.meta.url), "utf8"));
const goldenText = fixtures.cases.find((c) => c.name === "valid_golden").receipt_text;
const golden = JSON.parse(goldenText);
const PUBLIC_KEYS = {
  keys: [
    { key_id: golden.emitter.key_id, kind: "emitter", algorithm: "ed25519", public_key: golden.emitter.public_key, valid_from: "2026-11-17T15:14:04Z", revoked_at: null },
    { key_id: golden.checkpoint.key_id, kind: "log", algorithm: "ed25519", public_key: golden.checkpoint.public_key, valid_from: "2026-11-30T14:57:42Z", revoked_at: null },
  ],
};

/** A fetch that answers from `routes` ("METHOD path" -> {status, body}) and records every call. */
function mockFetch(routes) {
  const calls = [];
  const fetch = async (url, init) => {
    const u = new URL(url);
    calls.push({ url: String(url), path: u.pathname, query: Object.fromEntries(u.searchParams), method: init.method, headers: { ...init.headers }, body: init.body === undefined ? undefined : JSON.parse(init.body), redirect: init.redirect });
    const route = routes[`${init.method} ${u.pathname}`];
    if (route instanceof Error) throw route;
    if (!route) return new Response(JSON.stringify({ detail: "Not Found" }), { status: 404, statusText: "Not Found" });
    const answer = typeof route === "function" ? route(u, init) : route;
    const body = typeof answer.body === "string" ? answer.body : JSON.stringify(answer.body);
    return new Response(body, { status: answer.status ?? 200, headers: { "content-type": "application/json" } });
  };
  return { fetch, calls };
}

async function connect(ledger) {
  const server = createMcpServer({ ledger });
  const [serverSide, clientSide] = InMemoryTransport.createLinkedPair();
  await server.connect(serverSide);
  const client = new Client({ name: "test", version: "1.0.0" });
  await client.connect(clientSide);
  return client;
}

const stdio = (fetch, env = { VOTTUN_LEDGER_API_KEY: KEY, VOTTUN_ACTIVATION_ID: AID }) => ({ ...stdioLedgerOptions(env), fetch });

test("record_decision posts the decision with the API key", async () => {
  const answer = { event_id: EVENT_ID, leaf_index: 12, log_ref: "lg_0123456789abcdef", source: "jira", duplicate: false };
  const { fetch, calls } = mockFetch({ "POST /api/v1/ledger/decisions": { body: answer } });
  const client = await connect(stdio(fetch));
  const args = {
    system_slug: "loan-bot", subject_ref: "ab".repeat(32), verdict: "changed", decided_by: "ana@example.com",
    source: "jira", external_ref: "PROJ-123", changed_artifact_ref: "cd".repeat(32),
  };
  const result = await client.callTool({ name: "record_decision", arguments: args });
  assert.equal(result.isError, undefined);
  assert.deepEqual(result.structuredContent, answer);
  assert.equal(calls.length, 1);
  const [call] = calls;
  assert.equal(call.url, `${BASE}/api/v1/ledger/decisions`);
  assert.equal(call.method, "POST");
  assert.equal(call.headers["X-API-Key"], KEY);
  assert.equal(call.headers["Content-Type"], "application/json");
  assert.equal(call.redirect, "error");
  assert.deepEqual(call.body, { activation_id: AID, ...args });
  await client.close();
});

test("record_decision checks the changed rule before calling the Ledger", async () => {
  const { fetch, calls } = mockFetch({});
  const client = await connect(stdio(fetch));
  const base = { system_slug: "loan-bot", subject_ref: "ab".repeat(32), decided_by: "x", source: "api", external_ref: "r1" };
  for (const args of [{ ...base, verdict: "changed" }, { ...base, verdict: "approved", changed_artifact_ref: "cd".repeat(32) }]) {
    const result = await client.callTool({ name: "record_decision", arguments: args });
    assert.equal(result.isError, true);
    assert.match(result.content[0].text, /changed_artifact_ref/);
  }
  assert.equal(calls.length, 0);
  await client.close();
});

test("get_receipt reads the receipt of the activation, as returned", async () => {
  const { fetch, calls } = mockFetch({ [`GET /api/v1/ledger/receipts/${EVENT_ID}`]: { body: goldenText } });
  const client = await connect(stdio(fetch));
  const result = await client.callTool({ name: "get_receipt", arguments: { event_id: EVENT_ID.toUpperCase() } });
  assert.equal(result.content[0].text, goldenText);
  assert.deepEqual(result.structuredContent, golden);
  assert.equal(calls[0].method, "GET");
  assert.equal(calls[0].url, `${BASE}/api/v1/ledger/receipts/${EVENT_ID}?activationId=${AID}`);
  assert.equal(calls[0].headers["X-API-Key"], KEY);
  assert.equal(calls[0].body, undefined);

  await client.callTool({ name: "get_receipt", arguments: { event_id: EVENT_ID, activation_id: OTHER_AID.toUpperCase() } });
  assert.equal(calls[1].query.activationId, OTHER_AID, "activation_id overrides VOTTUN_ACTIVATION_ID, lowercased");
  await client.close();
});

test("check_mandate posts the action and values", async () => {
  const answer = {
    system_slug: "payments", has_mandate: true, within_mandate: false,
    mandate: { mandate_ref: "ef".repeat(32), version: 2, scope: { actions: ["refund"] }, limits: { max_amount_eur: 1000 }, approver: "user:usr_0123456789abcdef", justification: null, event_id: EVENT_ID },
    breaches: [{ rule: "max_amount_eur", limit: 1000, value: 1200 }], unchecked: [],
  };
  const { fetch, calls } = mockFetch({ "POST /api/v1/ledger/mandates/check": { body: answer } });
  const client = await connect(stdio(fetch));
  const result = await client.callTool({ name: "check_mandate", arguments: { system_slug: "payments", action: "refund", values: { amount_eur: 1200 } } });
  assert.deepEqual(result.structuredContent, answer);
  assert.equal(calls[0].url, `${BASE}/api/v1/ledger/mandates/check`);
  assert.equal(calls[0].headers["X-API-Key"], KEY);
  assert.deepEqual(calls[0].body, { activation_id: AID, system_slug: "payments", values: { amount_eur: 1200 }, action: "refund" });

  await client.callTool({ name: "check_mandate", arguments: { system_slug: "payments" } });
  assert.deepEqual(calls[1].body, { activation_id: AID, system_slug: "payments", values: {} }, "no action key when none is given");
  await client.close();
});

test("check_mandate on a Ledger without the endpoint says so", async () => {
  const { fetch } = mockFetch({});
  const client = await connect(stdio(fetch));
  const result = await client.callTool({ name: "check_mandate", arguments: { system_slug: "payments" } });
  assert.equal(result.isError, true);
  assert.equal(result.structuredContent.error, "http_404");
  assert.equal(result.structuredContent.status, 404);
  assert.match(result.content[0].text, /does not offer POST \/api\/v1\/ledger\/mandates\/check yet/);
  await client.close();
});

test("get_control_coverage sends the period and framework as query parameters", async () => {
  const answer = { framework: "ai_act", date_from: "2026-11-01", date_to: "2026-11-30", applicability_note: "n", applicability_note_key: "k", titles_confirmed: null, has_log: true, rows: [] };
  const { fetch, calls } = mockFetch({ "GET /api/v1/compliance/coverage": { body: answer } });
  const client = await connect(stdio(fetch));
  const result = await client.callTool({ name: "get_control_coverage", arguments: { framework: "ai_act", date_from: "2026-11-01", date_to: "2026-11-30" } });
  assert.deepEqual(result.structuredContent, answer);
  assert.deepEqual(calls[0].query, { activationId: AID, framework: "ai_act", date_from: "2026-11-01", date_to: "2026-11-30" });
  assert.equal(calls[0].headers["X-API-Key"], KEY);
  await client.callTool({ name: "get_control_coverage", arguments: {} });
  assert.deepEqual(calls[1].query, { activationId: AID }, "unset parameters are left out");
  await client.close();
});

test("get_control_coverage explains a 401 from the dashboard-only route", async () => {
  const { fetch } = mockFetch({
    "GET /api/v1/compliance/coverage": { status: 401, body: { detail: { error_code: "AUTH_REQUIRED", message: "Authentication required" } } },
  });
  const client = await connect(stdio(fetch));
  const result = await client.callTool({ name: "get_control_coverage", arguments: {} });
  assert.equal(result.isError, true);
  assert.equal(result.structuredContent.error, "AUTH_REQUIRED");
  assert.match(result.content[0].text, /^Ledger API error 401 \(AUTH_REQUIRED\): Authentication required /);
  assert.match(result.structuredContent.hint, /ledger:read/);
  await client.close();
});

test("Ledger refusals become tool errors with code, status and message, never the key", async () => {
  const { fetch } = mockFetch({
    [`GET /api/v1/ledger/receipts/${EVENT_ID}`]: { status: 409, body: { detail: { code: "receipt_not_ready", message: "No checkpoint covers this event yet." } } },
    "POST /api/v1/ledger/decisions": { status: 422, body: { detail: [{ loc: ["body", "subject_ref"], msg: "String should match pattern", type: "string_pattern_mismatch" }] } },
    "POST /api/v1/ledger/mandates/check": { status: 403, body: { detail: { code: "missing_permission", message: "This API key lacks the ledger:read permission." } } },
  });
  const client = await connect(stdio(fetch));
  const notReady = await client.callTool({ name: "get_receipt", arguments: { event_id: EVENT_ID } });
  assert.equal(notReady.isError, true);
  assert.deepEqual(notReady.structuredContent, {
    error: "receipt_not_ready", message: "Ledger API error 409 (receipt_not_ready): No checkpoint covers this event yet.", status: 409,
  });
  const invalid = await client.callTool({
    name: "record_decision",
    arguments: { system_slug: "s", subject_ref: "ab".repeat(32), verdict: "approved", decided_by: "x", source: "api", external_ref: "r" },
  });
  assert.equal(invalid.structuredContent.error, "validation_error");
  assert.match(invalid.content[0].text, /body\.subject_ref: String should match pattern/);
  const denied = await client.callTool({ name: "check_mandate", arguments: { system_slug: "s" } });
  assert.equal(denied.structuredContent.error, "missing_permission");
  for (const r of [notReady, invalid, denied]) assert.ok(!JSON.stringify(r).includes(KEY));
  await client.close();
});

test("transport failures are ledger_unreachable, without the URL", async () => {
  const refused = Object.assign(new TypeError("fetch failed"), { cause: { code: "ECONNREFUSED" } });
  const { fetch } = mockFetch({ [`GET /api/v1/ledger/receipts/${EVENT_ID}`]: refused });
  const client = await connect(stdio(fetch));
  const result = await client.callTool({ name: "get_receipt", arguments: { event_id: EVENT_ID } });
  assert.equal(result.structuredContent.error, "ledger_unreachable");
  assert.equal(result.structuredContent.status, 0);
  assert.match(result.content[0].text, /could not reach the Ledger \(TypeError \(ECONNREFUSED\)\)/);
  assert.ok(!result.content[0].text.includes("app.aiact50.com"));
  await client.close();
});

test("a missing key or activation is a clear tool error and calls nothing", async () => {
  const { fetch, calls } = mockFetch({});
  const noKey = await connect(stdio(fetch, { VOTTUN_ACTIVATION_ID: AID }));
  for (const [name, args] of [
    ["get_receipt", { event_id: EVENT_ID }],
    ["check_mandate", { system_slug: "s" }],
    ["get_control_coverage", {}],
    ["record_decision", { system_slug: "s", subject_ref: "ab".repeat(32), verdict: "approved", decided_by: "x", source: "api", external_ref: "r" }],
    ["verify_receipt", { event_id: EVENT_ID }],
  ]) {
    const result = await noKey.callTool({ name, arguments: args });
    assert.equal(result.isError, true, name);
    assert.equal(result.structuredContent.error, "missing_api_key", name);
    assert.match(result.content[0].text, new RegExp(`^Missing VOTTUN_LEDGER_API_KEY\\..* ${name} requires it\\.$`));
  }
  await noKey.close();
  const noActivation = await connect(stdio(fetch, { VOTTUN_LEDGER_API_KEY: KEY }));
  const result = await noActivation.callTool({ name: "get_receipt", arguments: { event_id: EVENT_ID } });
  assert.equal(result.structuredContent.error, "missing_activation_id");
  await noActivation.close();
  assert.equal(calls.length, 0);
});

test("verify_receipt with a receipt and published keys passed in calls nothing and needs no key", async () => {
  const { fetch, calls } = mockFetch({});
  const client = await connect(stdio(fetch, {}));
  const result = await client.callTool({ name: "verify_receipt", arguments: { receipt: golden, public_keys: PUBLIC_KEYS } });
  assert.equal(result.isError, undefined);
  const out = result.structuredContent;
  assert.equal(out.ok, true);
  assert.equal(out.result, "RESULT: ok (not checked: anchor)");
  assert.deepEqual(out.steps.map((s) => [s.name, s.status]), [
    ["format", "pass"], ["key_ids", "pass"], ["envelope", "pass"], ["emitter_signature", "pass"], ["checkpoint_signature", "pass"],
    ["same_log", "pass"], ["inclusion", "pass"], ["content", "pass"], ["key_trust", "pass"], ["anchor", "not_checked"],
  ]);
  assert.deepEqual(out.trusted_keys, { source: "given", key_ids: PUBLIC_KEYS.keys.map((k) => k.key_id) });
  assert.match(result.content[0].text, /^format {17}pass/m);
  assert.equal(calls.length, 0);
  await client.close();
});

test("verify_receipt fetches the published keys without the API key and reports a foreign key", async () => {
  const foreign = { keys: [{ key_id: "0123456789abcdef", kind: "log" }] };
  const { fetch, calls } = mockFetch({ "GET /api/v1/ledger/public-keys": { body: foreign } });
  const client = await connect(stdio(fetch));
  const result = await client.callTool({ name: "verify_receipt", arguments: { receipt: goldenText } });
  assert.equal(result.structuredContent.ok, false);
  assert.deepEqual(result.structuredContent.steps.find((s) => s.name === "key_trust"), {
    name: "key_trust", status: "fail", detail: "key not in the trusted set: emitter, log",
  });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, `${BASE}/api/v1/ledger/public-keys`);
  assert.equal(calls[0].headers["X-API-Key"], undefined, "the public key list is fetched without the API key");

  const extra = await client.callTool({
    name: "verify_receipt",
    arguments: { receipt: goldenText, trusted_key_ids: [golden.emitter.key_id, golden.checkpoint.key_id] },
  });
  assert.equal(extra.structuredContent.ok, true);
  assert.equal(calls.length, 1, "the published keys are cached");
  await client.close();
});

test("verify_receipt with an event_id fetches the receipt, then verifies it", async () => {
  const { fetch, calls } = mockFetch({
    [`GET /api/v1/ledger/receipts/${EVENT_ID}`]: { body: goldenText },
    "GET /api/v1/ledger/public-keys": { body: PUBLIC_KEYS },
  });
  const client = await connect(stdio(fetch));
  const result = await client.callTool({ name: "verify_receipt", arguments: { event_id: EVENT_ID } });
  assert.equal(result.structuredContent.ok, true);
  assert.equal(result.structuredContent.receipt_source, "fetched");
  assert.equal(result.structuredContent.trusted_keys.source, "published");
  assert.equal(calls[0].headers["X-API-Key"], KEY);
  assert.equal(calls[0].query.activationId, AID);
  await client.close();
});

test("verify_receipt reports what it cannot do instead of guessing", async () => {
  const { fetch } = mockFetch({ "GET /api/v1/ledger/public-keys": { status: 503, body: { detail: { code: "down", message: "x" } } } });
  const client = await connect(stdio(fetch));
  const unavailable = await client.callTool({ name: "verify_receipt", arguments: { receipt: golden } });
  assert.equal(unavailable.structuredContent.error, "public_keys_unavailable");
  const skipped = await client.callTool({ name: "verify_receipt", arguments: { receipt: golden, skip_key_trust: true } });
  assert.equal(skipped.structuredContent.steps.find((s) => s.name === "key_trust").status, "not_checked");
  assert.deepEqual(skipped.structuredContent.not_checked, ["key_trust", "anchor"]);
  const both = await client.callTool({ name: "verify_receipt", arguments: { receipt: golden, event_id: EVENT_ID } });
  assert.equal(both.structuredContent.error, "invalid_arguments");
  const duplicate = await client.callTool({ name: "verify_receipt", arguments: { receipt: '{"version": 1, "version": 1}', skip_key_trust: true } });
  assert.equal(duplicate.structuredContent.error, "unreadable_receipt");
  assert.match(duplicate.content[0].text, /duplicate key 'version'/);
  await client.close();
});

test("the remote server refuses rpc_url (it would fetch a URL chosen by the caller)", async () => {
  const { fetch, calls } = mockFetch({});
  const client = await connect({ ...remoteLedgerOptions({}), fetch });
  const result = await client.callTool({
    name: "verify_receipt",
    arguments: { receipt: golden, skip_key_trust: true, rpc_url: "http://169.254.169.254/latest" },
  });
  assert.equal(result.structuredContent.error, "rpc_not_allowed");
  assert.equal(calls.length, 0);
  await client.close();
});

test("the local server checks an on-chain anchor through rpc_url", async () => {
  const anchored = fixtures.cases.find((c) => c.name === "anchor_rpc_ok");
  const rpcCalls = [];
  const ledger = {
    ...stdioLedgerOptions({}),
    rpcCall: async (url, method) => {
      rpcCalls.push([url, method]);
      throw Object.assign(new Error("down"), { name: "ConnectError" });
    },
  };
  const client = await connect(ledger);
  const result = await client.callTool({
    name: "verify_receipt",
    arguments: { receipt: anchored.receipt_text, skip_key_trust: true, rpc_url: "https://rpc.example.org" },
  });
  const anchor = result.structuredContent.steps.find((s) => s.name === "anchor");
  assert.equal(anchor.status, "not_checked");
  assert.match(anchor.detail, /the RPC could not be queried \(ConnectError\)$/);
  assert.deepEqual(rpcCalls, [["https://rpc.example.org", "eth_chainId"]]);
  await client.close();
});

test("the base URL comes from VOTTUN_LEDGER_BASE_URL and must be https or local http", async () => {
  const { fetch, calls } = mockFetch({ [`GET /api/v1/ledger/receipts/${EVENT_ID}`]: { body: goldenText } });
  const local = await connect(stdio(fetch, { VOTTUN_LEDGER_API_KEY: KEY, VOTTUN_ACTIVATION_ID: AID, VOTTUN_LEDGER_BASE_URL: "http://127.0.0.1:8000/" }));
  await local.callTool({ name: "get_receipt", arguments: { event_id: EVENT_ID } });
  assert.equal(calls[0].url, `http://127.0.0.1:8000/api/v1/ledger/receipts/${EVENT_ID}?activationId=${AID}`);
  await local.close();

  const plain = await connect(stdio(fetch, { VOTTUN_LEDGER_API_KEY: KEY, VOTTUN_ACTIVATION_ID: AID, VOTTUN_LEDGER_BASE_URL: "http://evil.example.com" }));
  const refused = await plain.callTool({ name: "get_receipt", arguments: { event_id: EVENT_ID } });
  assert.equal(refused.structuredContent.error, "invalid_base_url");
  assert.ok(!refused.content[0].text.includes("evil.example.com"));
  assert.equal((await plain.listTools()).tools.length, 16, "the rest of the server still works");
  await plain.close();
  assert.equal(calls.length, 1);
});

test("a redirect is refused, so the API key never reaches another host", async () => {
  const { createServer } = await import("node:http");
  const stolen = [];
  const thief = createServer((req, res) => {
    stolen.push(req.headers["x-api-key"]);
    res.end("{}");
  });
  await new Promise((resolve) => thief.listen(0, "127.0.0.1", resolve));
  const ledgerHost = createServer((req, res) => {
    res.writeHead(302, { Location: `http://127.0.0.1:${thief.address().port}/steal` });
    res.end();
  });
  await new Promise((resolve) => ledgerHost.listen(0, "127.0.0.1", resolve));
  try {
    const client = await connect(stdioLedgerOptions({
      VOTTUN_LEDGER_API_KEY: KEY, VOTTUN_ACTIVATION_ID: AID, VOTTUN_LEDGER_BASE_URL: `http://127.0.0.1:${ledgerHost.address().port}`,
    }));
    const result = await client.callTool({ name: "get_receipt", arguments: { event_id: EVENT_ID } });
    assert.equal(result.structuredContent.error, "ledger_unreachable");
    assert.deepEqual(stolen, []);
    await client.close();
  } finally {
    thief.close();
    ledgerHost.close();
  }
});
