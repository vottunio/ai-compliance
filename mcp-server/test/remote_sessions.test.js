/**
 * The shared remote server (http_app.js, as server.js runs it): two MCP sessions with different API keys, served at the
 * same time, never see each other's key, and a session keeps no key from an earlier request.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { LATEST_PROTOCOL_VERSION } from "@modelcontextprotocol/sdk/types.js";
import { createHttpApp } from "../http_app.js";
import { remoteLedgerOptions } from "../ledger_tools.js";

const KEY_A = "lk_session_A_secret";
const KEY_B = "lk_session_B_secret";
const AID_A = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa";
const AID_B = "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb";
const EVENT_ID = "cccccccc-0000-4000-8000-000000000001";

function parseMessages(text, contentType) {
  if (contentType?.includes("text/event-stream")) {
    return text.split("\n").filter((l) => l.startsWith("data:")).map((l) => JSON.parse(l.slice(5)));
  }
  return text ? [JSON.parse(text)] : [];
}

async function post(port, body, headers = {}) {
  const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", ...headers },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  return { res, text, messages: parseMessages(text, res.headers.get("content-type")) };
}

async function openSession(port, headers) {
  const init = await post(port, {
    jsonrpc: "2.0", id: 1, method: "initialize",
    params: { protocolVersion: LATEST_PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: "test", version: "1.0.0" } },
  }, headers);
  assert.equal(init.res.status, 200, init.text);
  const sessionId = init.res.headers.get("mcp-session-id");
  assert.ok(sessionId);
  const session = { "mcp-session-id": sessionId, "mcp-protocol-version": init.messages[0].result.protocolVersion };
  const ack = await post(port, { jsonrpc: "2.0", method: "notifications/initialized" }, session);
  assert.equal(ack.res.status, 202);
  return session;
}

let nextId = 10;
async function callTool(port, session, headers, name, args) {
  const out = await post(port, { jsonrpc: "2.0", id: nextId++, method: "tools/call", params: { name, arguments: args } }, { ...session, ...headers });
  assert.equal(out.res.status, 200, out.text);
  return { result: out.messages.at(-1).result, raw: out.text };
}

test("two remote sessions with different keys never see each other's key", async () => {
  const seen = [];
  let release;
  const bothArrived = new Promise((resolve) => {
    release = resolve;
  });
  const fetch = async (url, init) => {
    const activation = new URL(url).searchParams.get("activationId");
    seen.push({ activation, key: init.headers["X-API-Key"] });
    if (seen.length === 2) release();
    await bothArrived; // both requests are in flight at the same time before either is answered
    return new Response(JSON.stringify({ activation }), { status: 200 });
  };
  const { app } = createHttpApp({ allowedHosts: ["127.0.0.1"], serverOptions: { ledger: { ...remoteLedgerOptions({}), fetch } } });
  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  const { port } = server.address();
  try {
    const a = await openSession(port, { "X-API-Key": KEY_A });
    const b = await openSession(port, { Authorization: `Bearer ${KEY_B}` });
    assert.notEqual(a["mcp-session-id"], b["mcp-session-id"]);

    const [ra, rb] = await Promise.all([
      callTool(port, a, { "X-API-Key": KEY_A, "X-Activation-Id": AID_A }, "get_receipt", { event_id: EVENT_ID }),
      callTool(port, b, { Authorization: `Bearer ${KEY_B}`, "X-Activation-Id": AID_B }, "get_receipt", { event_id: EVENT_ID }),
    ]);
    assert.deepEqual(ra.result.structuredContent, { activation: AID_A });
    assert.deepEqual(rb.result.structuredContent, { activation: AID_B });
    assert.deepEqual(
      [...seen].sort((x, y) => x.activation.localeCompare(y.activation)),
      [{ activation: AID_A, key: KEY_A }, { activation: AID_B, key: KEY_B }],
    );
    for (const raw of [ra.raw, rb.raw]) {
      assert.ok(!raw.includes(KEY_A) && !raw.includes(KEY_B), "no key in a tool result");
    }

    // a session keeps nothing from its initialize or its earlier calls: without the header there is no key
    for (const session of [a, b]) {
      const { result } = await callTool(port, session, { "X-Activation-Id": AID_A }, "get_receipt", { event_id: EVENT_ID });
      assert.equal(result.isError, true);
      assert.equal(result.structuredContent.error, "missing_api_key");
      assert.match(result.content[0].text, /X-API-Key header/);
    }
    // nor an activation
    const { result: noActivation } = await callTool(port, a, { "X-API-Key": KEY_A }, "get_receipt", { event_id: EVENT_ID });
    assert.equal(noActivation.structuredContent.error, "missing_activation_id");
    assert.equal(seen.length, 2, "the requests without a key or activation never reached the Ledger");

    // and the shared server never fetches a URL its caller chose
    const { result: rpc } = await callTool(port, a, {}, "verify_receipt", { receipt: "{}", skip_key_trust: true, rpc_url: "http://127.0.0.1:1/" });
    assert.equal(rpc.structuredContent.error, "rpc_not_allowed");
  } finally {
    server.closeAllConnections?.();
    server.close();
  }
});
