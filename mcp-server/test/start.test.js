/**
 * Start the real server twice, as users run it: `node index.js` (stdio, what npx starts) and `node server.js`
 * (Streamable HTTP on /mcp). Initialize, list the tools, and check the 16 tools with their annotations.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { LATEST_PROTOCOL_VERSION } from "@modelcontextprotocol/sdk/types.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const EXPECTED = [
  "certify_content", "certify_batch", "verify_certificate", "detect_watermark", "wrap_content", "get_composition_record",
  "get_inclusion_proof", "get_audit_coverage", "sample_audit", "audit_export", "get_certificate",
  "record_decision", "get_receipt", "verify_receipt", "check_mandate", "get_control_coverage",
];
const INIT = {
  jsonrpc: "2.0", id: 1, method: "initialize",
  params: { protocolVersion: LATEST_PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: "start-test", version: "1.0.0" } },
};

function cleanEnv(extra = {}) {
  const env = { ...process.env, ...extra };
  for (const k of Object.keys(env)) if (k.startsWith("VOTTUN_") || k.startsWith("AIACT50_")) delete env[k];
  return { ...env, ...extra };
}

function checkTools(tools) {
  assert.equal(tools.length, 16);
  assert.deepEqual(tools.map((t) => t.name).sort(), [...EXPECTED].sort());
  for (const t of tools) {
    assert.equal(typeof t.title, "string", `${t.name} title`);
    assert.equal(typeof t.annotations?.title, "string", `${t.name} annotations.title`);
    const a = t.annotations;
    assert.ok(a.readOnlyHint === true || (a.readOnlyHint === false && typeof a.destructiveHint === "boolean"), `${t.name} hints`);
  }
  const byName = Object.fromEntries(tools.map((t) => [t.name, t.annotations]));
  assert.equal(byName.record_decision.readOnlyHint, false);
  assert.equal(byName.record_decision.destructiveHint, false);
  for (const name of ["get_receipt", "verify_receipt", "check_mandate", "get_control_coverage"]) assert.equal(byName[name].readOnlyHint, true, name);
}

test("stdio: node index.js lists the 16 tools with annotations", async () => {
  const child = spawn(process.execPath, [join(ROOT, "index.js")], { cwd: ROOT, env: cleanEnv(), stdio: ["pipe", "pipe", "pipe"] });
  try {
    const lines = [];
    let buffer = "";
    const listed = new Promise((resolve, reject) => {
      child.stdout.on("data", (chunk) => {
        buffer += chunk.toString("utf8");
        let nl;
        while ((nl = buffer.indexOf("\n")) >= 0) {
          const line = buffer.slice(0, nl).trim();
          buffer = buffer.slice(nl + 1);
          if (!line) continue;
          const msg = JSON.parse(line);
          lines.push(msg);
          if (msg.id === 1) {
            child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
            child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }) + "\n");
          }
          if (msg.id === 2) resolve(msg);
        }
      });
      child.on("exit", (code) => reject(new Error(`the server exited with ${code}`)));
    });
    child.stdin.write(JSON.stringify(INIT) + "\n");
    const msg = await listed;
    assert.equal(lines[0].result.serverInfo.name, "vottun-ai-compliance");
    assert.equal(lines[0].result.serverInfo.version, "0.4.0");
    checkTools(msg.result.tools);
  } finally {
    child.kill();
  }
});

test("HTTP: node server.js lists the 16 tools with annotations over /mcp", async () => {
  const child = spawn(process.execPath, [join(ROOT, "server.js")], { cwd: ROOT, env: cleanEnv({ PORT: "0" }), stdio: ["ignore", "pipe", "pipe"] });
  try {
    const port = await new Promise((resolve, reject) => {
      let out = "";
      child.stdout.on("data", (chunk) => {
        out += chunk.toString("utf8");
        const m = /listening on :(\d+)\/mcp/.exec(out);
        if (m) resolve(Number(m[1]));
      });
      child.on("exit", (code) => reject(new Error(`the server exited with ${code}`)));
    });
    const headers = { "Content-Type": "application/json", Accept: "application/json, text/event-stream" };
    const parse = async (res) => {
      const text = await res.text();
      const data = text.split("\n").filter((l) => l.startsWith("data:")).map((l) => JSON.parse(l.slice(5)));
      return data.length ? data.at(-1) : JSON.parse(text);
    };
    const init = await fetch(`http://127.0.0.1:${port}/mcp`, { method: "POST", headers, body: JSON.stringify(INIT) });
    assert.equal(init.status, 200);
    const sessionId = init.headers.get("mcp-session-id");
    assert.ok(sessionId, "mcp-session-id");
    const initMsg = await parse(init);
    const session = { ...headers, "mcp-session-id": sessionId, "mcp-protocol-version": initMsg.result.protocolVersion };
    const ack = await fetch(`http://127.0.0.1:${port}/mcp`, { method: "POST", headers: session, body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) });
    assert.equal(ack.status, 202);
    const list = await fetch(`http://127.0.0.1:${port}/mcp`, { method: "POST", headers: session, body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }) });
    assert.equal(list.status, 200);
    checkTools((await parse(list)).result.tools);
    const noSession = await fetch(`http://127.0.0.1:${port}/mcp`, { method: "POST", headers, body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list" }) });
    assert.equal(noSession.status, 400, "a request without a session is refused");
  } finally {
    child.kill();
  }
});
