/**
 * AI Ledger capture SDK (Task 43): LedgerClient signs on the client's servers, keeps payload and salt in a local
 * SQLite store and uploads only envelopes + signatures (+ links) to the Ledger external API.
 *
 * A port of sdk-python/tests/test_ledger_client.py (Task 13). No network: the server is tests/fake-server.ts (a
 * port of the backend's validation) behind an injected fetch, and the global fetch is replaced by one that fails
 * the run if anything calls it. Time is a FakeClock unless a test needs the background loop.
 */
import { after, test } from "node:test";
import assert from "node:assert/strict";
import { createHash, createPrivateKey, randomBytes, randomUUID, sign as edSign } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { spawnSync } from "node:child_process";
import { inspect } from "node:util";
import { Worker } from "node:worker_threads";

import {
  LedgerClient,
  LedgerError,
  LedgerUnavailable,
  LedgerUsageError,
  VottunComplianceClient,
  initStore,
  newTraceId,
} from "../src/index.js";
import type { LedgerClientOptions, LedgerFetch } from "../src/index.js";
import { DEFAULT_BASE_URL, SDK_VERSION } from "../src/ledger/client.js";
import * as env from "../src/ledger/envelope.js";
import { canonicalBytes, canonicalString, leafHash } from "../src/ledger/canonical.js";
import { merkleRoot, verifyInclusion } from "../src/ledger/merkle.js";
import { LedgerStore, _setSqliteLoaderForTests } from "../src/ledger/store.js";
import { FakeLedgerServer, auditPath } from "./fake-server.js";
import { verifyReceipt } from "./verify-receipt.js";

const HERE = dirname(fileURLToPath(import.meta.url)); // build/tests
const PKG = resolve(HERE, "..", ".."); // sdk-typescript
const VECTORS = JSON.parse(readFileSync(join(PKG, "tests", "vectors", "ledger_v1_vectors.json"), "utf8"));
const ACTIVATION_ID = "3f1c2a9e-5b7d-4c11-9e2f-0a1b2c3d4e5f";
const BASE = "https://ledger.invalid"; // never the production URL, even behind the fake (.invalid never resolves)
const SYSTEM = "agent-pricing";
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const sha256hex = (data: string | Buffer) => createHash("sha256").update(data).digest("hex");
const ART = sha256hex("the generated report");
const NEW_ART = sha256hex("the report after the human edit");
const LINK_NONE = { trace_id: null, parent_ref: null, artifact_ref: null, subject_ref: null, verdict: null };
const requireHere = createRequire(import.meta.url);
const Database = requireHere("better-sqlite3");

// any real network call fails the run: the default baseUrl (https://app.aiact50.com) is never called in a test
let realNetworkCalls = 0;
globalThis.fetch = (async () => {
  realNetworkCalls += 1;
  throw new Error("a test tried to use the real network");
}) as typeof fetch;
after(() => assert.equal(realNetworkCalls, 0, "a test used the real network"));

const sessionRef = (name: string) => sha256hex("ledger:session:" + name);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Wall clock and monotonic clock that only move when the test says so. */
class FakeClock {
  wall = Date.UTC(2026, 10, 18, 9, 30, 0, 123);
  mono = 5000;
  now = (): Date => new Date(this.wall);
  monotonic = (): number => this.mono;
  advance(seconds: number): void {
    this.wall += seconds * 1000;
    this.mono += seconds;
  }
}

class MemoryLogger {
  lines: string[] = [];
  warn = (message: string) => void this.lines.push("WARN " + message);
  error = (message: string) => void this.lines.push("ERROR " + message);
  get text(): string {
    return this.lines.join("\n");
  }
}

function downFetch(calls?: string[]): LedgerFetch {
  return async (url: string) => {
    calls?.push(new URL(url).pathname);
    throw new TypeError("fetch failed", { cause: Object.assign(new Error("connect ECONNREFUSED"), { code: "ECONNREFUSED" }) });
  };
}

function query(path: string, sql: string, ...params: unknown[]): any[] {
  const db = new Database(path);
  try {
    return db.prepare(sql).all(...params);
  } finally {
    db.close();
  }
}

function execSql(path: string, sql: string, ...params: unknown[]): void {
  const db = new Database(path);
  try {
    db.prepare(sql).run(...params);
  } finally {
    db.close();
  }
}

const storeRows = (path: string) => query(path, "SELECT event_id, status, seq, event_type FROM events ORDER BY id");

function walkKeys(value: unknown, out: string[] = []): string[] {
  if (Array.isArray(value)) value.forEach((v) => walkKeys(v, out));
  else if (value !== null && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      out.push(k);
      walkKeys(v, out);
    }
  }
  return out;
}

async function waitUntil(predicate: () => boolean, seconds = 5): Promise<boolean> {
  const deadline = Date.now() + seconds * 1000;
  while (Date.now() < deadline) {
    if (predicate()) return true;
    await sleep(5);
  }
  return predicate();
}

function privateKeyFromSeed(seedHex: string) {
  return createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(seedHex, "hex")]),
    format: "der",
    type: "pkcs8",
  });
}

interface Ctx {
  dir: string;
  apiKey: string;
  server: FakeLedgerServer;
  storePath: string;
  clock: FakeClock;
  logger: MemoryLogger;
  make: (options?: Partial<LedgerClientOptions>) => LedgerClient;
}

/** A store initialised against a fresh fake server; every client made is closed and the folder removed after. */
async function withLedger(fn: (t: Ctx) => Promise<void>, options: { init?: boolean } = {}): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), "vottun-ledger-ts-"));
  const apiKey = "vtn_live_" + randomBytes(16).toString("hex");
  const server = new FakeLedgerServer(apiKey, ACTIVATION_ID);
  const storePath = join(dir, "ledger.db");
  const clock = new FakeClock();
  const logger = new MemoryLogger();
  const clients: LedgerClient[] = [];
  try {
    if (options.init !== false) {
      await initStore({ apiKey, activationId: ACTIVATION_ID, storePath, baseUrl: BASE, fetch: server.fetch, logger });
    }
    const make = (o: Partial<LedgerClientOptions> = {}): LedgerClient => {
      const background = o.background ?? false;
      const client = new LedgerClient({
        apiKey, activationId: ACTIVATION_ID, systemSlug: SYSTEM, storePath, baseUrl: BASE, fetch: server.fetch, logger,
        ...(background ? {} : { clock: clock.now, monotonic: clock.monotonic }),
        ...o,
        background,
      });
      clients.push(client);
      return client;
    };
    await fn({ dir, apiKey, server, storePath, clock, logger, make });
  } finally {
    for (const c of clients) await c.close();
    assert.deepEqual(server.unexpected, [], "the fake server itself failed");
    assert.equal(server.productionRequests, 0);
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
}

// ---------------------------------------------------------------------------
// the 8 tests of the brief (Step 1)
// ---------------------------------------------------------------------------

test("matches shared vectors", () => {
  // canonical bytes
  for (const v of VECTORS.canonical_bytes) {
    assert.equal(canonicalString(v.input), v.expected_utf8);
    assert.deepEqual(Buffer.from(canonicalBytes(v.input)), Buffer.from(v.expected_utf8, "utf8"));
  }
  // leaf hashes and RFC 6962 roots of the first n leaves, n = 0..8
  const leaves = VECTORS.leaves_hex.map((h: string) => leafHash(Buffer.from(h, "hex")));
  for (let n = 0; n <= leaves.length; n++) {
    assert.equal(Buffer.from(merkleRoot(leaves.slice(0, n))).toString("hex"), VECTORS.roots[String(n)], `root of ${n}`);
  }
  // every inclusion proof of every tree size leads to the vector root (the paths come from the fake server's own
  // RFC 6962 PATH, written independently of the SDK), and a wrong index or root does not
  for (let n = 1; n <= leaves.length; n++) {
    const root = Buffer.from(VECTORS.roots[String(n)], "hex");
    const prefix = leaves.slice(0, n).map((l: Uint8Array) => Buffer.from(l));
    for (let m = 0; m < n; m++) {
      const path = auditPath(m, prefix);
      assert.ok(verifyInclusion(prefix[m], m, n, path, root), `leaf ${m} of ${n}`);
      if (n > 1) assert.ok(!verifyInclusion(prefix[m], (m + 1) % n, n, path, root));
      assert.ok(!verifyInclusion(prefix[m], m, n, path, Buffer.from(VECTORS.roots["0"], "hex")));
    }
  }
  assert.ok(!verifyInclusion(leaves[0], 0, 0, [], Buffer.from(VECTORS.roots["0"], "hex")));

  // the envelope builder against golden.event (occurred_at with an offset and microseconds)
  const g = VECTORS.golden;
  const row = g.event.row;
  const envelope = env.buildEnvelope({
    eventId: row.event_id, logRef: g.event.log_ref, systemSlug: row.system_slug, sessionRef: row.session_ref,
    seq: row.seq, prevHash: row.prev_hash, eventType: row.event_type, actor: row.actor, occurredAt: row.occurred_at,
    mandateRef: row.mandate_ref, commitment: row.commitment,
  });
  assert.equal(canonicalString(envelope), g.event.canonical);
  assert.equal(Buffer.from(env.envelopeLeafHash(envelope)).toString("hex"), g.event.leaf_hash);
  const signer = privateKeyFromSeed(g.signer.seed_hex);
  assert.equal(edSign(null, env.envelopeLeafHash(envelope), signer).toString("hex"), g.event.signature);

  // the checkpoint object (signed_at truncated to ms) and its signature
  const cpRow = g.checkpoint.row;
  const checkpoint = {
    v: 1, log_ref: g.checkpoint.log_ref, tree_size: cpRow.tree_size, root_hash: cpRow.root_hash,
    previous_root_hash: cpRow.previous_root_hash, signed_at: env.isoMs(cpRow.signed_at),
  };
  assert.equal(canonicalString(checkpoint), g.checkpoint.canonical);
  assert.equal(edSign(null, canonicalBytes(checkpoint), signer).toString("hex"), g.checkpoint.signature);

  // the commitment and the mandate reference
  const r = g.receipt;
  assert.equal(env.commitment(Buffer.from(r.payload.salt, "hex"), r.payload.data), r.event_row.commitment);
  const m = VECTORS.mandate;
  assert.equal(canonicalString(env.mandateObject(m.input_row)), m.canonical_utf8);
  assert.equal(Buffer.from(canonicalBytes(env.mandateObject(m.input_row))).toString("hex"), m.canonical_hex);
  assert.equal(env.mandateRef(m.input_row), m.mandate_ref);

  // occurred_at is truncated to milliseconds, never rounded (service._iso_ms)
  assert.equal(env.isoMs("2026-12-31T23:59:59.999999+00:00"), "2026-12-31T23:59:59.999Z");
  assert.equal(env.isoMs("2027-01-01T05:29:59.999500+05:30"), "2026-12-31T23:59:59.999Z");
  assert.equal(env.isoMs(new Date(Date.UTC(2026, 11, 31, 23, 59, 59, 999))), "2026-12-31T23:59:59.999Z");

  // log_ref and session_ref are the backend's formulas (db.make_log_ref, service.session_ref)
  assert.equal(env.makeLogRef(ACTIVATION_ID.toUpperCase()), "lg_" + sha256hex(ACTIVATION_ID).slice(0, 16));
  assert.equal(env.sessionRef("run-1"), sessionRef("run-1"));
});

test("inclusion proofs hold for tree sizes up to 2^53 - 1", () => {
  // the Ledger serves trees up to 2^53 - 1 leaves (external_api.MAX_TREE_SIZE): the check must use exact arithmetic,
  // not 32-bit bit operators. Reference: the same RFC 9162 walk in BigInt, which builds the root a proof leads to.
  const node = (l: Uint8Array, r: Uint8Array) => createHash("sha256").update(Uint8Array.of(1)).update(l).update(r).digest();
  const rootFor = (leaf: Uint8Array, index: bigint, size: bigint): { path: Buffer[]; root: Uint8Array } => {
    let fn = index;
    let sn = size - 1n;
    let r = leaf;
    const path: Buffer[] = [];
    while (sn !== 0n) {
      const p = createHash("sha256").update(`sibling ${path.length}`).digest();
      path.push(p);
      if (fn % 2n === 1n || fn === sn) {
        r = node(p, r);
        if (fn % 2n === 0n) while (fn % 2n === 0n && fn !== 0n) { fn /= 2n; sn /= 2n; }
      } else {
        r = node(r, p);
      }
      fn /= 2n;
      sn /= 2n;
    }
    return { path, root: r };
  };
  const leaf = createHash("sha256").update("leaf").digest();
  const max = Number.MAX_SAFE_INTEGER;
  for (const [index, size] of [[2 ** 33 + 7, 2 ** 40 + 12345], [2 ** 40 + 1000, 2 ** 40 + 12345], [2 ** 31, 2 ** 32 + 1], [max - 1, max], [0, max], [2 ** 52 + 3, max]]) {
    const { path, root } = rootFor(leaf, BigInt(index), BigInt(size));
    assert.ok(verifyInclusion(leaf, index, size, path, root), `${index} of ${size}`);
    assert.ok(!verifyInclusion(leaf, index === 0 ? 1 : index - 1, size, path, root), `wrong index ${index}`);
  }
  assert.ok(!verifyInclusion(leaf, 0, max + 1, [], leaf)); // beyond 2^53 - 1 the numbers are not exact: refused
});

test("rejects non-integer numbers", async () => {
  // decimals are refused anywhere, with the path
  const decimal = (path: string) => (e: Error) =>
    e instanceof LedgerUsageError && e.message === `decimals are not allowed in canonical JSON (at ${path})`;
  assert.throws(() => canonicalBytes({ a: 0.5 }), decimal("$.a"));
  assert.throws(() => canonicalBytes({ a: [1, { b: 1.5 }] }), decimal("$.a[1].b"));
  for (const bad of [NaN, Infinity, -Infinity, 1e-7]) assert.throws(() => canonicalBytes({ n: bad }), decimal("$.n"), String(bad));
  for (const bad of [2 ** 53, -(2 ** 53), 1e21]) { // integer-valued but not exact in JavaScript
    assert.throws(() => canonicalBytes({ n: bad }), (e: Error) => e instanceof LedgerUsageError && /2\^53/.test(e.message), String(bad));
  }
  // integers (up to 2^53 - 1, the largest JavaScript holds exactly) are fine; -0 is 0, as Python has no -0 int
  assert.equal(canonicalString({ a: 0, b: -5, c: 2 ** 53 - 1, d: -(2 ** 53 - 1), e: -0 }),
    '{"a":0,"b":-5,"c":9007199254740991,"d":-9007199254740991,"e":0}');
  // values Python's json cannot carry are refused too, never silently dropped or converted
  class Thing { x = 1; }
  const sparse = [1, , 3]; // eslint-disable-line no-sparse-arrays
  for (const bad of [undefined, 1n, new Date(0), () => 1, Symbol("s"), new Map(), new Thing(), sparse, "\ud800", { ["\udc00"]: 1 }]) {
    assert.throws(() => canonicalBytes({ v: bad }), LedgerUsageError);
  }
  // Python's exact bytes (computed with json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)):
  // keys sorted by code point (not UTF-16 units), the same escapes, non-ASCII as UTF-8
  const tricky = {
    "\u{1F600}": 2, "ﬁ": 1, z: [1, true, null, "x"], ctl: "a\u0001b\u001fc\u007fd e\"f\\g\nh\ti\rj\bk\fl",
    "ñ": "Muñoz ☕", "": 0, neg: -5, max: 2 ** 53 - 1, A: { b: {}, a: [] },
  };
  assert.equal(Buffer.from(canonicalBytes(tricky)).toString("hex"),
    "7b22223a302c2241223a7b2261223a5b5d2c2262223a7b7d7d2c2263746c223a22615c7530303031625c7530303166637f64e280a8655c22665c5c675c6e685c74695c726a5c626b5c666c222c226d6178223a393030373139393235343734303939312c226e6567223a2d352c227a223a5b312c747275652c6e756c6c2c2278225d2c22c3b1223a224d75c3b16f7a20e29895222c22efac81223a312c22f09f9880223a327d");

  // record() refuses a payload with a decimal before anything is stored, in both modes
  await withLedger(async (t) => {
    for (const mode of ["continue", "block"] as const) {
      const client = t.make({ onFailure: mode });
      const run = client.session("run-1");
      assert.throws(() => run.record("agent.run_started", { cost: 0.5 }, { actor: "agent:pricing" }), LedgerUsageError);
      assert.throws(() => run.record("agent.run_started", { nested: { list: [1, 2.25] } }, { actor: "agent:pricing" }), LedgerUsageError);
    }
    assert.deepEqual(storeRows(t.storePath), []);
    t.make().session("run-1").record("agent.run_started", { cost_cents: 50 }, { actor: "agent:pricing" });
    assert.equal(storeRows(t.storePath).length, 1);
  });
});

test("record returns without network", async () => {
  await withLedger(async (t) => {
    const calls: string[] = [];
    const quiet = t.make({ fetch: downFetch(calls) });
    const eventId = quiet.session("run-0").record("agent.run_started", { step: 0 }, { actor: "agent:pricing" });
    assert.deepEqual(calls, []); // record() made no network call at all
    assert.match(eventId, UUID_RE);
    assert.deepEqual(Object.values(storeRows(t.storePath).at(-1)).slice(0, 2), [eventId, "pending"]);
    await quiet.close();

    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    let started = 0;
    const hanging: LedgerFetch = async (url, init) => {
      started += 1;
      await gate; // the network hangs until the test releases it
      return t.server.fetch(url, init);
    };
    const client = t.make({ fetch: hanging, background: true });
    let ids: string[] = [];
    try {
      const session = client.session("run-1");
      const before = performance.now();
      ids = [0, 1, 2].map((i) => session.record("agent.tool_called", { step: i }, { actor: "agent:pricing" }));
      assert.ok(performance.now() - before < 1000); // it did not wait for any upload
      assert.equal(started, 0); // record() is synchronous: no request even started while it ran
      assert.equal(new Set(ids).size, 3);
      assert.ok(await waitUntil(() => started > 0)); // the background upload started... and hangs
      const status = Object.fromEntries(storeRows(t.storePath).map((r) => [r.event_id, r.status]));
      assert.equal(status[ids[2]], "pending");
    } finally {
      release();
      await client.close();
    }
    const uploaded = new Set(t.server.eventIds());
    for (const id of [...ids, eventId]) assert.ok(uploaded.has(id)); // uploaded once the network came back
  });
});

test("events survive restart", async () => {
  await withLedger(async (t) => {
    const first = t.make({ fetch: downFetch() });
    const session = first.session("run-1");
    const a = session.record("agent.run_started", { step: 1 }, { actor: "agent:pricing" });
    const b = session.record("agent.tool_called", { step: 2 }, { actor: "agent:pricing" });
    assert.equal(await first.flush(), 0); // nothing reached the server, and nothing was thrown
    await first.close();
    assert.deepEqual(t.server.eventIds(), []);

    const second = t.make(); // a new process on the same store
    const c = second.session("run-1").record("agent.run_finished", { step: 3 }, { actor: "agent:pricing" });
    assert.ok((await second.flush()) >= 3);
    const run = t.server.sessionEvents(sessionRef("run-1"));
    assert.deepEqual(run.map((e) => e.envelope.event_id), [a, b, c]);
    assert.deepEqual(run.map((e) => e.envelope.seq), [1, 2, 3]); // the chain continued across the restart
    assert.equal(run[0].envelope.prev_hash, "0".repeat(64));
    assert.deepEqual(run.slice(1).map((e) => e.envelope.prev_hash), run.slice(0, -1).map((e) => e.leaf_hash));
    assert.deepEqual(t.server.rejections, []);
    assert.deepEqual([...new Set(storeRows(t.storePath).map((r) => r.status))], ["uploaded"]);
  });
});

test("server never receives payload", async () => {
  await withLedger(async (t) => {
    const secret = "the-customer-wrote-this-" + randomBytes(8).toString("hex");
    const client = t.make();
    const session = client.session("run-1");
    session.record("agent.model_called", { note: secret, trace: { trace_id: newTraceId() } }, { actor: "agent:pricing" });
    session.record("artifact.produced", { artifact_ref: ART, media_type: "text/plain", size_bytes: 12 }, { actor: "agent:pricing" });
    session.record("agent.run_finished", { answer: secret }, { actor: "agent:pricing" });
    session.close();
    assert.ok((await client.flush()) >= 4);
    const salts = query(t.storePath, "SELECT salt FROM events").map((r) => r.salt as string);
    assert.ok(salts.length > 0 && salts.every(Boolean));
    const posted = t.server.requests.filter((r) => r.method === "POST").map((r) => r.body);
    assert.ok(posted.length > 0);
    for (const raw of posted) {
      assert.ok(!raw.includes(secret));
      for (const salt of salts) assert.ok(!raw.includes(salt));
      const keys = new Set(walkKeys(JSON.parse(raw)));
      for (const forbidden of ["payload", "salt", "data"]) assert.ok(!keys.has(forbidden), forbidden);
    }
    for (const item of t.server.sentItems) {
      for (const key of Object.keys(item)) assert.ok(["envelope", "signature", "key_id", "links"].includes(key), key);
    }
  });
});

test("retry is idempotent", async () => {
  await withLedger(async (t) => {
    const client = t.make();
    const session = client.session("run-1");
    const ids = [0, 1, 2].map((i) => session.record("agent.tool_called", { step: i }, { actor: "agent:pricing" }));
    t.server.faults.push("timeout_after_store"); // the server stores the batch, the answer never arrives
    assert.equal(await client.flush(), 0);
    const stored = t.server.events.length;
    assert.equal(stored, 4); // 3 events + the first heartbeat
    for (const id of ids) assert.ok(t.server.eventIds().includes(id));
    assert.deepEqual([...new Set(storeRows(t.storePath).map((r) => r.status))], ["pending"]);

    assert.equal(await client.flush(), 4); // the same batch again: duplicates are success
    assert.equal(t.server.events.length, stored); // no new leaves
    const last = t.server.responses.at(-1)!;
    assert.deepEqual(last.accepted, []);
    assert.deepEqual(last.rejected, []);
    for (const id of ids) assert.ok(last.duplicates.includes(id));
    assert.deepEqual([...new Set(storeRows(t.storePath).map((r) => r.status))], ["uploaded"]);
    assert.equal(await client.flush(), 0); // nothing left
  });
});

test("session close reports count", async () => {
  await withLedger(async (t) => {
    const client = t.make();
    const session = client.session("run-1");
    const ids = [0, 1, 2].map((i) => session.record("agent.tool_called", { step: i }, { actor: "agent:pricing" }));
    session.close();
    await client.flush();
    const run = t.server.sessionEvents(sessionRef("run-1"));
    const closed = run.at(-1)!;
    assert.deepEqual(run.slice(0, -1).map((e) => e.envelope.event_id), ids);
    assert.equal(closed.envelope.event_type, "session.closed");
    assert.equal(closed.envelope.seq, 4);
    assert.equal(closed.envelope.prev_hash, run[2].leaf_hash);
    assert.equal(closed.envelope.actor, "system:vottun-sdk");
    const receipt = await client.getReceipt(closed.envelope.event_id);
    assert.deepEqual((receipt.payload as any).data, { event_count: 3 });
    assert.ok(verifyReceipt(receipt).ok);
    assert.deepEqual(t.server.closedCountGaps(), []); // what the server reads (seq - 1) is what the SDK counted

    const eventsBefore = t.server.events.length;
    assert.equal(session.close(), undefined); // closing twice adds nothing
    assert.throws(() => session.record("agent.tool_called", {}, { actor: "agent:pricing" }), LedgerUsageError);
    assert.throws(() => client.session("run-1").record("agent.tool_called", {}, { actor: "agent:pricing" }), LedgerUsageError);
    await client.flush();
    assert.equal(t.server.events.length, eventsBefore);
  });
});

test("links sent with event", async () => {
  await withLedger(async (t) => {
    const client = t.make();
    const session = client.session("run-1");
    const traceId = newTraceId();
    const produced = session.record("artifact.produced",
      { artifact_ref: ART, media_type: "text/markdown", size_bytes: 120, trace: { trace_id: traceId, parent_ref: "span-1" } },
      { actor: "agent:writer" });
    const reviewed = session.record("decision.reviewed",
      { subject_ref: ART, verdict: "changed", changed_artifact_ref: NEW_ART, trace: { trace_id: traceId } },
      { actor: "user:usr_0123456789abcdef" });
    const same = session.record("artifact.produced", // explicit links that agree with the payload are fine
      { artifact_ref: NEW_ART, media_type: "text/markdown", size_bytes: 99 },
      { actor: "agent:writer", links: { artifact_ref: NEW_ART } });
    const tool = session.record("agent.tool_called", { tool: "search" }, // other types: passed through after validation
      { actor: "agent:writer", links: { subject_ref: ART } });
    const plain = session.record("agent.run_finished", {}, { actor: "agent:writer" });
    await client.flush();
    assert.deepEqual(t.server.rejections, []);
    assert.deepEqual(t.server.itemFor(produced).links, { ...LINK_NONE, trace_id: traceId, parent_ref: "span-1", artifact_ref: ART });
    assert.deepEqual(t.server.itemFor(reviewed).links,
      { ...LINK_NONE, trace_id: traceId, artifact_ref: NEW_ART, subject_ref: ART, verdict: "changed" });
    assert.deepEqual(t.server.itemFor(same).links, { ...LINK_NONE, artifact_ref: NEW_ART });
    assert.deepEqual(t.server.itemFor(tool).links, { ...LINK_NONE, subject_ref: ART });
    assert.ok(!("links" in t.server.itemFor(plain)));
    for (const eventId of [produced, reviewed, same, tool]) {
      assert.equal(verifyReceipt(await client.getReceipt(eventId)).links, "ok");
    }
    assert.ok(!("links" in (await client.getReceipt(plain))));

    const sent = t.server.sentItems.length;
    const bad: [string, Record<string, unknown>, Record<string, unknown> | undefined][] = [
      ["artifact.produced", { artifact_ref: ART, media_type: "text/plain", size_bytes: 1 }, { artifact_ref: NEW_ART }],
      ["artifact.produced", { media_type: "text/plain", size_bytes: 1 }, undefined], // no artifact_ref
      ["artifact.produced", { artifact_ref: ART, media_type: "text/plain", size_bytes: true }, undefined],
      ["artifact.produced", { artifact_ref: ART, media_type: "text/plain", size_bytes: 1, x: 1 }, undefined],
      ["decision.reviewed", { subject_ref: ART, verdict: "approved", changed_artifact_ref: NEW_ART }, undefined],
      ["decision.reviewed", { subject_ref: ART, verdict: "changed" }, undefined],
      ["decision.reviewed", { subject_ref: ART, verdict: "approved" }, { verdict: "rejected" }],
      ["agent.tool_called", { trace: { trace_id: "0".repeat(32) } }, undefined],
      ["agent.tool_called", { trace: { trace_id: traceId, parent_ref: "jane@example.com" } }, undefined],
      ["agent.tool_called", { trace: "not-an-object" }, undefined],
      ["agent.tool_called", {}, { parent_ref: "has space" }],
      ["agent.tool_called", {}, { trace_id: traceId }], // the payload has no trace
      ["agent.tool_called", { trace: { trace_id: traceId } }, { trace_id: newTraceId() }],
      ["agent.tool_called", {}, {}],
      ["agent.tool_called", {}, { verdict: "maybe" }],
      ["agent.tool_called", {}, { unknown: "x" }],
    ];
    for (const [eventType, payload, links] of bad) {
      assert.throws(() => session.record(eventType, payload, { actor: "agent:writer", links: links as any }), LedgerUsageError,
        `${eventType} ${JSON.stringify(payload)} ${JSON.stringify(links)}`);
    }
    await client.flush();
    assert.equal(t.server.sentItems.length, sent); // nothing was stored, so nothing was sent
  });
});

// ---------------------------------------------------------------------------
// ruling 1: session.closed seq = n + 1, payload {"event_count": n}
// ---------------------------------------------------------------------------

test("session closed seq is event count plus one", async () => {
  await withLedger(async (t) => {
    const client = t.make();
    client.session("empty-run").close(); // n = 0: seq 1, {"event_count": 0}
    const two = client.session("two-run");
    two.record("agent.run_started", {}, { actor: "agent:pricing" });
    two.record("agent.run_finished", {}, { actor: "agent:pricing" });
    await client.close();
    const again = t.make(); // the count survives a restart
    const resumed = again.session("two-run");
    resumed.record("agent.tool_called", {}, { actor: "agent:pricing" });
    resumed.record("agent.tool_called", {}, { actor: "agent:pricing" });
    resumed.close();
    await again.flush();
    const [closedEmpty] = t.server.sessionEvents(sessionRef("empty-run"));
    assert.equal(closedEmpty.envelope.seq, 1);
    assert.equal(closedEmpty.envelope.prev_hash, "0".repeat(64));
    assert.deepEqual((await again.getReceipt(closedEmpty.envelope.event_id)).payload, {
      salt: query(t.storePath, "SELECT salt FROM events WHERE event_id = ?", closedEmpty.envelope.event_id)[0].salt,
      data: { event_count: 0 },
    });
    const run = t.server.sessionEvents(sessionRef("two-run"));
    assert.equal(run.at(-1)!.envelope.event_type, "session.closed");
    assert.equal(run.at(-1)!.envelope.seq, 5);
    assert.deepEqual(((await again.getReceipt(run.at(-1)!.envelope.event_id)).payload as any).data, { event_count: 4 });
    assert.deepEqual(t.server.closedCountGaps(), []);
  });
});

// ---------------------------------------------------------------------------
// ruling 3: on_failure
// ---------------------------------------------------------------------------

test("on failure block raises", async () => {
  await withLedger(async (t) => {
    // 1. the network is down: recoverable, block never throws
    const offline = t.make({ onFailure: "block", fetch: downFetch() });
    const session = offline.session("run-1");
    session.record("agent.run_started", {}, { actor: "agent:pricing" });
    assert.equal(await offline.flush(), 0);
    session.record("agent.tool_called", {}, { actor: "agent:pricing" });
    await offline.close();

    // 2. a 5xx and a 429 are recoverable too
    t.server.faults.push(["status", 503, {}, { code: "rate_limiter_unavailable", message: "offline" }]);
    const flaky = t.make({ onFailure: "block" });
    assert.equal(await flaky.flush(), 0);
    flaky.session("run-1").record("agent.tool_called", {}, { actor: "agent:pricing" });
    t.server.faults.push(["status", 429, { "Retry-After": "5" }, { code: "rate_limited", message: "slow down" }]);
    assert.equal(await flaky.flush(), 0);
    flaky.session("run-1").record("agent.tool_called", {}, { actor: "agent:pricing" });
    await flaky.close();

    // 3. the Ledger addon is off (409): block throws until the server takes events again
    t.server.addon = false;
    const blocked = t.make({ onFailure: "block" });
    await assert.rejects(blocked.flush(), LedgerUnavailable);
    assert.throws(() => blocked.session("run-2").record("agent.run_started", {}, { actor: "agent:pricing" }), LedgerUnavailable);
    t.server.addon = true;
    assert.ok((await blocked.flush()) > 0);
    blocked.session("run-2").record("agent.run_started", {}, { actor: "agent:pricing" }); // unblocked
    await blocked.close();

    // 4. a wrong API key (401) blocks as well
    const badKey = t.make({ onFailure: "block", apiKey: "vtn_live_wrong" });
    badKey.session("run-3").record("agent.run_started", {}, { actor: "agent:pricing" });
    await assert.rejects(badKey.flush(), LedgerUnavailable);
    assert.throws(() => badKey.session("run-3").record("agent.tool_called", {}, { actor: "agent:pricing" }), LedgerUnavailable);
    await badKey.close();

    // 4b. a 403 (the activation is not this key's client's) blocks too
    t.server.faults.push(["status", 403, {}, { code: "activation_not_allowed", message: "not yours" }]);
    const forbidden = t.make({ onFailure: "block" });
    await assert.rejects(forbidden.flush(), (e: Error) => e instanceof LedgerUnavailable && e.message.includes("activation_not_allowed"));
    await forbidden.close();

    // 4c. the server does not know the key (per-item unknown_key): block throws, but the events stay pending,
    // because registering the key again (initStore) lets them through
    const keyId = Object.keys(t.server.keys)[0];
    const savedKey = t.server.keys[keyId];
    delete t.server.keys[keyId];
    const unknown = t.make({ onFailure: "block" });
    const waiting = unknown.session("run-3c").record("agent.run_started", {}, { actor: "agent:pricing" });
    await assert.rejects(unknown.flush(), (e: Error) => e instanceof LedgerUnavailable && e.message.includes("unknown_key"));
    assert.equal(query(t.storePath, "SELECT status FROM events WHERE event_id = ?", waiting)[0].status, "pending");
    t.server.keys[keyId] = savedKey;
    assert.ok((await unknown.flush()) > 0); // the refusal clears once an upload goes through
    assert.equal(query(t.storePath, "SELECT status FROM events WHERE event_id = ?", waiting)[0].status, "uploaded");
    await unknown.close();

    // 5. the key is revoked: a permanent per-item rejection
    const revoked = t.make({ onFailure: "block" });
    t.server.revoke(revoked.keyId);
    revoked.session("run-4").record("agent.run_started", {}, { actor: "agent:pricing" });
    await assert.rejects(revoked.flush(), LedgerUnavailable);
    assert.throws(() => revoked.session("run-4").record("agent.tool_called", {}, { actor: "agent:pricing" }), LedgerUnavailable);
    assert.throws(() => revoked.session("run-4").close(), LedgerUnavailable);
    const codes = query(t.storePath, "SELECT reject_code FROM events WHERE status = 'rejected'").map((r) => r.reject_code);
    assert.ok(codes.includes("revoked_key"));
    await revoked.close();

    // the same revoked key with onFailure "continue": nothing throws, the rejection is logged
    const tolerant = t.make({ onFailure: "continue" });
    tolerant.session("run-5").record("agent.run_started", {}, { actor: "agent:pricing" });
    await tolerant.flush();
    tolerant.session("run-5").record("agent.tool_called", {}, { actor: "agent:pricing" });
    assert.ok(t.logger.text.includes("revoked_key"));
    await tolerant.close();

    // 6. the local store cannot be written: block throws, continue logs
    const original = LedgerStore.prototype.append;
    LedgerStore.prototype.append = function () {
      throw new Database.SqliteError("disk I/O error", "SQLITE_IOERR");
    };
    try {
      const diskBlock = t.make({ onFailure: "block" });
      assert.throws(() => diskBlock.session("run-6").record("agent.run_started", {}, { actor: "agent:pricing" }), LedgerUnavailable);
      const diskContinue = t.make({ onFailure: "continue" });
      t.logger.lines.length = 0;
      const lost = diskContinue.session("run-6").record("agent.run_started", {}, { actor: "agent:pricing" });
      assert.match(lost, UUID_RE);
      assert.ok(t.logger.text.includes("disk I/O error"));
      // usage errors throw in both modes
      for (const client of [diskBlock, diskContinue]) {
        assert.throws(() => client.session("run-7").record("not.a.type", {}, { actor: "agent:pricing" }), LedgerUsageError);
        assert.throws(() => client.session("run-7").record("agent.run_started", { cost: 0.5 }, { actor: "agent:pricing" }), LedgerUsageError);
        assert.throws(() => client.session("run-7").record("agent.run_started", {}, { actor: "jane@example.com" }), LedgerUsageError);
        assert.throws(() => client.session("run-7").record("session.closed", {}, { actor: "agent:pricing" }), LedgerUsageError);
        assert.throws(() => client.session("run-7").record("mandate.granted", {}, { actor: "agent:pricing" }), LedgerUsageError);
      }
    } finally {
      LedgerStore.prototype.append = original;
    }
  });
});

// ---------------------------------------------------------------------------
// ruling 4: the key loads only to sign; a revoked key points to a new store
// ---------------------------------------------------------------------------

test("erase and receipt work without key file", async () => {
  await withLedger(async (t) => {
    const first = t.make();
    const uploaded = first.session("run-1").record("agent.tool_called", { note: "kept on our servers" }, { actor: "agent:pricing" });
    assert.ok((await first.flush()) >= 1);
    assert.ok(t.server.eventIds().includes(uploaded));
    await first.close();
    const offline = t.make({ fetch: downFetch() }); // this one never reaches the server: its event stays pending
    const pending = offline.session("run-1").record("agent.run_finished", { note: "not uploaded yet" }, { actor: "agent:pricing" });
    await offline.close();
    assert.ok(!t.server.eventIds().includes(pending));
    const beatsBefore = t.server.ofType("system.heartbeat").length;

    const keyFile = resolve(t.storePath + ".key");
    const retired = join(t.dir, "elsewhere", "retired.key");
    mkdirSync(dirname(retired));
    renameSync(keyFile, retired); // the key file is gone (a revoked key, a retired machine)

    t.logger.lines.length = 0;
    const client = t.make(); // opening needs no key
    assert.equal(client.keyId, Object.keys(t.server.keys)[0]);
    assert.equal(await client.flush(), 1); // flush uploads what was already signed
    assert.ok(t.server.eventIds().includes(pending));
    assert.equal(t.server.ofType("system.heartbeat").length, beatsBefore); // no key, no heartbeat...
    assert.ok(t.logger.text.includes(keyFile)); // ...and the log says why
    const receipt = await client.getReceipt(uploaded);
    assert.deepEqual((receipt.payload as any).data, { note: "kept on our servers" });
    assert.ok(verifyReceipt(receipt).ok);
    assert.equal(client.erase(uploaded), true);
    const erased = await client.getReceipt(uploaded);
    assert.deepEqual(erased.payload, { erased: true });
    assert.ok(verifyReceipt(erased).ok);

    for (const mode of ["continue", "block"] as const) { // signing without the key is a usage error in both modes
      const signing = t.make({ onFailure: mode });
      assert.throws(() => signing.session("run-2").record("agent.run_started", {}, { actor: "agent:pricing" }),
        (e: Error) => e instanceof LedgerUsageError && e.message.includes(keyFile) && e.message.includes("new store"));
      assert.throws(() => signing.session("run-1").close(), LedgerUsageError);
    }
    const events = t.server.events.length;
    await client.flush();
    assert.equal(t.server.events.length, events); // nothing was signed, nothing new was sent

    renameSync(retired, keyFile); // the file is back: signing works again on the same client
    client.session("run-2").record("agent.run_started", {}, { actor: "agent:pricing" });
    assert.ok((await client.flush()) >= 1);
  });
});

test("revoked key message points to new store", async () => {
  await withLedger(async (t) => {
    const check = (message: string) => {
      const lower = message.toLowerCase();
      assert.ok(lower.includes("new store") && message.includes("--store"), message);
      assert.ok(lower.includes("keep the old key file"), message);
      for (const wrong of ["move", "init again", "run init"]) assert.ok(!lower.includes(wrong), message);
    };
    const keyId = Object.keys(t.server.keys)[0];
    t.server.revoke(keyId);
    await assert.rejects( // init on the same store, its key now revoked
      initStore({ apiKey: t.apiKey, activationId: ACTIVATION_ID, storePath: t.storePath, baseUrl: BASE, fetch: t.server.fetch }),
      (e: Error) => {
        check(e.message);
        assert.ok(e.message.includes(keyId) && e.message.includes(resolve(t.storePath + ".key")));
        return true;
      });

    const client = t.make({ onFailure: "block" }); // the batch answer revoked_key says the same
    client.session("run-1").record("agent.run_started", {}, { actor: "agent:pricing" });
    await assert.rejects(client.flush(), (e: Error) => {
      assert.ok(e instanceof LedgerUnavailable && e.message.includes("revoked_key"));
      check(e.message);
      return true;
    });

    // what the message says works: a new store gets a new key that the Ledger takes
    const newPath = join(t.dir, "new-ledger.db");
    const fresh = await initStore({ apiKey: t.apiKey, activationId: ACTIVATION_ID, storePath: newPath, baseUrl: BASE, fetch: t.server.fetch });
    assert.notEqual(fresh.keyId, keyId);
    assert.equal(t.server.keys[fresh.keyId].revoked, false);
    const newClient = t.make({ storePath: newPath });
    const newId = newClient.session("run-1").record("agent.run_started", {}, { actor: "agent:pricing" });
    await newClient.flush();
    assert.ok(t.server.eventIds().includes(newId));
    assert.equal(t.server.rejections.at(-1)!.code, "revoked_key");
  });
});

// ---------------------------------------------------------------------------
// round trip and cross-language vectors
// ---------------------------------------------------------------------------

test("round trip record upload receipt verify", async () => {
  await withLedger(async (t) => {
    const client = t.make();
    const session = client.session("order-42");
    const traceId = newTraceId();
    const mandate = {
      system_slug: SYSTEM, version: 1, scope: { actions: ["price.set"] }, limits: { max_discount_pct: 10 },
      approver: "user:usr_0123456789abcdef", justification: null,
    };
    const ids = [
      session.record("agent.run_started", { input_sha256: ART, trace: { trace_id: traceId } }, { actor: "agent:pricing" }),
      session.record("agent.model_called", { model: "m-1", tokens: 812, note: "Precio café ☕" },
        { actor: "agent:pricing", mandateRef: env.mandateRef(mandate) }),
      session.record("artifact.produced",
        { artifact_ref: ART, media_type: "application/json", size_bytes: 2048, trace: { trace_id: traceId, parent_ref: "span-2" } },
        { actor: "agent:pricing" }),
      session.record("decision.reviewed", { subject_ref: ART, verdict: "approved" }, { actor: "user:usr_0123456789abcdef" }),
    ];
    session.close();
    await client.flush();
    assert.deepEqual(t.server.rejections, []);
    const trusted = [client.keyId, t.server.logKeyId];
    for (const eventId of ids) {
      const receipt: any = await client.getReceipt(eventId);
      assert.ok("salt" in receipt.payload && "data" in receipt.payload);
      const report = verifyReceipt(receipt, { trustedKeys: trusted });
      assert.ok(report.ok, JSON.stringify(report.steps));
      assert.equal(report.status("content"), "pass");
      assert.equal(report.status("key_trust"), "pass");
      assert.deepEqual(receipt.event, t.server.byId[eventId].envelope);
      if ("links" in receipt) assert.equal(report.status("links"), "pass");
    }
    assert.equal(((await client.getReceipt(ids[1])) as any).event.mandate_ref, env.mandateRef(mandate));
    // the receipt checks the SDK makes: a server answer that differs from what was signed is refused
    const real = t.server.byId[ids[0]].envelope.actor;
    t.server.byId[ids[0]].envelope.actor = "agent:someone-else";
    await assert.rejects(client.getReceipt(ids[0]), (e: Error) => e instanceof LedgerError && /does not match/.test(e.message));
    t.server.byId[ids[0]].envelope.actor = real;
  });
});

test("ts envelope signature and receipt pass the shared vectors", () => {
  // the path record() takes (store.append: chain state, commitment, envelope, signature) on golden.receipt gives
  // the golden event; assembled with the golden checkpoint and proof it is the golden receipt and verifies
  const dir = mkdtempSync(join(tmpdir(), "vottun-ledger-ts-"));
  try {
    const r = VECTORS.golden.receipt;
    const row = r.event_row;
    const dbPath = join(dir, "vectors.db");
    new LedgerStore(dbPath).close(); // creates the schema
    execSql(dbPath, "INSERT INTO sessions (session_ref, last_seq, last_leaf_hash, closed) VALUES (?, 2, ?, 0)",
      row.session_ref, row.prev_hash); // the session already holds seq 1 and 2, as in the golden row
    const signer = privateKeyFromSeed(r.signers.emitter.seed_hex);
    const local = new LedgerStore(dbPath);
    let stored;
    try {
      stored = local.append({
        sessionRef: row.session_ref, eventId: row.event_id, logRef: r.log_ref, systemSlug: row.system_slug,
        eventType: row.event_type, actor: row.actor, occurredAt: row.occurred_at, mandateRef: row.mandate_ref,
        salt: Buffer.from(r.payload.salt, "hex"), payload: r.payload.data, links: null, keyId: r.signers.emitter.key_id,
        sign: (digest) => edSign(null, digest, signer),
      });
    } finally {
      local.close();
    }
    assert.deepEqual(stored.envelope, r.expected.event);
    assert.equal(stored.leafHash, row.leaf_hash);
    assert.equal(stored.leafHash, r.expected.leaf_hash);
    assert.equal(stored.signature, row.signature);
    assert.equal(stored.signature, r.expected.emitter.signature);
    assert.equal(stored.seq, 3);
    const receipt = {
      version: 1, event: stored.envelope, leaf_hash: stored.leafHash, leaf_index: row.leaf_index,
      emitter: { key_id: r.signers.emitter.key_id, public_key: r.signers.emitter.public_key, signature: stored.signature },
      checkpoint: r.expected.checkpoint, inclusion_proof: r.expected.inclusion_proof, anchor: null,
      payload: { salt: r.payload.salt, data: r.payload.data },
    };
    assert.equal(canonicalString(receipt), canonicalString(r.expected));
    const report = verifyReceipt(receipt, { trustedKeys: [r.signers.emitter.key_id, r.signers.log.key_id] });
    assert.ok(report.ok, JSON.stringify(report.steps));
    for (const name of ["key_ids", "envelope", "emitter_signature", "checkpoint_signature", "same_log", "inclusion", "content", "key_trust"]) {
      assert.equal(report.status(name), "pass", name);
    }
    // the inclusion proof is the one the vectors' leaves give (leaf 1 of 3)
    const leaves = [r.other_leaf_hashes["0"], row.leaf_hash, r.other_leaf_hashes["2"]].map((h: string) => Buffer.from(h, "hex"));
    assert.equal(Buffer.from(merkleRoot(leaves)).toString("hex"), r.checkpoint_row.root_hash);
    // a changed payload byte breaks the content step
    const tampered = { ...receipt, payload: { salt: r.payload.salt, data: { ...r.payload.data, party_size: 5 } } };
    assert.equal(verifyReceipt(tampered).status("content"), "fail");
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

// ---------------------------------------------------------------------------
// the rest of the Python suite, ported
// ---------------------------------------------------------------------------

test("concurrent writers never share a seq", async () => {
  // ruling 5: reading the chain, signing and storing happen in one BEGIN IMMEDIATE transaction, so clients in other
  // threads (or processes) on the same store file never hand out the same seq nor break the chain
  await withLedger(async (t) => {
    const workers = 4;
    const count = 40;
    const results = await Promise.all(Array.from({ length: workers }, (_, worker) => new Promise<any>((done, fail) => {
      const w = new Worker(new URL("./concurrency-worker.js", import.meta.url), {
        workerData: { storePath: t.storePath, apiKey: t.apiKey, activationId: ACTIVATION_ID, sessionId: "shared-run", count, worker },
      });
      w.once("message", done);
      w.once("error", fail);
    })));
    for (const r of results) {
      assert.equal(r.thrown, "");
      assert.deepEqual(r.errors, []);
      assert.equal(r.ids.length, count);
    }
    const rows = query(t.storePath, "SELECT seq, envelope, leaf_hash FROM events WHERE session_ref = ? ORDER BY seq", sessionRef("shared-run"));
    assert.deepEqual(rows.map((r) => r.seq), Array.from({ length: workers * count }, (_, i) => i + 1));
    rows.forEach((r, i) => assert.equal(JSON.parse(r.envelope).prev_hash, i === 0 ? "0".repeat(64) : rows[i - 1].leaf_hash));
    const client = t.make();
    assert.equal(await client.flush(), workers * count + 1); // + the heartbeat; the server checks the chain too
    assert.deepEqual(t.server.rejections, []);
  });
});

test("heartbeat sent every interval", async () => {
  await withLedger(async (t) => {
    const client = t.make({ heartbeatSeconds: 300 });
    await client.flush();
    t.clock.advance(299);
    await client.flush();
    assert.equal(t.server.ofType("system.heartbeat").length, 1);
    t.clock.advance(1);
    await client.flush();
    assert.equal(t.server.ofType("system.heartbeat").length, 2);
    t.clock.advance(1000); // a long silence sends one heartbeat, not a burst
    await client.flush();
    await client.flush();
    const beats = t.server.ofType("system.heartbeat");
    assert.equal(beats.length, 3);
    assert.equal(new Set(beats.map((b) => b.envelope.session_ref)).size, 1);
    assert.deepEqual(beats.map((b) => b.envelope.seq), [1, 2, 3]);
    assert.deepEqual(beats.map((b) => b.envelope.occurred_at),
      ["2026-11-18T09:30:00.123Z", "2026-11-18T09:35:00.123Z", "2026-11-18T09:51:40.123Z"]);
    assert.ok(beats.every((b) => b.envelope.actor === "system:vottun-sdk"));
    const receipt = await client.getReceipt(beats.at(-1)!.envelope.event_id);
    assert.deepEqual((receipt.payload as any).data, {});
    assert.ok(verifyReceipt(receipt).ok);
  });
});

test("erase keeps receipt verifiable", async () => {
  await withLedger(async (t) => {
    const secret = "Muñoz ordered the tasting menu " + randomBytes(8).toString("hex");
    const client = t.make();
    const traceId = newTraceId();
    const eventId = client.session("run-1").record("agent.tool_called",
      { note: secret, trace: { trace_id: traceId, parent_ref: "span-7" } }, { actor: "agent:pricing" });
    await client.flush();
    const before = await client.getReceipt(eventId);
    let report = verifyReceipt(before);
    assert.ok(report.ok);
    assert.equal(report.links, "ok");
    assert.equal(report.status("content"), "pass");

    assert.equal(client.erase(eventId), true);
    assert.equal(client.erase(eventId), false); // already erased
    assert.equal(client.erase(randomUUID()), false); // unknown
    const after = await client.getReceipt(eventId);
    assert.deepEqual(after.payload, { erased: true });
    assert.deepEqual(after.event, before.event);
    report = verifyReceipt(after);
    assert.ok(report.ok);
    assert.equal(report.status("content"), "unavailable");
    assert.equal(report.links, "not_checked");
    for (const name of readdirSync(t.dir)) { // the text is gone from the files on disk
      const path = join(t.dir, name);
      if (statSync(path).isFile()) assert.ok(!readFileSync(path).includes(Buffer.from(secret, "utf8")), name);
    }
  });
});

test("api key never in store or logs", async () => {
  await withLedger(async (t) => {
    const path = join(t.dir, "own.db");
    await initStore({ apiKey: t.apiKey, activationId: ACTIVATION_ID, storePath: path, baseUrl: BASE, fetch: t.server.fetch, logger: t.logger });
    await initStore({ apiKey: t.apiKey, activationId: ACTIVATION_ID, storePath: path, baseUrl: BASE, fetch: t.server.fetch, logger: t.logger }); // idempotent
    const secret = "payload-text-" + randomBytes(8).toString("hex");
    const client = t.make({ storePath: path });
    const session = client.session("run-1");
    const first = session.record("agent.run_started", { note: secret }, { actor: "agent:pricing" });
    await client.flush();
    await client.getReceipt(first);
    t.server.faults.push("connect_error", ["status", 500, {}, { code: "boom", message: "boom" }]);
    session.record("agent.tool_called", { note: secret }, { actor: "agent:pricing" });
    await client.flush();
    await client.flush();
    t.server.apiKey = "vtn_live_rotated"; // the client's key is now refused (401)
    await client.flush();
    assert.ok(!String(client).includes(t.apiKey));
    assert.ok(!inspect(client, { showHidden: true, depth: 8 }).includes(t.apiKey));
    await client.close();
    assert.ok(t.logger.text.includes("401") || t.logger.text.includes("api_key_invalid")); // the failure was logged...
    assert.ok(!t.logger.text.includes(t.apiKey)); // ...without the key
    assert.ok(!t.logger.text.includes(secret)); // and payloads are never logged
    const files = readdirSync(t.dir).map((n) => join(t.dir, n)).filter((p) => statSync(p).isFile());
    assert.ok(files.some((p) => p.endsWith(".key")) && files.some((p) => p.endsWith("own.db")));
    for (const p of files) assert.ok(!readFileSync(p).includes(Buffer.from(t.apiKey)), p);
  });
});

test("429 retry after is honoured", async () => {
  await withLedger(async (t) => {
    const client = t.make();
    client.session("run-1").record("agent.run_started", {}, { actor: "agent:pricing" });
    t.server.faults.push(["status", 429, { "Retry-After": "30" }, { code: "rate_limited", message: "slow down" }]);
    assert.equal(await client.flush(), 0);
    const requests = t.server.eventsRequests();
    t.clock.advance(29);
    assert.equal(await client.flush(), 0);
    assert.equal(t.server.eventsRequests(), requests); // it did not knock before 30 s
    t.clock.advance(1);
    assert.equal(await client.flush(), 2);
    assert.equal(t.server.eventsRequests(), requests + 1);
  });
});

test("batches hold at most 500 events", async () => {
  await withLedger(async (t) => {
    const client = t.make();
    const session = client.session("bulk");
    for (let i = 0; i < 1203; i++) session.record("agent.tool_called", { i }, { actor: "agent:pricing" });
    assert.equal(await client.flush(), 1204); // + the heartbeat
    const sizes = t.server.requests.filter((r) => r.path === "/api/v1/ledger/events").map((r) => JSON.parse(r.body).events.length);
    assert.deepEqual(sizes, [500, 500, 204]);
    assert.deepEqual(t.server.rejections, []);
  });
});

test("background loop uploads and beats", async () => {
  await withLedger(async (t) => {
    const client = t.make({ background: true });
    const eventId = client.session("run-1").record("agent.run_started", {}, { actor: "agent:pricing" });
    assert.ok(await waitUntil(() => t.server.eventIds().includes(eventId) && t.server.ofType("system.heartbeat").length > 0));
  });
});

test("init writes private key and registers", async () => {
  await withLedger(async (t) => {
    const path = join(t.dir, "ledger.db");
    const result = await initStore({ apiKey: t.apiKey, activationId: ACTIVATION_ID, storePath: path, baseUrl: BASE, fetch: t.server.fetch, logger: t.logger });
    const keyFile = result.keyPath;
    assert.equal(keyFile, resolve(path + ".key"));
    assert.ok(existsSync(keyFile));
    assert.ok(result.keyId in t.server.keys && t.server.clientMode);
    assert.equal(result.logRef, t.server.logRef);
    assert.equal(result.deploymentMode, "client");
    assert.equal(result.activationId, ACTIVATION_ID);
    assert.match(readFileSync(keyFile, "utf8"), /^-----BEGIN PRIVATE KEY-----\n/); // PKCS8 PEM, like the Python SDK
    if (process.platform !== "win32") {
      assert.equal(statSync(keyFile).mode & 0o777, 0o600);
    } else { // Windows: the ACL is reduced to the current user (icacls), the POSIX bits do not apply
      const listing = spawnSync("icacls", [keyFile], { encoding: "utf8" }).stdout;
      const grants = listing.split(/\r?\n/).filter((line) => line.includes(":("));
      assert.equal(grants.length, 1, listing);
      assert.ok(grants[0].toLowerCase().includes(String(process.env.USERNAME).toLowerCase()), listing);
    }
    const content = readFileSync(keyFile);
    const again = await initStore({ apiKey: t.apiKey, activationId: ACTIVATION_ID, storePath: path, baseUrl: BASE, fetch: t.server.fetch }); // a no-op
    assert.equal(again.keyId, result.keyId);
    assert.deepEqual(readFileSync(keyFile), content);
    assert.equal(Object.keys(t.server.keys).length, 1);
    await assert.rejects( // a store belongs to one activation
      initStore({ apiKey: t.apiKey, activationId: randomUUID(), storePath: path, baseUrl: BASE, fetch: t.server.fetch }), LedgerUsageError);
  }, { init: false });
});

test("client needs an initialised store", async () => {
  await withLedger(async (t) => {
    assert.throws(() => t.make({ storePath: join(t.dir, "nothing.db") }), (e: Error) => e instanceof LedgerUsageError && e.message.includes("init"));
    assert.throws(() => t.make({ activationId: "not-a-uuid" }), LedgerUsageError);
    assert.throws(() => t.make({ apiKey: "  " }), LedgerUsageError);
    assert.throws(() => t.make({ onFailure: "explode" as any }), LedgerUsageError);
    assert.throws(() => t.make({ heartbeatSeconds: 0 }), LedgerUsageError);
    assert.throws(() => t.make({ systemSlug: "x".repeat(51) }), LedgerUsageError);
    assert.throws(() => t.make({ activationId: randomUUID() }), LedgerUsageError); // the store belongs to another one
  });
});

test("missing better-sqlite3 gives a clear error", async () => {
  await withLedger(async (t) => {
    const notInstalled = () => {
      throw Object.assign(new Error("Cannot find module 'better-sqlite3'"), { code: "MODULE_NOT_FOUND" });
    };
    const clear = (e: Error) => e instanceof LedgerError && e.message.includes("better-sqlite3") && e.message.includes("npm install better-sqlite3");
    _setSqliteLoaderForTests(notInstalled);
    try {
      const path = join(t.dir, "never.db");
      assert.throws(() => t.make({ storePath: path }), clear);
      assert.throws(() => t.make(), clear);
      await assert.rejects(initStore({ apiKey: t.apiKey, activationId: ACTIVATION_ID, storePath: path, baseUrl: BASE, fetch: t.server.fetch }), clear);
      assert.equal(existsSync(path), false); // nothing was created
      assert.equal(t.server.requests.filter((r) => r.path.endsWith("/keys")).length, 1); // only the setup's init
    } finally {
      _setSqliteLoaderForTests(null);
    }
    t.make(); // and works again once the package loads
  });
});

test("user agent version matches package.json", async () => {
  const pkg = JSON.parse(readFileSync(join(PKG, "package.json"), "utf8"));
  assert.equal(SDK_VERSION, pkg.version);
  assert.equal(pkg.license, "MIT");
  // better-sqlite3 is an optional peer dependency (Task 44 packaging): installed by the user, never by npm itself
  assert.ok(pkg.peerDependencies["better-sqlite3"]);
  assert.equal(pkg.peerDependenciesMeta["better-sqlite3"].optional, true);
  assert.equal(pkg.optionalDependencies, undefined);
  assert.deepEqual(pkg.files, ["dist", "README.md", "LICENSE"]);
  assert.equal(Object.keys(pkg.dependencies ?? {}).length, 0); // no new runtime dependencies
  assert.equal(DEFAULT_BASE_URL, "https://app.aiact50.com");
  await withLedger(async (t) => {
    await t.make().flush();
    const agents = new Set(t.server.requests.map((r) => r.userAgent));
    assert.deepEqual([...agents], ["vottun-compliance-typescript/" + pkg.version]);
  });
});

test("only the client module talks to the network", () => {
  const folder = join(PKG, "src", "ledger");
  const network = /from\s+["'](node:)?(http|https|http2|net|tls|dgram|dns|undici)["']|\bfetch\s*\(/;
  for (const name of readdirSync(folder).filter((n) => n.endsWith(".ts"))) {
    const text = readFileSync(join(folder, name), "utf8");
    if (name !== "client.ts") assert.ok(!network.test(text), name);
    assert.ok(!/from\s+["'](node:)?(http|https|http2|net|tls|dgram|undici)["']/.test(text), name); // fetch only
  }
});

test("existing exports keep working", () => {
  assert.equal(typeof VottunComplianceClient, "function");
  const client = new VottunComplianceClient({ apiKey: "k", baseUrl: "http://ledger.invalid/api" });
  assert.equal(typeof client.certifyContent, "function");
  assert.match(newTraceId(), /^[0-9a-f]{32}$/);
  assert.notEqual(newTraceId(), newTraceId());
});


test("the base URL must be https (http only for localhost) and redirects are never followed", async () => {
  // final fix 14: a redirect would carry the API key to another host; plain http would send it in clear
  const dir = mkdtempSync(join(tmpdir(), "vottun-ledger-ts-"));
  try {
    for (const bad of ["http://ledger.example.com", "ftp://ledger.example.com", "not a url", "http://localhost.evil.com"]) {
      await assert.rejects(
        initStore({ apiKey: "vtn_live_x", activationId: ACTIVATION_ID, storePath: join(dir, "a.db"), baseUrl: bad }),
        LedgerUsageError, bad,
      );
      assert.throws(
        () => new LedgerClient({ apiKey: "vtn_live_x", activationId: ACTIVATION_ID, systemSlug: SYSTEM, storePath: join(dir, "b.db"), baseUrl: bad }),
        LedgerUsageError, bad,
      );
    }
    assert.equal(existsSync(join(dir, "a.db")), false); // refused before anything is created
    const seen: { url: string; redirect?: string }[] = [];
    const recording: LedgerFetch = async (url, init) => {
      seen.push({ url, redirect: (init as { redirect?: string }).redirect });
      return { status: 503, statusText: "", headers: new Headers(), text: async () => "{}" } as never;
    };
    for (const ok of ["http://localhost:8000", "http://127.0.0.1:8000", "https://ledger.invalid"]) {
      await assert.rejects(
        initStore({ apiKey: "vtn_live_x", activationId: ACTIVATION_ID, storePath: join(dir, `ok-${seen.length}.db`), baseUrl: ok, fetch: recording }),
        (error: Error) => !(error instanceof LedgerUsageError),
      );
    }
    assert.deepEqual(seen.map((s) => s.redirect), ["error", "error", "error"]);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

test("envelope rules match the server: training.completed, decision sources, slug pattern", () => withLedger(async (t) => {
  // final fix 26 (and 23): the SDK takes what the server takes and refuses what it refuses
  const client = t.make();
  const run = client.session("rules-1");
  const person = "user:usr_" + "ab".repeat(8);
  run.record("training.completed", { user_ref: "usr_" + "ab".repeat(8), course: "AI literacy", completed_on: "2026-11-01" }, { actor: person });
  const subject = sha256hex("x");
  run.record("decision.reviewed", { subject_ref: subject, verdict: "approved", source: "jira", external_ref: "JIRA-123" }, { actor: person });
  for (const bad of [{ source: "email" }, { external_ref: "has space" }, { external_ref: "" }]) {
    assert.throws(() => run.record("decision.reviewed", { subject_ref: subject, verdict: "approved", ...bad }, { actor: person }), /artifact contract/);
  }
  assert.ok((await client.flush()) >= 2);
  assert.deepEqual(t.server.responses.flatMap((r) => r.rejected), []);
  for (const slug of ["Agent Pricing", "-agent", "agent/x", "x".repeat(51)]) {
    assert.throws(() => t.make({ systemSlug: slug }), /systemSlug/);
  }
}));
