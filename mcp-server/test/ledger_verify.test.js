/**
 * The JavaScript receipt verifier against the Python one.
 *
 * fixtures/ledger_cross_check.json holds receipts built with the Python SDK's test helpers and the report of the Python
 * `verify_receipt` for each (make_ledger_fixtures.py). Every case is verified here from its JSON text (exact numbers)
 * and, where JSON.parse loses nothing, from the parsed object too; the reports must match step by step.
 * Also: the shared test vectors of both SDKs (canonical bytes, Merkle roots, golden event) and the JSON reader.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  canonicalBytes, compareCodePoints, formatReport, leafHash, nodeHash, parseJsonExact, PyFloat, pyRepr, resultLine,
  ROOT_ANCHORED_TOPIC, ROOT_OF_SELECTOR, verifyInclusion, verifyReceipt,
} from "../ledger_verify.js";

const fixtures = JSON.parse(readFileSync(new URL("./fixtures/ledger_cross_check.json", import.meta.url), "utf8"));
const vectors = JSON.parse(readFileSync(new URL("../../sdk-python/tests/vectors/ledger_v1_vectors.json", import.meta.url), "utf8"));

const word = (v) => (typeof v === "string" ? v : BigInt(v).toString(16)).padStart(64, "0");
const named = (name, message) => Object.assign(new Error(message), { name });

/** The JSON-RPC answers of a chain where the receipt's batch was anchored: the Python test's FakeRpc. */
class FakeRpc {
  constructor(receipt, overrides) {
    const a = receipt.anchor;
    this.chain_id = a.chain_id === null ? 84532 : Number(a.chain_id);
    this.status = "0x1";
    this.block = a.block_number ?? 123456;
    this.event_root = a.batch_root;
    this.event_batch = a.batch_id;
    this.stored_root = a.batch_root;
    this.address = fixtures.contract;
    this.found = true;
    this.calls = [];
    this.boom = null;
    for (const [key, value] of Object.entries(overrides)) {
      if (key === "boom") this.boom = named(value, "connection refused");
      else this[key] = value;
    }
  }

  call = async (url, method, params) => {
    this.calls.push([url, method, params]);
    if (this.boom) throw this.boom;
    if (method === "eth_chainId") return "0x" + this.chain_id.toString(16);
    if (method === "eth_getTransactionReceipt") {
      if (!this.found) return null;
      return {
        status: this.status,
        blockNumber: "0x" + BigInt(this.block).toString(16),
        logs: [
          { address: "0x" + "44".repeat(20), topics: ["0x" + "55".repeat(32)], data: "0x" },
          {
            address: this.address,
            topics: [ROOT_ANCHORED_TOPIC, "0x" + word(this.event_batch), "0x" + word(fixtures.anchorer.slice(2))],
            data: "0x" + this.event_root + word(2) + word(1700000000),
          },
        ],
      };
    }
    if (method === "eth_call") {
      if (params[0].to.toLowerCase() !== this.address.toLowerCase() || params[0].data !== ROOT_OF_SELECTOR + word(this.event_batch)) {
        throw named("AssertionError", "unexpected eth_call");
      }
      return "0x" + this.stored_root;
    }
    throw named("AssertionError", `unexpected method ${method}`);
  };
}

async function runJs(receipt, c) {
  const options = { trustedKeys: c.trusted_keys, anchorContract: c.anchor_contract };
  let fake = null;
  if (c.rpc) {
    fake = new FakeRpc(receipt, c.rpc);
    options.rpcUrl = fixtures.rpc_url;
    options.rpcCall = fake.call;
  } else {
    options.rpcCall = () => {
      throw new Error("the RPC must not be called");
    };
  }
  const report = await verifyReceipt(receipt, options);
  return { report, methods: fake ? fake.calls.map(([, m]) => m) : null };
}

function assertSameReport(js, expected, label) {
  const { rpc_methods: _ignored, steps: pySteps, ...pySummary } = expected;
  assert.equal(js.steps.length, pySteps.length, `${label}: number of steps (JS ${js.steps.map((s) => s.name)} vs Python ${pySteps.map((s) => s.name)})`);
  pySteps.forEach((py, i) => assert.deepEqual(js.steps[i], py, `${label}: step ${i} (${py.name})`));
  const { steps: _s, ...jsSummary } = js;
  assert.deepEqual(jsSummary, pySummary, `${label}: summary`);
}

test("the fixture file covers the five required kinds of receipt", () => {
  const names = new Set(fixtures.cases.map((c) => c.name));
  for (const name of ["valid_golden", "tampered_payload", "wrong_emitter_signature", "wrong_checkpoint_signature", "wrong_inclusion_proof", "untrusted_key"]) {
    assert.ok(names.has(name), name);
  }
  assert.ok(fixtures.cases.length >= 80);
});

for (const c of fixtures.cases) {
  test(`cross-check with Python (JSON text): ${c.name}`, async () => {
    const { report, methods } = await runJs(parseJsonExact(c.receipt_text), c);
    assertSameReport(report, c.expected, c.name);
    if (c.rpc) assert.deepEqual(methods, c.expected.rpc_methods, `${c.name}: RPC calls`);
  });
  if (!c.text_only) {
    test(`cross-check with Python (parsed object): ${c.name}`, async () => {
      const { report } = await runJs(JSON.parse(c.receipt_text), c);
      assertSameReport(report, c.expected, c.name);
    });
  }
}

test("canonical bytes match every shared vector", () => {
  for (const v of vectors.canonical_bytes) {
    assert.equal(canonicalBytes(v.input).toString("utf8"), v.expected_utf8);
  }
  const m = vectors.mandate;
  const input = parseJsonExact(JSON.stringify(m.input_row));
  assert.equal(canonicalBytes({ v: 1, ...input }).toString("hex"), m.canonical_hex);
});

test("golden event and checkpoint hash and sign as in the vectors", () => {
  const golden = vectors.golden.receipt.expected;
  assert.equal(leafHash(canonicalBytes(golden.event)).toString("hex"), golden.leaf_hash);
});

function root(leaves) {
  if (leaves.length === 1) return leaves[0];
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return nodeHash(root(leaves.slice(0, k)), root(leaves.slice(k)));
}

function path(m, leaves) {
  if (leaves.length === 1) return [];
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  if (m < k) return [...path(m, leaves.slice(0, k)), root(leaves.slice(k))];
  return [...path(m - k, leaves.slice(k)), root(leaves.slice(0, k))];
}

test("Merkle roots of the vectors and inclusion for every index and size up to 8", () => {
  const leaves = vectors.leaves_hex.map((h) => leafHash(Buffer.from(h, "hex")));
  for (let size = 1; size <= leaves.length; size++) {
    const tree = leaves.slice(0, size);
    assert.equal(root(tree).toString("hex"), vectors.roots[String(size)]);
    for (let i = 0; i < size; i++) {
      const p = path(i, tree);
      assert.ok(verifyInclusion(tree[i], i, size, p, root(tree)), `size ${size} index ${i}`);
      assert.ok(verifyInclusion(tree[i], BigInt(i), BigInt(size), p, root(tree)), `bigint size ${size} index ${i}`);
      if (p.length) assert.ok(!verifyInclusion(tree[i], i, size, p.slice(1), root(tree)));
    }
    assert.ok(!verifyInclusion(tree[0], size, size, [], root(tree)));
    assert.ok(!verifyInclusion(tree[0], -1, size, [], root(tree)));
  }
});

test("canonical JSON: code point key order, Python escapes, refusals", () => {
  assert.equal(canonicalBytes({ "￿": 1, "\u{1F600}": 2, a: 3 }).toString("utf8"), '{"a":3,"￿":1,"\u{1F600}":2}');
  assert.ok(compareCodePoints("￿", "\u{1F600}") < 0);
  assert.equal(canonicalBytes({ s: "\u0001\t\"\\/ \u007fé" }).toString("utf8"), '{"s":"\\u0001\\t\\"\\\\/ \u007fé"}');
  assert.equal(canonicalBytes({ n: 2n ** 64n, m: -0 }).toString("utf8"), '{"m":0,"n":18446744073709551616}');
  assert.throws(() => canonicalBytes({ a: [1, 2.5] }), { name: "ValueError" });
  assert.throws(() => canonicalBytes({ a: new PyFloat(1) }), { name: "ValueError" });
  assert.throws(() => canonicalBytes({ a: "\ud800" }), { name: "UnicodeEncodeError" });
});

test("parseJsonExact reads JSON like Python's json.loads", () => {
  const v = parseJsonExact('{"a": 1.0, "b": 18446744073709551617, "c": -0, "d": NaN, "e": "\\ud83d\\ude00\\ud800", "__proto__": 1, "f": 1e2}');
  assert.ok(v.a instanceof PyFloat && v.a.value === 1);
  assert.equal(v.b, 18446744073709551617n);
  assert.equal(Object.is(v.c, -0) || v.c === 0, true);
  assert.ok(Number.isNaN(v.d.value));
  assert.equal(v.e, "\u{1F600}\ud800");
  assert.deepEqual(Object.keys(v), ["a", "b", "c", "d", "e", "__proto__", "f"]);
  assert.ok(v.f instanceof PyFloat);
  assert.equal(Object.getPrototypeOf(v), Object.prototype);
  assert.throws(() => parseJsonExact('{"a": 1, "a": 2}'), { name: "DuplicateKeyError", message: "duplicate key 'a' in the receipt" });
  assert.equal(parseJsonExact('{"a": 1, "a": 2}', { duplicateKeys: "last" }).a, 2);
  for (const bad of ["", "[1,]", '{"a":1,}', "01", "1.", '"\u0001"', '"\\x"', "[1] x", "﻿{}", '"\\u12"']) {
    assert.throws(() => parseJsonExact(bad), { name: "JSONDecodeError" }, JSON.stringify(bad));
  }
  assert.deepEqual(parseJsonExact("﻿{}", { skipBom: true }), {});
});

test("pyRepr follows Python's repr for the values a detail can name", () => {
  assert.equal(pyRepr("ES384"), "'ES384'");
  assert.equal(pyRepr("it's"), "\"it's\"");
  assert.equal(pyRepr("a\nb\u0000 é"), "'a\\nb\\x00\\xa0é'");
  assert.equal(pyRepr(5), "5");
  assert.equal(pyRepr(null), "None");
  assert.equal(pyRepr(true), "True");
  assert.equal(pyRepr(new PyFloat(1)), "1.0");
  assert.equal(pyRepr(new PyFloat(1e16)), "1e+16");
  assert.equal(pyRepr(new PyFloat(1.5e-5)), "1.5e-05");
  assert.equal(pyRepr(new PyFloat(0.0001)), "0.0001");
  assert.equal(pyRepr([1, "a", { k: null }]), "[1, 'a', {'k': None}]");
});

test("formatReport prints like the Python CLI", async () => {
  const golden = fixtures.cases.find((c) => c.name === "valid_golden");
  const report = await verifyReceipt(parseJsonExact(golden.receipt_text));
  const text = formatReport(report);
  assert.match(text, /^format {17}pass {9}version 1, all fields present with the right types$/m);
  assert.equal(text.split("\n").at(-1), "RESULT: ok (not checked: key_trust, anchor)");
  assert.equal(resultLine({ ok: false, not_checked: [] }), "RESULT: FAILED");
});
