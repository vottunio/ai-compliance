/**
 * Independent verifier for AI Ledger receipts (version 1), in JavaScript.
 *
 * A port of `verify_receipt` from sdk-python `vottun_compliance/ledger/verify.py`, with `canonical.py` (canonical JSON,
 * RFC 6962 leaf/node hashes) and `merkle.py` (inclusion proofs). Same steps, same step names, same statuses
 * (pass / fail / not_checked / unavailable) and the same detail texts. The test suite compares this report with the
 * Python one step by step on receipts the Python SDK test helpers build.
 *
 * What it takes to get Python's answers in JavaScript:
 * - `parseJsonExact` reads JSON text the way Python's `json.loads` does: integers of any size stay exact (BigInt when
 *   beyond 2^53 - 1), a number with a fraction or exponent stays a float (`PyFloat`), even `1.0`, NaN and Infinity are
 *   accepted, lone surrogates in `\u` escapes are kept. A receipt given as an already parsed JavaScript object cannot
 *   tell `1.0` from `1` nor hold big integers exactly; give the JSON text when that matters.
 * - canonical JSON sorts keys by code point (Python's str order), escapes strings like Python, refuses floats
 *   (ValueError) and lone surrogates (UnicodeEncodeError).
 * - a step that throws is a failure "could not be checked: <exception class>", like Python's `_step`; the errors this
 *   module throws carry the Python class name.
 *
 * Ed25519, ECDSA P-256 and HMAC-SHA256 come from node:crypto. No network call, except the optional `rpcUrl` anchor
 * check (JSON-RPC over fetch, or an injected `rpcCall`).
 */
import { createHash, createHmac, createPublicKey, timingSafeEqual, verify as cryptoVerify } from "node:crypto";

export const PASS = "pass";
export const FAIL = "fail";
export const NOT_CHECKED = "not_checked";
export const UNAVAILABLE = "unavailable";

// The LedgerAnchor contract (same constants as verify.py).
export const ROOT_ANCHORED_TOPIC = "0xc247fa6fe8eb9b9798816c9a8e28a867c8490780ef782904164366ae70ab53b8";
export const ROOT_OF_SELECTOR = "0x9d7384d9";
export const RPC_TIMEOUT_MS = 15000;

/** An error named like the Python exception the reference verifier raises in the same place. */
class PyError extends Error {
  constructor(name, message = "") {
    super(message);
    this.name = name;
  }
}

/** A Python float read from JSON text (a number with a fraction or an exponent, NaN, Infinity). */
export class PyFloat {
  constructor(value) {
    this.value = value;
  }
}

/** The JSON text is not valid JSON (Python: json.JSONDecodeError). */
export class JsonParseError extends PyError {
  constructor(message) {
    super("JSONDecodeError", message);
  }
}

/** The same key twice in one object (the Python CLI refuses those receipts: parsers disagree on which value wins). */
export class DuplicateKeyError extends PyError {
  constructor(key) {
    super("DuplicateKeyError", `duplicate key ${pyRepr(key)} in the receipt`);
  }
}

const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);
const MAX_DEPTH = 1000;
const NUMBER_RE = /-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][-+]?[0-9]+)?/y;
const SIMPLE_ESCAPES = { '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
const HEX4 = /^[0-9a-fA-F]{4}$/;

/**
 * Parse JSON text like Python's `json.loads`. `duplicateKeys`: "error" (the CLI's rule for receipts) or "last"
 * (json.loads' default: the last value wins). A leading UTF-8 BOM is skipped only with `skipBom` (the CLI reads files
 * as utf-8-sig).
 */
export function parseJsonExact(text, { duplicateKeys = "error", skipBom = false } = {}) {
  if (typeof text !== "string") throw new PyError("TypeError", "the JSON object must be str");
  let i = skipBom && text.charCodeAt(0) === 0xfeff ? 1 : 0;
  const n = text.length;
  const fail = (message) => {
    throw new JsonParseError(`${message}: char ${i}`);
  };
  const ws = () => {
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++;
      else break;
    }
  };
  const hex4At = (pos) => {
    const chunk = text.slice(pos, pos + 4);
    if (!HEX4.test(chunk)) {
      i = pos;
      fail("Invalid \\uXXXX escape");
    }
    return parseInt(chunk, 16);
  };

  function string() {
    i++; // the opening quote
    let out = "";
    let start = i;
    for (;;) {
      if (i >= n) fail("Unterminated string");
      const c = text.charCodeAt(i);
      if (c === 0x22) {
        out += text.slice(start, i);
        i++;
        return out;
      }
      if (c === 0x5c) {
        out += text.slice(start, i);
        i++;
        if (i >= n) fail("Unterminated string");
        const e = text[i];
        if (SIMPLE_ESCAPES[e] !== undefined) {
          out += SIMPLE_ESCAPES[e];
          i++;
        } else if (e === "u") {
          let code = hex4At(i + 1);
          i += 5;
          if (code >= 0xd800 && code <= 0xdbff && text[i] === "\\" && text[i + 1] === "u") {
            const low = hex4At(i + 2);
            if (low >= 0xdc00 && low <= 0xdfff) {
              code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
              i += 6;
            }
          }
          out += String.fromCodePoint(code);
        } else {
          fail("Invalid \\escape");
        }
        start = i;
        continue;
      }
      if (c < 0x20) fail("Invalid control character");
      i++;
    }
  }

  function number() {
    NUMBER_RE.lastIndex = i;
    const m = NUMBER_RE.exec(text);
    if (!m) fail("Expecting value");
    i = NUMBER_RE.lastIndex;
    if (m[1] !== undefined || m[2] !== undefined) return new PyFloat(Number(m[0]));
    const big = BigInt(m[0]);
    return big >= -MAX_SAFE && big <= MAX_SAFE ? Number(big) : big;
  }

  function value(depth) {
    if (depth > MAX_DEPTH) fail("too deeply nested");
    if (i >= n) fail("Expecting value");
    const c = text[i];
    if (c === "{") return object(depth + 1);
    if (c === "[") return array(depth + 1);
    if (c === '"') return string();
    if (text.startsWith("null", i)) { i += 4; return null; }
    if (text.startsWith("true", i)) { i += 4; return true; }
    if (text.startsWith("false", i)) { i += 5; return false; }
    if (text.startsWith("NaN", i)) { i += 3; return new PyFloat(NaN); }
    if (text.startsWith("Infinity", i)) { i += 8; return new PyFloat(Infinity); }
    if (text.startsWith("-Infinity", i)) { i += 9; return new PyFloat(-Infinity); }
    return number();
  }

  function object(depth) {
    i++;
    ws();
    const obj = {};
    const seen = new Set();
    if (text[i] === "}") {
      i++;
      return obj;
    }
    for (;;) {
      if (text[i] !== '"') fail("Expecting property name enclosed in double quotes");
      const key = string();
      ws();
      if (text[i] !== ":") fail("Expecting ':' delimiter");
      i++;
      ws();
      const v = value(depth);
      if (seen.has(key) && duplicateKeys === "error") throw new DuplicateKeyError(key);
      seen.add(key);
      // defineProperty: a "__proto__" key is an ordinary field, as in Python
      Object.defineProperty(obj, key, { value: v, enumerable: true, writable: true, configurable: true });
      ws();
      if (text[i] === ",") {
        i++;
        ws();
        continue;
      }
      if (text[i] === "}") {
        i++;
        return obj;
      }
      fail("Expecting ',' delimiter");
    }
  }

  function array(depth) {
    i++;
    ws();
    const arr = [];
    if (text[i] === "]") {
      i++;
      return arr;
    }
    for (;;) {
      ws();
      arr.push(value(depth));
      ws();
      if (text[i] === ",") {
        i++;
        continue;
      }
      if (text[i] === "]") {
        i++;
        return arr;
      }
      fail("Expecting ',' delimiter");
    }
  }

  ws();
  const result = value(0);
  ws();
  if (i !== n) fail("Extra data");
  return result;
}

// ---------------------------------------------------------------------------
// Python value semantics
// ---------------------------------------------------------------------------

const isDict = (v) => v !== null && typeof v === "object" && !Array.isArray(v) && !(v instanceof PyFloat);
const isPyInt = (v) => (typeof v === "number" && Number.isInteger(v)) || typeof v === "bigint";
const isInt = (v, minimum) => isPyInt(v) && v >= minimum;
const isStr = (v, re) => typeof v === "string" && re.test(v);
const has = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);
const get = (obj, key) => (has(obj, key) ? obj[key] : null); // dict.get(key) for a dict known to be a dict
const big = (v) => (typeof v === "bigint" ? v : BigInt(v));
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const NON_PRINTABLE = /^[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}\p{Zs}]$/u;

/** Python's order of str: by code point (JavaScript's default sort compares UTF-16 units). */
export function compareCodePoints(a, b) {
  let i = 0;
  while (i < a.length && i < b.length) {
    const x = a.codePointAt(i);
    const y = b.codePointAt(i);
    if (x !== y) return x - y;
    i += x > 0xffff ? 2 : 1;
  }
  return (a.length - i) - (b.length - i);
}

function pyFloatRepr(x) {
  if (Number.isNaN(x)) return "nan";
  if (x === Infinity) return "inf";
  if (x === -Infinity) return "-inf";
  if (x === 0) return Object.is(x, -0) ? "-0.0" : "0.0";
  const [mant, expText] = x.toExponential().split("e");
  const exp = parseInt(expText, 10);
  const digits = mant.replace("-", "").replace(".", "");
  const sign = x < 0 ? "-" : "";
  if (exp >= -4 && exp < 16) {
    if (exp >= 0) {
      const intPart = digits.slice(0, exp + 1).padEnd(exp + 1, "0");
      return `${sign}${intPart}.${digits.slice(exp + 1) || "0"}`;
    }
    return `${sign}0.${"0".repeat(-exp - 1)}${digits}`;
  }
  const mantissa = digits.length > 1 ? `${digits[0]}.${digits.slice(1)}` : digits;
  return `${sign}${mantissa}e${exp < 0 ? "-" : "+"}${String(Math.abs(exp)).padStart(2, "0")}`;
}

function pyStrRepr(s) {
  const quote = s.includes("'") && !s.includes('"') ? '"' : "'";
  let out = quote;
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (ch === quote || ch === "\\") out += "\\" + ch;
    else if (ch === "\t") out += "\\t";
    else if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (cp < 0x20 || cp === 0x7f) out += "\\x" + cp.toString(16).padStart(2, "0");
    else if (cp < 0x7f) out += ch;
    else if (cp !== 0x20 && NON_PRINTABLE.test(ch)) {
      if (cp <= 0xff) out += "\\x" + cp.toString(16).padStart(2, "0");
      else if (cp <= 0xffff) out += "\\u" + cp.toString(16).padStart(4, "0");
      else out += "\\U" + cp.toString(16).padStart(8, "0");
    } else out += ch;
  }
  return out + quote;
}

/** Python's repr() of a JSON value. */
export function pyRepr(v) {
  if (v === null || v === undefined) return "None";
  if (v === true) return "True";
  if (v === false) return "False";
  if (typeof v === "bigint") return v.toString();
  if (typeof v === "number") return Number.isInteger(v) ? BigInt(v).toString() : pyFloatRepr(v);
  if (v instanceof PyFloat) return pyFloatRepr(v.value);
  if (typeof v === "string") return pyStrRepr(v);
  if (Array.isArray(v)) return "[" + v.map(pyRepr).join(", ") + "]";
  if (isDict(v)) return "{" + Object.keys(v).map((k) => `${pyStrRepr(k)}: ${pyRepr(v[k])}`).join(", ") + "}";
  return String(v);
}

/** Python's str() of a JSON value. */
const pyStr = (v) => (typeof v === "string" ? v : pyRepr(v));

const pyTruthy = (v) => {
  if (v === null || v === undefined || v === false) return false;
  if (typeof v === "number") return v !== 0;
  if (typeof v === "bigint") return v !== 0n;
  if (v instanceof PyFloat) return v.value !== 0;
  if (typeof v === "string" || Array.isArray(v)) return v.length > 0;
  if (isDict(v)) return Object.keys(v).length > 0;
  return true;
};

function pyTypeName(v) {
  if (v === null) return "NoneType";
  if (typeof v === "boolean") return "bool";
  if (isPyInt(v)) return "int";
  if (v instanceof PyFloat || typeof v === "number") return "float";
  if (typeof v === "string") return "str";
  if (Array.isArray(v)) return "list";
  return "dict";
}

/** obj[key] with a str key. */
function pyItem(obj, key) {
  if (isDict(obj)) {
    if (!has(obj, key)) throw new PyError("KeyError", key);
    return obj[key];
  }
  throw new PyError("TypeError", `${pyTypeName(obj)} indices must be integers`);
}

/** seq[index] with an int index. */
function pyIndex(seq, index) {
  if (Array.isArray(seq)) {
    if (index >= seq.length) throw new PyError("IndexError", "list index out of range");
    return seq[index];
  }
  if (typeof seq === "string") {
    const chars = Array.from(seq);
    if (index >= chars.length) throw new PyError("IndexError", "string index out of range");
    return chars[index];
  }
  if (isDict(seq)) throw new PyError("KeyError", String(index)); // JSON keys are strings: never an int
  throw new PyError("TypeError", `'${pyTypeName(seq)}' object is not subscriptable`);
}

/** obj.get(key, fallback): AttributeError when obj is not a dict. */
function pyGet(obj, key, fallback = null) {
  if (!isDict(obj)) throw new PyError("AttributeError", `'${pyTypeName(obj)}' object has no attribute 'get'`);
  return has(obj, key) ? obj[key] : fallback;
}

function pyLen(v) {
  if (typeof v === "string") return Array.from(v).length;
  if (Array.isArray(v)) return v.length;
  if (isDict(v)) return Object.keys(v).length;
  throw new PyError("TypeError", `object of type '${pyTypeName(v)}' has no len()`);
}

function pyIter(v) {
  if (Array.isArray(v)) return v;
  if (typeof v === "string") return Array.from(v);
  if (isDict(v)) return Object.keys(v);
  throw new PyError("TypeError", `'${pyTypeName(v)}' object is not iterable`);
}

const pySlice = (s, start, end) => Array.from(s).slice(start, end).join("");

/** int(value, 16): a str only (TypeError otherwise), with an optional 0x prefix and single underscores. */
function pyIntBase16(v) {
  if (typeof v !== "string") throw new PyError("TypeError", "int() can't convert non-string with explicit base");
  const m = /^([+-]?)(?:0[xX]((?:_?[0-9a-fA-F])+)|([0-9a-fA-F](?:_?[0-9a-fA-F])*))$/.exec(v.trim());
  if (!m) throw new PyError("ValueError", "invalid literal for int() with base 16");
  const value = BigInt("0x" + (m[2] ?? m[3]).replace(/_/g, ""));
  return m[1] === "-" ? -value : value;
}

// ---------------------------------------------------------------------------
// canonical.py and merkle.py
// ---------------------------------------------------------------------------

const LEAF_PREFIX = Buffer.from([0x00]);
const NODE_PREFIX = Buffer.from([0x01]);

function rejectFloats(v) {
  if (v instanceof PyFloat || (typeof v === "number" && !Number.isInteger(v))) {
    throw new PyError("ValueError", "decimals are not allowed in canonical JSON");
  }
  if (Array.isArray(v)) v.forEach(rejectFloats);
  else if (isDict(v)) for (const k of Object.keys(v)) rejectFloats(v[k]);
}

function encode(v) {
  if (v === null) return "null";
  if (v === true) return "true";
  if (v === false) return "false";
  if (typeof v === "bigint") return v.toString();
  if (typeof v === "number") return BigInt(v).toString(); // an integer (floats were refused); -0 gives "0"
  if (typeof v === "string") {
    if (LONE_SURROGATE.test(v)) throw new PyError("UnicodeEncodeError", "a lone surrogate cannot be UTF-8 encoded");
    return JSON.stringify(v); // escapes exactly like Python's ensure_ascii=False for well-formed strings
  }
  if (Array.isArray(v)) return "[" + v.map(encode).join(",") + "]";
  if (isDict(v)) {
    return "{" + Object.keys(v).sort(compareCodePoints).map((k) => {
      if (LONE_SURROGATE.test(k)) throw new PyError("UnicodeEncodeError", "a lone surrogate cannot be UTF-8 encoded");
      return JSON.stringify(k) + ":" + encode(v[k]);
    }).join(",") + "}";
  }
  throw new PyError("TypeError", `Object of type ${typeof v} is not JSON serializable`);
}

/** Sorted keys, no spaces, UTF-8, non-ASCII unescaped; refuses decimals (canonical.py `canonical_bytes`). */
export function canonicalBytes(obj) {
  rejectFloats(obj);
  return Buffer.from(encode(obj), "utf8");
}

/** SHA-256(0x00 || data). */
export function leafHash(data) {
  return createHash("sha256").update(LEAF_PREFIX).update(data).digest();
}

/** SHA-256(0x01 || left || right). */
export function nodeHash(left, right) {
  return createHash("sha256").update(NODE_PREFIX).update(left).update(right).digest();
}

/** True if `leaf` (a leaf hash) is at `index` in the tree of `size` leaves with `root` (merkle.py; exact integers). */
export function verifyInclusion(leaf, index, size, path, root) {
  let fn = big(index);
  let sn = big(size);
  if (!(fn >= 0n && fn < sn)) return false;
  sn -= 1n;
  let r = leaf;
  for (const p of path) {
    if (sn === 0n) return false;
    if ((fn & 1n) === 1n || fn === sn) {
      r = nodeHash(p, r);
      if ((fn & 1n) === 0n) {
        while ((fn & 1n) === 0n && fn !== 0n) {
          fn >>= 1n;
          sn >>= 1n;
        }
      }
    } else {
      r = nodeHash(r, p);
    }
    fn >>= 1n;
    sn >>= 1n;
  }
  return sn === 0n && Buffer.compare(r, root) === 0;
}

// ---------------------------------------------------------------------------
// verify.py
// ---------------------------------------------------------------------------

const HEX32 = /^[0-9a-f]{64}$/;
const HEX16 = /^[0-9a-f]{16}$/;
const HEX64 = /^[0-9a-f]{128}$/;
const LOG_REF = /^lg_[0-9a-f]{16}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const TS = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;
const TRACE_ID = /^[0-9a-f]{32}$/;
const PARENT_REF = /^[A-Za-z0-9._:-]{1,100}$/;
const NETWORK = /^[a-z0-9][a-z0-9._-]{0,29}$/;
const CHAIN_ID = /^[1-9][0-9]{0,19}$/;
const TX_HASH = /^0x[0-9a-f]{64}$/;
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;
const B64URL = /^[A-Za-z0-9_-]+$/;

const TOP = ["version", "event", "leaf_hash", "leaf_index", "emitter", "checkpoint", "inclusion_proof", "anchor", "payload", "links"];
const LINKS = ["trace_id", "parent_ref", "artifact_ref", "subject_ref", "verdict"];
const VERDICTS = ["approved", "rejected", "changed"];
const EVENT = ["v", "event_id", "log_ref", "system_slug", "session_ref", "seq", "prev_hash", "event_type", "actor", "occurred_at", "mandate_ref", "commitment"];
const EMITTER = ["key_id", "public_key", "signature"];
const CHECKPOINT = ["v", "log_ref", "tree_size", "root_hash", "previous_root_hash", "signed_at", "key_id", "public_key", "signature"];
const SIGNED_CHECKPOINT = ["v", "log_ref", "tree_size", "root_hash", "previous_root_hash", "signed_at"];
const ANCHOR = ["batch_id", "network", "chain_id", "tx_hash", "block_number", "batch_root", "batch_proof", "timestamp_token", "timestamp_qualified"];
const BATCH_PROOF = ["leaf_index", "tree_size", "path"];
const ANCHOR_NETWORK_FIELDS = ["network", "chain_id", "tx_hash", "block_number"];
const APPROVAL_FIELDS = ["mandate_ref", "nonce", "approver", "passkey_public_key", "algorithm", "credential_id", "authenticator_data", "client_data_json", "signature"];
const APPROVAL_MARKERS = ["passkey_public_key", "authenticator_data", "client_data_json", "signature"];
const FLAG_USER_PRESENT = 0x01;
const FLAG_USER_VERIFIED = 0x04;
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

const step = (name, status, detail) => ({ name, status, detail });

function formatProblems(receipt) {
  if (!isDict(receipt)) return ["the receipt is not a JSON object"];
  const problems = [];
  const keys = (obj, expected, where, optional = []) => {
    if (!isDict(obj)) {
      problems.push(`${where} is not an object`);
      return false;
    }
    const present = Object.keys(obj);
    const missing = expected.filter((k) => !present.includes(k) && !optional.includes(k)).sort(compareCodePoints);
    const extra = present.filter((k) => !expected.includes(k)).sort(compareCodePoints);
    if (missing.length) problems.push(`${where} is missing: ${missing.join(", ")}`);
    if (extra.length) problems.push(`${where} has unknown fields: ${extra.join(", ")}`);
    return !missing.length && !extra.length;
  };
  const need = (ok, what) => {
    if (!ok) problems.push(what);
  };
  const nonEmpty = (v) => typeof v === "string" && v !== "";

  if (!keys(receipt, TOP, "receipt", ["payload", "links"])) return problems;
  need(isInt(receipt.version, 1) && receipt.version == 1, "version must be 1"); // eslint-disable-line eqeqeq
  need(isStr(receipt.leaf_hash, HEX32), "leaf_hash must be 64 lowercase hex characters");
  need(isInt(receipt.leaf_index, 0), "leaf_index must be an integer >= 0");

  const event = receipt.event;
  if (keys(event, EVENT, "event")) {
    need(isInt(event.v, 1) && event.v == 1, "event.v must be 1"); // eslint-disable-line eqeqeq
    need(isStr(event.event_id, UUID), "event.event_id must be a lowercase uuid");
    need(isStr(event.log_ref, LOG_REF), "event.log_ref must be lg_ plus 16 hex characters");
    need(nonEmpty(event.system_slug), "event.system_slug must be a non-empty string");
    need(isStr(event.session_ref, HEX32), "event.session_ref must be 64 lowercase hex characters");
    need(isInt(event.seq, 1), "event.seq must be an integer >= 1");
    need(isStr(event.prev_hash, HEX32), "event.prev_hash must be 64 lowercase hex characters");
    need(nonEmpty(event.event_type), "event.event_type must be a non-empty string");
    need(nonEmpty(event.actor), "event.actor must be a non-empty string");
    need(isStr(event.occurred_at, TS), "event.occurred_at must be an UTC time with milliseconds ending in Z");
    need(event.mandate_ref === null || isStr(event.mandate_ref, HEX32), "event.mandate_ref must be null or 64 lowercase hex characters");
    need(isStr(event.commitment, HEX32), "event.commitment must be 64 lowercase hex characters");
  }

  const emitter = receipt.emitter;
  if (keys(emitter, EMITTER, "emitter")) {
    need(isStr(emitter.key_id, HEX16), "emitter.key_id must be 16 lowercase hex characters");
    need(isStr(emitter.public_key, HEX32), "emitter.public_key must be 64 lowercase hex characters");
    need(isStr(emitter.signature, HEX64), "emitter.signature must be 128 lowercase hex characters");
  }

  const cp = receipt.checkpoint;
  if (keys(cp, CHECKPOINT, "checkpoint")) {
    need(isInt(cp.v, 1) && cp.v == 1, "checkpoint.v must be 1"); // eslint-disable-line eqeqeq
    need(isStr(cp.log_ref, LOG_REF), "checkpoint.log_ref must be lg_ plus 16 hex characters");
    need(isInt(cp.tree_size, 1), "checkpoint.tree_size must be an integer >= 1");
    need(isStr(cp.root_hash, HEX32), "checkpoint.root_hash must be 64 lowercase hex characters");
    need(cp.previous_root_hash === null || isStr(cp.previous_root_hash, HEX32), "checkpoint.previous_root_hash must be null or 64 lowercase hex characters");
    need(isStr(cp.signed_at, TS), "checkpoint.signed_at must be an UTC time with milliseconds ending in Z");
    need(isStr(cp.key_id, HEX16), "checkpoint.key_id must be 16 lowercase hex characters");
    need(isStr(cp.public_key, HEX32), "checkpoint.public_key must be 64 lowercase hex characters");
    need(isStr(cp.signature, HEX64), "checkpoint.signature must be 128 lowercase hex characters");
  }

  const proof = receipt.inclusion_proof;
  need(Array.isArray(proof) && proof.every((p) => isStr(p, HEX32)), "inclusion_proof must be a list of 64-hex hashes");
  const anchor = receipt.anchor;
  if (anchor !== null && keys(anchor, ANCHOR, "anchor")) {
    need(isInt(anchor.batch_id, 1), "anchor.batch_id must be an integer >= 1");
    need(anchor.network === null || isStr(anchor.network, NETWORK), "anchor.network must be null or a network name");
    need(anchor.chain_id === null || isStr(anchor.chain_id, CHAIN_ID), "anchor.chain_id must be null or a decimal string");
    need(anchor.tx_hash === null || isStr(anchor.tx_hash, TX_HASH), "anchor.tx_hash must be null or 0x plus 64 lowercase hex characters");
    need(anchor.block_number === null || isInt(anchor.block_number, 0), "anchor.block_number must be null or an integer >= 0");
    need(isStr(anchor.batch_root, HEX32), "anchor.batch_root must be 64 lowercase hex characters");
    need(anchor.timestamp_token === null || isStr(anchor.timestamp_token, BASE64), "anchor.timestamp_token must be null or base64");
    need(anchor.timestamp_qualified === null || typeof anchor.timestamp_qualified === "boolean", "anchor.timestamp_qualified must be null or a boolean");
    const onChain = ANCHOR_NETWORK_FIELDS.map((k) => anchor[k] !== null);
    need(onChain.every(Boolean) || !onChain.some(Boolean), "anchor.network, chain_id, tx_hash and block_number must be all null or all set");
    need((anchor.timestamp_token === null) === (anchor.timestamp_qualified === null), "anchor.timestamp_token and timestamp_qualified must be both null or both set");
    need(onChain.some(Boolean) || anchor.timestamp_token !== null, "an anchor needs a transaction or a timestamp token");
    const batchProof = anchor.batch_proof;
    if (keys(batchProof, BATCH_PROOF, "anchor.batch_proof")) {
      need(isInt(batchProof.leaf_index, 0), "anchor.batch_proof.leaf_index must be an integer >= 0");
      need(isInt(batchProof.tree_size, 1), "anchor.batch_proof.tree_size must be an integer >= 1");
      const path = batchProof.path;
      need(Array.isArray(path) && path.every((h) => isStr(h, HEX32)), "anchor.batch_proof.path must be a list of 64-hex hashes");
    }
  }

  if (has(receipt, "payload")) {
    const payload = receipt.payload;
    if (isDict(payload) && Object.keys(payload).length === 1 && has(payload, "erased")) {
      need(payload.erased === true, "payload.erased must be true");
    } else if (keys(payload, ["salt", "data"], "payload")) {
      need(isStr(payload.salt, HEX32), "payload.salt must be 64 lowercase hex characters");
      need(isDict(payload.data), "payload.data must be an object");
    }
  }

  if (has(receipt, "links")) {
    const links = receipt.links;
    if (keys(links, LINKS, "links")) {
      const traceId = links.trace_id;
      const parentRef = links.parent_ref;
      need(
        traceId === null || (isStr(traceId, TRACE_ID) && traceId !== "0".repeat(32)),
        "links.trace_id must be null or 32 lowercase hex characters, not all zeros",
      );
      need(
        parentRef === null || isStr(parentRef, PARENT_REF),
        "links.parent_ref must be null or an opaque id of 1 to 100 characters among A-Z a-z 0-9 . _ : -",
      );
      for (const name of ["artifact_ref", "subject_ref"]) {
        need(links[name] === null || isStr(links[name], HEX32), `links.${name} must be null or 64 lowercase hex characters`);
      }
      need(links.verdict === null || VERDICTS.includes(links.verdict), "links.verdict must be null, approved, rejected or changed");
    }
  }
  return problems;
}

/** (artifact_ref, subject_ref, verdict) the payload of an artifact.produced / decision.reviewed event implies, or null. */
function artifactLinksExpected(eventType, data) {
  const ref = (v) => isStr(v, HEX32);
  if (eventType === "artifact.produced") return ref(get(data, "artifact_ref")) ? [data.artifact_ref, null, null] : null;
  const subject = get(data, "subject_ref");
  const verdict = get(data, "verdict");
  const changed = get(data, "changed_artifact_ref");
  if (!ref(subject) || !VERDICTS.includes(verdict)) return null;
  if (verdict === "changed") return ref(changed) ? [changed, subject, verdict] : null;
  return changed === null ? [null, subject, verdict] : null;
}

function b64urlBytes(value, name) {
  if (typeof value !== "string" || !B64URL.test(value) || value.length % 4 === 1) throw new PyError("ValueError", `${name} is not base64url`);
  return Buffer.from(value, "base64url");
}

const b64url = (raw) => Buffer.from(raw).toString("base64url");

function loadPublicKey(der) {
  try {
    return createPublicKey({ key: der, format: "der", type: "spki" });
  } catch {
    try {
      // cryptography's load_der_public_key also reads a PKCS#1 RSA key; it is then simply the wrong kind of key
      return createPublicKey({ key: der, format: "der", type: "pkcs1" });
    } catch {
      return null;
    }
  }
}

function safeVerify(fn) {
  try {
    return fn() === true;
  } catch {
    return false;
  }
}

/** null if the passkey approval in this payload checks out against the event, else what is wrong. */
function approvalProblem(event, data) {
  const missing = APPROVAL_FIELDS.filter((name) => !has(data, name));
  if (missing.length) return "the approval is missing: " + missing.join(", ");
  const ref = data.mandate_ref;
  const nonce = data.nonce;
  if (!isStr(ref, HEX32) || !isStr(nonce, HEX32)) return "mandate_ref and nonce must be 64 lowercase hex characters";
  if (ref !== event.mandate_ref) return "the approval's mandate_ref is not the event's mandate_ref";
  if (data.approver !== event.actor) return "the approval's approver is not the event's actor";
  const algorithm = data.algorithm;
  if (algorithm !== "ES256" && algorithm !== "EdDSA") return `unsupported algorithm ${pyRepr(algorithm)} (ES256 or EdDSA)`;
  let authenticatorData;
  let clientDataJson;
  let signature;
  let spki;
  try {
    authenticatorData = b64urlBytes(data.authenticator_data, "authenticator_data");
    clientDataJson = b64urlBytes(data.client_data_json, "client_data_json");
    signature = b64urlBytes(data.signature, "signature");
    spki = b64urlBytes(data.passkey_public_key, "passkey_public_key");
    b64urlBytes(data.credential_id, "credential_id");
  } catch (exc) {
    return exc.message;
  }
  if (authenticatorData.length < 37) return "authenticator_data is shorter than 37 bytes";
  const flags = authenticatorData[32];
  if (!(flags & FLAG_USER_PRESENT)) return "the authenticator did not see the user (user-present flag not set)";
  if (!(flags & FLAG_USER_VERIFIED)) return "the authenticator did not verify the user (user-verified flag not set)";
  let client;
  try {
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(clientDataJson);
    client = parseJsonExact(text, { duplicateKeys: "last" });
  } catch {
    return "client_data_json is not JSON";
  }
  if (!isDict(client) || get(client, "type") !== "webauthn.get") return "client_data_json is not a webauthn.get assertion";
  const expected = b64url(createHash("sha256").update(Buffer.from(ref, "hex")).update(Buffer.from(nonce, "hex")).digest());
  if (get(client, "challenge") !== expected) return "the passkey signed another challenge, not SHA-256(mandate_ref || nonce)";
  const key = loadPublicKey(spki);
  if (key === null) return "passkey_public_key is not a SubjectPublicKeyInfo key";
  const message = Buffer.concat([authenticatorData, createHash("sha256").update(clientDataJson).digest()]);
  if (algorithm === "ES256") {
    if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") return "an ES256 approval needs a P-256 key";
    if (!safeVerify(() => cryptoVerify("sha256", message, { key, dsaEncoding: "der" }, signature))) return "the passkey signature does not verify";
  } else {
    if (key.asymmetricKeyType !== "ed25519") return "an EdDSA approval needs an Ed25519 key";
    if (!safeVerify(() => cryptoVerify(null, message, key, signature))) return "the passkey signature does not verify";
  }
  return null;
}

const keyIdOf = (publicKeyHex) => createHash("sha256").update(Buffer.from(publicKeyHex, "hex")).digest("hex").slice(0, 16);

function checkSignature(publicKeyHex, signatureHex, message) {
  return safeVerify(() => {
    const key = createPublicKey({ key: Buffer.concat([SPKI_ED25519_PREFIX, Buffer.from(publicKeyHex, "hex")]), format: "der", type: "spki" });
    return cryptoVerify(null, message, key, Buffer.from(signatureHex, "hex"));
  });
}

const errorName = (exc) => (exc !== null && typeof exc === "object" && typeof exc.name === "string" && exc.name ? exc.name : typeof exc);

/** Run one step; an unexpected error is a failure, never an exception or a pass. */
async function runStep(name, check) {
  try {
    return await check();
  } catch (exc) {
    return step(name, FAIL, `could not be checked: ${errorName(exc)}`);
  }
}

/** The RPC could not be queried (transport, HTTP or JSON-RPC error): the anchor is then not checked. */
class RpcUnavailable extends Error {
  constructor(message) {
    super(message);
    this.name = "_RpcUnavailable";
  }
}

/**
 * One JSON-RPC call over fetch. The URL is never put in an error (it can carry the caller's provider key). Errors are
 * named like httpx's where there is an equivalent (HTTPStatusError, JSONDecodeError); a transport failure carries the
 * JavaScript error name.
 */
export async function defaultRpcCall(url, method, params, { fetchImpl = globalThis.fetch, timeoutMs = RPC_TIMEOUT_MS } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();
  let text;
  try {
    const response = await fetchImpl(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: controller.signal,
      redirect: "manual",
    });
    if (response.status < 200 || response.status >= 300) throw new RpcUnavailable("HTTPStatusError");
    text = await response.text();
  } catch (exc) {
    if (exc instanceof RpcUnavailable) throw exc;
    throw new RpcUnavailable(controller.signal.aborted ? "ReadTimeout" : errorName(exc));
  } finally {
    clearTimeout(timer);
  }
  let body;
  try {
    body = parseJsonExact(text, { duplicateKeys: "last" });
  } catch {
    throw new RpcUnavailable("JSONDecodeError");
  }
  if (!isDict(body) || has(body, "error") || !has(body, "result")) throw new RpcUnavailable(`JSON-RPC error answer to ${method}`);
  return body.result;
}

/** The anchor's transaction, its RootAnchored event and rootOf(batch_id), against `batch_root` (verify.py `_chain_check`). */
async function chainCheck(anchor, rpcUrl, anchorContract, where, seal, rpcCall) {
  const call = async (method, params) => {
    try {
      return await rpcCall(rpcUrl, method, params);
    } catch (exc) {
      if (exc instanceof RpcUnavailable) throw exc;
      throw new RpcUnavailable(errorName(exc)); // any transport problem means "not queried", never a pass
    }
  };
  const fail = (detail) => step("anchor", FAIL, `${where}: ${detail}`);
  const batchId = big(anchor.batch_id);
  const root = anchor.batch_root;
  const txHash = anchor.tx_hash;
  let chainId;
  let block;
  let contract;
  try {
    chainId = pyIntBase16(await call("eth_chainId", []));
    if (chainId !== BigInt(anchor.chain_id)) return fail(`the RPC is chain ${chainId}, the anchor says chain ${anchor.chain_id}`);
    const tx = await call("eth_getTransactionReceipt", [txHash]);
    if (tx === null || tx === undefined) return fail(`transaction ${txHash} is not on this chain`);
    if (pyIntBase16(pyItem(tx, "status")) !== 1n) return fail(`transaction ${txHash} reverted`);
    block = pyIntBase16(pyItem(tx, "blockNumber"));
    if (block !== big(anchor.block_number)) return fail(`transaction ${txHash} is in block ${block}, not ${anchor.block_number}`);
    const logs = pyGet(tx, "logs");
    let events = pyIter(pyTruthy(logs) ? logs : []).filter((log) => {
      const topics = pyGet(log, "topics");
      return pyLen(pyTruthy(topics) ? topics : []) >= 2
        && pyStr(pyIndex(pyItem(log, "topics"), 0)).toLowerCase() === ROOT_ANCHORED_TOPIC
        && pyIntBase16(pyIndex(pyItem(log, "topics"), 1)) === batchId;
    });
    if (!events.length) return fail(`transaction ${txHash} emitted no RootAnchored for batch ${batchId}`);
    if (anchorContract !== null && anchorContract !== undefined) {
      events = events.filter((log) => pyStr(pyGet(log, "address", "")).toLowerCase() === anchorContract.toLowerCase());
      if (!events.length) return fail(`RootAnchored for batch ${batchId} was not emitted by the expected contract ${anchorContract}`);
    }
    const event = events[0];
    contract = pyStr(pyItem(event, "address"));
    if (pySlice(pyStr(pyGet(event, "data", "")), 2, 66).toLowerCase() !== root) {
      return fail(`RootAnchored for batch ${batchId} carries another root than batch_root`);
    }
    const stored = await call("eth_call", [{ to: contract, data: ROOT_OF_SELECTOR + batchId.toString(16).padStart(64, "0") }, "latest"]);
    if (pySlice(pyStr(stored), 2, 66).toLowerCase() !== root) return fail(`rootOf(${batchId}) of contract ${contract} is not batch_root`);
  } catch (exc) {
    if (exc instanceof RpcUnavailable) {
      return step("anchor", NOT_CHECKED, `${where} (batch proof checked); the RPC could not be queried (${exc.message})`);
    }
    throw exc;
  }
  const trust = anchorContract !== null && anchorContract !== undefined
    ? "the expected contract"
    : "the contract was not compared with the one Vottun publishes: pass --anchor-contract";
  return step(
    "anchor", PASS,
    `${where}: batch_root is anchored on chain ${chainId} by contract ${contract} in block ${block} (RootAnchored and rootOf agree; ${trust})${seal}`,
  );
}

/** The report: steps plus the properties of the Python VerifyReport (ok, not_checked, links, anchor, approval). */
export function makeReport(steps) {
  const summary = (name, good, bad) => {
    const s = steps.find((x) => x.name === name);
    if (!s || s.status === NOT_CHECKED || s.status === UNAVAILABLE) return "not_checked";
    return s.status === PASS ? good : bad;
  };
  return {
    ok: steps.length > 0 && steps.every((s) => s.status !== FAIL),
    not_checked: steps.filter((s) => s.status === NOT_CHECKED || s.status === UNAVAILABLE).map((s) => s.name),
    links: summary("links", "ok", "mismatch"),
    anchor: summary("anchor", "ok", "failed"),
    approval: summary("approval", "ok", "failed"),
    steps,
  };
}

/** The CLI's last line: ok means no step failed; what was not checked is named. */
export function resultLine(report) {
  if (!report.ok) return "RESULT: FAILED";
  if (report.not_checked.length) return `RESULT: ok (not checked: ${report.not_checked.join(", ")})`;
  return "RESULT: ok";
}

/** The report as the Python CLI prints it (`vottun-ledger verify`). */
export function formatReport(report) {
  const width = Math.max(22, ...report.steps.map((s) => s.name.length + 1));
  const lines = report.steps.map((s) => `${s.name.padEnd(width)} ${s.status.padEnd(12)} ${s.detail}`);
  lines.push(resultLine(report));
  return lines.join("\n");
}

/**
 * Check a receipt (verify.py `verify_receipt`). `trustedKeys`: key ids published by Vottun (null: key_trust is
 * not_checked). `rpcUrl`: an RPC of the anchor's network, to check an on-chain anchor; `anchorContract`: the
 * LedgerAnchor address that must have anchored it. `rpcCall(url, method, params)` replaces the JSON-RPC transport.
 * Returns a Promise of the report (makeReport).
 */
export async function verifyReceipt(receipt, { trustedKeys = null, rpcUrl = null, anchorContract = null, rpcCall = defaultRpcCall } = {}) {
  const problems = formatProblems(receipt);
  if (problems.length) return makeReport([step("format", FAIL, problems.join("; "))]);
  const r = receipt;
  const event = r.event;
  const emitter = r.emitter;
  const cp = r.checkpoint;
  const steps = [step("format", PASS, "version 1, all fields present with the right types")];

  const keyIds = () => {
    const bad = [["emitter", emitter], ["checkpoint", cp]].filter(([, k]) => keyIdOf(k.public_key) !== k.key_id).map(([who]) => who);
    if (bad.length) return step("key_ids", FAIL, "key_id is not the SHA-256 prefix of the public key: " + bad.join(", "));
    if (emitter.key_id === cp.key_id) return step("key_ids", FAIL, "the emitter and the log must use different keys");
    return step("key_ids", PASS, "key ids match their public keys and the two keys differ");
  };

  const envelope = () => {
    if (leafHash(canonicalBytes(event)).toString("hex") !== r.leaf_hash) return step("envelope", FAIL, "the event does not hash to leaf_hash");
    return step("envelope", PASS, "the event hashes to leaf_hash");
  };

  const emitterSignature = () => {
    if (!checkSignature(emitter.public_key, emitter.signature, Buffer.from(r.leaf_hash, "hex"))) {
      return step("emitter_signature", FAIL, "the emitter signature does not verify");
    }
    return step("emitter_signature", PASS, "the emitter signed leaf_hash");
  };

  const checkpointSignature = () => {
    const signed = {};
    for (const k of SIGNED_CHECKPOINT) signed[k] = cp[k];
    if (!checkSignature(cp.public_key, cp.signature, canonicalBytes(signed))) {
      return step("checkpoint_signature", FAIL, "the checkpoint signature does not verify");
    }
    return step("checkpoint_signature", PASS, "the log key signed the checkpoint");
  };

  const sameLog = () => {
    if (cp.log_ref !== event.log_ref) return step("same_log", FAIL, "the checkpoint belongs to a different log than the event");
    return step("same_log", PASS, "event and checkpoint are from the same log");
  };

  const inclusion = () => {
    const ok = verifyInclusion(
      Buffer.from(r.leaf_hash, "hex"), r.leaf_index, cp.tree_size,
      r.inclusion_proof.map((p) => Buffer.from(p, "hex")), Buffer.from(cp.root_hash, "hex"),
    );
    if (!ok) return step("inclusion", FAIL, "the proof does not lead leaf_hash to the checkpoint root");
    return step("inclusion", PASS, `leaf ${r.leaf_index} is in the tree of ${cp.tree_size} leaves`);
  };

  const content = () => {
    if (!has(r, "payload")) return step("content", NOT_CHECKED, "the receipt carries no payload; the content was not checked");
    const payload = r.payload;
    if (has(payload, "erased")) return step("content", UNAVAILABLE, "the content was erased; the event is still verified");
    const mac = createHmac("sha256", Buffer.from(payload.salt, "hex")).update(canonicalBytes(payload.data)).digest("hex");
    const commitment = event.commitment;
    if (mac.length !== commitment.length || !timingSafeEqual(Buffer.from(mac), Buffer.from(commitment))) {
      return step("content", FAIL, "the payload does not match the event commitment");
    }
    return step("content", PASS, "the payload matches the event commitment");
  };

  const contentStatus = () => steps.find((s) => s.name === "content").status;

  const links = () => {
    // the trace is at payload.data.trace; the links Vottun stores for a hosted event are copied from it
    const payload = has(r, "payload") ? r.payload : null;
    if (payload === null) return step("links", NOT_CHECKED, "the receipt carries no payload; the links are not signed and were not checked");
    if (has(payload, "erased")) return step("links", NOT_CHECKED, "the content was erased; the links are not signed and were not checked");
    if (contentStatus() !== PASS) return step("links", NOT_CHECKED, "the payload does not match the event commitment, so it cannot confirm the links");
    let trace = get(payload.data, "trace");
    if (trace !== null && !isDict(trace)) return step("links", FAIL, "mismatch: payload.data.trace is not an object");
    trace = trace ?? {};
    const expected = [get(trace, "trace_id"), get(trace, "parent_ref")];
    const found = [r.links.trace_id, r.links.parent_ref];
    if (found[0] !== expected[0] || found[1] !== expected[1]) {
      return step("links", FAIL, "mismatch: links.trace_id/parent_ref do not match payload.data.trace");
    }
    const eventType = event.event_type;
    if (eventType === "artifact.produced" || eventType === "decision.reviewed") {
      const wanted = artifactLinksExpected(eventType, payload.data);
      if (wanted === null) return step("links", FAIL, `mismatch: the payload of a ${eventType} event does not follow the artifact contract`);
      const haveRefs = [r.links.artifact_ref, r.links.subject_ref, r.links.verdict];
      if (haveRefs.some((v, idx) => v !== wanted[idx])) {
        return step("links", FAIL, "mismatch: links.artifact_ref/subject_ref/verdict do not match the payload");
      }
      return step("links", PASS, `links.trace_id, links.parent_ref and the artifact references match the payload of this ${eventType} event`);
    }
    return step(
      "links", PASS,
      "links.trace_id and links.parent_ref match payload.data.trace (artifact_ref, subject_ref and verdict "
      + "are not in the trace and were not compared)",
    );
  };

  const approval = () => {
    const payload = has(r, "payload") ? r.payload : null;
    if (payload === null) return step("approval", NOT_CHECKED, "the receipt carries no payload; the approval signature was not checked");
    if (has(payload, "erased")) return step("approval", NOT_CHECKED, "the content was erased; the approval signature was not checked");
    if (contentStatus() !== PASS) return step("approval", NOT_CHECKED, "the payload does not match the event commitment, so it cannot show the approval");
    const data = payload.data;
    if (!APPROVAL_MARKERS.some((name) => has(data, name))) {
      return step("approval", NOT_CHECKED, "the payload is not a passkey approval; nothing was signed by an approver");
    }
    const problem = approvalProblem(event, data);
    if (problem !== null) return step("approval", FAIL, problem);
    return step("approval", PASS, `the approver's passkey (${data.algorithm}) signed SHA-256(mandate_ref || nonce) with the user verified`);
  };

  const keyTrust = () => {
    if (trustedKeys === null || trustedKeys === undefined) {
      return step(
        "key_trust", NOT_CHECKED,
        "the keys were not compared with the ones published by Vottun; anyone can sign a receipt with their own key",
      );
    }
    const trusted = new Set(trustedKeys);
    const missing = [["emitter", emitter], ["log", cp]].filter(([, k]) => !trusted.has(k.key_id)).map(([who]) => who);
    if (missing.length) return step("key_trust", FAIL, "key not in the trusted set: " + missing.join(", "));
    return step("key_trust", PASS, "emitter and log keys are in the trusted set");
  };

  const anchor = async () => {
    const a = r.anchor;
    if (a === null) return step("anchor", NOT_CHECKED, "not anchored yet");
    const proof = a.batch_proof;
    if (!verifyInclusion(
      leafHash(canonicalBytes(cp)), proof.leaf_index, proof.tree_size,
      proof.path.map((p) => Buffer.from(p, "hex")), Buffer.from(a.batch_root, "hex"),
    )) {
      return step("anchor", FAIL, "the batch proof does not lead this checkpoint to batch_root");
    }
    const where = `the checkpoint is leaf ${proof.leaf_index} of ${proof.tree_size} in batch ${a.batch_id}`;
    let seal = "";
    if (a.timestamp_token !== null) {
      const kind = a.timestamp_qualified ? "eIDAS qualified" : "not qualified";
      seal = `; batch_root also carries an RFC 3161 timestamp token (${kind}) that this verifier does not check: its `
        + "imprint is SHA-256 of the 32 bytes of batch_root";
    }
    if (a.network === null) return step("anchor", NOT_CHECKED, `${where} (batch proof checked); not anchored on a chain${seal}`);
    if (rpcUrl === null || rpcUrl === undefined) {
      return step(
        "anchor", NOT_CHECKED,
        `${where} of network ${a.network} (batch proof checked); the chain was not queried: pass --rpc to compare `
        + `batch_root with the RootAnchored event and rootOf${seal}`,
      );
    }
    return chainCheck(a, rpcUrl, anchorContract, where, seal, rpcCall);
  };

  const checks = [
    ["key_ids", keyIds], ["envelope", envelope], ["emitter_signature", emitterSignature],
    ["checkpoint_signature", checkpointSignature], ["same_log", sameLog], ["inclusion", inclusion],
    ["content", content],
  ];
  if (has(r, "links")) checks.push(["links", links]); // a receipt without links reports exactly the steps it always did
  if (event.event_type === "mandate.approved") checks.push(["approval", approval]); // only these receipts get it
  checks.push(["key_trust", keyTrust], ["anchor", anchor]);
  for (const [name, fn] of checks) steps.push(await runStep(name, fn));
  return makeReport(steps);
}
