/**
 * Canonical JSON and RFC 6962 hashes for the AI Ledger (format v1). Same bytes as the backend and the Python SDK:
 * `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` encoded as UTF-8.
 *
 * What it takes to get Python's bytes in JavaScript:
 * - keys are sorted by Unicode code point (Python's str order), not by UTF-16 unit (JavaScript's default sort);
 * - strings are escaped exactly as Python escapes them (`JSON.stringify` of a well-formed string does that:
 *   `\" \\ \b \f \n \r \t` and `\u00XX` in lowercase for the other control characters; DEL, U+2028 and non-ASCII
 *   stay as they are); a lone surrogate cannot be UTF-8 encoded (Python raises) and is refused;
 * - numbers must be integers, like Python's canonical JSON refuses floats. JavaScript has one number type, so `1.0`
 *   is the integer 1; integers beyond +-(2^53 - 1) are refused because JavaScript cannot hold them exactly;
 * - only null, booleans, integers, strings, arrays and plain objects are JSON: `undefined`, bigint, functions,
 *   symbols, Dates, Maps and class instances are refused instead of being dropped or converted.
 *
 * Every refusal is a LedgerUsageError naming the path (`$.a[1].b`), never the value.
 */
import { createHash } from "node:crypto";
import { LedgerUsageError } from "./errors.js";

export type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };
export type JsonObject = { [key: string]: JsonValue };

const LEAF_PREFIX = Uint8Array.of(0x00);
const NODE_PREFIX = Uint8Array.of(0x01);
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/** True if `value` holds no lone surrogate, so it has a UTF-8 encoding (Python's str.encode("utf-8") succeeds). */
export function isWellFormedText(value: string): boolean {
  return !LONE_SURROGATE.test(value);
}

/** Python's order of str: by code point. */
export function compareCodePoints(a: string, b: string): number {
  let i = 0;
  while (i < a.length && i < b.length) {
    const x = a.codePointAt(i)!;
    const y = b.codePointAt(i)!;
    if (x !== y) return x - y;
    i += x > 0xffff ? 2 : 1;
  }
  return (a.length - i) - (b.length - i);
}

function encode(value: unknown, path: string, out: string[], seen: Set<object>): void {
  if (value === null) {
    out.push("null");
    return;
  }
  switch (typeof value) {
    case "boolean":
      out.push(value ? "true" : "false");
      return;
    case "number":
      if (!Number.isInteger(value)) {
        throw new LedgerUsageError(`decimals are not allowed in canonical JSON (at ${path})`);
      }
      if (!Number.isSafeInteger(value)) {
        throw new LedgerUsageError(
          `integers beyond +-(2^53 - 1) are not allowed: JavaScript cannot hold them exactly (at ${path})`,
        );
      }
      out.push(String(value)); // -0 gives "0"
      return;
    case "string":
      if (!isWellFormedText(value)) {
        throw new LedgerUsageError(`strings must be valid Unicode (a lone surrogate at ${path})`);
      }
      out.push(JSON.stringify(value));
      return;
    case "object":
      break;
    default:
      throw new LedgerUsageError(
        `${typeof value} is not a JSON value (at ${path}); use null, true/false, integers, strings, arrays and plain objects`,
      );
  }
  const obj = value as object;
  if (seen.has(obj)) throw new LedgerUsageError(`circular reference (at ${path})`);
  seen.add(obj);
  if (Array.isArray(obj)) {
    out.push("[");
    for (let i = 0; i < obj.length; i++) {
      if (i > 0) out.push(",");
      if (!(i in obj)) throw new LedgerUsageError(`an empty array slot is not a JSON value (at ${path}[${i}])`);
      encode(obj[i], `${path}[${i}]`, out, seen);
    }
    out.push("]");
  } else {
    const proto = Object.getPrototypeOf(obj);
    if (proto !== Object.prototype && proto !== null) {
      const kind = (obj as { constructor?: { name?: unknown } }).constructor?.name;
      throw new LedgerUsageError(
        `only plain objects, arrays, strings, integers, booleans and null are JSON (at ${path}: ${typeof kind === "string" ? kind : "object"})`,
      );
    }
    if (Object.getOwnPropertySymbols(obj).length > 0) {
      throw new LedgerUsageError(`symbol keys are not JSON (at ${path})`);
    }
    const record = obj as Record<string, unknown>;
    const keys = Object.keys(record).sort(compareCodePoints);
    out.push("{");
    keys.forEach((key, index) => {
      if (!isWellFormedText(key)) throw new LedgerUsageError(`keys must be valid Unicode (a lone surrogate in a key at ${path})`);
      if (index > 0) out.push(",");
      out.push(JSON.stringify(key), ":");
      encode(record[key], `${path}.${key}`, out, seen);
    });
    out.push("}");
  }
  seen.delete(obj);
}

/** Canonical JSON text: sorted keys, no spaces, non-ASCII unescaped; refuses decimals and non-JSON values. */
export function canonicalString(value: unknown): string {
  const out: string[] = [];
  encode(value, "$", out, new Set());
  return out.join("");
}

/** The UTF-8 bytes of canonicalString(value). */
export function canonicalBytes(value: unknown): Uint8Array {
  return Buffer.from(canonicalString(value), "utf8");
}

/** SHA-256(0x00 || data). */
export function leafHash(data: Uint8Array): Uint8Array {
  return createHash("sha256").update(LEAF_PREFIX).update(data).digest();
}

/** SHA-256(0x01 || left || right). */
export function nodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  return createHash("sha256").update(NODE_PREFIX).update(left).update(right).digest();
}

/** Lowercase hex of bytes. */
export function toHex(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("hex");
}
