/**
 * RFC 6962 / RFC 9162 Merkle tree: the root of a list of leaf hashes and the inclusion proof check. Same algorithm
 * as the backend and the Python SDK. Indexes and sizes use arithmetic, never 32-bit bit operators, so they stay
 * exact up to 2^53 - 1 (the largest tree size the Ledger serves).
 */
import { createHash } from "node:crypto";
import { nodeHash } from "./canonical.js";

const isSafeIndex = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value);
const half = (value: number): number => Math.floor(value / 2);
const isOdd = (value: number): boolean => value % 2 === 1;

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** RFC 6962 Merkle Tree Hash of the leaf hashes (MTH); the empty tree is SHA-256 of nothing. */
export function merkleRoot(leafHashes: readonly Uint8Array[]): Uint8Array {
  const mth = (lo: number, hi: number): Uint8Array => {
    const n = hi - lo;
    if (n === 1) return leafHashes[lo];
    let k = 1;
    while (k * 2 < n) k *= 2;
    return nodeHash(mth(lo, lo + k), mth(lo + k, hi));
  };
  if (leafHashes.length === 0) return createHash("sha256").digest();
  return mth(0, leafHashes.length);
}

/** True if `leaf` (a leaf hash) is at `index` in the tree of `size` leaves whose root is `root`. */
export function verifyInclusion(
  leaf: Uint8Array, index: number, size: number, path: readonly Uint8Array[], root: Uint8Array,
): boolean {
  if (!isSafeIndex(index) || !isSafeIndex(size) || index < 0 || index >= size) return false;
  let fn = index;
  let sn = size - 1;
  let r = leaf;
  for (const p of path) {
    if (sn === 0) return false;
    if (isOdd(fn) || fn === sn) {
      r = nodeHash(p, r);
      if (!isOdd(fn)) {
        while (!isOdd(fn) && fn !== 0) {
          fn = half(fn);
          sn = half(sn);
        }
      }
    } else {
      r = nodeHash(r, p);
    }
    fn = half(fn);
    sn = half(sn);
  }
  return sn === 0 && equalBytes(r, root);
}
