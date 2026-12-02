/**
 * Receipt verifier for the tests: a port of sdk-python `vottun_compliance.ledger.verify.verify_receipt` (steps,
 * statuses and the `links` summary), built on the SDK's canonical JSON and RFC 6962 inclusion check, which the
 * shared vectors pin down. The real independent check of a TS-produced receipt is the Python verifier (see the
 * Task 43 report); this one keeps the round trip inside `npm test`.
 */
import { createHash, createHmac, createPublicKey, timingSafeEqual, verify as edVerify } from "node:crypto";
import { canonicalBytes, leafHash } from "../src/ledger/canonical.js";
import { verifyInclusion } from "../src/ledger/merkle.js";

export type StepStatus = "pass" | "fail" | "not_checked" | "unavailable";
export interface VerifyStep {
  name: string;
  status: StepStatus;
  detail: string;
}
export interface VerifyReport {
  ok: boolean;
  steps: VerifyStep[];
  links: "ok" | "mismatch" | "not_checked";
  status(name: string): StepStatus | undefined;
}

type Obj = Record<string, any>;
const HEX32 = /^[0-9a-f]{64}$/;
const HEX16 = /^[0-9a-f]{16}$/;
const HEX64 = /^[0-9a-f]{128}$/;
const LOG_REF = /^lg_[0-9a-f]{16}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const TS = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;
const TRACE_ID = /^[0-9a-f]{32}$/;
const PARENT_REF = /^[A-Za-z0-9._:-]{1,100}$/;
const TOP = ["version", "event", "leaf_hash", "leaf_index", "emitter", "checkpoint", "inclusion_proof", "anchor", "payload", "links"];
const LINKS = ["trace_id", "parent_ref", "artifact_ref", "subject_ref", "verdict"];
const VERDICTS = ["approved", "rejected", "changed"];
const EVENT = ["v", "event_id", "log_ref", "system_slug", "session_ref", "seq", "prev_hash", "event_type", "actor", "occurred_at", "mandate_ref", "commitment"];
const EMITTER = ["key_id", "public_key", "signature"];
const CHECKPOINT = ["v", "log_ref", "tree_size", "root_hash", "previous_root_hash", "signed_at", "key_id", "public_key", "signature"];
const SIGNED_CHECKPOINT = ["v", "log_ref", "tree_size", "root_hash", "previous_root_hash", "signed_at"];
const SPKI_ED25519 = Buffer.from("302a300506032b6570032100", "hex");

const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const isInt = (v: unknown, min: number): boolean => typeof v === "number" && Number.isInteger(v) && v >= min;
const isStr = (v: unknown, re: RegExp): boolean => typeof v === "string" && re.test(v);

function formatProblems(r: unknown): string[] {
  if (!isObj(r)) return ["the receipt is not a JSON object"];
  const problems: string[] = [];
  const keys = (obj: unknown, expected: string[], where: string, optional: string[] = []): boolean => {
    if (!isObj(obj)) {
      problems.push(`${where} is not an object`);
      return false;
    }
    const missing = expected.filter((k) => !(k in obj) && !optional.includes(k));
    const extra = Object.keys(obj).filter((k) => !expected.includes(k));
    if (missing.length) problems.push(`${where} is missing: ${missing.join(", ")}`);
    if (extra.length) problems.push(`${where} has unknown fields: ${extra.join(", ")}`);
    return !missing.length && !extra.length;
  };
  const need = (ok: boolean, what: string) => {
    if (!ok) problems.push(what);
  };
  if (!keys(r, TOP, "receipt", ["payload", "links"])) return problems;
  need(r.version === 1, "version must be 1");
  need(isStr(r.leaf_hash, HEX32), "leaf_hash");
  need(isInt(r.leaf_index, 0), "leaf_index");
  const e = r.event;
  if (keys(e, EVENT, "event")) {
    need(e.v === 1, "event.v");
    need(isStr(e.event_id, UUID), "event.event_id");
    need(isStr(e.log_ref, LOG_REF), "event.log_ref");
    need(typeof e.system_slug === "string" && e.system_slug !== "", "event.system_slug");
    need(isStr(e.session_ref, HEX32), "event.session_ref");
    need(isInt(e.seq, 1), "event.seq");
    need(isStr(e.prev_hash, HEX32), "event.prev_hash");
    need(typeof e.event_type === "string" && e.event_type !== "", "event.event_type");
    need(typeof e.actor === "string" && e.actor !== "", "event.actor");
    need(isStr(e.occurred_at, TS), "event.occurred_at");
    need(e.mandate_ref === null || isStr(e.mandate_ref, HEX32), "event.mandate_ref");
    need(isStr(e.commitment, HEX32), "event.commitment");
  }
  if (keys(r.emitter, EMITTER, "emitter")) {
    need(isStr(r.emitter.key_id, HEX16), "emitter.key_id");
    need(isStr(r.emitter.public_key, HEX32), "emitter.public_key");
    need(isStr(r.emitter.signature, HEX64), "emitter.signature");
  }
  const cp = r.checkpoint;
  if (keys(cp, CHECKPOINT, "checkpoint")) {
    need(cp.v === 1, "checkpoint.v");
    need(isStr(cp.log_ref, LOG_REF), "checkpoint.log_ref");
    need(isInt(cp.tree_size, 1), "checkpoint.tree_size");
    need(isStr(cp.root_hash, HEX32), "checkpoint.root_hash");
    need(cp.previous_root_hash === null || isStr(cp.previous_root_hash, HEX32), "checkpoint.previous_root_hash");
    need(isStr(cp.signed_at, TS), "checkpoint.signed_at");
    need(isStr(cp.key_id, HEX16), "checkpoint.key_id");
    need(isStr(cp.public_key, HEX32), "checkpoint.public_key");
    need(isStr(cp.signature, HEX64), "checkpoint.signature");
  }
  need(Array.isArray(r.inclusion_proof) && r.inclusion_proof.every((p: unknown) => isStr(p, HEX32)), "inclusion_proof");
  need(r.anchor === null || isObj(r.anchor), "anchor");
  if ("payload" in r) {
    const p = r.payload;
    if (isObj(p) && Object.keys(p).length === 1 && "erased" in p) need(p.erased === true, "payload.erased");
    else if (keys(p, ["salt", "data"], "payload")) {
      need(isStr(p.salt, HEX32), "payload.salt");
      need(isObj(p.data), "payload.data");
    }
  }
  if ("links" in r && keys(r.links, LINKS, "links")) {
    const l = r.links;
    need(l.trace_id === null || (isStr(l.trace_id, TRACE_ID) && l.trace_id !== "0".repeat(32)), "links.trace_id");
    need(l.parent_ref === null || isStr(l.parent_ref, PARENT_REF), "links.parent_ref");
    for (const name of ["artifact_ref", "subject_ref"]) need(l[name] === null || isStr(l[name], HEX32), `links.${name}`);
    need(l.verdict === null || VERDICTS.includes(l.verdict), "links.verdict");
  }
  return problems;
}

function artifactLinksExpected(eventType: string, data: Obj): [unknown, unknown, unknown] | null {
  const ref = (v: unknown) => isStr(v, HEX32);
  if (eventType === "artifact.produced") return ref(data.artifact_ref) ? [data.artifact_ref, null, null] : null;
  const subject = data.subject_ref;
  const verdict = data.verdict;
  const changed = data.changed_artifact_ref ?? null;
  if (!ref(subject) || !VERDICTS.includes(verdict)) return null;
  if (verdict === "changed") return ref(changed) ? [changed, subject, verdict] : null;
  return changed === null ? [null, subject, verdict] : null;
}

const keyIdOf = (publicKeyHex: string) => createHash("sha256").update(Buffer.from(publicKeyHex, "hex")).digest("hex").slice(0, 16);

function checkSignature(publicKeyHex: string, signatureHex: string, message: Uint8Array): boolean {
  try {
    const key = createPublicKey({ key: Buffer.concat([SPKI_ED25519, Buffer.from(publicKeyHex, "hex")]), format: "der", type: "spki" });
    return edVerify(null, message, key, Buffer.from(signatureHex, "hex"));
  } catch {
    return false;
  }
}

function report(steps: VerifyStep[]): VerifyReport {
  const linkStep = steps.find((s) => s.name === "links");
  const links = !linkStep || linkStep.status === "not_checked" || linkStep.status === "unavailable" ? "not_checked" : linkStep.status === "pass" ? "ok" : "mismatch";
  return { ok: steps.length > 0 && steps.every((s) => s.status !== "fail"), steps, links, status: (name) => steps.find((s) => s.name === name)?.status };
}

export function verifyReceipt(receipt: unknown, options: { trustedKeys?: Iterable<string> } = {}): VerifyReport {
  const problems = formatProblems(receipt);
  if (problems.length) return report([{ name: "format", status: "fail", detail: problems.join("; ") }]);
  const r = receipt as Obj;
  const event = r.event;
  const emitter = r.emitter;
  const cp = r.checkpoint;
  const steps: VerifyStep[] = [{ name: "format", status: "pass", detail: "version 1" }];
  const step = (name: string, status: StepStatus, detail: string): VerifyStep => ({ name, status, detail });

  const checks: [string, () => VerifyStep][] = [
    ["key_ids", () => {
      if (keyIdOf(emitter.public_key) !== emitter.key_id || keyIdOf(cp.public_key) !== cp.key_id) return step("key_ids", "fail", "key_id mismatch");
      if (emitter.key_id === cp.key_id) return step("key_ids", "fail", "the emitter and the log must use different keys");
      return step("key_ids", "pass", "ok");
    }],
    ["envelope", () => Buffer.from(leafHash(canonicalBytes(event))).toString("hex") === r.leaf_hash
      ? step("envelope", "pass", "the event hashes to leaf_hash") : step("envelope", "fail", "the event does not hash to leaf_hash")],
    ["emitter_signature", () => checkSignature(emitter.public_key, emitter.signature, Buffer.from(r.leaf_hash, "hex"))
      ? step("emitter_signature", "pass", "ok") : step("emitter_signature", "fail", "the emitter signature does not verify")],
    ["checkpoint_signature", () => {
      const signed: Obj = {};
      for (const k of SIGNED_CHECKPOINT) signed[k] = cp[k];
      return checkSignature(cp.public_key, cp.signature, canonicalBytes(signed))
        ? step("checkpoint_signature", "pass", "ok") : step("checkpoint_signature", "fail", "the checkpoint signature does not verify");
    }],
    ["same_log", () => cp.log_ref === event.log_ref ? step("same_log", "pass", "ok") : step("same_log", "fail", "different logs")],
    ["inclusion", () => verifyInclusion(Buffer.from(r.leaf_hash, "hex"), r.leaf_index, cp.tree_size, r.inclusion_proof.map((p: string) => Buffer.from(p, "hex")), Buffer.from(cp.root_hash, "hex"))
      ? step("inclusion", "pass", "ok") : step("inclusion", "fail", "the proof does not lead leaf_hash to the checkpoint root")],
    ["content", () => {
      if (!("payload" in r)) return step("content", "not_checked", "no payload");
      if ("erased" in r.payload) return step("content", "unavailable", "the content was erased");
      const mac = createHmac("sha256", Buffer.from(r.payload.salt, "hex")).update(canonicalBytes(r.payload.data)).digest();
      return timingSafeEqual(mac, Buffer.from(event.commitment, "hex"))
        ? step("content", "pass", "the payload matches the event commitment") : step("content", "fail", "the payload does not match the event commitment");
    }],
  ];
  if ("links" in r) {
    checks.push(["links", () => {
      const payload = r.payload;
      if (payload === undefined) return step("links", "not_checked", "no payload");
      if ("erased" in payload) return step("links", "not_checked", "erased");
      if (steps.find((s) => s.name === "content")?.status !== "pass") return step("links", "not_checked", "content not confirmed");
      const trace = payload.data.trace ?? null;
      if (trace !== null && !isObj(trace)) return step("links", "fail", "mismatch: payload.data.trace is not an object");
      const t = (trace ?? {}) as Obj;
      if ((t.trace_id ?? null) !== r.links.trace_id || (t.parent_ref ?? null) !== r.links.parent_ref) return step("links", "fail", "mismatch: trace");
      const eventType = event.event_type;
      if (eventType === "artifact.produced" || eventType === "decision.reviewed") {
        const wanted = artifactLinksExpected(eventType, payload.data);
        if (wanted === null) return step("links", "fail", "mismatch: artifact contract");
        const have = [r.links.artifact_ref, r.links.subject_ref, r.links.verdict];
        if (have.some((v, i) => v !== wanted[i])) return step("links", "fail", "mismatch: artifact references");
      }
      return step("links", "pass", "links match the payload");
    }]);
  }
  checks.push(["key_trust", () => {
    if (options.trustedKeys === undefined) return step("key_trust", "not_checked", "no trusted keys given");
    const trusted = new Set(options.trustedKeys);
    return trusted.has(emitter.key_id) && trusted.has(cp.key_id) ? step("key_trust", "pass", "ok") : step("key_trust", "fail", "key not in the trusted set");
  }]);
  checks.push(["anchor", () => step("anchor", "not_checked", "not anchored yet")]);
  for (const [name, fn] of checks) {
    try {
      steps.push(fn());
    } catch (error) {
      steps.push(step(name, "fail", `could not be checked: ${(error as Error).name}`));
    }
  }
  return report(steps);
}
