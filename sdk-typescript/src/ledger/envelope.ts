/**
 * Client-side AI Ledger events (format v1), built byte for byte as the Vottun backend builds them. A port of the
 * Python SDK's `vottun_compliance.ledger.envelope`.
 *
 * The envelope, its leaf hash, the payload commitment, `log_ref`, `session_ref` and the mandate reference follow
 * the backend (`service.record_event` / `envelope_from_row`, `db.make_log_ref`, `capture.compute_mandate_ref`); the
 * checks are the ones the backend applies to a batch a client signed (`service.append_signed_event`,
 * `links.links_from_payload` / `check_declared_links`), run here first so the server never has to reject an event
 * for them. The shared vectors (tests/vectors/ledger_v1_vectors.json) prove the bytes.
 *
 * Pure: no network, no disk. Every refusal is a LedgerUsageError.
 */
import { createHash, createHmac, randomBytes, randomUUID } from "node:crypto";
import { canonicalBytes, canonicalString, isWellFormedText, leafHash, type JsonObject, type JsonValue } from "./canonical.js";
import { LedgerUsageError } from "./errors.js";

export const EVENT_TYPES: ReadonlySet<string> = new Set([
  "decision.proposed", "decision.confirmed", "decision.rejected",
  "reservation.created", "reservation.updated", "reservation.status_changed",
  "mandate.granted", "mandate.approved", "session.closed", "system.heartbeat", "content.certified",
  "ai_usage.message", "ai_usage.file", "ai_usage.admin_action", "ai_usage.session",
  "connector.sync", "connector.state_changed",
  "agent.run_started", "agent.run_finished", "agent.tool_called", "agent.model_called",
  "artifact.produced", "decision.reviewed",
  "training.completed", // backend service.EVENT_TYPES (Task 41): a client may record it too
]);
/** session.closed carries the count the SDK keeps (LedgerSession.close); mandate.granted goes with its mandate
 * through POST /api/v1/ledger/mandates, which a batch refuses (use_mandates_endpoint). */
export const NOT_RECORDABLE: ReadonlySet<string> = new Set(["session.closed", "mandate.granted"]);
export const ARTIFACT_TYPES: ReadonlySet<string> = new Set(["artifact.produced", "decision.reviewed"]);
export const DECISION_SOURCES = ["servicenow", "jira", "teams", "slack", "api"] as const; // backend links.DecisionSource
const EXTERNAL_REF_RE = /^[!-~]{1,200}$/; // backend links.EXTERNAL_REF_PATTERN

export const ZERO_HASH = "0".repeat(64);
/** The largest seq: the largest integer JavaScript holds exactly (backend service.MAX_CLIENT_SEQ). */
export const MAX_SEQ = Number.MAX_SAFE_INTEGER;
export const MAX_SYSTEM_SLUG = 50;
const ENVELOPE_KEYS = [
  "v", "event_id", "log_ref", "system_slug", "session_ref", "seq", "prev_hash", "event_type",
  "actor", "occurred_at", "mandate_ref", "commitment",
] as const;
export const LINK_FIELDS = ["trace_id", "parent_ref", "artifact_ref", "subject_ref", "verdict"] as const;
export const VERDICTS = ["approved", "rejected", "changed"] as const;

export type LinkField = (typeof LINK_FIELDS)[number];
export type Verdict = (typeof VERDICTS)[number];
/** Links an event may carry outside its signed envelope (the backend's EventLinks). Wire field names. */
export interface LedgerLinks {
  trace_id?: string | null;
  parent_ref?: string | null;
  artifact_ref?: string | null;
  subject_ref?: string | null;
  verdict?: Verdict | null;
}
/** The five link fields as they are sent and stored. */
export type ResolvedLinks = { [K in LinkField]: string | null };

/** The v1 envelope: the twelve fields of backend service.envelope_from_row. */
export interface Envelope {
  v: 1;
  event_id: string;
  log_ref: string;
  system_slug: string;
  session_ref: string;
  seq: number;
  prev_hash: string;
  event_type: string;
  actor: string;
  occurred_at: string;
  mandate_ref: string | null;
  commitment: string;
}

const HASH_RE = /^[0-9a-f]{64}$/;
const TRACE_ID_RE = /^[0-9a-f]{32}$/;
const PARENT_REF_RE = /^[A-Za-z0-9._:-]{1,100}$/; // an opaque id: no spaces, no @ (links.PARENT_REF_PATTERN)
const LOG_REF_RE = /^lg_[0-9a-f]{16}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const TS_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;
const ISO_INPUT_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$/;
// an envelope is permanent: its actor is a short token, and a person only ever `user:usr_` + 16 hex
const ACTOR_RE = /^[A-Za-z0-9._:/-]{1,100}$/;
const USER_ACTOR_RE = /^user:usr_[0-9a-f]{16}$/;
const ALL_ZERO_TRACE = "0".repeat(32);

type Obj = Record<string, unknown>;
const isPlainObject = (value: unknown): value is Obj => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
};
const isHash = (value: unknown): value is string => typeof value === "string" && HASH_RE.test(value);
const isInt = (value: unknown): value is number => typeof value === "number" && Number.isInteger(value);
const codePoints = (value: string): number => Array.from(value).length; // Python len(), as pydantic counts
const sha256Hex = (text: string): string => createHash("sha256").update(text, "utf8").digest("hex");
const has = (obj: object, key: string): boolean => Object.prototype.hasOwnProperty.call(obj, key);

// ---------------------------------------------------------------------------
// identifiers
// ---------------------------------------------------------------------------

/** The activation id as the backend stores it (lowercase uuid), from what Python's uuid.UUID accepts. */
export function canonicalActivationId(activationId: unknown): string {
  const hex = String(activationId).replace(/urn:/g, "").replace(/uuid:/g, "").replace(/^\{+|\}+$/g, "").replace(/-/g, "");
  if (!/^[0-9a-fA-F]{32}$/.test(hex)) throw new LedgerUsageError("activationId must be a UUID");
  const h = hex.toLowerCase();
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/** `lg_` + 16 hex of SHA-256 of the activation id (backend db.make_log_ref). */
export function makeLogRef(activationId: unknown): string {
  return "lg_" + sha256Hex(canonicalActivationId(activationId).toLowerCase()).slice(0, 16);
}

/** SHA-256 of `ledger:session:` + the session id (backend service.session_ref). */
export function sessionRef(sessionId: unknown): string {
  if (typeof sessionId !== "string" || sessionId === "" || !isWellFormedText(sessionId)) {
    throw new LedgerUsageError("the session id must be a non-empty string");
  }
  return sha256Hex("ledger:session:" + sessionId);
}

export function newEventId(): string {
  return randomUUID();
}

export function newSalt(): Uint8Array {
  return randomBytes(32);
}

/** A W3C Trace Context trace id: 32 lowercase hex characters, never all zeros. */
export function newTraceId(): string {
  for (;;) {
    const value = randomBytes(16).toString("hex");
    if (value !== ALL_ZERO_TRACE) return value;
  }
}

/** UTC truncated to milliseconds, `...T12:00:00.123Z` (backend service._iso_ms). A Date, or an ISO 8601 text
 * with a UTC offset (any number of fractional digits: they are truncated, never rounded). */
export function isoMs(value: Date | string): string {
  let ms: number;
  if (value instanceof Date) {
    ms = value.getTime();
  } else if (typeof value === "string") {
    const m = ISO_INPUT_RE.exec(value);
    if (!m) throw new LedgerUsageError("occurredAt must be an ISO 8601 time with a UTC offset");
    const [y, mo, d, h, mi, s] = m.slice(1, 7).map(Number);
    const fraction = Number((m[7] ?? "").padEnd(3, "0").slice(0, 3));
    const local = new Date(0);
    local.setUTCFullYear(y, mo - 1, d);
    local.setUTCHours(h, mi, s, fraction);
    if (local.getUTCFullYear() !== y || local.getUTCMonth() !== mo - 1 || local.getUTCDate() !== d
      || local.getUTCHours() !== h || local.getUTCMinutes() !== mi || local.getUTCSeconds() !== s) {
      throw new LedgerUsageError("occurredAt is not a valid date and time");
    }
    const offset = m[8] === "Z" ? 0 : (m[8][0] === "-" ? -1 : 1) * (Number(m[8].slice(1, 3)) * 60 + Number(m[8].slice(4, 6)));
    ms = local.getTime() - offset * 60_000;
  } else {
    throw new LedgerUsageError("occurredAt must be a Date");
  }
  if (!Number.isFinite(ms)) throw new LedgerUsageError("occurredAt must be a valid Date");
  return new Date(ms).toISOString();
}

// ---------------------------------------------------------------------------
// payload and envelope
// ---------------------------------------------------------------------------

/** The payload as it is committed and stored: a JSON copy (the backend's json.loads(canonical_bytes(...))).
 * LedgerUsageError if it is not a plain object, holds decimals or holds values JSON cannot carry. */
export function snapshotPayload(payload: unknown): JsonObject {
  if (!isPlainObject(payload)) throw new LedgerUsageError("payload must be a plain object");
  return JSON.parse(canonicalString(payload)) as JsonObject;
}

/** HMAC-SHA256(salt, canonical payload): the envelope commits to the payload without revealing it. */
export function commitment(salt: Uint8Array, payload: unknown): string {
  return createHmac("sha256", salt).update(canonicalBytes(payload)).digest("hex");
}

/** A short token with no '@' or spaces; a person only as `user:usr_` + 16 hex (service.is_pseudonymous_actor). */
export function isPseudonymousActor(value: unknown): boolean {
  return typeof value === "string" && ACTOR_RE.test(value) && (!value.startsWith("user:") || USER_ACTOR_RE.test(value));
}

export function checkActor(actor: unknown): string {
  if (!isPseudonymousActor(actor)) {
    throw new LedgerUsageError(
      "actor must be a pseudonym of 1 to 100 characters among A-Z a-z 0-9 . _ : / - (a person: user:usr_ + 16 hex)",
    );
  }
  return actor as string;
}

export function checkMandateRef(mandateRef: unknown): string | null {
  if (mandateRef === undefined || mandateRef === null) return null;
  if (!isHash(mandateRef)) throw new LedgerUsageError("mandateRef must be null or 64 lowercase hex characters");
  return mandateRef;
}

// the server's slug pattern for system_slug (backend external_api_models.SystemSlug): an envelope it would refuse is
// refused here first, before anything is signed or queued
const SYSTEM_SLUG_RE = new RegExp(`^[a-z0-9][a-z0-9_-]{0,${MAX_SYSTEM_SLUG - 1}}$`);

export function checkSystemSlug(systemSlug: unknown): string {
  if (typeof systemSlug !== "string" || !SYSTEM_SLUG_RE.test(systemSlug)) {
    throw new LedgerUsageError(
      `systemSlug must be 1 to ${MAX_SYSTEM_SLUG} lowercase letters, digits, "-" or "_", starting with a letter or a digit`,
    );
  }
  return systemSlug;
}

export interface EnvelopeFields {
  eventId: string;
  logRef: string;
  systemSlug: string;
  sessionRef: string;
  seq: number;
  prevHash: string;
  eventType: string;
  actor: string;
  occurredAt: Date | string;
  mandateRef: string | null;
  commitment: string;
}

/** The v1 envelope, the twelve fields of backend service.envelope_from_row. */
export function buildEnvelope(f: EnvelopeFields): Envelope {
  return {
    v: 1,
    event_id: f.eventId,
    log_ref: f.logRef,
    system_slug: f.systemSlug,
    session_ref: f.sessionRef,
    seq: f.seq,
    prev_hash: f.prevHash,
    event_type: f.eventType,
    actor: f.actor,
    occurred_at: isoMs(f.occurredAt),
    mandate_ref: f.mandateRef,
    commitment: f.commitment,
  };
}

/** SHA-256(0x00 || canonical envelope): what the emitter signs and the Merkle tree holds. */
export function envelopeLeafHash(envelope: Envelope | Obj): Uint8Array {
  return leafHash(canonicalBytes(envelope));
}

/** The shape the backend accepts from a client (service._check_envelope + the request model). */
export function checkEnvelope(e: unknown): void {
  if (!isPlainObject(e)) throw new LedgerUsageError("an envelope has exactly the twelve v1 fields");
  const keys = Object.keys(e);
  if (keys.length !== ENVELOPE_KEYS.length || !ENVELOPE_KEYS.every((k) => has(e, k))) {
    throw new LedgerUsageError("an envelope has exactly the twelve v1 fields");
  }
  const ok =
    e.v === 1
    && typeof e.event_id === "string" && UUID_RE.test(e.event_id)
    && typeof e.log_ref === "string" && LOG_REF_RE.test(e.log_ref)
    && typeof e.system_slug === "string" && codePoints(e.system_slug) >= 1 && codePoints(e.system_slug) <= MAX_SYSTEM_SLUG
    && isHash(e.session_ref) && isInt(e.seq) && e.seq >= 1 && e.seq <= MAX_SEQ
    && isHash(e.prev_hash) && typeof e.event_type === "string" && EVENT_TYPES.has(e.event_type)
    && isPseudonymousActor(e.actor)
    && (e.mandate_ref === null || isHash(e.mandate_ref)) && isHash(e.commitment)
    && typeof e.occurred_at === "string" && TS_RE.test(e.occurred_at);
  if (!ok) throw new LedgerUsageError("the envelope does not follow format v1");
}

/** A mandate as the Ledger stores it (backend capture.mandate_object takes these fields). */
export interface Mandate {
  system_slug: string;
  version: number | string;
  scope: JsonValue;
  limits: JsonValue;
  approver: string;
  justification: string | null;
  [extra: string]: unknown;
}

/** Python's int() on the values a mandate version can hold. */
function toInt(value: unknown): number {
  if (typeof value === "boolean") return value ? 1 : 0;
  if (typeof value === "number" && Number.isFinite(value)) return Math.trunc(value);
  if (typeof value === "string" && /^\s*[+-]?\d+\s*$/.test(value)) return Number(value.trim());
  throw new LedgerUsageError("mandate.version must be an integer");
}

/** The canonical mandate object (backend capture.mandate_object). */
export function mandateObject(mandate: Mandate): JsonObject {
  return {
    v: 1, system_slug: mandate.system_slug, version: toInt(mandate.version),
    scope: mandate.scope, limits: mandate.limits, approver: mandate.approver,
    justification: mandate.justification,
  };
}

/** SHA-256 of the canonical mandate object: the `mandate_ref` an event cites (capture.compute_mandate_ref). */
export function mandateRef(mandate: Mandate): string {
  return createHash("sha256").update(canonicalBytes(mandateObject(mandate))).digest("hex");
}

// ---------------------------------------------------------------------------
// links (outside the envelope, never signed)
// ---------------------------------------------------------------------------

const emptyLinks = (): ResolvedLinks => ({ trace_id: null, parent_ref: null, artifact_ref: null, subject_ref: null, verdict: null });

/** links._trace_of: payload.trace as a TraceRef {trace_id, parent_ref}, or null without a trace. */
function traceOf(data: JsonObject): { trace_id: string; parent_ref: string | null } | null {
  const trace = has(data, "trace") ? data.trace : null;
  if (trace === null || trace === undefined) return null;
  const error = "payload.trace must be a TraceRef: trace_id of 32 lowercase hex (not all zeros) and parent_ref an "
    + "opaque id of 1 to 100 characters among A-Z a-z 0-9 . _ : - (no spaces, no @)";
  if (!isPlainObject(trace) || !Object.keys(trace).every((k) => k === "trace_id" || k === "parent_ref")) {
    throw new LedgerUsageError(error);
  }
  const traceId = has(trace, "trace_id") ? trace.trace_id : null;
  const parentRef = has(trace, "parent_ref") ? trace.parent_ref : null;
  if (!(typeof traceId === "string" && TRACE_ID_RE.test(traceId) && traceId !== ALL_ZERO_TRACE)) throw new LedgerUsageError(error);
  if (parentRef !== null && !(typeof parentRef === "string" && PARENT_REF_RE.test(parentRef))) throw new LedgerUsageError(error);
  return { trace_id: traceId, parent_ref: parentRef as string | null };
}

const contract = (eventType: string, problem: string) =>
  new LedgerUsageError(`${eventType} payload does not follow the artifact contract: ${problem}`);

/** links.ArtifactProducedPayload: {artifact_ref, media_type, size_bytes, trace?}, nothing else. */
function artifactProduced(data: JsonObject): Partial<ResolvedLinks> {
  const extra = Object.keys(data).filter((k) => !["artifact_ref", "media_type", "size_bytes", "trace"].includes(k)).sort();
  if (extra.length) throw contract("artifact.produced", `unknown fields: ${extra.join(", ")}`);
  if (!isHash(data.artifact_ref)) {
    throw contract("artifact.produced", "artifact_ref must be the SHA-256 (64 lowercase hex) of the artifact");
  }
  const mediaType = data.media_type;
  if (typeof mediaType !== "string" || codePoints(mediaType) < 1 || codePoints(mediaType) > 255) {
    throw contract("artifact.produced", "media_type must be a string of 1 to 255 characters");
  }
  const size = data.size_bytes;
  if (!isInt(size) || size < 0) throw contract("artifact.produced", "size_bytes must be an integer >= 0");
  return { artifact_ref: data.artifact_ref };
}

/** links.DecisionReviewedPayload: `changed` needs changed_artifact_ref, the other verdicts must not have one. */
function decisionReviewed(data: JsonObject): Partial<ResolvedLinks> {
  const extra = Object.keys(data)
    .filter((k) => !["subject_ref", "verdict", "changed_artifact_ref", "source", "external_ref", "trace"].includes(k))
    .sort();
  if (extra.length) throw contract("decision.reviewed", `unknown fields: ${extra.join(", ")}`);
  // a decision taken in another system (backend Task 38): where, and under which reference there
  const source = has(data, "source") ? data.source : null;
  if (source !== null && !(DECISION_SOURCES as readonly unknown[]).includes(source)) {
    throw contract("decision.reviewed", `source must be null or one of ${DECISION_SOURCES.join(", ")}`);
  }
  const externalRef = has(data, "external_ref") ? data.external_ref : null;
  if (externalRef !== null && !(typeof externalRef === "string" && EXTERNAL_REF_RE.test(externalRef))) {
    throw contract("decision.reviewed", "external_ref must be null or 1 to 200 printable ASCII characters, no spaces");
  }
  if (!isHash(data.subject_ref)) throw contract("decision.reviewed", "subject_ref must be the SHA-256 of the reviewed artifact");
  const verdict = data.verdict;
  if (typeof verdict !== "string" || !(VERDICTS as readonly string[]).includes(verdict)) {
    throw contract("decision.reviewed", "verdict must be approved, rejected or changed");
  }
  const changed = has(data, "changed_artifact_ref") ? data.changed_artifact_ref : null;
  if (changed !== null && !isHash(changed)) throw contract("decision.reviewed", "changed_artifact_ref must be null or 64 lowercase hex");
  if (verdict === "changed" && changed === null) {
    throw contract("decision.reviewed", "verdict 'changed' requires changed_artifact_ref (the new artifact)");
  }
  if (verdict !== "changed" && changed !== null) {
    throw contract("decision.reviewed", `verdict '${verdict}' must not carry changed_artifact_ref`);
  }
  return { subject_ref: data.subject_ref, verdict, artifact_ref: changed as string | null };
}

/** The links the payload implies (backend links.links_from_payload), as the five fields, or null. */
export function linksFromPayload(eventType: string, data: JsonObject): ResolvedLinks | null {
  const fields = emptyLinks();
  if (eventType === "artifact.produced") Object.assign(fields, artifactProduced(data));
  else if (eventType === "decision.reviewed") Object.assign(fields, decisionReviewed(data));
  const trace = traceOf(data);
  if (trace !== null) Object.assign(fields, trace);
  if (!ARTIFACT_TYPES.has(eventType) && trace === null) return null;
  return fields;
}

/** Links as the backend's EventLinks takes them: known fields only, each valid, at least one set. Returns the
 * fields that were given (a field absent from `links`, or `undefined`, is not in the result). */
export function validateLinks(links: unknown): Partial<ResolvedLinks> {
  if (!isPlainObject(links)) throw new LedgerUsageError("links must be a plain object");
  const given: Partial<ResolvedLinks> = {};
  const extra: string[] = [];
  for (const [name, value] of Object.entries(links)) {
    if (value === undefined) continue; // an optional TypeScript property left unset
    if (!(LINK_FIELDS as readonly string[]).includes(name)) {
      extra.push(name);
      continue;
    }
    if (value !== null && typeof value !== "string") throw new LedgerUsageError(`links.${name} must be a string or null`);
    given[name as LinkField] = value as string | null;
  }
  if (extra.length) throw new LedgerUsageError(`unknown link fields: ${extra.sort().join(", ")}`);
  const traceId = given.trace_id;
  if (traceId != null && (!TRACE_ID_RE.test(traceId) || traceId === ALL_ZERO_TRACE)) {
    throw new LedgerUsageError("links.trace_id must be 32 lowercase hex characters and not all zeros (W3C Trace Context)");
  }
  const parentRef = given.parent_ref;
  if (parentRef != null && !PARENT_REF_RE.test(parentRef)) {
    throw new LedgerUsageError("links.parent_ref must be an opaque id of 1 to 100 characters among A-Z a-z 0-9 . _ : -");
  }
  for (const name of ["artifact_ref", "subject_ref"] as const) {
    if (given[name] != null && !isHash(given[name])) {
      throw new LedgerUsageError(`links.${name} must be 64 lowercase hex characters (SHA-256)`);
    }
  }
  if (given.verdict != null && !(VERDICTS as readonly string[]).includes(given.verdict)) {
    throw new LedgerUsageError("links.verdict must be approved, rejected or changed");
  }
  if (Object.values(given).every((value) => value === null)) throw new LedgerUsageError("links must set at least one field");
  return given;
}

/** The contract the backend applies to a client's declared links (links.check_declared_links). */
export function checkDeclaredLinks(eventType: string, links: ResolvedLinks | null): void {
  if (eventType === "artifact.produced") {
    if (links === null || links.artifact_ref === null) {
      throw new LedgerUsageError("an artifact.produced event must declare links.artifact_ref");
    }
  } else if (eventType === "decision.reviewed") {
    if (links === null || links.subject_ref === null || links.verdict === null) {
      throw new LedgerUsageError("a decision.reviewed event must declare links.subject_ref and links.verdict");
    }
    if (links.verdict === "changed" && links.artifact_ref === null) {
      throw new LedgerUsageError("a 'changed' review must declare artifact_ref (the hash of the new artifact)");
    }
    if (links.verdict !== "changed" && links.artifact_ref !== null) {
      throw new LedgerUsageError(`a '${links.verdict}' review must not declare artifact_ref`);
    }
  }
}

/**
 * The links sent with an event: what the payload implies, plus explicit links that do not contradict it.
 *
 * The payload decides trace_id and parent_ref for every type (the verifier compares them with payload.trace),
 * and all five fields for artifact.produced / decision.reviewed. An explicit value for a field the payload
 * decides must equal it; the other explicit fields are passed through after validation.
 */
export function resolveLinks(eventType: string, data: JsonObject, explicit?: LedgerLinks | null): ResolvedLinks | null {
  const derived = linksFromPayload(eventType, data);
  let final: ResolvedLinks | null;
  if (explicit === undefined || explicit === null) {
    final = derived;
  } else {
    const given = validateLinks(explicit);
    const decided: readonly LinkField[] = ARTIFACT_TYPES.has(eventType) ? LINK_FIELDS : ["trace_id", "parent_ref"];
    const base = derived ?? emptyLinks();
    for (const [name, value] of Object.entries(given) as [LinkField, string | null][]) {
      if (decided.includes(name) && value !== base[name]) {
        throw new LedgerUsageError(
          `links.${name} contradicts the payload of this ${eventType} event (the payload gives ${JSON.stringify(base[name])})`,
        );
      }
    }
    final = { ...base };
    for (const [name, value] of Object.entries(given) as [LinkField, string | null][]) {
      if (!decided.includes(name)) final[name] = value;
    }
    if (LINK_FIELDS.every((name) => final![name] === null)) final = null;
  }
  if (final !== null) validateLinks(final);
  checkDeclaredLinks(eventType, final);
  return final;
}
