/**
 * In-process stand-in for the Vottun Ledger external API (`/api/v1/ledger/*`) for the SDK tests. No network.
 *
 * A TypeScript port of sdk-python/tests/ledger_fake_server.py, itself ported from vottun-ai-backend
 * `app/agents/aicompliance/ledger/`:
 * - external_api.py: routes, auth and scope answers (401 / 403 activation_not_allowed / 409 ledger_not_active /
 *   409 no_client_key), `mandate.granted` refused in a batch (use_mandates_endpoint), the batch answer
 *   {accepted, duplicates, rejected}, receipts without payload.
 * - external_api_models.py: strict request models; any extra field (a `payload`, a `salt`) or a wrong type is a 422
 *   for the whole request, and the 422 never echoes the values.
 * - service.append_signed_event / _check_envelope / is_pseudonymous_actor: the per-item checks, in the same order,
 *   with the same codes; the chain rules (seq 1 with zero prev_hash, previous and following event).
 * - links.EventLinks / check_declared_links: links validated like the server; artifact.produced / decision.reviewed
 *   must declare their references.
 * - receipt.receipt_from_rows: receipt v1, `links` only when the event has them.
 * - jobs._check_client_closed_counts: a session.closed declares `seq - 1` events.
 *
 * Written independently of the SDK (node:crypto and JSON only, its own canonical JSON) so that it can catch the
 * SDK's mistakes. `fetch` is a fetch-compatible function to hand the SDK.
 */
import { createHash, createPublicKey, generateKeyPairSync, sign as edSign, verify as edVerify } from "node:crypto";

export const EVENT_TYPES = new Set([
  "decision.proposed", "decision.confirmed", "decision.rejected",
  "reservation.created", "reservation.updated", "reservation.status_changed",
  "mandate.granted", "mandate.approved", "session.closed", "system.heartbeat", "content.certified",
  "ai_usage.message", "ai_usage.file", "ai_usage.admin_action", "ai_usage.session",
  "connector.sync", "connector.state_changed",
  "agent.run_started", "agent.run_finished", "agent.tool_called", "agent.model_called",
  "artifact.produced", "decision.reviewed",
  "training.completed", // backend service.EVENT_TYPES (Task 41): a client may record it too
]);
const ZERO = "0".repeat(64);
const MAX_CLIENT_SEQ = 2 ** 53 - 1;
const MAX_BATCH = 500;
const ENVELOPE_KEYS = [
  "v", "event_id", "log_ref", "system_slug", "session_ref", "seq", "prev_hash", "event_type",
  "actor", "occurred_at", "mandate_ref", "commitment",
];
export const LINK_FIELDS = ["trace_id", "parent_ref", "artifact_ref", "subject_ref", "verdict"] as const;
const VERDICTS = ["approved", "rejected", "changed"];

const HASH = /^[0-9a-f]{64}$/;
const SIG = /^[0-9a-f]{128}$/;
const KEY_ID = /^[0-9a-f]{16}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const LOG_REF = /^lg_[0-9a-f]{16}$/;
const TS = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;
const TRACE_ID = /^[0-9a-f]{32}$/;
const PARENT_REF = /^[A-Za-z0-9._:-]{1,100}$/;
const ACTOR = /^[A-Za-z0-9._:/-]{1,100}$/;
const USER_ACTOR = /^user:usr_[0-9a-f]{16}$/;
const SPKI_ED25519 = Buffer.from("302a300506032b6570032100", "hex");

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type Obj = Record<string, any>;
export type Links = Record<(typeof LINK_FIELDS)[number], string | null>;

export interface StoredEvent {
  envelope: Obj;
  leaf_hash: string;
  signature: string;
  key_id: string;
  links: Links | null;
  leaf_index: number;
}

/** Python's `str` order: by code point, not by UTF-16 unit. */
function byCodePoint(a: string, b: string): number {
  const x = Array.from(a);
  const y = Array.from(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    const d = x[i].codePointAt(0)! - y[i].codePointAt(0)!;
    if (d !== 0) return d;
  }
  return x.length - y.length;
}

/** json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False), for the JSON this server handles. */
export function canonical(value: unknown): string {
  if (value === null || typeof value === "boolean" || typeof value === "number" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  const obj = value as Obj;
  return "{" + Object.keys(obj).sort(byCodePoint).map((k) => JSON.stringify(k) + ":" + canonical(obj[k])).join(",") + "}";
}

const sha256 = (data: Buffer | string): Buffer => createHash("sha256").update(data).digest();
export const leaf = (data: Buffer): Buffer => sha256(Buffer.concat([Buffer.from([0]), data]));
export const node = (left: Buffer, right: Buffer): Buffer => sha256(Buffer.concat([Buffer.from([1]), left, right]));

/** RFC 6962 Merkle Tree Hash over leaf hashes. */
export function mth(leaves: Buffer[]): Buffer {
  if (leaves.length === 0) return sha256(Buffer.alloc(0));
  if (leaves.length === 1) return leaves[0];
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return node(mth(leaves.slice(0, k)), mth(leaves.slice(k)));
}

/** RFC 6962 PATH(m, D[n]) over leaf hashes. */
export function auditPath(m: number, leaves: Buffer[]): Buffer[] {
  if (leaves.length === 1) return [];
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  if (m < k) return [...auditPath(m, leaves.slice(0, k)), mth(leaves.slice(k))];
  return [...auditPath(m - k, leaves.slice(k)), mth(leaves.slice(0, k))];
}

function isoMs(value: Date): string {
  return value.toISOString();
}

function makeLogRef(activationId: string): string {
  return "lg_" + sha256(activationId.toLowerCase()).toString("hex").slice(0, 16);
}

function publicKeyObject(rawHex: string) {
  return createPublicKey({ key: Buffer.concat([SPKI_ED25519, Buffer.from(rawHex, "hex")]), format: "der", type: "spki" });
}

/** A request-model validation error: 422 for the whole request (pydantic). */
class Invalid extends Error {
  constructor(readonly loc: (string | number)[], readonly msg: string) {
    super(msg);
  }
}

class Reject extends Error {
  constructor(readonly code: string) {
    super(code);
  }
}

class HttpError extends Error {
  constructor(readonly status: number, readonly code: string, readonly detail: string, readonly headers: Record<string, string> = {}) {
    super(code);
  }
}

const isInt = (v: unknown): boolean => typeof v === "number" && Number.isInteger(v);
const isObject = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const len = (s: string): number => Array.from(s).length; // Python len(): code points

function keys(obj: unknown, required: string[], optional: string[], loc: (string | number)[]): asserts obj is Obj {
  if (!isObject(obj)) throw new Invalid(loc, "Input should be a valid dictionary");
  for (const name of [...required].sort()) {
    if (!(name in obj)) throw new Invalid([...loc, name], "Field required");
  }
  for (const name of Object.keys(obj).sort()) {
    if (!required.includes(name) && !optional.includes(name)) throw new Invalid([...loc, name], "Extra inputs are not permitted");
  }
}

function str(value: unknown, loc: (string | number)[], pattern?: RegExp, minLen = 0, maxLen?: number): void {
  if (typeof value !== "string") throw new Invalid(loc, "Input should be a valid string");
  if (pattern && !pattern.test(value)) throw new Invalid(loc, "String should match pattern");
  if (len(value) < minLen || (maxLen !== undefined && len(value) > maxLen)) throw new Invalid(loc, "String length out of range");
}

/** uuid.UUID(value), then str(): the canonical lowercase form; Invalid if it is not a UUID. */
function uuidField(value: unknown, loc: (string | number)[]): string {
  if (typeof value === "string") {
    const hex = value.replace(/urn:/g, "").replace(/uuid:/g, "").replace(/^\{+|\}+$/g, "").replace(/-/g, "");
    if (/^[0-9a-fA-F]{32}$/.test(hex)) {
      const h = hex.toLowerCase();
      return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
    }
  }
  throw new Invalid(loc, "Input should be a valid UUID");
}

/** links.EventLinks, then model_dump(): the five fields, null when unset. */
function validateLinks(value: unknown, loc: (string | number)[]): Links | null {
  if (value === null || value === undefined) return null;
  keys(value, [], [...LINK_FIELDS], loc);
  for (const name of LINK_FIELDS) {
    const v = value[name];
    if (v !== null && v !== undefined && typeof v !== "string") throw new Invalid([...loc, name], "Input should be a valid string");
  }
  const traceId = value.trace_id;
  if (traceId != null && (!TRACE_ID.test(traceId) || traceId === "0".repeat(32))) {
    throw new Invalid([...loc, "trace_id"], "trace_id must be 32 lowercase hex characters and not all zeros");
  }
  if (value.parent_ref != null && !PARENT_REF.test(value.parent_ref)) throw new Invalid([...loc, "parent_ref"], "String should match pattern");
  for (const name of ["artifact_ref", "subject_ref"]) {
    if (value[name] != null && !HASH.test(value[name])) throw new Invalid([...loc, name], "must be 64 lowercase hex characters (SHA-256)");
  }
  if (value.verdict != null && !VERDICTS.includes(value.verdict)) {
    throw new Invalid([...loc, "verdict"], "Input should be 'approved', 'rejected' or 'changed'");
  }
  const links = {} as Links;
  for (const name of LINK_FIELDS) links[name] = value[name] ?? null;
  if (LINK_FIELDS.every((name) => links[name] === null)) throw new Invalid(loc, "links must set at least one field");
  return links;
}

function checkDeclaredLinks(eventType: string, links: Links | null): void {
  if (eventType === "artifact.produced") {
    if (links === null || links.artifact_ref === null) throw new Error("artifact.produced must declare links.artifact_ref");
  } else if (eventType === "decision.reviewed") {
    if (links === null || links.subject_ref === null || links.verdict === null) throw new Error("decision.reviewed must declare subject_ref and verdict");
    if (links.verdict === "changed" && links.artifact_ref === null) throw new Error("a changed review must declare artifact_ref");
    if (links.verdict !== "changed" && links.artifact_ref !== null) throw new Error("only a changed review declares artifact_ref");
  }
}

/** LedgerApiEnvelope (strict: no coercion). */
function validateEnvelope(env: unknown, loc: (string | number)[]): void {
  keys(env, ENVELOPE_KEYS, [], loc);
  if (!isInt(env.v) || env.v !== 1) throw new Invalid([...loc, "v"], "Input should be 1");
  str(env.event_id, [...loc, "event_id"], UUID);
  str(env.log_ref, [...loc, "log_ref"], LOG_REF);
  str(env.system_slug, [...loc, "system_slug"], undefined, 1, 50);
  str(env.session_ref, [...loc, "session_ref"], HASH);
  if (!isInt(env.seq) || !(env.seq >= 1 && env.seq <= MAX_CLIENT_SEQ)) throw new Invalid([...loc, "seq"], "Input should be a valid integer in range");
  str(env.prev_hash, [...loc, "prev_hash"], HASH);
  str(env.event_type, [...loc, "event_type"], undefined, 1, 50);
  str(env.actor, [...loc, "actor"], undefined, 1, 100);
  str(env.occurred_at, [...loc, "occurred_at"], TS);
  if (env.mandate_ref !== null) str(env.mandate_ref, [...loc, "mandate_ref"], HASH);
  str(env.commitment, [...loc, "commitment"], HASH);
}

interface Item {
  envelope: Obj;
  signature: string;
  key_id: string;
  links: Links | null;
}

/** LedgerApiEventsRequest: activation_id + 1..500 items {envelope, signature, key_id, links?}. */
function validateEventsRequest(body: unknown): [string, Item[]] {
  keys(body, ["activation_id", "events"], [], ["body"]);
  const aid = uuidField(body.activation_id, ["body", "activation_id"]);
  const events = body.events;
  if (!Array.isArray(events)) throw new Invalid(["body", "events"], "Input should be a valid list");
  if (events.length < 1 || events.length > MAX_BATCH) throw new Invalid(["body", "events"], "List should have between 1 and 500 items");
  const items: Item[] = [];
  events.forEach((item: unknown, i: number) => {
    const loc = ["body", "events", i];
    keys(item, ["envelope", "signature", "key_id"], ["links"], loc);
    validateEnvelope(item.envelope, [...loc, "envelope"]);
    str(item.signature, [...loc, "signature"], SIG);
    str(item.key_id, [...loc, "key_id"], KEY_ID);
    items.push({ envelope: item.envelope, signature: item.signature, key_id: item.key_id, links: validateLinks(item.links, [...loc, "links"]) });
  });
  return [aid, items];
}

function isPseudonymousActor(value: unknown): boolean {
  return typeof value === "string" && ACTOR.test(value) && (!value.startsWith("user:") || USER_ACTOR.test(value));
}

/** service._check_envelope: the rules the verifier applies, beyond the request model. */
function checkEnvelope(e: Obj): void {
  let canonicalUuid = false;
  try {
    canonicalUuid = uuidField(e.event_id, []) === e.event_id;
  } catch {
    canonicalUuid = false;
  }
  if (!canonicalUuid || len(e.system_slug) < 1 || len(e.system_slug) > 50) throw new Reject("invalid_envelope");
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.(\d{3})Z$/.exec(e.occurred_at);
  if (!m) throw new Reject("invalid_envelope");
  const [, y, mo, d, h, mi, s, ms] = m.map(Number);
  const date = new Date(Date.UTC(y, mo - 1, d, h, mi, s, ms));
  if (date.getUTCFullYear() !== y || date.getUTCMonth() !== mo - 1 || date.getUTCDate() !== d || isoMs(date) !== e.occurred_at) {
    throw new Reject("invalid_envelope");
  }
}

function jsonResponse(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
}

function timeoutError(): Error {
  const error = new Error("The operation was aborted due to timeout");
  error.name = "TimeoutError";
  return error;
}

export type Fault =
  | "timeout_after_store"
  | "timeout_before_store"
  | "connect_error"
  | ["status", number, Record<string, string>, unknown];

export interface FakeRequest {
  method: string;
  path: string;
  body: string;
  userAgent: string | null;
}

export type FetchInit = { method?: string; headers?: Record<string, string> | Headers; body?: string | null; signal?: AbortSignal | null };

/**
 * One client (API key) with one activation. `fetch` is the transport to hand the SDK.
 *
 * `faults` is consumed by POST /events, one directive per request: "timeout_after_store" (stores the batch, then
 * the client sees a timeout), "timeout_before_store", "connect_error", or ["status", code, headers, detail] to
 * answer that status without processing.
 */
export class FakeLedgerServer {
  apiKey: string;
  readonly activationId: string;
  readonly logRef: string;
  addon: boolean;
  autoCheckpoint: boolean;
  clientMode = false;
  keys: Record<string, { public_key: string; revoked: boolean; valid_from: string }> = {};
  events: StoredEvent[] = [];
  byId: Record<string, StoredEvent> = {};
  checkpoints: Obj[] = [];
  requests: FakeRequest[] = [];
  sentItems: Obj[] = [];
  responses: { accepted: Obj[]; duplicates: string[]; rejected: { index: number; code: string }[] }[] = [];
  rejections: { index: number; code: string }[] = [];
  faults: Fault[] = [];
  /** Requests aimed at the production Ledger (must stay 0) and errors of this fake itself (must stay empty). */
  productionRequests = 0;
  unexpected: string[] = [];
  readonly logPublicKey: string;
  readonly logKeyId: string;
  private readonly logKey;

  constructor(apiKey: string, activationId: string, options: { addon?: boolean; autoCheckpoint?: boolean } = {}) {
    this.apiKey = apiKey;
    this.activationId = uuidField(activationId, []);
    this.logRef = makeLogRef(this.activationId);
    this.addon = options.addon ?? true;
    this.autoCheckpoint = options.autoCheckpoint ?? true;
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    this.logKey = privateKey;
    const raw = (publicKey.export({ format: "der", type: "spki" }) as Buffer).subarray(-32);
    this.logPublicKey = raw.toString("hex");
    this.logKeyId = sha256(raw).toString("hex").slice(0, 16);
  }

  // -- helpers for the tests ------------------------------------------------

  eventIds(): string[] {
    return this.events.map((e) => e.envelope.event_id);
  }

  ofType(eventType: string): StoredEvent[] {
    return this.events.filter((e) => e.envelope.event_type === eventType);
  }

  sessionEvents(sessionRef: string): StoredEvent[] {
    return this.events.filter((e) => e.envelope.session_ref === sessionRef).sort((a, b) => a.envelope.seq - b.envelope.seq);
  }

  /** The last item the SDK sent for this event, exactly as it arrived. */
  itemFor(eventId: string): Obj {
    const items = this.sentItems.filter((i) => isObject(i.envelope) && i.envelope.event_id === eventId);
    if (items.length === 0) throw new Error(`the SDK never sent ${eventId}`);
    return items[items.length - 1];
  }

  eventsRequests(): number {
    return this.requests.filter((r) => r.method === "POST" && r.path === "/api/v1/ledger/events").length;
  }

  revoke(keyId: string): void {
    this.keys[keyId].revoked = true;
  }

  /** jobs._check_client_closed_counts: the declaration is the session.closed seq - 1. */
  closedCountGaps(): { session_ref: string; declared: number; received: number }[] {
    const gaps = [];
    for (const e of this.ofType("session.closed")) {
      const env = e.envelope;
      const declared = env.seq - 1;
      const received = this.events.filter((o) => o.envelope.session_ref === env.session_ref && o.envelope.seq < env.seq).length;
      if (received < declared) gaps.push({ session_ref: env.session_ref, declared, received });
    }
    return gaps;
  }

  checkpoint(): Obj {
    const size = this.events.length;
    const previous = this.checkpoints.length ? this.checkpoints[this.checkpoints.length - 1] : null;
    if (previous !== null && previous.tree_size === size) return previous;
    const signed = {
      v: 1,
      log_ref: this.logRef,
      tree_size: size,
      root_hash: mth(this.events.map((e) => Buffer.from(e.leaf_hash, "hex"))).toString("hex"),
      previous_root_hash: previous ? previous.root_hash : null,
      signed_at: isoMs(new Date()),
    };
    const cp = {
      ...signed,
      key_id: this.logKeyId,
      public_key: this.logPublicKey,
      signature: edSign(null, Buffer.from(canonical(signed), "utf8"), this.logKey).toString("hex"),
    };
    this.checkpoints.push(cp);
    return cp;
  }

  // -- the transport ---------------------------------------------------------

  fetch = async (input: string | URL, init: FetchInit = {}): Promise<Response> => {
    const url = new URL(String(input));
    if (url.hostname === "app.aiact50.com") {
      this.productionRequests += 1;
      throw new Error("a test aimed at the production Ledger");
    }
    const method = (init.method ?? "GET").toUpperCase();
    const headers = new Headers(init.headers ?? {});
    const body = typeof init.body === "string" ? init.body : "";
    this.requests.push({ method, path: url.pathname, body, userAgent: headers.get("user-agent") });
    let fault: Fault | undefined;
    if (method === "POST" && url.pathname === "/api/v1/ledger/events" && this.faults.length) fault = this.faults.shift();
    if (fault === "connect_error") {
      throw new TypeError("fetch failed", { cause: Object.assign(new Error("connect ECONNREFUSED"), { code: "ECONNREFUSED" }) });
    }
    if (fault === "timeout_before_store") throw timeoutError();
    if (Array.isArray(fault)) {
      const [, status, extra, detail] = fault;
      return jsonResponse(status, { detail }, extra);
    }
    let response: Response;
    try {
      response = this.route(method, url, headers, body);
    } catch (error) {
      if (error instanceof HttpError) {
        response = jsonResponse(error.status, { detail: { code: error.code, message: error.detail } }, error.headers);
      } else if (error instanceof Invalid) {
        // a 422 never echoes the input
        response = jsonResponse(422, { detail: [{ type: "value_error", loc: error.loc, msg: error.msg }] });
      } else {
        this.unexpected.push(String((error as Error)?.stack ?? error));
        response = jsonResponse(500, { detail: { code: "fake_server_bug", message: "see FakeLedgerServer.unexpected" } });
      }
    }
    if (fault === "timeout_after_store") throw timeoutError();
    return response;
  };

  private auth(headers: Headers): void {
    const raw = headers.get("x-api-key") ?? "";
    if (!raw) throw new HttpError(401, "api_key_missing", "API key required. Use the X-API-Key header.");
    if (raw !== this.apiKey) throw new HttpError(401, "api_key_invalid", "Invalid or expired API key.");
  }

  private scoped(activationId: string): void {
    if (activationId !== this.activationId) {
      throw new HttpError(403, "activation_not_allowed", "The activation does not belong to this API key's client.");
    }
    if (!this.addon) throw new HttpError(409, "ledger_not_active", "The Ledger is not active for this activation.");
  }

  private json(body: string): unknown {
    try {
      return JSON.parse(body);
    } catch {
      throw new Invalid(["body"], "JSON decode error");
    }
  }

  private route(method: string, url: URL, headers: Headers, body: string): Response {
    const path = url.pathname;
    this.auth(headers);
    if (method === "POST" && path === "/api/v1/ledger/keys") return this.registerKey(this.json(body));
    if (method === "POST" && path === "/api/v1/ledger/events") return this.postEvents(this.json(body));
    if (method === "GET" && path.startsWith("/api/v1/ledger/receipts/")) {
      const aid = url.searchParams.get("activationId");
      if (aid === null) throw new Invalid(["query", "activationId"], "Field required");
      this.scoped(uuidField(aid, ["query", "activationId"]));
      return this.receipt(path.slice(path.lastIndexOf("/") + 1));
    }
    return jsonResponse(404, { detail: "Not Found" });
  }

  private registerKey(body: unknown): Response {
    keys(body, ["activation_id", "public_key"], [], ["body"]);
    const aid = uuidField(body.activation_id, ["body", "activation_id"]);
    str(body.public_key, ["body", "public_key"], HASH);
    this.scoped(aid);
    const raw = Buffer.from(body.public_key, "hex");
    const keyId = sha256(raw).toString("hex").slice(0, 16);
    if (!(keyId in this.keys)) this.keys[keyId] = { public_key: body.public_key, revoked: false, valid_from: new Date().toISOString() };
    const key = this.keys[keyId];
    this.clientMode = true;
    return jsonResponse(200, {
      key_id: keyId, kind: "emitter", algorithm: "ed25519", public_key: key.public_key,
      activation_id: aid, deployment_mode: "client", valid_from: key.valid_from,
      revoked_at: key.revoked ? new Date().toISOString() : null,
    });
  }

  private postEvents(body: unknown): Response {
    if (isObject(body) && Array.isArray(body.events)) this.sentItems.push(...body.events.filter(isObject));
    const [aid, items] = validateEventsRequest(body);
    this.scoped(aid);
    if (!this.clientMode) throw new HttpError(409, "no_client_key", "Register a signing key for this activation first.");
    const accepted: Obj[] = [];
    const duplicates: string[] = [];
    const rejected: { index: number; code: string }[] = [];
    items.forEach((item, index) => {
      if (item.envelope.event_type === "mandate.granted") {
        rejected.push({ index, code: "use_mandates_endpoint" });
        return;
      }
      let stored: StoredEvent;
      let duplicate: boolean;
      try {
        [stored, duplicate] = this.append(item);
      } catch (error) {
        if (!(error instanceof Reject)) throw error;
        rejected.push({ index, code: error.code });
        return;
      }
      if (duplicate) duplicates.push(stored.envelope.event_id);
      else accepted.push({ event_id: stored.envelope.event_id, leaf_index: stored.leaf_index });
    });
    const answer = { accepted, duplicates, rejected };
    this.responses.push(answer);
    this.rejections.push(...rejected);
    return jsonResponse(200, answer);
  }

  private append(item: Item): [StoredEvent, boolean] {
    const { envelope, signature, key_id: keyId, links } = item;
    try {
      checkDeclaredLinks(envelope.event_type, links);
    } catch {
      throw new Reject("links_invalid");
    }
    checkEnvelope(envelope);
    if (!EVENT_TYPES.has(envelope.event_type)) throw new Reject("event_type_not_allowed");
    if (!isPseudonymousActor(envelope.actor)) throw new Reject("actor_not_pseudonymous");
    if (envelope.log_ref !== this.logRef) throw new Reject("log_ref_mismatch");
    if (!SIG.test(signature)) throw new Reject("bad_signature");
    const key = this.keys[keyId];
    if (key === undefined) throw new Reject("unknown_key");
    if (key.revoked) throw new Reject("revoked_key");
    const envelopeText = canonical(envelope);
    const digest = leaf(Buffer.from(envelopeText, "utf8"));
    if (!edVerify(null, digest, publicKeyObject(key.public_key), Buffer.from(signature, "hex"))) throw new Reject("bad_signature");
    const existing = this.byId[envelope.event_id];
    if (existing !== undefined) {
      if (canonical(existing.envelope) === envelopeText) {
        if (canonical(existing.links) !== canonical(links)) throw new Reject("links_conflict");
        return [existing, true];
      }
      throw new Reject("event_id_conflict");
    }
    const ref = envelope.session_ref;
    const seq = envelope.seq;
    const at = new Map<number, StoredEvent>();
    for (const e of this.events) if (e.envelope.session_ref === ref) at.set(e.envelope.seq, e);
    if (at.has(seq)) throw new Reject("seq_conflict");
    const previous = seq > 1 ? at.get(seq - 1) : undefined;
    if (seq === 1 && envelope.prev_hash !== ZERO) throw new Reject("prev_hash_mismatch");
    if (previous !== undefined && previous.leaf_hash !== envelope.prev_hash) throw new Reject("prev_hash_mismatch");
    const following = at.get(seq + 1);
    if (following !== undefined && following.envelope.prev_hash !== digest.toString("hex")) throw new Reject("prev_hash_mismatch");
    const stored: StoredEvent = {
      envelope: JSON.parse(envelopeText), leaf_hash: digest.toString("hex"), signature, key_id: keyId, links,
      leaf_index: this.events.length,
    };
    this.events.push(stored);
    this.byId[envelope.event_id] = stored;
    return [stored, false];
  }

  private receipt(rawId: string): Response {
    let eventId: string;
    try {
      eventId = uuidField(rawId, []);
    } catch {
      throw new HttpError(404, "event_not_found", "Event not found.");
    }
    const stored = this.byId[eventId];
    if (stored === undefined) throw new HttpError(404, "event_not_found", "Event not found.");
    if (this.autoCheckpoint) this.checkpoint();
    const cp = [...this.checkpoints].reverse().find((c) => c.tree_size > stored.leaf_index);
    if (cp === undefined) throw new HttpError(409, "receipt_not_ready", "No checkpoint covers this event yet.");
    const leaves = this.events.slice(0, cp.tree_size).map((e) => Buffer.from(e.leaf_hash, "hex"));
    const key = this.keys[stored.key_id];
    const receipt: Obj = {
      version: 1,
      event: stored.envelope,
      leaf_hash: stored.leaf_hash,
      leaf_index: stored.leaf_index,
      emitter: { key_id: stored.key_id, public_key: key.public_key, signature: stored.signature },
      checkpoint: { ...cp },
      inclusion_proof: auditPath(stored.leaf_index, leaves).map((p) => p.toString("hex")),
      anchor: null,
    };
    if (stored.links !== null) receipt.links = { ...stored.links };
    return jsonResponse(200, receipt as Json);
  }
}
