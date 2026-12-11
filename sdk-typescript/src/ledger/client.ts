/**
 * Capture SDK of the AI Ledger: a client company records its agents' events on its own servers. A port of the
 * Python SDK's `vottun_compliance.ledger.client` (Task 13).
 *
 * `LedgerClient` signs every event with the company's own Ed25519 emitter key (`initStore` creates and registers
 * it), writes it to a local SQLite store and returns at once: `record()` is synchronous and never touches the
 * network. A background loop (timers on the event loop, not a thread) uploads ONLY the signed envelopes, their
 * signatures and their links to the Ledger external API (`POST /api/v1/ledger/events`), in batches of up to 500,
 * retrying by `event_id` (an event the server already holds comes back as a duplicate, which counts as success)
 * and honouring `Retry-After`. The payload and its salt never leave the store; `getReceipt` joins them to the
 * server's receipt so an offline verifier can check the content.
 *
 * Failures (`onFailure`):
 * - "continue" (default): `record()` throws only for usage errors (LedgerUsageError: unknown event type, decimals
 *   in the payload, a non-pseudonymous actor, links that break the contract). Upload problems are logged (never the
 *   API key, never a payload) and retried; a store that cannot be written is logged too, and that event is lost (the
 *   id record() returns then names nothing).
 * - "block": `record()` throws LedgerUnavailable when the event cannot be written to the local store, or after the
 *   server refused for good (unknown or revoked key, 401/403, the Ledger addon off, an event rejected with a code a
 *   retry cannot fix). A network that is down, a 5xx or a 429 are recoverable and never make it throw.
 *
 * Crypto is `node:crypto` only (Ed25519, SHA-256, HMAC); HTTP is a fetch-compatible function (the global `fetch` of
 * Node 18+ by default).
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign as edSign, type KeyObject } from "node:crypto";
import { chmodSync, closeSync, existsSync, fsyncSync, openSync, readFileSync, statSync, writeSync } from "node:fs";
import { resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { canonicalString, type JsonObject } from "./canonical.js";
import * as E from "./envelope.js";
import type { LedgerLinks, ResolvedLinks } from "./envelope.js";
import {
  describeError, LedgerError, LedgerNotInitialized, LedgerUnavailable, LedgerUsageError, ReceiptNotFound,
  ReceiptNotReady, SessionClosed,
} from "./errors.js";
import { isStoreFailure, LedgerStore, type PendingEvent } from "./store.js";

export { newTraceId } from "./envelope.js";

export const SDK_VERSION = "0.4.0";
export const DEFAULT_BASE_URL = "https://app.aiact50.com";
const API_PREFIX = "/api/v1/ledger";
const MAX_BATCH = 500;
const SYSTEM_ACTOR = "system:vottun-sdk"; // the actor of the events the SDK writes itself (heartbeat, session.closed)
const SERVER_HEARTBEAT_MINUTES = 15; // the server opens heartbeat_missing after this long without a heartbeat
const BACKOFF_FIRST = 1;
const BACKOFF_MAX = 300;
const REFUSED_RETRY_SECONDS = 60;
const RETRY_AFTER_DEFAULT = 60;
const RETRY_AFTER_MAX = 3600;
// a per-item code a later attempt can turn into success without touching the event: the key is not registered for
// this activation yet (initStore registers it). Every other code is final for that event.
const ITEM_CODES_KEPT = new Set(["unknown_key"]);

// ---------------------------------------------------------------------------
// public types
// ---------------------------------------------------------------------------

/** The response a LedgerFetch returns: what this SDK reads from a fetch Response. */
export interface LedgerFetchResponse {
  status: number;
  statusText?: string;
  headers: { get(name: string): string | null };
  text(): Promise<string>;
}

/** A fetch-compatible function (the global `fetch` fits). Tests inject one; nothing else is ever called. */
export type LedgerFetch = (
  url: string,
  init: { method: string; headers: Record<string, string>; body?: string; signal?: AbortSignal; redirect?: "error" },
) => Promise<LedgerFetchResponse>;

/** Where the SDK writes what went wrong (never the API key, never a payload). Defaults to `console`. */
export interface LedgerLogger {
  warn(message: string): void;
  error(message: string): void;
}

export interface LedgerClientOptions {
  apiKey: string;
  activationId: string;
  systemSlug: string;
  storePath: string;
  /** The Ledger API. Default https://app.aiact50.com. */
  baseUrl?: string;
  onFailure?: "continue" | "block";
  /** Seconds between system.heartbeat events (default 300; the Ledger reports a missing heartbeat after 15 min). */
  heartbeatSeconds?: number;
  /** For tests and jobs that flush themselves: the HTTP transport, the wall clock (occurred_at), a monotonic
   * clock in seconds, `background: false` (no timers: uploads and heartbeats happen in flush()), timeout, logger. */
  fetch?: LedgerFetch;
  clock?: () => Date;
  monotonic?: () => number;
  background?: boolean;
  timeoutMs?: number;
  logger?: LedgerLogger;
}

export interface RecordOptions {
  /** A pseudonym: a short token such as `agent:pricing`, and a person only as `user:usr_` + 16 hex. */
  actor: string;
  /** The SHA-256 of the mandate this event acts under (see `mandateRef`). */
  mandateRef?: string | null;
  /** Explicit links; the ones the payload implies are derived like the server derives them. */
  links?: LedgerLinks | null;
}

/** The server's receipt (receipt v1, wire field names) plus the local payload and salt, or `{erased: true}`. */
export interface LedgerReceipt {
  version: number;
  event: E.Envelope;
  leaf_hash: string;
  leaf_index: number;
  emitter: { key_id: string; public_key: string; signature: string };
  checkpoint: Record<string, unknown>;
  inclusion_proof: string[];
  anchor: unknown;
  links?: ResolvedLinks;
  payload: { salt: string; data: JsonObject } | { erased: true };
  [extra: string]: unknown;
}

export interface InitStoreOptions {
  apiKey: string;
  activationId: string;
  storePath: string;
  /** Where the emitter key goes (default `<storePath>.key`). */
  keyPath?: string;
  baseUrl?: string;
  fetch?: LedgerFetch;
  timeoutMs?: number;
  logger?: LedgerLogger;
}

export interface InitStoreResult {
  activationId: string;
  logRef: string;
  keyId: string;
  publicKey: string;
  keyPath: string;
  deploymentMode: "client";
}

// ---------------------------------------------------------------------------
// HTTP and keys
// ---------------------------------------------------------------------------

/** A request that never got an answer (network down, timeout, a body cut short). */
class TransportError extends Error {
  constructor(readonly reason: string) {
    super(reason);
    this.name = "TransportError";
  }
}

interface HttpAnswer {
  status: number;
  statusText: string;
  headers: { get(name: string): string | null };
  text: string;
}

type Send = (method: "GET" | "POST", path: string, options?: { query?: Record<string, string>; body?: unknown }) => Promise<HttpAnswer>;

function checkApiKey(apiKey: unknown): string {
  if (typeof apiKey !== "string" || apiKey.trim() === "") throw new LedgerUsageError("apiKey must be a non-empty string");
  return apiKey.trim();
}

const BASE_URL_RULE = "baseUrl must be an https URL (plain http only for localhost or 127.0.0.1)";

/** The Ledger base URL as given, if it is https, or http to localhost / 127.0.0.1 (a local test server). Anything
 * else would send the API key in clear: LedgerUsageError, without echoing the value. */
export function checkBaseUrl(baseUrl: unknown): string {
  let url: URL;
  try {
    url = new URL(String(baseUrl));
  } catch {
    throw new LedgerUsageError(BASE_URL_RULE);
  }
  const local = url.hostname === "localhost" || url.hostname === "127.0.0.1";
  if (url.protocol === "https:" || (url.protocol === "http:" && local)) return String(baseUrl);
  throw new LedgerUsageError(BASE_URL_RULE);
}

/** The HTTP sender. The API key lives only in this closure: it is not a property of any object. Redirects are
 * refused (`redirect: "error"`): following one would carry the API key to whatever host it names. */
function makeSender(baseUrl: string, apiKey: string, fetchImpl: LedgerFetch | undefined, timeoutMs: number): Send {
  const base = baseUrl.replace(/\/+$/, "");
  return async (method, path, options = {}) => {
    const doFetch = fetchImpl ?? (globalThis.fetch as unknown as LedgerFetch | undefined);
    if (typeof doFetch !== "function") throw new LedgerError("no fetch available: use Node 18+ or pass options.fetch");
    const query = options.query ? "?" + new URLSearchParams(options.query).toString() : "";
    const headers: Record<string, string> = {
      "X-API-Key": apiKey,
      "User-Agent": "vottun-compliance-typescript/" + SDK_VERSION,
      Accept: "application/json",
    };
    let body: string | undefined;
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(options.body);
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    (timer as { unref?: () => void }).unref?.();
    try {
      const response = await doFetch(base + path + query, { method, headers, body, signal: controller.signal, redirect: "error" });
      const text = await response.text();
      return { status: response.status, statusText: response.statusText ?? "", headers: response.headers, text };
    } catch (error) {
      throw new TransportError(controller.signal.aborted ? `timed out after ${timeoutMs} ms` : describeError(error));
    } finally {
      clearTimeout(timer);
    }
  };
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/** [code, message] of a refusal: {"detail": {"code", "message"}}, or the 422 list (it never echoes input). */
function problem(answer: HttpAnswer): [string, string] {
  const body = parseJson(answer.text) as { detail?: unknown } | undefined;
  const fallback = `http_${answer.status}`;
  if (body === undefined || typeof body !== "object" || body === null) return [fallback, answer.statusText];
  const detail = body.detail;
  if (detail !== null && typeof detail === "object" && !Array.isArray(detail)) {
    const d = detail as { code?: unknown; message?: unknown };
    return [d.code ? String(d.code) : fallback, d.message ? String(d.message) : ""];
  }
  if (Array.isArray(detail)) {
    const parts = detail.slice(0, 5).filter((e) => e !== null && typeof e === "object").map((e: { loc?: unknown; msg?: unknown }) =>
      `${Array.isArray(e.loc) ? e.loc.map(String).join(".") : ""}: ${String(e.msg)}`);
    return ["validation_error", parts.join("; ")];
  }
  return [fallback, detail === undefined || detail === null ? "" : String(detail)];
}

function publicHex(key: KeyObject): string {
  const spki = createPublicKey(key).export({ format: "der", type: "spki" }) as Buffer;
  return spki.subarray(spki.length - 32).toString("hex");
}

function keyIdOf(publicKeyHex: string): string {
  return createHash("sha256").update(Buffer.from(publicKeyHex, "hex")).digest("hex").slice(0, 16);
}

/** 0600 on POSIX. On Windows the POSIX bits do not apply: the file's ACL is cut down to the current user with
 * icacls (no inheritance, read and write for that user only); if that fails it says so in the log. */
function restrictToOwner(path: string, logger: LedgerLogger): void {
  if (process.platform !== "win32") {
    chmodSync(path, 0o600);
    return;
  }
  const user = process.env.USERNAME;
  const domain = process.env.USERDOMAIN;
  if (!user) {
    logger.warn(`ledger: cannot tell the current Windows user; restrict the access to ${path} by hand`);
    return;
  }
  const principal = domain ? `${domain}\\${user}` : user;
  const result = spawnSync("icacls", [path, "/inheritance:r", "/grant:r", `${principal}:(R,W)`], {
    stdio: "ignore", timeout: 60_000, windowsHide: true,
  });
  if (result.error) {
    logger.warn(`ledger: could not restrict the access to ${path} (${describeError(result.error)}); do it by hand`);
  } else if (result.status !== 0) {
    logger.warn(`ledger: icacls could not restrict ${path} to ${principal} (exit ${result.status}); do it by hand`);
  }
}

/** What to do when the Ledger revoked the emitter key. A store is never re-keyed: its events stay signed by the
 * old key, and the old store keeps working for erase() and getReceipt() as long as its key file is kept. */
function revokedAdvice(keyId: string, storePath: string, keyPath: string): string {
  return `emitter key ${keyId} was revoked: create a NEW store for new events (initStore() with a new storePath; `
    + `with the Python CLI: \`vottun-ledger init --activation-id ... --store <a new path>\`); keep the old key file `
    + `${keyPath} and the old store ${storePath}, so that erase() and getReceipt() keep working on the events `
    + "already recorded there";
}

function writeKeyFile(path: string, key: KeyObject, logger: LedgerLogger): void {
  const pem = key.export({ format: "pem", type: "pkcs8" }) as string; // the format the Python SDK writes
  const fd = openSync(path, "wx", 0o600); // never overwrites a key
  try {
    writeSync(fd, pem);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  restrictToOwner(path, logger);
}

function loadKey(path: string, logger: LedgerLogger): KeyObject {
  let data: Buffer;
  try {
    data = readFileSync(path);
  } catch (error) {
    throw new LedgerNotInitialized(`cannot read the emitter key ${path} (${describeError(error)}); run initStore()`);
  }
  let key: KeyObject;
  try {
    key = createPrivateKey(data);
  } catch {
    throw new LedgerError(`${path} is not a readable private key`);
  }
  if (key.asymmetricKeyType !== "ed25519") throw new LedgerError(`${path} is not an Ed25519 key`);
  if (process.platform !== "win32") {
    const mode = statSync(path).mode & 0o777;
    if (mode & 0o077) logger.warn(`ledger: the emitter key ${path} can be read by other users (mode ${mode.toString(8)}); chmod 600 it`);
  }
  return key;
}

/**
 * Create the store, generate the emitter key (file mode 0600, never overwritten) and register its public key for
 * the activation (`POST /api/v1/ledger/keys`). Running it again reuses the key and registers it again (the server
 * takes that as a no-op), so a registration that failed can simply be retried. The store and the key file are the
 * same as the Python SDK's (`vottun-ledger init`), so either SDK can open them.
 *
 * The key file defaults to `<storePath>.key`. The API key is used for the request only: it is not stored.
 */
export async function initStore(options: InitStoreOptions): Promise<InitStoreResult> {
  const apiKey = checkApiKey(options.apiKey);
  const baseUrl = checkBaseUrl(options.baseUrl ?? DEFAULT_BASE_URL); // before the store or the key file exist
  const aid = E.canonicalActivationId(options.activationId);
  const logger = options.logger ?? console;
  const store = new LedgerStore(options.storePath, { logger });
  try {
    const meta = store.meta();
    if (meta.activation_id !== undefined && meta.activation_id !== aid) {
      throw new LedgerUsageError(`the store ${store.path} belongs to activation ${meta.activation_id}`);
    }
    const keyPath = resolve(options.keyPath || meta.key_path || store.path + ".key");
    let key: KeyObject;
    if (existsSync(keyPath)) {
      key = loadKey(keyPath, logger);
    } else if (meta.key_id) {
      throw new LedgerError(
        `the store was initialised with key ${meta.key_id} but its key file ${keyPath} is missing: put the file back, `
        + "or use a new store (a new storePath) for new events; a store is never re-keyed",
      );
    } else {
      key = generateKeyPairSync("ed25519").privateKey;
      writeKeyFile(keyPath, key, logger);
    }
    const publicKey = publicHex(key);
    const keyId = keyIdOf(publicKey);
    if (meta.key_id !== undefined && meta.key_id !== keyId) {
      throw new LedgerError(`${keyPath} holds key ${keyId} but the store was initialised with key ${meta.key_id}`);
    }
    const send = makeSender(baseUrl, apiKey, options.fetch, options.timeoutMs ?? 30_000);
    let answer: HttpAnswer;
    try {
      answer = await send("POST", API_PREFIX + "/keys", { body: { activation_id: aid, public_key: publicKey } });
    } catch (error) {
      if (error instanceof TransportError) {
        throw new LedgerUnavailable(`could not reach the Ledger to register the key (${error.reason})`);
      }
      throw error;
    }
    if (answer.status !== 200) {
      const [code, message] = problem(answer);
      throw new LedgerError(`the Ledger refused the key (${answer.status} ${code}): ${message}`);
    }
    const body = parseJson(answer.text) as { key_id?: unknown; deployment_mode?: unknown; revoked_at?: unknown } | undefined;
    if (!body || body.key_id !== keyId || body.deployment_mode !== "client") {
      throw new LedgerError("the Ledger registered something other than this key");
    }
    if (body.revoked_at !== null && body.revoked_at !== undefined) throw new LedgerError(revokedAdvice(keyId, store.path, keyPath));
    const logRef = E.makeLogRef(aid);
    store.setMeta({
      activation_id: aid, log_ref: logRef, key_id: keyId, public_key: publicKey, key_path: keyPath,
      store_id: meta.store_id || randomBytes(8).toString("hex"),
    });
    return { activationId: aid, logRef, keyId, publicKey, keyPath, deploymentMode: "client" };
  } finally {
    store.close();
  }
}

// ---------------------------------------------------------------------------
// the client
// ---------------------------------------------------------------------------

/** The events of one run (one chain: seq 1..n, each prev_hash the leaf hash of the previous event). */
export class LedgerSession {
  readonly sessionId: string;
  readonly sessionRef: string;

  /** @internal use client.session(id) */
  constructor(private readonly client: LedgerClient, sessionId: string) {
    this.sessionId = sessionId;
    this.sessionRef = E.sessionRef(sessionId);
  }

  /**
   * Sign and store one event; returns its event_id without waiting for the network (synchronous).
   *
   * `links` (trace and hash references, outside the signed envelope) are derived from the payload as the server
   * derives them (payload.trace, and the artifact contract of artifact.produced / decision.reviewed); explicit
   * links must agree with the payload. LedgerUsageError on a usage error.
   */
  record(eventType: string, payload: Record<string, unknown>, options: RecordOptions): string {
    if (typeof eventType !== "string" || !E.EVENT_TYPES.has(eventType)) {
      throw new LedgerUsageError(`unknown event type: ${typeof eventType === "string" ? JSON.stringify(eventType) : typeof eventType}`);
    }
    if (E.NOT_RECORDABLE.has(eventType)) {
      throw new LedgerUsageError(
        `${eventType} is not recorded with record(): session.closed comes from session.close(), mandate.granted goes `
        + "with its mandate through POST /api/v1/ledger/mandates",
      );
    }
    const data = E.snapshotPayload(payload);
    const opts = (options ?? {}) as Partial<RecordOptions>;
    E.checkActor(opts.actor);
    const mandateRef = E.checkMandateRef(opts.mandateRef);
    const links = E.resolveLinks(eventType, data, opts.links);
    return this.client._record(this.sessionRef, eventType, data, opts.actor as string, mandateRef, links);
  }

  /** Emit session.closed with seq n + 1 and payload {"event_count": n} after n events. Closing again does
   * nothing; recording in a closed session is a LedgerUsageError. */
  close(): void {
    this.client._closeSession(this.sessionRef);
  }
}

/** Records signed events in a local store and uploads them in the background. See the module comment. */
export class LedgerClient {
  readonly activationId: string;
  readonly keyId: string;
  private readonly systemSlug: string;
  /** "continue" or "block", as given to the constructor. */
  readonly onFailure: "continue" | "block";
  private readonly heartbeatSeconds: number;
  private readonly clock: () => Date;
  private readonly monotonic: () => number;
  private readonly logger: LedgerLogger;
  private readonly store: LedgerStore;
  private readonly keyPath: string;
  private readonly logRef: string;
  private readonly heartbeatRef: string;
  private readonly send: Send;
  private readonly background: boolean;
  private key: KeyObject | null = null;

  private nextHeartbeat: number | null = null; // monotonic seconds; null means due now
  private notBefore = -Infinity; // the server's Retry-After (429)
  private retryAt = -Infinity; // backoff of the background loop
  private backoff = 0;
  private refused: string | null = null; // the server refused the uploads; cleared when one goes through
  private rejected: string | null = null; // an event was rejected for good (kept for the client's life)
  private closed = false;
  private stopping = false;
  private closing: Promise<void> | null = null;
  private uploadQueue: Promise<unknown> = Promise.resolve();
  private timer: ReturnType<typeof setTimeout> | null = null;
  private running = false;
  private wakeRequested = false;

  constructor(options: LedgerClientOptions) {
    if (options === null || typeof options !== "object") throw new LedgerUsageError("new LedgerClient needs an options object");
    const apiKey = checkApiKey(options.apiKey);
    const baseUrl = checkBaseUrl(options.baseUrl ?? DEFAULT_BASE_URL);
    this.activationId = E.canonicalActivationId(options.activationId);
    this.systemSlug = E.checkSystemSlug(options.systemSlug);
    const onFailure = options.onFailure ?? "continue";
    if (onFailure !== "continue" && onFailure !== "block") throw new LedgerUsageError('onFailure must be "continue" or "block"');
    const heartbeatSeconds = options.heartbeatSeconds ?? 300;
    if (typeof heartbeatSeconds !== "number" || !Number.isFinite(heartbeatSeconds) || heartbeatSeconds <= 0) {
      throw new LedgerUsageError("heartbeatSeconds must be a positive number");
    }
    if (typeof options.storePath !== "string" || options.storePath === "") throw new LedgerUsageError("storePath must be a path");
    this.logger = options.logger ?? console;
    if (heartbeatSeconds >= SERVER_HEARTBEAT_MINUTES * 60) {
      this.logger.warn(`ledger: heartbeatSeconds=${heartbeatSeconds}: the Ledger reports a missing heartbeat after ${SERVER_HEARTBEAT_MINUTES} minutes`);
    }
    this.onFailure = onFailure;
    this.heartbeatSeconds = heartbeatSeconds;
    this.clock = options.clock ?? (() => new Date());
    this.monotonic = options.monotonic ?? (() => performance.now() / 1000);

    this.store = new LedgerStore(options.storePath, { logger: this.logger });
    let meta: Record<string, string>;
    try {
      meta = this.store.meta();
      if (!meta.key_id || !meta.key_path) {
        throw new LedgerNotInitialized(
          `the store ${this.store.path} has no emitter key: initialise it first with initStore({ activationId: `
          + `"${this.activationId}", storePath: "${options.storePath}", ... }) (or the Python CLI \`vottun-ledger init\`)`,
        );
      }
      if (meta.activation_id !== this.activationId) {
        throw new LedgerUsageError(`the store ${this.store.path} belongs to activation ${meta.activation_id}`);
      }
    } catch (error) {
      this.store.close();
      throw error;
    }
    // the private key loads only to sign (record, close, heartbeat): flush, getReceipt and erase work on a store
    // whose key file is gone (a revoked key, a retired store)
    this.keyId = meta.key_id;
    this.keyPath = meta.key_path;
    this.logRef = E.makeLogRef(this.activationId);
    this.heartbeatRef = E.sessionRef(`vottun-sdk:heartbeat:${meta.store_id}:${this.systemSlug}`);
    this.send = makeSender(baseUrl, apiKey, options.fetch, options.timeoutMs ?? 30_000);
    this.background = options.background ?? true;
    if (this.background) this.schedule(0);
  }

  // -- public ---------------------------------------------------------------

  toString(): string {
    return `LedgerClient(activationId=${this.activationId}, systemSlug=${this.systemSlug}, keyId=${this.keyId})`;
  }

  session(sessionId: string): LedgerSession {
    this.ensureOpen();
    return new LedgerSession(this, sessionId);
  }

  /** onFailure "block": throw LedgerUnavailable now if record() would refuse because the server refused for good,
   * so that a caller can veto an action before it happens (the framework integrations do this before a tool call).
   * With onFailure "continue" it never throws LedgerUnavailable. A local store that cannot be written is found only
   * when an event is written. */
  raiseIfUnavailable(): void {
    this.ensureOpen();
    this.raiseIfBlocked();
  }

  /** Send a heartbeat if one is due and upload everything pending now. Resolves to how many events the server
   * confirmed (accepted or already held). A recoverable failure stops it (logged; the events stay pending).
   * onFailure "block": rejects with LedgerUnavailable if the server refused for good. */
  async flush(): Promise<number> {
    this.ensureOpen();
    this.heartbeatIfDue();
    const total = await this.withUploadLock(async () => {
      let sum = 0;
      for (;;) {
        const [confirmed, more] = await this.uploadRound(true);
        sum += confirmed;
        if (!more) return sum;
      }
    });
    this.raiseIfBlocked();
    return total;
  }

  /** The server's receipt (it has no payload) plus the local payload and salt (`payload: {salt, data}`, or
   * `{erased: true}` after erase), so a verifier checks the content and the links too. */
  async getReceipt(eventId: string): Promise<LedgerReceipt> {
    this.ensureOpen();
    const local = this.store.event(String(eventId));
    if (local === null) throw new ReceiptNotFound(`event ${eventId} is not in the local store`);
    if (local.status === "rejected") throw new LedgerError(`the Ledger rejected event ${eventId} (${local.rejectCode})`);
    if (local.status === "pending") throw new ReceiptNotReady(`event ${eventId} is not uploaded yet; call flush()`);
    let answer: HttpAnswer;
    try {
      answer = await this.send("GET", API_PREFIX + "/receipts/" + encodeURIComponent(local.eventId), { query: { activationId: this.activationId } });
    } catch (error) {
      if (error instanceof TransportError) throw new LedgerUnavailable(`could not reach the Ledger (${error.reason})`);
      throw error;
    }
    if (answer.status !== 200) {
      const [code, message] = problem(answer);
      const text = `receipt of ${eventId}: ${answer.status} ${code}: ${message}`;
      if (answer.status === 404) throw new ReceiptNotFound(text);
      if (answer.status === 409 && code === "receipt_not_ready") throw new ReceiptNotReady(text);
      if (answer.status === 429 || answer.status >= 500) throw new LedgerUnavailable(text);
      throw new LedgerError(text);
    }
    const receipt = parseJson(answer.text) as Record<string, unknown> | undefined;
    if (!this.receiptMatches(receipt, local.envelope, local.leafHash, local.links)) {
      throw new LedgerError(`the Ledger's receipt of ${eventId} does not match the event this SDK signed`);
    }
    const out = receipt as LedgerReceipt;
    out.payload = local.erased ? { erased: true } : { salt: local.salt as string, data: local.payload as JsonObject };
    return out;
  }

  /** The receipt is of the event this SDK signed: same envelope bytes, same leaf hash, same links (and no links
   * when the event has none). */
  private receiptMatches(receipt: unknown, envelope: E.Envelope, leafHash: string, links: ResolvedLinks | null): boolean {
    const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
    if (!isObject(receipt) || !isObject(receipt.event) || receipt.leaf_hash !== leafHash) return false;
    const sameJson = (a: unknown, b: unknown): boolean => {
      try {
        return canonicalString(a) === canonicalString(b);
      } catch (error) { // the server sent something canonical JSON refuses (a decimal): it cannot be what was signed
        if (error instanceof LedgerUsageError) return false;
        throw error;
      }
    };
    if (!sameJson(receipt.event, envelope)) return false;
    const hasLinks = Object.prototype.hasOwnProperty.call(receipt, "links");
    if (links === null) return !hasLinks;
    return hasLinks && isObject(receipt.links) && sameJson(receipt.links, links);
  }

  /** Drop the local payload and salt of an event (right to erasure). Its envelope stays in the log and its receipt
   * still verifies, with the content unavailable. True if this call erased them, false if the event is unknown or
   * was erased before. */
  erase(eventId: string): boolean {
    this.ensureOpen();
    return this.store.erase(String(eventId));
  }

  /** The event_ids in the local store whose links carry `traceId` (a W3C trace id), in the order they were recorded
   * (seq order within each session). With erase() it erases what one run captured: the framework integrations give
   * every event of a run the run's trace_id. */
  eventsByTrace(traceId: string): string[] {
    this.ensureOpen();
    if (typeof traceId !== "string" || !/^[0-9a-f]{32}$/.test(traceId)) {
      throw new LedgerUsageError("traceId must be 32 lowercase hex characters (W3C Trace Context)");
    }
    return this.store.eventsByTrace(traceId);
  }

  /** Stop the background loop, try one last upload (never throws for it) and close the store. Call it (or flush())
   * before the process exits: the loop's timers do not keep Node alive, and what is not uploaded stays pending in
   * the store until the next run. */
  close(options: { timeoutMs?: number } = {}): Promise<void> {
    if (this.closing !== null) return this.closing;
    this.stopping = true;
    if (this.timer !== null) clearTimeout(this.timer);
    this.timer = null;
    const timeoutMs = options.timeoutMs ?? 10_000;
    this.closing = (async () => {
      try {
        const last = this.withUploadLock(async () => {
          for (;;) {
            const [, more] = await this.uploadRound(true);
            if (!more) return;
          }
        });
        let timer: ReturnType<typeof setTimeout> | undefined;
        const timedOut = await Promise.race([
          last.then(() => false),
          new Promise<boolean>((r) => {
            timer = setTimeout(() => r(true), timeoutMs);
            (timer as { unref?: () => void }).unref?.();
          }),
        ]).finally(() => clearTimeout(timer));
        if (timedOut) this.logger.warn("ledger: an upload is still running; the pending events stay in the local store");
      } catch (error) { // closing must not throw for an upload; it is logged
        this.logger.error(`ledger: the last upload before closing failed (${describeError(error)}); the events stay in the local store`);
      } finally {
        this.closed = true;
        this.store.close();
      }
    })();
    return this.closing;
  }

  // -- recording --------------------------------------------------------------

  private ensureOpen(): void {
    if (this.closed) throw new LedgerUsageError("this LedgerClient is closed");
  }

  private raiseIfBlocked(): void {
    if (this.onFailure === "block") {
      const reason = this.rejected ?? this.refused;
      if (reason) throw new LedgerUnavailable(reason);
    }
  }

  /** The emitter key, read on first use. LedgerNotInitialized (a usage error) if its file is missing. */
  private signer(): KeyObject {
    if (this.key === null) {
      if (!existsSync(this.keyPath)) {
        throw new LedgerNotInitialized(
          `cannot sign: the emitter key file ${this.keyPath} of this store is missing. flush(), getReceipt() and `
          + "erase() still work here; for new events put the file back, or use a new store (initStore() with a new "
          + "storePath)",
        );
      }
      const key = loadKey(this.keyPath, this.logger);
      const found = keyIdOf(publicHex(key));
      if (found !== this.keyId) {
        throw new LedgerError(`the key file ${this.keyPath} holds key ${found} but the store was initialised with key ${this.keyId}`);
      }
      this.key = key;
    }
    return this.key;
  }

  /** @internal */
  _record(
    sessionRef: string, eventType: string, data: JsonObject | null, actor: string, mandateRef: string | null,
    links: ResolvedLinks | null, closeSession = false, checkBlocked = true,
  ): string {
    this.ensureOpen();
    const signer = this.signer(); // a missing key is a usage error: it throws with either onFailure
    if (checkBlocked) this.raiseIfBlocked();
    const eventId = E.newEventId();
    try {
      this.store.append({
        sessionRef, eventId, logRef: this.logRef, systemSlug: this.systemSlug, eventType, actor,
        occurredAt: this.clock(), mandateRef, salt: E.newSalt(), payload: data, links, keyId: this.keyId,
        sign: (digest) => edSign(null, digest, signer), closeSession,
      });
    } catch (error) {
      if (!isStoreFailure(error)) throw error;
      const message = `an event could not be written to the local store (${(error as Error).name}: ${(error as Error).message})`;
      if (this.onFailure === "block") throw new LedgerUnavailable(message, { cause: error });
      this.logger.error(`ledger: ${message}; event ${eventId} (${eventType}) was not recorded`);
      return eventId;
    }
    this.wake();
    return eventId;
  }

  /** @internal */
  _closeSession(sessionRef: string): void {
    try {
      if (this.store.sessionClosed(sessionRef)) return; // nothing to sign
    } catch (error) {
      if (!isStoreFailure(error)) throw error; // _record reports a store that cannot be used, as onFailure says
    }
    try {
      this._record(sessionRef, "session.closed", null, SYSTEM_ACTOR, null, null, true);
    } catch (error) {
      if (error instanceof SessionClosed) return;
      throw error;
    }
  }

  private heartbeatIfDue(): void {
    const now = this.monotonic();
    if (this.nextHeartbeat !== null && now < this.nextHeartbeat) return;
    this.nextHeartbeat = now + this.heartbeatSeconds;
    try {
      // recorded even while uploads are blocked: it is the SDK's own, and the server wants it when they resume
      this._record(this.heartbeatRef, "system.heartbeat", {}, SYSTEM_ACTOR, null, null, false, false);
    } catch (error) {
      if (!(error instanceof LedgerError)) throw error; // also a missing key file: flush and the uploads go on
      this.logger.error(`ledger: no heartbeat was recorded: ${error.message}`);
    }
  }

  // -- uploading --------------------------------------------------------------

  private withUploadLock<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.uploadQueue.then(fn, fn);
    this.uploadQueue = run.catch(() => undefined); // the next upload waits for this one, whatever its outcome
    return run;
  }

  /** Upload one batch. Resolves to [confirmed, more]: `more` is false when nothing is left or it failed.
   * `explicit` (flush, close) ignores the backoff but never the server's Retry-After. */
  private async uploadRound(explicit: boolean): Promise<[number, boolean]> {
    if (this.closed) return [0, false];
    const now = this.monotonic();
    if (now < this.notBefore || (!explicit && now < this.retryAt)) return [0, false];
    const batch = this.store.pending(MAX_BATCH);
    if (batch.length === 0) return [0, false];
    const items = batch.map((event) => {
      const item: Record<string, unknown> = { envelope: event.envelope, signature: event.signature, key_id: event.keyId };
      if (event.links !== null) item.links = event.links;
      return item;
    });
    let answer: HttpAnswer;
    try {
      answer = await this.send("POST", API_PREFIX + "/events", { body: { activation_id: this.activationId, events: items } });
    } catch (error) {
      if (!(error instanceof TransportError)) throw error;
      this.recoverable(`could not reach the Ledger (${error.reason})`, batch.length);
      return [0, false];
    }
    if (this.closed) return [0, false]; // closed while the request was out (close timed out): nothing to update
    const status = answer.status;
    if (status === 429) {
      const delay = this.retryAfterSeconds(answer.headers.get("Retry-After"));
      this.notBefore = this.monotonic() + delay;
      this.logger.warn(`ledger: the Ledger asked to wait ${Math.round(delay)} s (429); ${batch.length} event(s) stay in the local store`);
      return [0, false];
    }
    if (status >= 500) {
      const [code] = problem(answer);
      this.recoverable(`the Ledger answered ${status} (${code})`, batch.length);
      return [0, false];
    }
    if (status !== 200) {
      const [code, message] = problem(answer);
      this.refuse(`the Ledger refused the upload (${status} ${code}): ${message}`);
      return [0, false];
    }
    const parsed = this.parseBatchAnswer(answer.text);
    if (parsed === null) {
      this.recoverable("the Ledger sent an answer this SDK does not understand", batch.length);
      return [0, false];
    }
    return this.apply(batch, ...parsed);
  }

  private parseBatchAnswer(text: string): [Map<string, number | null>, string[], [number, string][]] | null {
    const body = parseJson(text) as { accepted?: unknown; duplicates?: unknown; rejected?: unknown } | undefined;
    if (!body || !Array.isArray(body.accepted) || !Array.isArray(body.duplicates) || !Array.isArray(body.rejected)) return null;
    const accepted = new Map<string, number | null>();
    for (const a of body.accepted as { event_id?: unknown; leaf_index?: unknown }[]) {
      if (a === null || typeof a !== "object" || typeof a.event_id !== "string") return null;
      if (a.leaf_index !== null && !(typeof a.leaf_index === "number" && Number.isSafeInteger(a.leaf_index))) return null;
      accepted.set(a.event_id, a.leaf_index as number | null);
    }
    if (!body.duplicates.every((d) => typeof d === "string")) return null;
    const rejected: [number, string][] = [];
    for (const r of body.rejected as { index?: unknown; code?: unknown }[]) {
      if (r === null || typeof r !== "object") return null;
      const index = Number(r.index);
      if (!Number.isSafeInteger(index) || r.code === undefined || r.code === null) return null;
      rejected.push([index, String(r.code)]);
    }
    return [accepted, body.duplicates as string[], rejected];
  }

  private apply(batch: PendingEvent[], accepted: Map<string, number | null>, duplicates: string[], rejected: [number, string][]): [number, boolean] {
    const ids = batch.map((e) => e.eventId);
    const known = new Set(ids);
    const uploaded = new Map<string, number | null>();
    for (const [eventId, leafIndex] of accepted) if (known.has(eventId)) uploaded.set(eventId, leafIndex);
    for (const eventId of duplicates) if (known.has(eventId) && !uploaded.has(eventId)) uploaded.set(eventId, null);
    const final = new Map<string, string>();
    const kept = new Map<string, string>();
    for (const [index, code] of rejected) {
      if (index >= 0 && index < ids.length) (ITEM_CODES_KEPT.has(code) ? kept : final).set(ids[index], code);
    }
    this.store.markUploaded(uploaded);
    this.store.markRejected(final);
    if (final.size > 0) {
      const codes = [...new Set(final.values())].sort().join(", ");
      let reason = `the Ledger rejected ${final.size} event(s) for good (${codes}); they will not be sent again`;
      if ([...final.values()].includes("revoked_key")) reason += "; " + revokedAdvice(this.keyId, this.store.path, this.keyPath);
      this.logger.error(`ledger: ${reason}: ${[...final.keys()].sort().join(", ")}`);
      this.rejected = reason;
    }
    if (kept.size > 0) {
      this.refuse("the Ledger does not know this emitter key for the activation (unknown_key); run initStore() with this store again");
      return [uploaded.size, false];
    }
    const missing = ids.filter((id) => !uploaded.has(id) && !final.has(id));
    if (missing.length > 0) {
      this.recoverable(`the Ledger's answer left out ${missing.length} event(s)`, missing.length);
      return [uploaded.size, false];
    }
    this.backoff = 0;
    this.retryAt = -Infinity;
    this.refused = null;
    return [uploaded.size, true];
  }

  private recoverable(what: string, count: number): void {
    this.backoff = this.backoff ? Math.min(BACKOFF_MAX, this.backoff * 2) : BACKOFF_FIRST;
    this.retryAt = this.monotonic() + this.backoff;
    this.logger.warn(`ledger: ${what}; ${count} event(s) stay in the local store, next try in ${Math.round(this.backoff)} s`);
  }

  private refuse(reason: string): void {
    this.refused = reason;
    this.retryAt = this.monotonic() + REFUSED_RETRY_SECONDS;
    this.logger.error(`ledger: ${reason}; the events stay in the local store`);
  }

  private retryAfterSeconds(header: string | null): number {
    const value = (header ?? "").trim();
    if (/^\d+$/.test(value)) return Math.min(Number(value), RETRY_AFTER_MAX);
    const when = value ? Date.parse(value) : NaN; // an HTTP-date
    if (Number.isNaN(when)) return RETRY_AFTER_DEFAULT;
    return Math.min(Math.max((when - this.clock().getTime()) / 1000, 0), RETRY_AFTER_MAX);
  }

  // -- the background loop ----------------------------------------------------

  private wake(): void {
    if (!this.background || this.stopping) return;
    if (this.running) {
      this.wakeRequested = true;
      return;
    }
    this.schedule(0);
  }

  private schedule(delayMs: number): void {
    if (this.timer !== null) clearTimeout(this.timer);
    this.timer = setTimeout(() => {
      this.timer = null;
      void this.runOnce();
    }, delayMs);
    (this.timer as { unref?: () => void }).unref?.(); // the loop never keeps the process alive
  }

  private async runOnce(): Promise<void> {
    if (this.stopping) return;
    this.running = true;
    this.wakeRequested = false;
    try {
      this.heartbeatIfDue();
      await this.withUploadLock(async () => {
        while (!this.stopping) {
          const [, more] = await this.uploadRound(false);
          if (!more) return;
        }
      });
    } catch (error) { // the loop must survive; the error is logged and retried
      if (!this.stopping) {
        this.logger.error(`ledger: the background upload failed (${describeError(error)}); it will be retried`);
        this.recoverable("the background upload failed", 0);
      }
    } finally {
      this.running = false;
      if (!this.stopping) this.schedule(this.wakeRequested ? 0 : this.secondsToNextTask() * 1000);
    }
  }

  private secondsToNextTask(): number {
    const now = this.monotonic();
    const deadlines: number[] = [];
    if (this.nextHeartbeat !== null) deadlines.push(this.nextHeartbeat);
    let pending = 0;
    try {
      pending = this.store.pendingCount();
    } catch (error) {
      if (!isStoreFailure(error)) throw error;
      pending = 0;
    }
    if (pending) deadlines.push(Math.max(this.retryAt, this.notBefore, now));
    const delay = deadlines.length ? Math.min(...deadlines) - now : this.heartbeatSeconds;
    return Math.min(Math.max(delay, 0.05), 60);
  }
}
