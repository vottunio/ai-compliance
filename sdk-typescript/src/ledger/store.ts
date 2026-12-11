/**
 * Local store of the capture SDK: one SQLite file on the client's servers. A port of the Python SDK's
 * `vottun_compliance.ledger.store`, with the same schema, so a store written by one SDK opens in the other.
 *
 * It holds what never leaves them (each event's payload and salt) next to what is uploaded (the signed envelope,
 * its signature, its links) and the state of each session's chain (last seq and leaf hash). Appending an event
 * reads the chain, builds and signs the envelope and stores it in ONE transaction (`BEGIN IMMEDIATE`), so two
 * processes sharing the file never hand out the same seq. The file is in WAL mode with `synchronous = FULL`: every
 * committed event is on disk before record() returns (keep it on a local disk; WAL does not work over network file
 * systems). `erase` drops a payload and its salt; `secure_delete` overwrites the freed bytes and the WAL is
 * checkpointed and truncated, so the text stays in neither file.
 *
 * SQLite comes from `better-sqlite3`, an OPTIONAL peer dependency of this package (the application installs it): it
 * is loaded only when a store is opened, and a clear error names it when it is not installed. The store never holds
 * the Vottun API key.
 */
import { closeSync, openSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import { canonicalString, toHex, type JsonObject } from "./canonical.js";
import { buildEnvelope, checkEnvelope, commitment, envelopeLeafHash, MAX_SEQ, ZERO_HASH, type Envelope, type ResolvedLinks } from "./envelope.js";
import { describeError, LedgerError, LedgerUsageError, SessionClosed } from "./errors.js";

export const FORMAT = "1";

const SCHEMA = `
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    session_ref TEXT PRIMARY KEY,
    last_seq INTEGER NOT NULL,
    last_leaf_hash TEXT NOT NULL,
    closed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    session_ref TEXT NOT NULL,
    seq INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    envelope TEXT NOT NULL,
    leaf_hash TEXT NOT NULL,
    signature TEXT NOT NULL,
    key_id TEXT NOT NULL,
    links TEXT,
    payload TEXT,
    salt TEXT,
    erased_at TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    leaf_index INTEGER,
    reject_code TEXT,
    UNIQUE (session_ref, seq)
);
CREATE INDEX IF NOT EXISTS events_by_status ON events (status, id);
`;

// -- the optional better-sqlite3 dependency ----------------------------------------------------------------------

/** The part of better-sqlite3 this store uses. */
interface SqliteStatement {
  run(...params: unknown[]): { changes: number };
  get(...params: unknown[]): unknown;
  all(...params: unknown[]): unknown[];
}
interface SqliteDatabase {
  prepare(sql: string): SqliteStatement;
  exec(sql: string): unknown;
  pragma(source: string, options?: { simple?: boolean }): unknown;
  transaction<A extends unknown[], R>(fn: (...args: A) => R): { (...args: A): R; immediate(...args: A): R };
  close(): void;
}
interface SqliteModule {
  new (path: string, options?: { timeout?: number }): SqliteDatabase;
  SqliteError?: new (...args: never[]) => Error;
}

const requireHere = createRequire(import.meta.url);
const defaultLoader = (): unknown => requireHere("better-sqlite3");
let loader: () => unknown = defaultLoader;
let sqliteErrorClass: (new (...args: never[]) => Error) | undefined;

/** Tests only: replace how better-sqlite3 is loaded (null restores the real loader). */
export function _setSqliteLoaderForTests(fn: (() => unknown) | null): void {
  loader = fn ?? defaultLoader;
}

function loadSqlite(): SqliteModule {
  let mod: unknown;
  try {
    mod = loader();
  } catch (error) {
    const code = (error as { code?: unknown })?.code;
    if (code === "MODULE_NOT_FOUND" || code === "ERR_MODULE_NOT_FOUND") {
      throw new LedgerError(
        "the AI Ledger capture SDK needs the optional package better-sqlite3 for its local store, and it is not "
        + "installed: run `npm install better-sqlite3` (it is an optional peer dependency of @vottunio/ai-compliance, "
        + "so npm does not install it with the SDK)",
        { cause: error },
      );
    }
    throw new LedgerError(
      `the optional package better-sqlite3 could not be loaded (${describeError(error)}): reinstall it for this Node `
      + "version and platform (`npm install better-sqlite3`, or `npm rebuild better-sqlite3`)",
      { cause: error },
    );
  }
  const Database = ((mod as { default?: unknown })?.default ?? mod) as SqliteModule;
  if (typeof Database !== "function") throw new LedgerError("better-sqlite3 did not load as expected (no Database class)");
  sqliteErrorClass = Database.SqliteError;
  return Database;
}

/** True for a failure of the store itself (SQLite, or the file system), as opposed to a usage error or a bug. */
export function isStoreFailure(error: unknown): boolean {
  if (error instanceof LedgerError) return false;
  if (sqliteErrorClass !== undefined && error instanceof sqliteErrorClass) return true;
  if (error instanceof Error && error.name === "SqliteError") return true;
  const e = error as { code?: unknown; syscall?: unknown };
  return error instanceof Error && typeof e.code === "string" && typeof e.syscall === "string"; // a Node SystemError
}

/** Create `path` empty with mode 0600 if it does not exist (POSIX; on Windows the mode is not applied). */
export function createPrivateFile(path: string): void {
  let fd: number;
  try {
    fd = openSync(path, "wx", 0o600);
  } catch (error) {
    if ((error as { code?: unknown }).code === "EEXIST") return;
    throw error;
  }
  closeSync(fd);
}

// -- the store ---------------------------------------------------------------------------------------------------

export interface StoreLogger {
  warn(message: string): void;
}

export interface AppendArgs {
  sessionRef: string;
  eventId: string;
  logRef: string;
  systemSlug: string;
  eventType: string;
  actor: string;
  occurredAt: Date | string;
  mandateRef: string | null;
  salt: Uint8Array;
  payload: JsonObject | null;
  links: ResolvedLinks | null;
  keyId: string;
  sign: (digest: Uint8Array) => Uint8Array;
  closeSession?: boolean;
}

export interface AppendResult {
  envelope: Envelope;
  leafHash: string;
  signature: string;
  seq: number;
}

export interface PendingEvent {
  eventId: string;
  envelope: Envelope;
  signature: string;
  keyId: string;
  links: ResolvedLinks | null;
}

export interface StoredEvent extends PendingEvent {
  leafHash: string;
  payload: JsonObject | null;
  salt: string | null;
  erased: boolean;
  status: "pending" | "uploaded" | "rejected";
  leafIndex: number | null;
  rejectCode: string | null;
}

interface EventRow {
  event_id: string;
  envelope: string;
  leaf_hash: string;
  signature: string;
  key_id: string;
  links: string | null;
  payload: string | null;
  salt: string | null;
  erased_at: string | null;
  status: "pending" | "uploaded" | "rejected";
  leaf_index: number | null;
  reject_code: string | null;
}

/** The SQLite file. Every write runs in a `BEGIN IMMEDIATE` transaction. */
export class LedgerStore {
  readonly path: string;
  private readonly db: SqliteDatabase;
  private readonly logger: StoreLogger;
  private readonly appendTxn: (args: AppendArgs) => AppendResult;

  constructor(path: string, options: { logger?: StoreLogger } = {}) {
    const Database = loadSqlite(); // before any file is created: a missing package leaves nothing behind
    this.path = resolve(path);
    this.logger = options.logger ?? console;
    createPrivateFile(this.path);
    this.db = new Database(this.path, { timeout: 10_000 });
    try {
      this.db.pragma("secure_delete = ON");
      this.db.pragma("journal_mode = WAL");
      this.db.pragma("synchronous = FULL");
      this.db.exec(SCHEMA);
      if ((this.meta().format ?? FORMAT) !== FORMAT) throw new LedgerUsageError(`the store ${this.path} has an unknown format`);
    } catch (error) {
      this.db.close();
      throw error;
    }
    const txn = this.db.transaction((args: AppendArgs) => this.appendInTransaction(args));
    this.appendTxn = (args) => txn.immediate(args);
  }

  close(): void {
    this.db.close();
  }

  private write<R>(fn: () => R): R {
    return this.db.transaction(fn).immediate();
  }

  // -- meta --------------------------------------------------------------

  meta(): Record<string, string> {
    const rows = this.db.prepare("SELECT key, value FROM meta").all() as { key: string; value: string }[];
    const out: Record<string, string> = {};
    for (const row of rows) out[row.key] = row.value;
    return out;
  }

  setMeta(values: Record<string, string>): void {
    this.write(() => {
      const upsert = this.db.prepare("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)");
      for (const [key, value] of Object.entries({ format: FORMAT, ...values })) upsert.run(key, String(value));
    });
  }

  // -- sessions and events ---------------------------------------------

  sessionClosed(sessionRef: string): boolean {
    const row = this.db.prepare("SELECT closed FROM sessions WHERE session_ref = ?").get(sessionRef) as { closed: number } | undefined;
    return Boolean(row && row.closed);
  }

  /** Chain, build, sign and store one event. With `closeSession`, the payload is {"event_count": n} for the n
   * events of the session and the session is closed. SessionClosed if the session was closed before. */
  append(args: AppendArgs): AppendResult {
    return this.appendTxn(args);
  }

  private appendInTransaction(a: AppendArgs): AppendResult {
    const row = this.db.prepare("SELECT last_seq, last_leaf_hash, closed FROM sessions WHERE session_ref = ?")
      .get(a.sessionRef) as { last_seq: number; last_leaf_hash: string; closed: number } | undefined;
    const lastSeq = row ? row.last_seq : 0;
    const prevHash = row ? row.last_leaf_hash : ZERO_HASH;
    if (row && row.closed) throw new SessionClosed("the session is closed");
    const seq = lastSeq + 1;
    if (seq > MAX_SEQ) throw new LedgerUsageError("the session holds the most events a session can hold");
    const payload: JsonObject | null = a.closeSession ? { event_count: lastSeq } : a.payload;
    const payloadText = canonicalString(payload);
    const envelope = buildEnvelope({
      eventId: a.eventId, logRef: a.logRef, systemSlug: a.systemSlug, sessionRef: a.sessionRef, seq, prevHash,
      eventType: a.eventType, actor: a.actor, occurredAt: a.occurredAt, mandateRef: a.mandateRef,
      commitment: commitment(a.salt, payload),
    });
    checkEnvelope(envelope); // what the server checks, before anything is signed
    const digest = envelopeLeafHash(envelope);
    const leafHash = toHex(digest);
    const signature = toHex(a.sign(digest));
    this.db.prepare(
      `INSERT INTO events (event_id, session_ref, seq, event_type, envelope, leaf_hash, signature, key_id,
                           links, payload, salt)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      a.eventId, a.sessionRef, seq, a.eventType, canonicalString(envelope), leafHash, signature, a.keyId,
      a.links === null ? null : canonicalString(a.links), payloadText, toHex(a.salt),
    );
    this.db.prepare("INSERT OR REPLACE INTO sessions (session_ref, last_seq, last_leaf_hash, closed) VALUES (?, ?, ?, ?)")
      .run(a.sessionRef, seq, leafHash, a.closeSession ? 1 : 0);
    return { envelope, leafHash, signature, seq };
  }

  /** Events not confirmed by the server yet, oldest first: what an upload batch carries. */
  pending(limit: number): PendingEvent[] {
    const rows = this.db.prepare(
      "SELECT event_id, envelope, signature, key_id, links FROM events WHERE status = 'pending' ORDER BY id LIMIT ?",
    ).all(limit) as EventRow[];
    return rows.map((r) => ({
      eventId: r.event_id, envelope: JSON.parse(r.envelope) as Envelope, signature: r.signature, keyId: r.key_id,
      links: r.links === null ? null : (JSON.parse(r.links) as ResolvedLinks),
    }));
  }

  pendingCount(): number {
    return (this.db.prepare("SELECT COUNT(*) AS n FROM events WHERE status = 'pending'").get() as { n: number }).n;
  }

  /** The server holds these events (accepted, with their leaf index, or duplicates, with null). */
  markUploaded(leafIndexes: Map<string, number | null>): void {
    this.write(() => {
      const update = this.db.prepare(
        "UPDATE events SET status = 'uploaded', leaf_index = COALESCE(?, leaf_index) WHERE event_id = ?",
      );
      for (const [eventId, leafIndex] of leafIndexes) update.run(leafIndex, eventId);
    });
  }

  /** The server refused these events for good: they are kept, with the code, and never sent again. */
  markRejected(codes: Map<string, string>): void {
    this.write(() => {
      const update = this.db.prepare("UPDATE events SET status = 'rejected', reject_code = ? WHERE event_id = ?");
      for (const [eventId, code] of codes) update.run(code, eventId);
    });
  }

  event(eventId: string): StoredEvent | null {
    const r = this.db.prepare("SELECT * FROM events WHERE event_id = ?").get(eventId) as EventRow | undefined;
    if (r === undefined) return null;
    return {
      eventId: r.event_id, envelope: JSON.parse(r.envelope) as Envelope, leafHash: r.leaf_hash, signature: r.signature,
      keyId: r.key_id, links: r.links === null ? null : (JSON.parse(r.links) as ResolvedLinks),
      payload: r.payload === null ? null : (JSON.parse(r.payload) as JsonObject), salt: r.salt,
      erased: r.erased_at !== null, status: r.status, leafIndex: r.leaf_index, rejectCode: r.reject_code,
    };
  }

  /** Drop the payload and the salt of an event (the envelope stays). True if this call erased them. */
  /** The event_ids whose links carry this trace_id, in the order they were recorded (seq order within each session).
   * `traceId` must already be 32 lowercase hex (no LIKE wildcard can be in it). */
  eventsByTrace(traceId: string): string[] {
    const rows = this.db.prepare("SELECT event_id, links FROM events WHERE links LIKE ? ORDER BY id")
      .all(`%${traceId}%`) as { event_id: string; links: string }[];
    return rows.filter((r) => (JSON.parse(r.links) as { trace_id?: unknown }).trace_id === traceId).map((r) => r.event_id);
  }

  erase(eventId: string): boolean {
    const erased = this.write(() => this.db.prepare(
      "UPDATE events SET payload = NULL, salt = NULL, erased_at = ? WHERE event_id = ? AND erased_at IS NULL",
    ).run(new Date().toISOString(), eventId).changes === 1);
    if (erased) {
      // older copies of the page live in the WAL until it is checkpointed
      const result = this.db.pragma("wal_checkpoint(TRUNCATE)") as { busy: number }[];
      if (result[0]?.busy) {
        this.logger.warn(`ledger: the store is in use by another process; the erased payload of ${eventId} leaves `
          + "the WAL file at its next checkpoint");
      }
    }
    return erased;
  }
}
