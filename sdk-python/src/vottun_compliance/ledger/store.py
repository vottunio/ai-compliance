"""Local store of the capture SDK: one SQLite file on the client's servers.

It holds what never leaves them (each event's payload and salt) next to what is uploaded (the signed envelope,
its signature, its links) and the state of each session's chain (last seq and leaf hash). Appending an event
reads the chain, builds and signs the envelope and stores it in ONE transaction (`BEGIN IMMEDIATE`), so two
threads or two processes sharing the file never hand out the same seq. The file is in WAL mode with
`synchronous = FULL`: every committed event is on disk before record() returns (keep it on a local disk; WAL does
not work over network file systems). `erase` drops a payload and its salt; `secure_delete` overwrites the freed
bytes and the WAL is checkpointed and truncated, so the text stays in neither file.

The store never holds the Vottun API key.
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional

from .canonical import canonical_bytes
from .envelope import (
    MAX_SEQ,
    ZERO_HASH,
    build_envelope,
    check_envelope,
    commitment,
    envelope_leaf_hash,
)

FORMAT = "1"

logger = logging.getLogger("vottun_compliance.ledger")

_SCHEMA = """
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
"""


class SessionClosed(ValueError):
    """The session already has its session.closed event."""


def create_private_file(path: str) -> None:
    """Create `path` empty with mode 0600 if it does not exist (POSIX; on Windows the mode is not applied)."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    except FileExistsError:
        return
    os.close(fd)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class LedgerStore:
    """The SQLite file. Safe to share between threads (one connection behind a lock)."""

    def __init__(self, path: str):
        self.path = os.path.abspath(path)
        create_private_file(self.path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False, timeout=10.0)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA secure_delete = ON")
            self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute("PRAGMA synchronous = FULL")
            self._conn.executescript(_SCHEMA)
            if self.meta().get("format", FORMAT) != FORMAT:
                raise ValueError("the store %s has an unknown format" % self.path)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
                self._conn.execute("COMMIT")
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    # -- meta --------------------------------------------------------------

    def meta(self) -> Dict[str, str]:
        with self._lock:
            return {row["key"]: row["value"] for row in self._conn.execute("SELECT key, value FROM meta")}

    def set_meta(self, values: Mapping[str, str]) -> None:
        with self._transaction() as conn:
            for key, value in {"format": FORMAT, **values}.items():
                conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, str(value)))

    # -- sessions and events ---------------------------------------------

    def session_closed(self, session_ref: str) -> bool:
        with self._lock:
            row = self._conn.execute("SELECT closed FROM sessions WHERE session_ref = ?", (session_ref,)).fetchone()
        return bool(row and row["closed"])

    def append(
        self, *, session_ref: str, event_id: str, log_ref: str, system_slug: str, event_type: str, actor: str,
        occurred_at: datetime, mandate_ref: Optional[str], salt: bytes, payload: Optional[Dict[str, Any]],
        links: Optional[Dict[str, Optional[str]]], key_id: str, sign: Callable[[bytes], bytes],
        close_session: bool = False,
    ) -> Dict[str, Any]:
        """Chain, build, sign and store one event. With `close_session`, the payload is {"event_count": n} for
        the n events of the session and the session is closed. Returns envelope, leaf_hash and signature.
        SessionClosed if the session was closed before."""
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT last_seq, last_leaf_hash, closed FROM sessions WHERE session_ref = ?", (session_ref,)
            ).fetchone()
            last_seq, prev_hash = (row["last_seq"], row["last_leaf_hash"]) if row else (0, ZERO_HASH)
            if row and row["closed"]:
                raise SessionClosed("the session is closed")
            seq = last_seq + 1
            if seq > MAX_SEQ:
                raise ValueError("the session holds the most events a session can hold")
            if close_session:
                payload = {"event_count": last_seq}
            payload_bytes = canonical_bytes(payload)
            envelope = build_envelope(
                event_id=event_id, log_ref=log_ref, system_slug=system_slug, session_ref=session_ref, seq=seq,
                prev_hash=prev_hash, event_type=event_type, actor=actor, occurred_at=occurred_at,
                mandate_ref=mandate_ref, commitment=commitment(salt, payload),
            )
            check_envelope(envelope)  # what the server checks, before anything is signed
            digest = envelope_leaf_hash(envelope)
            signature = sign(digest).hex()
            conn.execute(
                """
                INSERT INTO events (event_id, session_ref, seq, event_type, envelope, leaf_hash, signature, key_id,
                                    links, payload, salt)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id, session_ref, seq, event_type, canonical_bytes(envelope).decode("utf-8"), digest.hex(),
                    signature, key_id, None if links is None else canonical_bytes(links).decode("utf-8"),
                    payload_bytes.decode("utf-8"), salt.hex(),
                ),
            )
            conn.execute(
                "INSERT OR REPLACE INTO sessions (session_ref, last_seq, last_leaf_hash, closed) VALUES (?, ?, ?, ?)",
                (session_ref, seq, digest.hex(), 1 if close_session else 0),
            )
        return {"envelope": envelope, "leaf_hash": digest.hex(), "signature": signature, "seq": seq}

    def pending(self, limit: int) -> List[Dict[str, Any]]:
        """Events not confirmed by the server yet, oldest first: what an upload batch carries."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT event_id, envelope, signature, key_id, links FROM events WHERE status = 'pending' "
                "ORDER BY id LIMIT ?", (limit,),
            ).fetchall()
        return [
            {
                "event_id": r["event_id"], "envelope": json.loads(r["envelope"]), "signature": r["signature"],
                "key_id": r["key_id"], "links": None if r["links"] is None else json.loads(r["links"]),
            }
            for r in rows
        ]

    def pending_count(self) -> int:
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) FROM events WHERE status = 'pending'").fetchone()[0]

    def mark_uploaded(self, leaf_indexes: Mapping[str, Optional[int]]) -> None:
        """The server holds these events (accepted, with their leaf index, or duplicates, with None)."""
        with self._transaction() as conn:
            for event_id, leaf_index in leaf_indexes.items():
                conn.execute(
                    "UPDATE events SET status = 'uploaded', leaf_index = COALESCE(?, leaf_index) WHERE event_id = ?",
                    (leaf_index, event_id),
                )

    def mark_rejected(self, codes: Mapping[str, str]) -> None:
        """The server refused these events for good: they are kept, with the code, and never sent again."""
        with self._transaction() as conn:
            for event_id, code in codes.items():
                conn.execute(
                    "UPDATE events SET status = 'rejected', reject_code = ? WHERE event_id = ?", (code, event_id)
                )

    def event(self, event_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM events WHERE event_id = ?", (event_id,)).fetchone()
        if row is None:
            return None
        return {
            "event_id": row["event_id"], "envelope": json.loads(row["envelope"]), "leaf_hash": row["leaf_hash"],
            "signature": row["signature"], "key_id": row["key_id"],
            "links": None if row["links"] is None else json.loads(row["links"]),
            "payload": None if row["payload"] is None else json.loads(row["payload"]),
            "salt": row["salt"], "erased": row["erased_at"] is not None, "status": row["status"],
            "leaf_index": row["leaf_index"], "reject_code": row["reject_code"],
        }

    def events_by_trace(self, trace_id: str) -> List[str]:
        """The event_ids whose links carry this trace_id, in the order they were recorded (seq order within each
        session). `trace_id` must already be 32 lowercase hex (no LIKE wildcard can be in it)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT event_id, links FROM events WHERE links LIKE ? ORDER BY id", ("%" + trace_id + "%",)
            ).fetchall()
        return [row["event_id"] for row in rows if json.loads(row["links"]).get("trace_id") == trace_id]

    def erase(self, event_id: str) -> bool:
        """Drop the payload and the salt of an event (the envelope stays). True if this call erased them."""
        with self._transaction() as conn:
            cursor = conn.execute(
                "UPDATE events SET payload = NULL, salt = NULL, erased_at = ? "
                "WHERE event_id = ? AND erased_at IS NULL",
                (_utc_now(), event_id),
            )
            erased = cursor.rowcount == 1
        if erased:
            with self._lock:  # older copies of the page live in the WAL until it is checkpointed
                busy = self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]
            if busy:
                logger.warning("ledger: the store is in use by another process; the erased payload of %s leaves "
                               "the WAL file at its next checkpoint", event_id)
        return erased
