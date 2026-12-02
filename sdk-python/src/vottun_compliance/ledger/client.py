"""Capture SDK of the AI Ledger: a client company records its agents' events on its own servers.

`LedgerClient` signs every event with the company's own Ed25519 emitter key (`vottun-ledger init` creates and
registers it), writes it to a local SQLite store and returns at once: `record()` never waits for the network. A
background thread uploads ONLY the signed envelopes, their signatures and their links to the Ledger external API
(`POST /api/v1/ledger/events`), in batches of up to 500, retrying by `event_id` (an event the server already holds
comes back as a duplicate, which counts as success) and honouring `Retry-After`. The payload and its salt never
leave the store; `get_receipt` joins them to the server's receipt so the offline verifier can check the content.

Failures (`on_failure`):
- "continue" (default): `record()` raises only for usage errors (unknown event type, decimals in the payload, a
  non-pseudonymous actor, links that break the contract). Upload problems are logged on the
  `vottun_compliance.ledger` logger (never the API key, never a payload) and retried; a store that cannot be
  written is logged too, and that event is lost (the id record() returns then names nothing).
- "block": `record()` raises LedgerUnavailable when the event cannot be written to the local store, or after the
  server refused for good (unknown or revoked key, 401/403, the Ledger addon off, an event rejected with a code a
  retry cannot fix). A network that is down, a 5xx or a 429 are recoverable and never make it raise.
"""
from __future__ import annotations

import email.utils
import hashlib
import logging
import os
import secrets
import sqlite3
import subprocess
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Literal, Optional, Tuple
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import envelope as _env
from .canonical import canonical_bytes
from .envelope import new_trace_id
from .store import LedgerStore, SessionClosed

__all__ = [
    "LedgerClient", "LedgerSession", "LedgerError", "LedgerUnavailable", "LedgerNotInitialized",
    "ReceiptNotFound", "ReceiptNotReady", "init_store", "new_trace_id",
]

logger = logging.getLogger("vottun_compliance.ledger")

SDK_VERSION = "0.3.2"
DEFAULT_BASE_URL = "https://app.aiact50.com"
API_PREFIX = "/api/v1/ledger"
API_KEY_ENV = "VOTTUN_LEDGER_API_KEY"
MAX_BATCH = 500
SYSTEM_ACTOR = "system:vottun-sdk"  # the actor of the events the SDK writes itself (heartbeat, session.closed)
SERVER_HEARTBEAT_MINUTES = 15  # the server opens heartbeat_missing after this long without a heartbeat
_BACKOFF_FIRST = 1.0
_BACKOFF_MAX = 300.0
_REFUSED_RETRY_SECONDS = 60.0
_RETRY_AFTER_DEFAULT = 60.0
_RETRY_AFTER_MAX = 3600.0
# a per-item code a later attempt can turn into success without touching the event: the key is not registered
# for this activation yet (`vottun-ledger init` registers it). Every other code is final for that event.
_ITEM_CODES_KEPT = frozenset({"unknown_key"})


class LedgerError(Exception):
    """Something the Ledger or the local setup refused. Never carries the API key or a payload."""


class LedgerUnavailable(LedgerError):
    """on_failure="block": the event cannot be recorded (local store) or the server refused for good."""


class LedgerNotInitialized(LedgerError, ValueError):
    """A usage error: the store was never initialised (run `vottun-ledger init --activation-id ID --store PATH`),
    or its emitter key file is missing when an event has to be signed."""


class ReceiptNotFound(LedgerError):
    """The event is not in the local store, or the Ledger does not hold it."""


class ReceiptNotReady(LedgerError):
    """The event is not uploaded yet, or no checkpoint covers it yet: ask again later."""


# ---------------------------------------------------------------------------
# HTTP and keys
# ---------------------------------------------------------------------------

def _check_api_key(api_key: Any) -> str:
    if not isinstance(api_key, str) or not api_key.strip():
        raise ValueError("api_key must be a non-empty string")
    return api_key.strip()


_BASE_URL_RULE = "base_url must be an https URL (plain http only for localhost or 127.0.0.1)"


def check_base_url(base_url: Any) -> str:
    """The Ledger base URL as given, if it is https, or http to localhost / 127.0.0.1 (a local test server). Anything
    else would send the API key in clear: ValueError, without echoing the value."""
    try:
        parts = urlsplit(str(base_url))
        host = parts.hostname
    except ValueError:
        raise ValueError(_BASE_URL_RULE) from None
    if parts.scheme == "https" and host:
        return str(base_url)
    if parts.scheme == "http" and host in ("localhost", "127.0.0.1"):
        return str(base_url)
    raise ValueError(_BASE_URL_RULE)


def _http_client(base_url: str, api_key: str, transport: Optional[httpx.BaseTransport], timeout: float) -> httpx.Client:
    """Redirects are never followed (a redirect would carry the API key to whatever host it names)."""
    return httpx.Client(
        base_url=check_base_url(base_url).rstrip("/"),
        follow_redirects=False,
        headers={"X-API-Key": api_key, "User-Agent": "vottun-compliance-python/" + SDK_VERSION},
        transport=transport,
        timeout=timeout,
    )


def _problem(response: httpx.Response) -> Tuple[str, str]:
    """(code, message) of a refusal: {"detail": {"code", "message"}}, or the 422 list (it never echoes input)."""
    try:
        body = response.json()
    except ValueError:
        return "http_%d" % response.status_code, response.reason_phrase or ""
    detail = body.get("detail") if isinstance(body, dict) else None
    if isinstance(detail, dict):
        return str(detail.get("code") or "http_%d" % response.status_code), str(detail.get("message") or "")
    if isinstance(detail, list):
        parts = [
            "%s: %s" % (".".join(str(p) for p in e.get("loc", [])), e.get("msg"))
            for e in detail[:5] if isinstance(e, dict)
        ]
        return "validation_error", "; ".join(parts)
    return "http_%d" % response.status_code, str(detail or "")


def _public_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def _key_id(public_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(public_hex)).hexdigest()[:16]


def _restrict_to_owner(path: str) -> None:
    """0600 on POSIX. On Windows the POSIX bits do not apply: the file's ACL is cut down to the current user
    with icacls (no inheritance, read and write for that user only); if that fails it says so in the log."""
    if os.name != "nt":
        os.chmod(path, 0o600)
        return
    user, domain = os.environ.get("USERNAME"), os.environ.get("USERDOMAIN")
    if not user:
        logger.warning("ledger: cannot tell the current Windows user; restrict the access to %s by hand", path)
        return
    principal = "%s\\%s" % (domain, user) if domain else user
    try:
        result = subprocess.run(
            ["icacls", path, "/inheritance:r", "/grant:r", principal + ":(R,W)"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("ledger: could not restrict the access to %s (%s); do it by hand", path, exc.__class__.__name__)
        return
    if result.returncode != 0:
        logger.warning("ledger: icacls could not restrict %s to %s (exit %d); do it by hand", path, principal,
                       result.returncode)


def _revoked_advice(key_id: str, store_path: str, key_path: str) -> str:
    """What to do when the Ledger revoked the emitter key. A store is never re-keyed: its events stay signed by
    the old key, and the old store keeps working for erase() and get_receipt() as long as its key file is kept."""
    return (
        "emitter key %s was revoked: create a NEW store for new events with `vottun-ledger init --activation-id ... "
        "--store <a new path>`; keep the old key file %s and the old store %s, so that erase() and get_receipt() "
        "keep working on the events already recorded there" % (key_id, key_path, store_path)
    )


def _write_key_file(path: str, key: Ed25519PrivateKey) -> None:
    data = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    _restrict_to_owner(path)


def _load_key(path: str) -> Ed25519PrivateKey:
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        raise LedgerNotInitialized(
            "cannot read the emitter key %s (%s); run `vottun-ledger init`" % (path, exc.__class__.__name__)
        ) from None
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (ValueError, TypeError):
        raise LedgerError("%s is not a readable private key" % path) from None
    if not isinstance(key, Ed25519PrivateKey):
        raise LedgerError("%s is not an Ed25519 key" % path)
    if os.name == "posix":
        mode = os.stat(path).st_mode & 0o777
        if mode & 0o077:
            logger.warning("ledger: the emitter key %s can be read by other users (mode %03o); chmod 600 it", path, mode)
    return key


def init_store(
    api_key: str, activation_id: str, store_path: str, *, key_path: Optional[str] = None,
    base_url: str = DEFAULT_BASE_URL, transport: Optional[httpx.BaseTransport] = None, timeout: float = 30.0,
) -> Dict[str, str]:
    """Create the store, generate the emitter key (file mode 0600, never overwritten) and register its public
    key for the activation (`POST /api/v1/ledger/keys`). Running it again reuses the key and registers it again
    (the server takes that as a no-op), so a registration that failed can simply be retried.

    The key file defaults to `<store_path>.key`. The API key is used for the request only: it is not stored.
    """
    api_key = _check_api_key(api_key)
    check_base_url(base_url)  # before the store or the key file exist
    aid = _env.canonical_activation_id(activation_id)
    store = LedgerStore(store_path)
    try:
        meta = store.meta()
        if meta.get("activation_id") not in (None, aid):
            raise ValueError("the store %s belongs to activation %s" % (store.path, meta["activation_id"]))
        key_path = os.path.abspath(key_path or meta.get("key_path") or store.path + ".key")
        if os.path.exists(key_path):
            key = _load_key(key_path)
        elif meta.get("key_id"):
            raise LedgerError(
                "the store was initialised with key %s but its key file %s is missing: put the file back, or use a "
                "new store (a new --store path) for new events; a store is never re-keyed" % (meta["key_id"], key_path)
            )
        else:
            key = Ed25519PrivateKey.generate()
            _write_key_file(key_path, key)
        public = _public_hex(key)
        key_id = _key_id(public)
        if meta.get("key_id") not in (None, key_id):
            raise LedgerError("%s holds key %s but the store was initialised with key %s" % (key_path, key_id, meta["key_id"]))
        with _http_client(base_url, api_key, transport, timeout) as http:
            try:
                response = http.post(API_PREFIX + "/keys", json={"activation_id": aid, "public_key": public})
            except httpx.HTTPError as exc:
                raise LedgerUnavailable("could not reach the Ledger to register the key (%s: %s)"
                                        % (exc.__class__.__name__, exc)) from None
        if response.status_code != 200:
            code, message = _problem(response)
            raise LedgerError("the Ledger refused the key (%d %s): %s" % (response.status_code, code, message))
        body = response.json()
        if body.get("key_id") != key_id or body.get("deployment_mode") != "client":
            raise LedgerError("the Ledger registered something other than this key")
        if body.get("revoked_at") is not None:
            raise LedgerError(_revoked_advice(key_id, store.path, key_path))
        log_ref = _env.make_log_ref(aid)
        store.set_meta({
            "activation_id": aid, "log_ref": log_ref, "key_id": key_id, "public_key": public,
            "key_path": key_path, "store_id": meta.get("store_id") or secrets.token_hex(8),
        })
    finally:
        store.close()
    return {
        "activation_id": aid, "log_ref": log_ref, "key_id": key_id, "public_key": public, "key_path": key_path,
        "deployment_mode": "client",
    }


# ---------------------------------------------------------------------------
# the client
# ---------------------------------------------------------------------------

class LedgerSession:
    """The events of one run (one chain: seq 1..n, each prev_hash the leaf hash of the previous event)."""

    def __init__(self, client: "LedgerClient", session_id: str):
        self._client = client
        self.session_id = session_id
        self.session_ref = _env.session_ref(session_id)

    def record(
        self, event_type: str, payload: dict, *, actor: str, mandate_ref: Optional[str] = None,
        links: Optional[dict] = None,
    ) -> str:
        """Sign and store one event; returns its event_id without waiting for the network.

        `links` (trace and hash references, outside the signed envelope) are derived from the payload as the
        server derives them (payload["trace"], and the artifact contract of artifact.produced /
        decision.reviewed); explicit links must agree with the payload. ValueError on a usage error.
        """
        if not isinstance(event_type, str) or event_type not in _env.EVENT_TYPES:
            raise ValueError("unknown event type: %r" % (event_type,))
        if event_type in _env.NOT_RECORDABLE:
            raise ValueError(
                "%s is not recorded with record(): session.closed comes from session.close(), mandate.granted goes "
                "with its mandate through POST /api/v1/ledger/mandates" % event_type
            )
        data = _env.snapshot_payload(payload)
        _env.check_actor(actor)
        _env.check_mandate_ref(mandate_ref)
        final_links = _env.resolve_links(event_type, data, links)
        return self._client._record(self.session_ref, event_type, data, actor, mandate_ref, final_links)

    def close(self) -> None:
        """Emit session.closed with seq n + 1 and payload {"event_count": n} after n events. Closing again does
        nothing; recording in a closed session is a ValueError."""
        self._client._close_session(self.session_ref)

    def __enter__(self) -> "LedgerSession":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class LedgerClient:
    """Records signed events in a local store and uploads them in the background. See the module docstring.

    `transport`, `clock` (aware datetime for occurred_at), `monotonic` and `background=False` (no thread: upload
    and heartbeats happen in `flush()`) exist for tests and for jobs that flush themselves.
    """

    def __init__(
        self, api_key: str, activation_id: str, system_slug: str, store_path: str, *,
        base_url: str = DEFAULT_BASE_URL, on_failure: Literal["continue", "block"] = "continue",
        heartbeat_seconds: int = 300, transport: Optional[httpx.BaseTransport] = None,
        clock: Optional[Callable[[], datetime]] = None, monotonic: Optional[Callable[[], float]] = None,
        background: bool = True, timeout: float = 30.0,
    ):
        api_key = _check_api_key(api_key)
        check_base_url(base_url)
        self._activation_id = _env.canonical_activation_id(activation_id)
        self._system_slug = _env.check_system_slug(system_slug)
        if on_failure not in ("continue", "block"):
            raise ValueError('on_failure must be "continue" or "block"')
        if not isinstance(heartbeat_seconds, (int, float)) or isinstance(heartbeat_seconds, bool) or heartbeat_seconds <= 0:
            raise ValueError("heartbeat_seconds must be a positive number")
        if heartbeat_seconds >= SERVER_HEARTBEAT_MINUTES * 60:
            logger.warning("ledger: heartbeat_seconds=%s: the Ledger reports a missing heartbeat after %d minutes",
                           heartbeat_seconds, SERVER_HEARTBEAT_MINUTES)
        self._on_failure = on_failure
        self._heartbeat_seconds = heartbeat_seconds
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._monotonic = monotonic or time.monotonic

        self._store = LedgerStore(store_path)
        try:
            meta = self._store.meta()
            if not meta.get("key_id") or not meta.get("key_path"):
                raise LedgerNotInitialized(
                    "the store %s has no emitter key: run `vottun-ledger init --activation-id %s --store %s` first"
                    % (self._store.path, self._activation_id, store_path)
                )
            if meta.get("activation_id") != self._activation_id:
                raise ValueError("the store %s belongs to activation %s" % (self._store.path, meta.get("activation_id")))
        except BaseException:
            self._store.close()
            raise
        # the private key loads only to sign (record, close, heartbeat): flush, get_receipt and erase work on a
        # store whose key file is gone (a revoked key, a retired store)
        self._key_id = meta["key_id"]
        self._key_path = meta["key_path"]
        self._key: Optional[Ed25519PrivateKey] = None
        self._key_lock = threading.Lock()
        self._log_ref = _env.make_log_ref(self._activation_id)
        self._heartbeat_ref = _env.session_ref("vottun-sdk:heartbeat:%s:%s" % (meta["store_id"], system_slug))
        self._http = _http_client(base_url, api_key, transport, timeout)

        self._upload_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._next_heartbeat: Optional[float] = None  # monotonic; None means due now
        self._not_before = float("-inf")  # the server's Retry-After (429)
        self._retry_at = float("-inf")  # backoff of the background thread
        self._backoff = 0.0
        self._refused: Optional[str] = None  # the server refused the uploads; cleared when one goes through
        self._rejected: Optional[str] = None  # an event was rejected for good (kept for the client's life)
        self._closed = False
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread: Optional[threading.Thread] = None
        if background:
            self._thread = threading.Thread(target=self._run, name="vottun-ledger-upload", daemon=True)
            self._thread.start()

    # -- public ---------------------------------------------------------------

    @property
    def key_id(self) -> str:
        """The emitter key id (SHA-256 prefix of its public key), as receipts and the server name it."""
        return self._key_id

    @property
    def activation_id(self) -> str:
        return self._activation_id

    @property
    def on_failure(self) -> str:
        """"continue" or "block", as given to the constructor."""
        return self._on_failure

    def raise_if_unavailable(self) -> None:
        """on_failure="block": raise LedgerUnavailable now if record() would refuse because the server refused for
        good, so that a caller can veto an action before it happens (the framework integrations do this before a
        tool call). With on_failure="continue" it never raises LedgerUnavailable. A local store that cannot be
        written is found only when an event is written."""
        self._ensure_open()
        self._raise_if_blocked()

    def __repr__(self) -> str:
        return "LedgerClient(activation_id=%r, system_slug=%r, key_id=%r)" % (
            self._activation_id, self._system_slug, self._key_id)

    def __enter__(self) -> "LedgerClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def session(self, session_id: str) -> LedgerSession:
        self._ensure_open()
        return LedgerSession(self, session_id)

    def flush(self) -> int:
        """Send a heartbeat if one is due and upload everything pending now. Returns how many events the server
        confirmed (accepted or already held). A recoverable failure stops it (logged; the events stay pending).
        on_failure="block": raises LedgerUnavailable if the server refused for good."""
        self._ensure_open()
        self._heartbeat_if_due()
        total = 0
        with self._upload_lock:
            while True:
                confirmed, more = self._upload_round(explicit=True)
                total += confirmed
                if not more:
                    break
        self._raise_if_blocked()
        return total

    def get_receipt(self, event_id: str) -> Dict[str, Any]:
        """The server's receipt (it has no payload) plus the local payload and salt (`payload: {"salt", "data"}`,
        or `{"erased": true}` after erase), so `verify_receipt` checks the content and the links too."""
        self._ensure_open()
        local = self._store.event(str(event_id))
        if local is None:
            raise ReceiptNotFound("event %s is not in the local store" % event_id)
        if local["status"] == "rejected":
            raise LedgerError("the Ledger rejected event %s (%s)" % (event_id, local["reject_code"]))
        if local["status"] == "pending":
            raise ReceiptNotReady("event %s is not uploaded yet; call flush()" % event_id)
        try:
            response = self._http.get(API_PREFIX + "/receipts/" + local["event_id"],
                                      params={"activationId": self._activation_id})
        except httpx.HTTPError as exc:
            raise LedgerUnavailable("could not reach the Ledger (%s)" % exc.__class__.__name__) from None
        if response.status_code != 200:
            code, message = _problem(response)
            text = "receipt of %s: %d %s: %s" % (event_id, response.status_code, code, message)
            if response.status_code == 404:
                raise ReceiptNotFound(text)
            if response.status_code == 409 and code == "receipt_not_ready":
                raise ReceiptNotReady(text)
            if response.status_code == 429 or response.status_code >= 500:
                raise LedgerUnavailable(text)
            raise LedgerError(text)
        receipt = response.json()
        if (
            not isinstance(receipt, dict) or not isinstance(receipt.get("event"), dict)
            or canonical_bytes(receipt["event"]) != canonical_bytes(local["envelope"])
            or receipt.get("leaf_hash") != local["leaf_hash"]
            or receipt.get("links") != local["links"] or (local["links"] is None and "links" in receipt)
        ):
            raise LedgerError("the Ledger's receipt of %s does not match the event this SDK signed" % event_id)
        if local["erased"]:
            receipt["payload"] = {"erased": True}
        else:
            receipt["payload"] = {"salt": local["salt"], "data": local["payload"]}
        return receipt

    def erase(self, event_id: str) -> bool:
        """Drop the local payload and salt of an event (right to erasure). Its envelope stays in the log and its
        receipt still verifies, with the content `unavailable`. True if this call erased them, False if the
        event is unknown or was erased before."""
        self._ensure_open()
        return self._store.erase(str(event_id))

    def events_by_trace(self, trace_id: str) -> List[str]:
        """The event_ids in the local store whose links carry `trace_id` (a W3C trace id), in the order they were
        recorded (seq order within each session). With erase() it erases what one run captured: the framework
        integrations give every event of a run the run's trace_id."""
        self._ensure_open()
        if not isinstance(trace_id, str) or not _env._TRACE_ID_RE.fullmatch(trace_id):
            raise ValueError("trace_id must be 32 lowercase hex characters (W3C Trace Context)")
        return self._store.events_by_trace(trace_id)

    def close(self, timeout: float = 10.0) -> None:
        """Stop the background thread, try one last upload (never raises for it) and close the store."""
        if self._closed:
            return
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout)
        try:
            if self._upload_lock.acquire(timeout=timeout):
                try:
                    while True:
                        _, more = self._upload_round(explicit=True)
                        if not more:
                            break
                finally:
                    self._upload_lock.release()
            else:
                logger.warning("ledger: an upload is still running; the pending events stay in the local store")
        except Exception:  # noqa: BLE001 - closing must not raise for an upload; it is logged
            logger.exception("ledger: the last upload before closing failed; the events stay in the local store")
        finally:
            self._closed = True
            self._http.close()
            self._store.close()

    # -- recording --------------------------------------------------------------

    def _ensure_open(self) -> None:
        if self._closed:
            raise LedgerError("this LedgerClient is closed")

    def _blocked_reason(self) -> Optional[str]:
        return self._rejected or self._refused

    def _raise_if_blocked(self) -> None:
        if self._on_failure == "block":
            reason = self._blocked_reason()
            if reason:
                raise LedgerUnavailable(reason)

    def _signer(self) -> Ed25519PrivateKey:
        """The emitter key, read on first use. LedgerNotInitialized (a usage error) if its file is missing."""
        with self._key_lock:
            if self._key is None:
                if not os.path.exists(self._key_path):
                    raise LedgerNotInitialized(
                        "cannot sign: the emitter key file %s of this store is missing. flush(), get_receipt() and "
                        "erase() still work here; for new events put the file back, or use a new store (a new "
                        "--store path) with `vottun-ledger init`" % self._key_path
                    )
                key = _load_key(self._key_path)
                found = _key_id(_public_hex(key))
                if found != self._key_id:
                    raise LedgerError("the key file %s holds key %s but the store was initialised with key %s"
                                      % (self._key_path, found, self._key_id))
                self._key = key
            return self._key

    def _record(
        self, session_ref: str, event_type: str, data: Optional[dict], actor: str, mandate_ref: Optional[str],
        links: Optional[dict], close_session: bool = False, check_blocked: bool = True,
    ) -> str:
        self._ensure_open()
        signer = self._signer()  # a missing key is a usage error: it raises with either on_failure
        if check_blocked:
            self._raise_if_blocked()
        event_id = _env.new_event_id()
        try:
            self._store.append(
                session_ref=session_ref, event_id=event_id, log_ref=self._log_ref, system_slug=self._system_slug,
                event_type=event_type, actor=actor, occurred_at=self._clock(), mandate_ref=mandate_ref,
                salt=_env.new_salt(), payload=data, links=links, key_id=self._key_id, sign=signer.sign,
                close_session=close_session,
            )
        except (sqlite3.Error, OSError) as exc:
            message = "an event could not be written to the local store (%s: %s)" % (exc.__class__.__name__, exc)
            if self._on_failure == "block":
                raise LedgerUnavailable(message) from exc
            logger.error("ledger: %s; event %s (%s) was not recorded", message, event_id, event_type)
            return event_id
        self._wake.set()
        return event_id

    def _close_session(self, session_ref: str) -> None:
        try:
            if self._store.session_closed(session_ref):
                return  # nothing to sign
        except sqlite3.Error:
            pass  # _record reports a store that cannot be used, as on_failure says
        try:
            self._record(session_ref, "session.closed", None, SYSTEM_ACTOR, None, None, close_session=True)
        except SessionClosed:
            return

    def _heartbeat_if_due(self) -> None:
        now = self._monotonic()
        with self._state_lock:
            if self._next_heartbeat is not None and now < self._next_heartbeat:
                return
            self._next_heartbeat = now + self._heartbeat_seconds
        try:
            # recorded even while uploads are blocked: it is the SDK's own, and the server wants it when they resume
            self._record(self._heartbeat_ref, "system.heartbeat", {}, SYSTEM_ACTOR, None, None, check_blocked=False)
        except LedgerError as exc:  # also a missing key file: flush and the uploads must go on
            logger.error("ledger: no heartbeat was recorded: %s", exc)

    # -- uploading --------------------------------------------------------------

    def _upload_round(self, *, explicit: bool) -> Tuple[int, bool]:
        """Upload one batch. Returns (confirmed, more): `more` is False when nothing is left or it failed.
        `explicit` (flush, close) ignores the backoff but never the server's Retry-After."""
        now = self._monotonic()
        if now < self._not_before or (not explicit and now < self._retry_at):
            return 0, False
        batch = self._store.pending(MAX_BATCH)
        if not batch:
            return 0, False
        items: List[Dict[str, Any]] = []
        for event in batch:
            item = {"envelope": event["envelope"], "signature": event["signature"], "key_id": event["key_id"]}
            if event["links"] is not None:
                item["links"] = event["links"]
            items.append(item)
        try:
            response = self._http.post(
                API_PREFIX + "/events", json={"activation_id": self._activation_id, "events": items}
            )
        except httpx.HTTPError as exc:
            self._recoverable("could not reach the Ledger (%s)" % exc.__class__.__name__, len(batch))
            return 0, False
        status = response.status_code
        if status == 429:
            delay = self._retry_after_seconds(response)
            with self._state_lock:
                self._not_before = self._monotonic() + delay
            logger.warning("ledger: the Ledger asked to wait %.0f s (429); %d event(s) stay in the local store",
                           delay, len(batch))
            return 0, False
        if status >= 500:
            code, _ = _problem(response)
            self._recoverable("the Ledger answered %d (%s)" % (status, code), len(batch))
            return 0, False
        if status != 200:
            code, message = _problem(response)
            self._refuse("the Ledger refused the upload (%d %s): %s" % (status, code, message))
            return 0, False
        try:
            body = response.json()
            accepted = {a["event_id"]: a["leaf_index"] for a in body["accepted"]}
            duplicates = list(body["duplicates"])
            rejected = [(int(r["index"]), str(r["code"])) for r in body["rejected"]]
        except (ValueError, KeyError, TypeError):
            self._recoverable("the Ledger sent an answer this SDK does not understand", len(batch))
            return 0, False
        return self._apply(batch, accepted, duplicates, rejected)

    def _apply(self, batch: List[dict], accepted: Dict[str, int], duplicates: List[str],
               rejected: List[Tuple[int, str]]) -> Tuple[int, bool]:
        ids = [e["event_id"] for e in batch]
        known = set(ids)
        uploaded: Dict[str, Optional[int]] = {k: v for k, v in accepted.items() if k in known}
        for event_id in duplicates:
            if event_id in known:
                uploaded.setdefault(event_id, None)
        final: Dict[str, str] = {}
        kept: Dict[str, str] = {}
        for index, code in rejected:
            if 0 <= index < len(ids):
                (kept if code in _ITEM_CODES_KEPT else final)[ids[index]] = code
        self._store.mark_uploaded(uploaded)
        self._store.mark_rejected(final)
        if final:
            reason = "the Ledger rejected %d event(s) for good (%s); they will not be sent again" % (
                len(final), ", ".join(sorted(set(final.values()))))
            if "revoked_key" in final.values():
                reason += "; " + _revoked_advice(self._key_id, self._store.path, self._key_path)
            logger.error("ledger: %s: %s", reason, ", ".join(sorted(final)))
            with self._state_lock:
                self._rejected = reason
        if kept:
            self._refuse("the Ledger does not know this emitter key for the activation (unknown_key); "
                         "run `vottun-ledger init` with this store again")
            return len(uploaded), False
        missing = known - set(uploaded) - set(final)
        if missing:
            self._recoverable("the Ledger's answer left out %d event(s)" % len(missing), len(missing))
            return len(uploaded), False
        with self._state_lock:
            self._backoff = 0.0
            self._retry_at = float("-inf")
            self._refused = None
        return len(uploaded), True

    def _recoverable(self, what: str, count: int) -> None:
        with self._state_lock:
            self._backoff = min(_BACKOFF_MAX, self._backoff * 2) if self._backoff else _BACKOFF_FIRST
            self._retry_at = self._monotonic() + self._backoff
            backoff = self._backoff
        logger.warning("ledger: %s; %d event(s) stay in the local store, next try in %.0f s", what, count, backoff)

    def _refuse(self, reason: str) -> None:
        with self._state_lock:
            self._refused = reason
            self._retry_at = self._monotonic() + _REFUSED_RETRY_SECONDS
        logger.error("ledger: %s; the events stay in the local store", reason)

    def _retry_after_seconds(self, response: httpx.Response) -> float:
        value = (response.headers.get("Retry-After") or "").strip()
        if value.isdigit():
            return min(float(value), _RETRY_AFTER_MAX)
        try:
            when = email.utils.parsedate_to_datetime(value)
        except (TypeError, ValueError, IndexError):
            return _RETRY_AFTER_DEFAULT
        if when is None:
            return _RETRY_AFTER_DEFAULT
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return min(max((when - self._clock()).total_seconds(), 0.0), _RETRY_AFTER_MAX)

    # -- the background thread ----------------------------------------------------

    def _run(self) -> None:
        while not self._stop.is_set():
            self._wake.clear()
            try:
                self._heartbeat_if_due()
                with self._upload_lock:
                    while not self._stop.is_set():
                        _, more = self._upload_round(explicit=False)
                        if not more:
                            break
            except Exception:  # noqa: BLE001 - the thread must survive; the error is logged and retried
                if self._stop.is_set():
                    break
                logger.exception("ledger: the background upload failed; it will be retried")
                self._recoverable("the background upload failed", 0)
            self._wake.wait(self._seconds_to_next_task())

    def _seconds_to_next_task(self) -> float:
        now = self._monotonic()
        deadlines = []
        if self._next_heartbeat is not None:
            deadlines.append(self._next_heartbeat)
        try:
            pending = self._store.pending_count()
        except (sqlite3.Error, OSError):
            pending = 0
        if pending:
            deadlines.append(max(self._retry_at, self._not_before, now))
        delay = (min(deadlines) - now) if deadlines else float(self._heartbeat_seconds)
        return min(max(delay, 0.05), 60.0)
