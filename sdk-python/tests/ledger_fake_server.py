"""In-process stand-in for the Vottun Ledger external API (`/api/v1/ledger/*`) for the SDK tests. No network.

Ported from vottun-ai-backend `app/agents/aicompliance/ledger/`:
- external_api.py: routes, auth and scope answers (401 / 403 activation_not_allowed / 409 ledger_not_active /
  409 no_client_key), `mandate.granted` refused in a batch (use_mandates_endpoint), the batch answer
  {accepted, duplicates, rejected}, receipts without payload.
- external_api_models.py: strict request models; any extra field (a `payload`, a `salt`) or a wrong type is a 422
  for the whole request, and the 422 never echoes the values.
- service.append_signed_event / _check_envelope / is_pseudonymous_actor: the per-item checks, in the same order,
  with the same codes; the chain rules (seq 1 with zero prev_hash, previous and following event).
- links.EventLinks / check_declared_links: links validated like the server; artifact.produced / decision.reviewed
  must declare their references.
- receipt.receipt_from_rows: receipt v1, `links` only when the event has them.
- jobs._check_client_closed_counts: a session.closed declares `seq - 1` events.
Written independently of the SDK (hashlib, json, cryptography only) so that it can catch the SDK's mistakes.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

EVENT_TYPES = frozenset({
    "decision.proposed", "decision.confirmed", "decision.rejected",
    "reservation.created", "reservation.updated", "reservation.status_changed",
    "mandate.granted", "mandate.approved", "session.closed", "system.heartbeat", "content.certified",
    "ai_usage.message", "ai_usage.file", "ai_usage.admin_action", "ai_usage.session",
    "connector.sync", "connector.state_changed",
    "agent.run_started", "agent.run_finished", "agent.tool_called", "agent.model_called",
    "artifact.produced", "decision.reviewed",
    "training.completed",  # backend service.EVENT_TYPES (Task 41): a client may record it too
})
ZERO = "0" * 64
MAX_CLIENT_SEQ = 2**53 - 1
MAX_BATCH = 500
ENVELOPE_KEYS = frozenset({
    "v", "event_id", "log_ref", "system_slug", "session_ref", "seq", "prev_hash", "event_type",
    "actor", "occurred_at", "mandate_ref", "commitment",
})
LINK_FIELDS = ("trace_id", "parent_ref", "artifact_ref", "subject_ref", "verdict")
VERDICTS = ("approved", "rejected", "changed")

_HASH = re.compile(r"[0-9a-f]{64}")
_SIG = re.compile(r"[0-9a-f]{128}")
_KEY_ID = re.compile(r"[0-9a-f]{16}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_LOG_REF = re.compile(r"lg_[0-9a-f]{16}")
_TS = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z")
_TRACE_ID = re.compile(r"[0-9a-f]{32}")
_PARENT_REF = re.compile(r"[A-Za-z0-9._:-]{1,100}")
_ACTOR = re.compile(r"[A-Za-z0-9._:/-]{1,100}")
_USER_ACTOR = re.compile(r"user:usr_[0-9a-f]{16}")


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def mth(leaves: List[bytes]) -> bytes:
    """RFC 6962 Merkle Tree Hash over leaf hashes."""
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return node(mth(leaves[:k]), mth(leaves[k:]))


def audit_path(m: int, leaves: List[bytes]) -> List[bytes]:
    """RFC 6962 PATH(m, D[n]) over leaf hashes."""
    if len(leaves) == 1:
        return []
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    if m < k:
        return audit_path(m, leaves[:k]) + [mth(leaves[k:])]
    return audit_path(m - k, leaves[k:]) + [mth(leaves[:k])]


def iso_ms(value: datetime) -> str:
    value = value.astimezone(timezone.utc)
    return value.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (value.microsecond // 1000)


def make_log_ref(activation_id: str) -> str:
    return "lg_" + hashlib.sha256(str(activation_id).lower().encode()).hexdigest()[:16]


class _Invalid(Exception):
    """A request-model validation error: 422 for the whole request (pydantic)."""

    def __init__(self, loc: Tuple[Any, ...], msg: str):
        super().__init__(msg)
        self.loc, self.msg = loc, msg


class _Reject(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class _HttpError(Exception):
    def __init__(self, status: int, code: str, message: str, headers: Optional[Dict[str, str]] = None):
        super().__init__(code)
        self.status, self.code, self.message, self.headers = status, code, message, headers or {}


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _keys(obj: Any, required: set, optional: set, loc: Tuple[Any, ...]) -> None:
    if not isinstance(obj, dict):
        raise _Invalid(loc, "Input should be a valid dictionary")
    for name in sorted(required - set(obj)):
        raise _Invalid(loc + (name,), "Field required")
    for name in sorted(set(obj) - required - optional):
        raise _Invalid(loc + (name,), "Extra inputs are not permitted")


def _str(value: Any, loc: Tuple[Any, ...], pattern: Optional["re.Pattern[str]"] = None,
         min_len: int = 0, max_len: Optional[int] = None) -> None:
    if not isinstance(value, str):
        raise _Invalid(loc, "Input should be a valid string")
    if pattern is not None and pattern.fullmatch(value) is None:
        raise _Invalid(loc, "String should match pattern")
    if len(value) < min_len or (max_len is not None and len(value) > max_len):
        raise _Invalid(loc, "String length out of range")


def _uuid_field(value: Any, loc: Tuple[Any, ...]) -> str:
    if isinstance(value, str):
        try:
            return str(uuid.UUID(value))
        except ValueError:
            pass
    raise _Invalid(loc, "Input should be a valid UUID")


def validate_links(value: Any, loc: Tuple[Any, ...]) -> Optional[dict]:
    """links.EventLinks, then model_dump(): the five fields, None when unset."""
    if value is None:
        return None
    _keys(value, set(), set(LINK_FIELDS), loc)
    for name in LINK_FIELDS:
        v = value.get(name)
        if v is not None and not isinstance(v, str):
            raise _Invalid(loc + (name,), "Input should be a valid string")
    trace_id = value.get("trace_id")
    if trace_id is not None and (_TRACE_ID.fullmatch(trace_id) is None or trace_id == "0" * 32):
        raise _Invalid(loc + ("trace_id",), "trace_id must be 32 lowercase hex characters and not all zeros")
    if value.get("parent_ref") is not None and _PARENT_REF.fullmatch(value["parent_ref"]) is None:
        raise _Invalid(loc + ("parent_ref",), "String should match pattern")
    for name in ("artifact_ref", "subject_ref"):
        if value.get(name) is not None and _HASH.fullmatch(value[name]) is None:
            raise _Invalid(loc + (name,), "must be 64 lowercase hex characters (SHA-256)")
    if value.get("verdict") is not None and value["verdict"] not in VERDICTS:
        raise _Invalid(loc + ("verdict",), "Input should be 'approved', 'rejected' or 'changed'")
    links = {name: value.get(name) for name in LINK_FIELDS}
    if all(v is None for v in links.values()):
        raise _Invalid(loc, "links must set at least one field")
    return links


def check_declared_links(event_type: str, links: Optional[dict]) -> None:
    if event_type == "artifact.produced":
        if links is None or links["artifact_ref"] is None:
            raise ValueError("artifact.produced must declare links.artifact_ref")
    elif event_type == "decision.reviewed":
        if links is None or links["subject_ref"] is None or links["verdict"] is None:
            raise ValueError("decision.reviewed must declare subject_ref and verdict")
        if links["verdict"] == "changed" and links["artifact_ref"] is None:
            raise ValueError("a changed review must declare artifact_ref")
        if links["verdict"] != "changed" and links["artifact_ref"] is not None:
            raise ValueError("only a changed review declares artifact_ref")


def _validate_envelope(env: Any, loc: Tuple[Any, ...]) -> None:
    """LedgerApiEnvelope (strict: no coercion)."""
    _keys(env, set(ENVELOPE_KEYS), set(), loc)
    if not _is_int(env["v"]) or env["v"] != 1:
        raise _Invalid(loc + ("v",), "Input should be 1")
    _str(env["event_id"], loc + ("event_id",), _UUID)
    _str(env["log_ref"], loc + ("log_ref",), _LOG_REF)
    _str(env["system_slug"], loc + ("system_slug",), min_len=1, max_len=50)
    _str(env["session_ref"], loc + ("session_ref",), _HASH)
    if not _is_int(env["seq"]) or not 1 <= env["seq"] <= MAX_CLIENT_SEQ:
        raise _Invalid(loc + ("seq",), "Input should be a valid integer in range")
    _str(env["prev_hash"], loc + ("prev_hash",), _HASH)
    _str(env["event_type"], loc + ("event_type",), min_len=1, max_len=50)
    _str(env["actor"], loc + ("actor",), min_len=1, max_len=100)
    _str(env["occurred_at"], loc + ("occurred_at",), _TS)
    if env["mandate_ref"] is not None:
        _str(env["mandate_ref"], loc + ("mandate_ref",), _HASH)
    _str(env["commitment"], loc + ("commitment",), _HASH)


def validate_events_request(body: Any) -> Tuple[str, List[dict]]:
    """LedgerApiEventsRequest: activation_id + 1..500 items {envelope, signature, key_id, links?}."""
    _keys(body, {"activation_id", "events"}, set(), ("body",))
    aid = _uuid_field(body["activation_id"], ("body", "activation_id"))
    events = body["events"]
    if not isinstance(events, list):
        raise _Invalid(("body", "events"), "Input should be a valid list")
    if not 1 <= len(events) <= MAX_BATCH:
        raise _Invalid(("body", "events"), "List should have between 1 and 500 items")
    items = []
    for i, item in enumerate(events):
        loc = ("body", "events", i)
        _keys(item, {"envelope", "signature", "key_id"}, {"links"}, loc)
        _validate_envelope(item["envelope"], loc + ("envelope",))
        _str(item["signature"], loc + ("signature",), _SIG)
        _str(item["key_id"], loc + ("key_id",), _KEY_ID)
        items.append({
            "envelope": item["envelope"], "signature": item["signature"], "key_id": item["key_id"],
            "links": validate_links(item.get("links"), loc + ("links",)),
        })
    return aid, items


def is_pseudonymous_actor(value: Any) -> bool:
    return (
        isinstance(value, str) and _ACTOR.fullmatch(value) is not None
        and (not value.startswith("user:") or _USER_ACTOR.fullmatch(value) is not None)
    )


def check_envelope(e: dict) -> None:
    """service._check_envelope: the rules the verifier applies, beyond the request model."""
    try:
        canonical_uuid = str(uuid.UUID(e["event_id"])) == e["event_id"]
    except ValueError:
        canonical_uuid = False
    if not canonical_uuid or not 1 <= len(e["system_slug"]) <= 50:
        raise _Reject("invalid_envelope")
    try:
        occurred = datetime.strptime(e["occurred_at"][:-1], "%Y-%m-%dT%H:%M:%S.%f").replace(tzinfo=timezone.utc)
    except ValueError:
        raise _Reject("invalid_envelope") from None
    if iso_ms(occurred) != e["occurred_at"]:
        raise _Reject("invalid_envelope")


class FakeLedgerServer:
    """One client (API key) with one activation. `transport` is the httpx transport to hand the SDK.

    `faults` is consumed by POST /events, one directive per request:
    "timeout_after_store" (stores the batch, then the client sees a read timeout), "timeout_before_store",
    "connect_error", or ("status", code, headers, detail) to answer that status without processing.
    """

    def __init__(self, api_key: str, activation_id: str, *, addon: bool = True, auto_checkpoint: bool = True):
        self.api_key = api_key
        self.activation_id = str(uuid.UUID(activation_id))
        self.log_ref = make_log_ref(self.activation_id)
        self.addon = addon
        self.auto_checkpoint = auto_checkpoint
        self.client_mode = False
        self.keys: Dict[str, dict] = {}
        self.events: List[dict] = []
        self.by_id: Dict[str, dict] = {}
        self.checkpoints: List[dict] = []
        self.requests: List[Tuple[str, str, bytes]] = []
        self.sent_items: List[dict] = []
        self.responses: List[dict] = []
        self.rejections: List[dict] = []
        self.faults: List[Any] = []
        self._log_key = Ed25519PrivateKey.generate()
        raw = self._log_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.log_public_key = raw.hex()
        self.log_key_id = hashlib.sha256(raw).hexdigest()[:16]
        self._lock = threading.RLock()
        self.transport = httpx.MockTransport(self.handler)

    # -- helpers for the tests ------------------------------------------------

    def event_ids(self) -> List[str]:
        return [e["envelope"]["event_id"] for e in self.events]

    def of_type(self, event_type: str) -> List[dict]:
        return [e for e in self.events if e["envelope"]["event_type"] == event_type]

    def session_events(self, session_ref: str) -> List[dict]:
        return sorted((e for e in self.events if e["envelope"]["session_ref"] == session_ref),
                      key=lambda e: e["envelope"]["seq"])

    def item_for(self, event_id: str) -> dict:
        """The last item the SDK sent for this event, exactly as it arrived."""
        return [i for i in self.sent_items if i.get("envelope", {}).get("event_id") == event_id][-1]

    def events_requests(self) -> int:
        return sum(1 for m, p, _ in self.requests if m == "POST" and p == "/api/v1/ledger/events")

    def revoke(self, key_id: str) -> None:
        self.keys[key_id]["revoked"] = True

    def closed_count_gaps(self) -> List[dict]:
        """jobs._check_client_closed_counts: the declaration is the session.closed seq - 1."""
        gaps = []
        for e in self.of_type("session.closed"):
            env = e["envelope"]
            declared = env["seq"] - 1
            received = sum(1 for o in self.events
                           if o["envelope"]["session_ref"] == env["session_ref"] and o["envelope"]["seq"] < env["seq"])
            if received < declared:
                gaps.append({"session_ref": env["session_ref"], "declared": declared, "received": received})
        return gaps

    def checkpoint(self) -> dict:
        size = len(self.events)
        previous = self.checkpoints[-1] if self.checkpoints else None
        if previous is not None and previous["tree_size"] == size:
            return previous
        signed = {
            "v": 1, "log_ref": self.log_ref, "tree_size": size,
            "root_hash": mth([bytes.fromhex(e["leaf_hash"]) for e in self.events]).hex(),
            "previous_root_hash": previous["root_hash"] if previous else None,
            "signed_at": iso_ms(datetime.now(timezone.utc)),
        }
        cp = {**signed, "key_id": self.log_key_id, "public_key": self.log_public_key,
              "signature": self._log_key.sign(canonical(signed)).hex()}
        self.checkpoints.append(cp)
        return cp

    # -- the transport ---------------------------------------------------------

    def handler(self, request: httpx.Request) -> httpx.Response:
        assert request.url.host != "app.aiact50.com", "a test aimed at the production Ledger"
        with self._lock:
            self.requests.append((request.method, request.url.path, request.content))
            fault = None
            if request.method == "POST" and request.url.path == "/api/v1/ledger/events" and self.faults:
                fault = self.faults.pop(0)
            if fault == "connect_error":
                raise httpx.ConnectError("connection refused", request=request)
            if fault == "timeout_before_store":
                raise httpx.ReadTimeout("timed out", request=request)
            if isinstance(fault, tuple) and fault[0] == "status":
                _, status, headers, detail = fault
                return httpx.Response(status, json={"detail": detail}, headers=headers)
            try:
                response = self._route(request)
            except _HttpError as exc:
                return httpx.Response(exc.status, json={"detail": {"code": exc.code, "message": exc.message}},
                                      headers=exc.headers)
            except _Invalid as exc:  # a 422 never echoes the input
                return httpx.Response(422, json={"detail": [{"type": "value_error", "loc": list(exc.loc), "msg": exc.msg}]})
            if fault == "timeout_after_store":
                raise httpx.ReadTimeout("timed out", request=request)
            return response

    def _auth(self, request: httpx.Request) -> None:
        raw = request.headers.get("x-api-key") or ""
        if not raw:
            raise _HttpError(401, "api_key_missing", "API key required. Use the X-API-Key header.")
        if raw != self.api_key:
            raise _HttpError(401, "api_key_invalid", "Invalid or expired API key.")

    def _scoped(self, activation_id: str) -> None:
        if activation_id != self.activation_id:
            raise _HttpError(403, "activation_not_allowed", "The activation does not belong to this API key's client.")
        if not self.addon:
            raise _HttpError(409, "ledger_not_active", "The Ledger is not active for this activation.")

    def _route(self, request: httpx.Request) -> httpx.Response:
        path, method = request.url.path, request.method
        self._auth(request)
        if method == "POST" and path == "/api/v1/ledger/keys":
            return self._register_key(json.loads(request.content))
        if method == "POST" and path == "/api/v1/ledger/events":
            return self._post_events(json.loads(request.content))
        if method == "GET" and path.startswith("/api/v1/ledger/receipts/"):
            aid = request.url.params.get("activationId")
            if aid is None:
                raise _Invalid(("query", "activationId"), "Field required")
            self._scoped(_uuid_field(aid, ("query", "activationId")))
            return self._receipt(path.rsplit("/", 1)[1])
        return httpx.Response(404, json={"detail": "Not Found"})

    def _register_key(self, body: Any) -> httpx.Response:
        _keys(body, {"activation_id", "public_key"}, set(), ("body",))
        aid = _uuid_field(body["activation_id"], ("body", "activation_id"))
        _str(body["public_key"], ("body", "public_key"), _HASH)
        self._scoped(aid)
        raw = bytes.fromhex(body["public_key"])
        try:
            Ed25519PublicKey.from_public_bytes(raw)
        except ValueError:
            raise _HttpError(422, "invalid_public_key", "The public key is not a valid Ed25519 key.") from None
        key_id = hashlib.sha256(raw).hexdigest()[:16]
        key = self.keys.setdefault(key_id, {"public_key": body["public_key"], "revoked": False,
                                            "valid_from": datetime.now(timezone.utc).isoformat()})
        self.client_mode = True
        return httpx.Response(200, json={
            "key_id": key_id, "kind": "emitter", "algorithm": "ed25519", "public_key": key["public_key"],
            "activation_id": aid, "deployment_mode": "client", "valid_from": key["valid_from"],
            "revoked_at": datetime.now(timezone.utc).isoformat() if key["revoked"] else None,
        })

    def _post_events(self, body: Any) -> httpx.Response:
        if isinstance(body, dict) and isinstance(body.get("events"), list):
            self.sent_items.extend(i for i in body["events"] if isinstance(i, dict))
        aid, items = validate_events_request(body)
        self._scoped(aid)
        if not self.client_mode:
            raise _HttpError(409, "no_client_key", "Register a signing key for this activation first.")
        accepted, duplicates, rejected = [], [], []
        for index, item in enumerate(items):
            if item["envelope"]["event_type"] == "mandate.granted":
                rejected.append({"index": index, "code": "use_mandates_endpoint"})
                continue
            try:
                stored, duplicate = self._append(item)
            except _Reject as exc:
                rejected.append({"index": index, "code": exc.code})
                continue
            if duplicate:
                duplicates.append(stored["envelope"]["event_id"])
            else:
                accepted.append({"event_id": stored["envelope"]["event_id"], "leaf_index": stored["leaf_index"]})
        answer = {"accepted": accepted, "duplicates": duplicates, "rejected": rejected}
        self.responses.append(answer)
        self.rejections.extend(rejected)
        return httpx.Response(200, json=answer)

    def _append(self, item: dict) -> Tuple[dict, bool]:
        envelope, signature, key_id, links = item["envelope"], item["signature"], item["key_id"], item["links"]
        try:
            check_declared_links(envelope["event_type"], links)
        except ValueError:
            raise _Reject("links_invalid") from None
        check_envelope(envelope)
        if envelope["event_type"] not in EVENT_TYPES:
            raise _Reject("event_type_not_allowed")
        if not is_pseudonymous_actor(envelope["actor"]):
            raise _Reject("actor_not_pseudonymous")
        if envelope["log_ref"] != self.log_ref:
            raise _Reject("log_ref_mismatch")
        if not _SIG.fullmatch(signature):
            raise _Reject("bad_signature")
        key = self.keys.get(key_id)
        if key is None:
            raise _Reject("unknown_key")
        if key["revoked"]:
            raise _Reject("revoked_key")
        envelope_bytes = canonical(envelope)
        digest = leaf(envelope_bytes)
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key["public_key"])).verify(bytes.fromhex(signature), digest)
        except InvalidSignature:
            raise _Reject("bad_signature") from None
        existing = self.by_id.get(envelope["event_id"])
        if existing is not None:
            if canonical(existing["envelope"]) == envelope_bytes:
                if existing["links"] != links:
                    raise _Reject("links_conflict")
                return existing, True
            raise _Reject("event_id_conflict")
        ref, seq = envelope["session_ref"], envelope["seq"]
        at = {e["envelope"]["seq"]: e for e in self.events if e["envelope"]["session_ref"] == ref}
        if seq in at:
            raise _Reject("seq_conflict")
        previous = at.get(seq - 1) if seq > 1 else None
        if seq == 1 and envelope["prev_hash"] != ZERO:
            raise _Reject("prev_hash_mismatch")
        if previous is not None and previous["leaf_hash"] != envelope["prev_hash"]:
            raise _Reject("prev_hash_mismatch")
        following = at.get(seq + 1)
        if following is not None and following["envelope"]["prev_hash"] != digest.hex():
            raise _Reject("prev_hash_mismatch")
        stored = {
            "envelope": json.loads(envelope_bytes), "leaf_hash": digest.hex(), "signature": signature,
            "key_id": key_id, "links": links, "leaf_index": len(self.events),
        }
        self.events.append(stored)
        self.by_id[envelope["event_id"]] = stored
        return stored, False

    def _receipt(self, event_id: str) -> httpx.Response:
        try:
            event_id = str(uuid.UUID(event_id))
        except ValueError:
            raise _HttpError(404, "event_not_found", "Event not found.") from None
        stored = self.by_id.get(event_id)
        if stored is None:
            raise _HttpError(404, "event_not_found", "Event not found.")
        if self.auto_checkpoint:
            self.checkpoint()
        cp = next((c for c in reversed(self.checkpoints) if c["tree_size"] > stored["leaf_index"]), None)
        if cp is None:
            raise _HttpError(409, "receipt_not_ready", "No checkpoint covers this event yet.")
        leaves = [bytes.fromhex(e["leaf_hash"]) for e in self.events[:cp["tree_size"]]]
        key = self.keys[stored["key_id"]]
        receipt = {
            "version": 1,
            "event": stored["envelope"],
            "leaf_hash": stored["leaf_hash"],
            "leaf_index": stored["leaf_index"],
            "emitter": {"key_id": stored["key_id"], "public_key": key["public_key"], "signature": stored["signature"]},
            "checkpoint": dict(cp),
            "inclusion_proof": [p.hex() for p in audit_path(stored["leaf_index"], leaves)],
            "anchor": None,
        }
        if stored["links"] is not None:
            receipt["links"] = dict(stored["links"])
        return httpx.Response(200, json=receipt)
