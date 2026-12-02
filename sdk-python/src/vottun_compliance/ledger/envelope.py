"""Client-side AI Ledger events (format v1), built byte for byte as the Vottun backend builds them.

The envelope, its leaf hash, the payload commitment, `log_ref`, `session_ref` and the mandate reference follow
the backend (`service.record_event` / `envelope_from_row`, `db.make_log_ref`, `capture.compute_mandate_ref`); the
checks are the ones the backend applies to a batch a client signed (`service.append_signed_event`,
`links.links_from_payload` / `check_declared_links`), run here first so the server never has to reject an event
for them. The shared vectors (tests/vectors/ledger_v1_vectors.json) prove the bytes.

Pure: no network, no disk.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Mapping, Optional

from .canonical import canonical_bytes, leaf_hash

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
# session.closed carries the count the SDK keeps (LedgerSession.close); mandate.granted goes with its mandate
# through POST /api/v1/ledger/mandates, which a batch refuses (use_mandates_endpoint)
NOT_RECORDABLE = frozenset({"session.closed", "mandate.granted"})
ARTIFACT_TYPES = frozenset({"artifact.produced", "decision.reviewed"})

ZERO_HASH = "0" * 64
MAX_SEQ = 2**53 - 1  # the largest integer the TypeScript SDK can hold exactly (service.MAX_CLIENT_SEQ)
MAX_SYSTEM_SLUG = 50
ENVELOPE_KEYS = frozenset({
    "v", "event_id", "log_ref", "system_slug", "session_ref", "seq", "prev_hash", "event_type",
    "actor", "occurred_at", "mandate_ref", "commitment",
})
LINK_FIELDS = ("trace_id", "parent_ref", "artifact_ref", "subject_ref", "verdict")
VERDICTS = ("approved", "rejected", "changed")
DECISION_SOURCES = ("servicenow", "jira", "teams", "slack", "api")  # backend links.DecisionSource
_EXTERNAL_REF_RE = re.compile(r"[!-~]{1,200}")  # backend links.EXTERNAL_REF_PATTERN
MAX_SAFE_INTEGER = 2**53 - 1  # payload integers the TypeScript SDK (and any JavaScript reader) can hold exactly

_HASH_RE = re.compile(r"[0-9a-f]{64}")
_TRACE_ID_RE = re.compile(r"[0-9a-f]{32}")
_PARENT_REF_RE = re.compile(r"[A-Za-z0-9._:-]{1,100}")  # an opaque id: no spaces, no @ (links.PARENT_REF_PATTERN)
_LOG_REF_RE = re.compile(r"lg_[0-9a-f]{16}")
_TS_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z")
# an envelope is permanent: its actor is a short token, and a person only ever `user:usr_` + 16 hex
_ACTOR_RE = re.compile(r"[A-Za-z0-9._:/-]{1,100}")
_USER_ACTOR_RE = re.compile(r"user:usr_[0-9a-f]{16}")


# ---------------------------------------------------------------------------
# identifiers
# ---------------------------------------------------------------------------

def canonical_activation_id(activation_id: Any) -> str:
    """The activation id as the backend stores it (lowercase uuid). ValueError if it is not a uuid."""
    try:
        return str(uuid.UUID(str(activation_id)))
    except ValueError:
        raise ValueError("activation_id must be a UUID") from None


def make_log_ref(activation_id: Any) -> str:
    """`lg_` + 16 hex of SHA-256 of the activation id (backend db.make_log_ref)."""
    return "lg_" + hashlib.sha256(canonical_activation_id(activation_id).lower().encode()).hexdigest()[:16]


def session_ref(session_id: str) -> str:
    """SHA-256 of `ledger:session:` + the session id (backend service.session_ref)."""
    if not isinstance(session_id, str) or session_id == "":
        raise ValueError("session_id must be a non-empty string")
    return hashlib.sha256(("ledger:session:" + session_id).encode()).hexdigest()


def new_event_id() -> str:
    return str(uuid.uuid4())


def new_salt() -> bytes:
    return os.urandom(32)


def new_trace_id() -> str:
    """A W3C Trace Context trace id: 32 lowercase hex characters, never all zeros."""
    while True:
        value = secrets.token_hex(16)
        if value != "0" * 32:
            return value


def iso_ms(value: datetime) -> str:
    """UTC, truncated to milliseconds, `...T12:00:00.123Z` (backend service._iso_ms)."""
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise ValueError("occurred_at must be a timezone-aware datetime")
    value = value.astimezone(timezone.utc)
    value = value.replace(microsecond=value.microsecond // 1000 * 1000)
    return value.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (value.microsecond // 1000)


# ---------------------------------------------------------------------------
# payload and envelope
# ---------------------------------------------------------------------------

def snapshot_payload(payload: Any) -> Dict[str, Any]:
    """The payload as it is committed and stored: a JSON copy (the backend's json.loads(canonical_bytes(...))).
    ValueError if it is not an object, holds decimals or holds values JSON cannot carry."""
    if not isinstance(payload, dict):
        raise ValueError("payload must be a dict")
    try:
        data = json.loads(canonical_bytes(payload))
    except TypeError as exc:
        raise ValueError("payload must hold only JSON values (dict with str keys, list, str, int, bool, None): %s"
                         % exc) from None
    _check_safe_integers(data, "payload")
    return data


def _check_safe_integers(value: Any, path: str) -> None:
    """Integers beyond +-(2^53 - 1) are refused, as the TypeScript SDK refuses them: JavaScript cannot hold them
    exactly, so the same payload would not commit to the same bytes everywhere."""
    if isinstance(value, bool):
        return
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise ValueError("integers beyond +-(2^53 - 1) are not allowed: JavaScript cannot hold them exactly (at %s)"
                             % path)
    elif isinstance(value, dict):
        for k, v in value.items():
            _check_safe_integers(v, "%s.%s" % (path, k))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            _check_safe_integers(v, "%s[%d]" % (path, i))


def commitment(salt: bytes, payload: Any) -> str:
    """HMAC-SHA256(salt, canonical payload): the envelope commits to the payload without revealing it."""
    return hmac.new(salt, canonical_bytes(payload), hashlib.sha256).hexdigest()


def is_pseudonymous_actor(value: Any) -> bool:
    """A short token with no '@' or spaces; a person only as `user:usr_` + 16 hex (service.is_pseudonymous_actor)."""
    return (
        isinstance(value, str) and _ACTOR_RE.fullmatch(value) is not None
        and (not value.startswith("user:") or _USER_ACTOR_RE.fullmatch(value) is not None)
    )


def check_actor(actor: Any) -> str:
    if not is_pseudonymous_actor(actor):
        raise ValueError(
            "actor must be a pseudonym of 1 to 100 characters among A-Z a-z 0-9 . _ : / - (a person: user:usr_ + 16 hex)"
        )
    return actor


def check_mandate_ref(mandate_ref: Any) -> Optional[str]:
    if mandate_ref is not None and not (isinstance(mandate_ref, str) and _HASH_RE.fullmatch(mandate_ref)):
        raise ValueError("mandate_ref must be None or 64 lowercase hex characters")
    return mandate_ref


# the server's slug pattern for system_slug (backend external_api_models.SystemSlug): an envelope it would refuse is
# refused here first, before anything is signed or queued
_SYSTEM_SLUG_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,%d}" % (MAX_SYSTEM_SLUG - 1))


def check_system_slug(system_slug: Any) -> str:
    if not isinstance(system_slug, str) or not _SYSTEM_SLUG_RE.fullmatch(system_slug):
        raise ValueError(
            "system_slug must be 1 to %d lowercase letters, digits, '-' or '_', starting with a letter or a digit"
            % MAX_SYSTEM_SLUG
        )
    return system_slug


def build_envelope(
    *, event_id: str, log_ref: str, system_slug: str, session_ref: str, seq: int, prev_hash: str, event_type: str,
    actor: str, occurred_at: datetime, mandate_ref: Optional[str], commitment: str,
) -> Dict[str, Any]:
    """The v1 envelope, the twelve fields of backend service.envelope_from_row."""
    return {
        "v": 1,
        "event_id": event_id,
        "log_ref": log_ref,
        "system_slug": system_slug,
        "session_ref": session_ref,
        "seq": seq,
        "prev_hash": prev_hash,
        "event_type": event_type,
        "actor": actor,
        "occurred_at": iso_ms(occurred_at),
        "mandate_ref": mandate_ref,
        "commitment": commitment,
    }


def envelope_leaf_hash(envelope: Mapping[str, Any]) -> bytes:
    """SHA-256(0x00 || canonical envelope): what the emitter signs and the Merkle tree holds."""
    return leaf_hash(canonical_bytes(dict(envelope)))


def check_envelope(e: Any) -> None:
    """The shape the backend accepts from a client (service._check_envelope + the request model). ValueError."""
    if not isinstance(e, dict) or set(e) != ENVELOPE_KEYS:
        raise ValueError("an envelope has exactly the twelve v1 fields")

    def is_int(value: Any) -> bool:
        return isinstance(value, int) and not isinstance(value, bool)

    def is_hash(value: Any) -> bool:
        return isinstance(value, str) and _HASH_RE.fullmatch(value) is not None

    try:
        canonical_uuid = isinstance(e["event_id"], str) and str(uuid.UUID(e["event_id"])) == e["event_id"]
    except ValueError:
        canonical_uuid = False
    ok = (
        is_int(e["v"]) and e["v"] == 1 and canonical_uuid
        and isinstance(e["log_ref"], str) and _LOG_REF_RE.fullmatch(e["log_ref"]) is not None
        and isinstance(e["system_slug"], str) and 1 <= len(e["system_slug"]) <= MAX_SYSTEM_SLUG
        and is_hash(e["session_ref"]) and is_int(e["seq"]) and 1 <= e["seq"] <= MAX_SEQ
        and is_hash(e["prev_hash"]) and e["event_type"] in EVENT_TYPES and is_pseudonymous_actor(e["actor"])
        and (e["mandate_ref"] is None or is_hash(e["mandate_ref"])) and is_hash(e["commitment"])
        and isinstance(e["occurred_at"], str) and _TS_RE.fullmatch(e["occurred_at"]) is not None
    )
    if not ok:
        raise ValueError("the envelope does not follow format v1")


def mandate_object(mandate: Mapping[str, Any]) -> Dict[str, Any]:
    """The canonical mandate object (backend capture.mandate_object)."""
    return {
        "v": 1, "system_slug": mandate["system_slug"], "version": int(mandate["version"]),
        "scope": mandate["scope"], "limits": mandate["limits"], "approver": mandate["approver"],
        "justification": mandate["justification"],
    }


def mandate_ref(mandate: Mapping[str, Any]) -> str:
    """SHA-256 of the canonical mandate object: the `mandate_ref` an event cites (capture.compute_mandate_ref)."""
    return hashlib.sha256(canonical_bytes(mandate_object(mandate))).hexdigest()


# ---------------------------------------------------------------------------
# links (outside the envelope, never signed)
# ---------------------------------------------------------------------------

def _is_hash(value: Any) -> bool:
    return isinstance(value, str) and _HASH_RE.fullmatch(value) is not None


def _trace_of(data: Dict[str, Any]) -> Optional[Dict[str, Optional[str]]]:
    """links._trace_of: payload["trace"] as a TraceRef {trace_id, parent_ref}, or None without a trace."""
    trace = data.get("trace")
    if trace is None:
        return None
    error = ("payload.trace must be a TraceRef: trace_id of 32 lowercase hex (not all zeros) and parent_ref an "
             "opaque id of 1 to 100 characters among A-Z a-z 0-9 . _ : - (no spaces, no @)")
    if not isinstance(trace, dict) or not set(trace) <= {"trace_id", "parent_ref"}:
        raise ValueError(error)
    trace_id, parent_ref = trace.get("trace_id"), trace.get("parent_ref")
    if not (isinstance(trace_id, str) and _TRACE_ID_RE.fullmatch(trace_id) and trace_id != "0" * 32):
        raise ValueError(error)
    if parent_ref is not None and not (isinstance(parent_ref, str) and _PARENT_REF_RE.fullmatch(parent_ref)):
        raise ValueError(error)
    return {"trace_id": trace_id, "parent_ref": parent_ref}


def _contract(event_type: str, problem: str) -> ValueError:
    return ValueError("%s payload does not follow the artifact contract: %s" % (event_type, problem))


def _artifact_produced(data: Dict[str, Any]) -> Dict[str, Any]:
    """links.ArtifactProducedPayload: {artifact_ref, media_type, size_bytes, trace?}, nothing else."""
    extra = set(data) - {"artifact_ref", "media_type", "size_bytes", "trace"}
    if extra:
        raise _contract("artifact.produced", "unknown fields: %s" % ", ".join(sorted(extra)))
    if not _is_hash(data.get("artifact_ref")):
        raise _contract("artifact.produced", "artifact_ref must be the SHA-256 (64 lowercase hex) of the artifact")
    media_type = data.get("media_type")
    if not isinstance(media_type, str) or not 1 <= len(media_type) <= 255:
        raise _contract("artifact.produced", "media_type must be a string of 1 to 255 characters")
    size = data.get("size_bytes")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise _contract("artifact.produced", "size_bytes must be an integer >= 0")
    return {"artifact_ref": data["artifact_ref"]}


def _decision_reviewed(data: Dict[str, Any]) -> Dict[str, Any]:
    """links.DecisionReviewedPayload: `changed` needs changed_artifact_ref, the other verdicts must not have one."""
    extra = set(data) - {"subject_ref", "verdict", "changed_artifact_ref", "source", "external_ref", "trace"}
    if extra:
        raise _contract("decision.reviewed", "unknown fields: %s" % ", ".join(sorted(extra)))
    # a decision taken in another system (backend Task 38): where, and under which reference there
    source = data.get("source")
    if source is not None and source not in DECISION_SOURCES:
        raise _contract("decision.reviewed", "source must be null or one of %s" % ", ".join(DECISION_SOURCES))
    external_ref = data.get("external_ref")
    if external_ref is not None and not (isinstance(external_ref, str) and _EXTERNAL_REF_RE.fullmatch(external_ref)):
        raise _contract("decision.reviewed", "external_ref must be null or 1 to 200 printable ASCII characters, no spaces")
    if not _is_hash(data.get("subject_ref")):
        raise _contract("decision.reviewed", "subject_ref must be the SHA-256 of the reviewed artifact")
    verdict = data.get("verdict")
    if not isinstance(verdict, str) or verdict not in VERDICTS:
        raise _contract("decision.reviewed", "verdict must be approved, rejected or changed")
    changed = data.get("changed_artifact_ref")
    if changed is not None and not _is_hash(changed):
        raise _contract("decision.reviewed", "changed_artifact_ref must be null or 64 lowercase hex")
    if verdict == "changed" and changed is None:
        raise _contract("decision.reviewed", "verdict 'changed' requires changed_artifact_ref (the new artifact)")
    if verdict != "changed" and changed is not None:
        raise _contract("decision.reviewed", "verdict %r must not carry changed_artifact_ref" % verdict)
    return {"subject_ref": data["subject_ref"], "verdict": verdict, "artifact_ref": changed}


def links_from_payload(event_type: str, data: Dict[str, Any]) -> Optional[Dict[str, Optional[str]]]:
    """The links the payload implies (backend links.links_from_payload), as the five fields, or None.

    The trace (`payload["trace"]`) gives trace_id and parent_ref for any event type; artifact.produced and
    decision.reviewed must follow the artifact contract and add their hash references. ValueError if broken.
    """
    fields: Dict[str, Optional[str]] = dict.fromkeys(LINK_FIELDS)
    if event_type == "artifact.produced":
        fields.update(_artifact_produced(data))
    elif event_type == "decision.reviewed":
        fields.update(_decision_reviewed(data))
    trace = _trace_of(data)
    if trace is not None:
        fields.update(trace)
    if event_type not in ARTIFACT_TYPES and trace is None:
        return None
    return fields


def validate_links(links: Any) -> Dict[str, Optional[str]]:
    """Links as the backend's EventLinks takes them: known fields only, each valid, at least one set.
    Returns the fields that were given (a field absent from `links` is not in the result)."""
    if not isinstance(links, dict):
        raise ValueError("links must be a dict")
    extra = set(links) - set(LINK_FIELDS)
    if extra:
        raise ValueError("unknown link fields: %s" % ", ".join(sorted(map(str, extra))))
    for name, value in links.items():
        if value is not None and not isinstance(value, str):
            raise ValueError("links.%s must be a string or None" % name)
    trace_id = links.get("trace_id")
    if trace_id is not None and (_TRACE_ID_RE.fullmatch(trace_id) is None or trace_id == "0" * 32):
        raise ValueError("links.trace_id must be 32 lowercase hex characters and not all zeros (W3C Trace Context)")
    parent_ref = links.get("parent_ref")
    if parent_ref is not None and _PARENT_REF_RE.fullmatch(parent_ref) is None:
        raise ValueError("links.parent_ref must be an opaque id of 1 to 100 characters among A-Z a-z 0-9 . _ : -")
    for name in ("artifact_ref", "subject_ref"):
        if links.get(name) is not None and not _is_hash(links[name]):
            raise ValueError("links.%s must be 64 lowercase hex characters (SHA-256)" % name)
    if links.get("verdict") is not None and links["verdict"] not in VERDICTS:
        raise ValueError("links.verdict must be approved, rejected or changed")
    if all(value is None for value in links.values()):
        raise ValueError("links must set at least one field")
    return dict(links)


def check_declared_links(event_type: str, links: Optional[Mapping[str, Optional[str]]]) -> None:
    """The contract the backend applies to a client's declared links (links.check_declared_links). ValueError."""
    if event_type == "artifact.produced":
        if links is None or links.get("artifact_ref") is None:
            raise ValueError("an artifact.produced event must declare links.artifact_ref")
    elif event_type == "decision.reviewed":
        if links is None or links.get("subject_ref") is None or links.get("verdict") is None:
            raise ValueError("a decision.reviewed event must declare links.subject_ref and links.verdict")
        if links["verdict"] == "changed" and links.get("artifact_ref") is None:
            raise ValueError("a 'changed' review must declare artifact_ref (the hash of the new artifact)")
        if links["verdict"] != "changed" and links.get("artifact_ref") is not None:
            raise ValueError("a %r review must not declare artifact_ref" % links["verdict"])


def resolve_links(event_type: str, data: Dict[str, Any], explicit: Any = None) -> Optional[Dict[str, Optional[str]]]:
    """The links sent with an event: what the payload implies, plus explicit links that do not contradict it.

    The payload decides trace_id and parent_ref for every type (the verifier compares them with payload.trace),
    and all five fields for artifact.produced / decision.reviewed. An explicit value for a field the payload
    decides must equal it (ValueError otherwise); the other explicit fields are passed through after validation.
    """
    derived = links_from_payload(event_type, data)
    if explicit is None:
        final = derived
    else:
        given = validate_links(explicit)
        decided = set(LINK_FIELDS) if event_type in ARTIFACT_TYPES else {"trace_id", "parent_ref"}
        base: Dict[str, Optional[str]] = derived or dict.fromkeys(LINK_FIELDS)
        for name, value in given.items():
            if name in decided and value != base[name]:
                raise ValueError(
                    "links.%s contradicts the payload of this %s event (the payload gives %r)" % (name, event_type, base[name])
                )
        final = dict(base)
        final.update({name: value for name, value in given.items() if name not in decided})
        if all(value is None for value in final.values()):
            final = None
    if final is not None:
        validate_links(final)
    check_declared_links(event_type, final)
    return final
