"""Independent verifier for AI Ledger receipts (version 1).

Imports nothing from the Vottun backend and makes no network call (except the optional `rpc_url` anchor check
below): everything it checks is in the receipt.
It does NOT know whether the keys in the receipt are the ones Vottun publishes unless the caller passes
`trusted_keys`; without them the `key_trust` step says so (`not_checked`) instead of passing.
`verify_mandate` also checks the mandate an event cites, against the receipt of its mandate.granted event.
A receipt may carry `links` (trace and references kept outside the signed envelope): the `links` step compares
them with the payload when the receipt carries the payload, and is not_checked otherwise: the trace
(payload.data.trace) always, and for artifact.produced / decision.reviewed also the artifact references
(artifact_ref; subject_ref, verdict and changed_artifact_ref). Those are hashes of generated content, never of
personal identifiers.
A `mandate.approved` receipt whose payload is a passkey approval (Task 17) gets the `approval` step: the approver's
passkey (WebAuthn, ES256 or Ed25519) signed authenticator_data || SHA-256(client_data_json), with the user-verified
flag, and client_data_json is a "webauthn.get" whose challenge is base64url(SHA-256(mandate_ref || nonce)); the
payload's mandate_ref and approver must be the event's. `passkey_public_key` is SubjectPublicKeyInfo DER; binary
values are base64url without padding. The receipts of every other event type report the same steps as before.
An `anchor` (Ledger v2, Task 10: the checkpoint was batched with others, the batch root sealed by a timestamp
authority and/or anchored on a chain by the LedgerAnchor contract) is checked offline: `batch_proof` must lead
leaf_hash(canonical JSON of the receipt's checkpoint object) to `batch_root`, or the receipt fails. With `rpc_url`,
the anchor's transaction must be on that chain (same chain id and block, not reverted), emit RootAnchored(batch_id)
with `batch_root`, and the contract's rootOf(batch_id) must return `batch_root`; `anchor_contract`, if given, must be
the contract that emitted it. The RFC 3161 timestamp token is not checked here. Without `rpc_url`, or for an anchor
with only a timestamp, the step is not_checked (the batch proof was still checked).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, List, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .canonical import canonical_bytes, leaf_hash
from .merkle import verify_consistency, verify_inclusion

PASS = "pass"
FAIL = "fail"
NOT_CHECKED = "not_checked"
UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class VerifyStep:
    name: str
    status: str  # pass | fail | not_checked | unavailable
    detail: str


@dataclass
class VerifyReport:
    steps: List[VerifyStep] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """True if there are steps and none failed. not_checked and unavailable do not fail a receipt."""
        return bool(self.steps) and all(s.status != FAIL for s in self.steps)

    @property
    def not_checked(self) -> List[str]:
        """Names of the steps that did not verify anything (not_checked, or unavailable like erased content)."""
        return [s.name for s in self.steps if s.status in (NOT_CHECKED, UNAVAILABLE)]

    @property
    def links(self) -> str:
        """`ok` if the receipt's links agree with its payload's trace, `mismatch` if they do not (that step
        failed, so `ok` is False), `not_checked` without payload, with the content erased or without links."""
        step = next((s for s in self.steps if s.name == "links"), None)
        if step is None or step.status in (NOT_CHECKED, UNAVAILABLE):
            return "not_checked"
        return "ok" if step.status == PASS else "mismatch"

    @property
    def anchor(self) -> str:
        """`ok` if the anchor was found on chain with the receipt's batch root (`rpc_url`), `failed` if the batch proof
        or the chain disagree (that step failed, so `ok` is False), `not_checked` with no anchor, without `rpc_url`, for
        an anchor with only a timestamp, or when the RPC could not be queried."""
        step = next((s for s in self.steps if s.name == "anchor"), None)
        if step is None or step.status in (NOT_CHECKED, UNAVAILABLE):
            return "not_checked"
        return "ok" if step.status == PASS else "failed"

    @property
    def approval(self) -> str:
        """`ok` if the passkey signature of a mandate.approved receipt checks out, `failed` if it does not (that step
        failed, so `ok` is False), `not_checked` without payload, with the content erased, for a payload that is not a
        passkey approval, or for any other event type."""
        step = next((s for s in self.steps if s.name == "approval"), None)
        if step is None or step.status in (NOT_CHECKED, UNAVAILABLE):
            return "not_checked"
        return "ok" if step.status == PASS else "failed"


_HEX32 = re.compile(r"[0-9a-f]{64}")
_HEX16 = re.compile(r"[0-9a-f]{16}")
_HEX64 = re.compile(r"[0-9a-f]{128}")
_LOG_REF = re.compile(r"lg_[0-9a-f]{16}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_TS = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z")
_TRACE_ID = re.compile(r"[0-9a-f]{32}")  # W3C Trace Context; never all zeros
_PARENT_REF = re.compile(r"[A-Za-z0-9._:-]{1,100}")  # an opaque id (span id, uuid, event id): no spaces, no @

_TOP = {
    "version", "event", "leaf_hash", "leaf_index", "emitter", "checkpoint", "inclusion_proof", "anchor", "payload",
    "links",
}
# `links` sits outside the signed envelope: only a payload (committed by the envelope) can confirm it
_LINKS = {"trace_id", "parent_ref", "artifact_ref", "subject_ref", "verdict"}
_VERDICTS = ("approved", "rejected", "changed")
_EVENT = {
    "v", "event_id", "log_ref", "system_slug", "session_ref", "seq", "prev_hash", "event_type",
    "actor", "occurred_at", "mandate_ref", "commitment",
}
_EMITTER = {"key_id", "public_key", "signature"}
_CHECKPOINT = {
    "v", "log_ref", "tree_size", "root_hash", "previous_root_hash", "signed_at", "key_id", "public_key", "signature",
}
_SIGNED_CHECKPOINT = ("v", "log_ref", "tree_size", "root_hash", "previous_root_hash", "signed_at")
# Task 10: the anchor of a receipt whose checkpoint is in an anchored batch
_ANCHOR = {
    "batch_id", "network", "chain_id", "tx_hash", "block_number", "batch_root", "batch_proof",
    "timestamp_token", "timestamp_qualified",
}
_BATCH_PROOF = {"leaf_index", "tree_size", "path"}
_ANCHOR_NETWORK_FIELDS = ("network", "chain_id", "tx_hash", "block_number")
_NETWORK = re.compile(r"[a-z0-9][a-z0-9._-]{0,29}")
_CHAIN_ID = re.compile(r"[1-9][0-9]{0,19}")
_TX_HASH = re.compile(r"0x[0-9a-f]{64}")
_BASE64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")
# The LedgerAnchor contract (Task 9). keccak256 is not in hashlib, so these are fixed here (the backend tests
# recompute them with eth_utils): keccak256("RootAnchored(uint64,bytes32,uint32,address,uint256)") and the first
# 4 bytes of keccak256("rootOf(uint64)").
ROOT_ANCHORED_TOPIC = "0xc247fa6fe8eb9b9798816c9a8e28a867c8490780ef782904164366ae70ab53b8"
ROOT_OF_SELECTOR = "0x9d7384d9"
RPC_TIMEOUT_SECONDS = 15


def _is_int(value: Any, minimum: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= minimum


def _is_str(value: Any, pattern: "re.Pattern[str]") -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _format_problems(receipt: Any) -> List[str]:
    """Everything wrong with the shape of the receipt; empty if it is well formed."""
    if not isinstance(receipt, dict):
        return ["the receipt is not a JSON object"]
    problems: List[str] = []

    def keys(obj: Any, expected: set, where: str, optional: Iterable[str] = ()) -> bool:
        if not isinstance(obj, dict):
            problems.append("%s is not an object" % where)
            return False
        missing = sorted(expected - set(obj) - set(optional))
        extra = sorted(set(obj) - expected)
        if missing:
            problems.append("%s is missing: %s" % (where, ", ".join(missing)))
        if extra:
            problems.append("%s has unknown fields: %s" % (where, ", ".join(extra)))
        return not missing and not extra

    def need(ok: bool, what: str) -> None:
        if not ok:
            problems.append(what)

    if not keys(receipt, _TOP, "receipt", optional=("payload", "links")):
        return problems
    need(_is_int(receipt["version"], 1) and receipt["version"] == 1, "version must be 1")
    need(_is_str(receipt["leaf_hash"], _HEX32), "leaf_hash must be 64 lowercase hex characters")
    need(_is_int(receipt["leaf_index"], 0), "leaf_index must be an integer >= 0")

    event = receipt["event"]
    if keys(event, _EVENT, "event"):
        need(_is_int(event["v"], 1) and event["v"] == 1, "event.v must be 1")
        need(_is_str(event["event_id"], _UUID), "event.event_id must be a lowercase uuid")
        need(_is_str(event["log_ref"], _LOG_REF), "event.log_ref must be lg_ plus 16 hex characters")
        need(isinstance(event["system_slug"], str) and event["system_slug"] != "", "event.system_slug must be a non-empty string")
        need(_is_str(event["session_ref"], _HEX32), "event.session_ref must be 64 lowercase hex characters")
        need(_is_int(event["seq"], 1), "event.seq must be an integer >= 1")
        need(_is_str(event["prev_hash"], _HEX32), "event.prev_hash must be 64 lowercase hex characters")
        need(isinstance(event["event_type"], str) and event["event_type"] != "", "event.event_type must be a non-empty string")
        need(isinstance(event["actor"], str) and event["actor"] != "", "event.actor must be a non-empty string")
        need(_is_str(event["occurred_at"], _TS), "event.occurred_at must be an UTC time with milliseconds ending in Z")
        need(event["mandate_ref"] is None or _is_str(event["mandate_ref"], _HEX32), "event.mandate_ref must be null or 64 lowercase hex characters")
        need(_is_str(event["commitment"], _HEX32), "event.commitment must be 64 lowercase hex characters")

    emitter = receipt["emitter"]
    if keys(emitter, _EMITTER, "emitter"):
        need(_is_str(emitter["key_id"], _HEX16), "emitter.key_id must be 16 lowercase hex characters")
        need(_is_str(emitter["public_key"], _HEX32), "emitter.public_key must be 64 lowercase hex characters")
        need(_is_str(emitter["signature"], _HEX64), "emitter.signature must be 128 lowercase hex characters")

    cp = receipt["checkpoint"]
    if keys(cp, _CHECKPOINT, "checkpoint"):
        need(_is_int(cp["v"], 1) and cp["v"] == 1, "checkpoint.v must be 1")
        need(_is_str(cp["log_ref"], _LOG_REF), "checkpoint.log_ref must be lg_ plus 16 hex characters")
        need(_is_int(cp["tree_size"], 1), "checkpoint.tree_size must be an integer >= 1")
        need(_is_str(cp["root_hash"], _HEX32), "checkpoint.root_hash must be 64 lowercase hex characters")
        need(cp["previous_root_hash"] is None or _is_str(cp["previous_root_hash"], _HEX32), "checkpoint.previous_root_hash must be null or 64 lowercase hex characters")
        need(_is_str(cp["signed_at"], _TS), "checkpoint.signed_at must be an UTC time with milliseconds ending in Z")
        need(_is_str(cp["key_id"], _HEX16), "checkpoint.key_id must be 16 lowercase hex characters")
        need(_is_str(cp["public_key"], _HEX32), "checkpoint.public_key must be 64 lowercase hex characters")
        need(_is_str(cp["signature"], _HEX64), "checkpoint.signature must be 128 lowercase hex characters")

    proof = receipt["inclusion_proof"]
    need(isinstance(proof, list) and all(_is_str(p, _HEX32) for p in proof), "inclusion_proof must be a list of 64-hex hashes")
    anchor = receipt["anchor"]
    if anchor is not None and keys(anchor, _ANCHOR, "anchor"):
        need(_is_int(anchor["batch_id"], 1), "anchor.batch_id must be an integer >= 1")
        need(anchor["network"] is None or _is_str(anchor["network"], _NETWORK), "anchor.network must be null or a network name")
        need(anchor["chain_id"] is None or _is_str(anchor["chain_id"], _CHAIN_ID), "anchor.chain_id must be null or a decimal string")
        need(anchor["tx_hash"] is None or _is_str(anchor["tx_hash"], _TX_HASH), "anchor.tx_hash must be null or 0x plus 64 lowercase hex characters")
        need(anchor["block_number"] is None or _is_int(anchor["block_number"], 0), "anchor.block_number must be null or an integer >= 0")
        need(_is_str(anchor["batch_root"], _HEX32), "anchor.batch_root must be 64 lowercase hex characters")
        need(anchor["timestamp_token"] is None or _is_str(anchor["timestamp_token"], _BASE64), "anchor.timestamp_token must be null or base64")
        need(anchor["timestamp_qualified"] is None or isinstance(anchor["timestamp_qualified"], bool), "anchor.timestamp_qualified must be null or a boolean")
        on_chain = [anchor[k] is not None for k in _ANCHOR_NETWORK_FIELDS]
        need(all(on_chain) or not any(on_chain), "anchor.network, chain_id, tx_hash and block_number must be all null or all set")
        need((anchor["timestamp_token"] is None) == (anchor["timestamp_qualified"] is None), "anchor.timestamp_token and timestamp_qualified must be both null or both set")
        need(any(on_chain) or anchor["timestamp_token"] is not None, "an anchor needs a transaction or a timestamp token")
        batch_proof = anchor["batch_proof"]
        if keys(batch_proof, _BATCH_PROOF, "anchor.batch_proof"):
            need(_is_int(batch_proof["leaf_index"], 0), "anchor.batch_proof.leaf_index must be an integer >= 0")
            need(_is_int(batch_proof["tree_size"], 1), "anchor.batch_proof.tree_size must be an integer >= 1")
            path = batch_proof["path"]
            need(isinstance(path, list) and all(_is_str(h, _HEX32) for h in path), "anchor.batch_proof.path must be a list of 64-hex hashes")

    if "payload" in receipt:
        payload = receipt["payload"]
        if isinstance(payload, dict) and set(payload) == {"erased"}:
            need(payload["erased"] is True, "payload.erased must be true")
        elif keys(payload, {"salt", "data"}, "payload"):
            need(_is_str(payload["salt"], _HEX32), "payload.salt must be 64 lowercase hex characters")
            need(isinstance(payload["data"], dict), "payload.data must be an object")

    if "links" in receipt:
        links = receipt["links"]
        if keys(links, _LINKS, "links"):
            trace_id, parent_ref = links["trace_id"], links["parent_ref"]
            need(
                trace_id is None or (_is_str(trace_id, _TRACE_ID) and trace_id != "0" * 32),
                "links.trace_id must be null or 32 lowercase hex characters, not all zeros",
            )
            need(
                parent_ref is None or _is_str(parent_ref, _PARENT_REF),
                "links.parent_ref must be null or an opaque id of 1 to 100 characters among A-Z a-z 0-9 . _ : -",
            )
            for name in ("artifact_ref", "subject_ref"):
                need(links[name] is None or _is_str(links[name], _HEX32), "links.%s must be null or 64 lowercase hex characters" % name)
            need(links["verdict"] is None or links["verdict"] in _VERDICTS, "links.verdict must be null, approved, rejected or changed")
    return problems


def _artifact_links_expected(event_type: str, data: dict) -> Optional[tuple]:
    """(artifact_ref, subject_ref, verdict) the payload of an artifact.produced / decision.reviewed event
    implies, or None if the payload breaks the contract. A `changed` review points at the new artifact."""
    def ref(value: Any) -> bool:
        return _is_str(value, _HEX32)

    if event_type == "artifact.produced":
        return (data["artifact_ref"], None, None) if ref(data.get("artifact_ref")) else None
    subject, verdict, changed = data.get("subject_ref"), data.get("verdict"), data.get("changed_artifact_ref")
    if not ref(subject) or verdict not in _VERDICTS:
        return None
    if verdict == "changed":
        return (changed, subject, verdict) if ref(changed) else None
    return (None, subject, verdict) if changed is None else None


# Task 17: the payload of a mandate.approved event signed with a passkey
_APPROVAL_FIELDS = (
    "mandate_ref", "nonce", "approver", "passkey_public_key", "algorithm", "credential_id",
    "authenticator_data", "client_data_json", "signature",
)
# any of these makes the payload a passkey approval, which must then be complete and verify
_APPROVAL_MARKERS = ("passkey_public_key", "authenticator_data", "client_data_json", "signature")
_B64URL = re.compile(r"[A-Za-z0-9_-]+")
_FLAG_USER_PRESENT = 0x01
_FLAG_USER_VERIFIED = 0x04


def _b64url_bytes(value: Any, name: str) -> bytes:
    if not isinstance(value, str) or _B64URL.fullmatch(value) is None or len(value) % 4 == 1:
        raise ValueError("%s is not base64url" % name)
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError):
        raise ValueError("%s is not base64url" % name) from None


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _approval_problem(event: dict, data: dict) -> Optional[str]:
    """None if the passkey approval in this payload checks out against the event, else what is wrong."""
    missing = [name for name in _APPROVAL_FIELDS if name not in data]
    if missing:
        return "the approval is missing: " + ", ".join(missing)
    ref, nonce = data["mandate_ref"], data["nonce"]
    if not _is_str(ref, _HEX32) or not _is_str(nonce, _HEX32):
        return "mandate_ref and nonce must be 64 lowercase hex characters"
    if ref != event["mandate_ref"]:
        return "the approval's mandate_ref is not the event's mandate_ref"
    if data["approver"] != event["actor"]:
        return "the approval's approver is not the event's actor"
    algorithm = data["algorithm"]
    if algorithm not in ("ES256", "EdDSA"):
        return "unsupported algorithm %r (ES256 or EdDSA)" % (algorithm,)
    try:
        authenticator_data = _b64url_bytes(data["authenticator_data"], "authenticator_data")
        client_data_json = _b64url_bytes(data["client_data_json"], "client_data_json")
        signature = _b64url_bytes(data["signature"], "signature")
        spki = _b64url_bytes(data["passkey_public_key"], "passkey_public_key")
        _b64url_bytes(data["credential_id"], "credential_id")
    except ValueError as exc:
        return str(exc)
    if len(authenticator_data) < 37:
        return "authenticator_data is shorter than 37 bytes"
    flags = authenticator_data[32]
    if not flags & _FLAG_USER_PRESENT:
        return "the authenticator did not see the user (user-present flag not set)"
    if not flags & _FLAG_USER_VERIFIED:
        return "the authenticator did not verify the user (user-verified flag not set)"
    try:
        client = json.loads(client_data_json.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return "client_data_json is not JSON"
    if not isinstance(client, dict) or client.get("type") != "webauthn.get":
        return "client_data_json is not a webauthn.get assertion"
    expected = _b64url(hashlib.sha256(bytes.fromhex(ref) + bytes.fromhex(nonce)).digest())
    if client.get("challenge") != expected:
        return "the passkey signed another challenge, not SHA-256(mandate_ref || nonce)"
    try:
        key = serialization.load_der_public_key(spki)
    except (ValueError, TypeError):
        return "passkey_public_key is not a SubjectPublicKeyInfo key"
    message = authenticator_data + hashlib.sha256(client_data_json).digest()
    try:
        if algorithm == "ES256":
            if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
                return "an ES256 approval needs a P-256 key"
            key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        else:
            if not isinstance(key, Ed25519PublicKey):
                return "an EdDSA approval needs an Ed25519 key"
            key.verify(signature, message)
    except InvalidSignature:
        return "the passkey signature does not verify"
    return None


def _key_id(public_key_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()[:16]


def _check_signature(public_key_hex: str, signature_hex: str, message: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex)).verify(bytes.fromhex(signature_hex), message)
    except (InvalidSignature, ValueError):
        return False
    return True


def _step(name: str, check: Callable[[], VerifyStep]) -> VerifyStep:
    """Run one step; an unexpected error is a failure, never an exception or a pass."""
    try:
        return check()
    except Exception as exc:  # noqa: BLE001 - a verifier must report, not crash
        return VerifyStep(name, FAIL, "could not be checked: %s" % exc.__class__.__name__)


class _RpcUnavailable(Exception):
    """The RPC could not be queried (transport, HTTP or JSON-RPC error): the anchor is then not checked."""


def _rpc_call(url: str, method: str, params: list) -> Any:
    """One JSON-RPC call. The URL is never printed (it can carry the caller's provider key)."""
    import httpx

    try:
        resp = httpx.post(url, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, timeout=RPC_TIMEOUT_SECONDS)
        resp.raise_for_status()
        body = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise _RpcUnavailable(exc.__class__.__name__) from None
    if not isinstance(body, dict) or "error" in body or "result" not in body:
        raise _RpcUnavailable("JSON-RPC error answer to %s" % method)
    return body["result"]


def _chain_check(anchor: dict, rpc_url: str, anchor_contract: Optional[str], where: str, seal: str) -> VerifyStep:
    """The anchor's transaction, its RootAnchored event and rootOf(batch_id), against `batch_root`."""

    def call(method: str, params: list) -> Any:
        try:
            return _rpc_call(rpc_url, method, params)
        except _RpcUnavailable:
            raise
        except Exception as exc:  # noqa: BLE001 - any transport problem means "not queried", never a pass
            raise _RpcUnavailable(exc.__class__.__name__) from None

    def fail(detail: str) -> VerifyStep:
        return VerifyStep("anchor", FAIL, where + ": " + detail)

    batch_id, root, tx_hash = anchor["batch_id"], anchor["batch_root"], anchor["tx_hash"]
    try:
        chain_id = int(call("eth_chainId", []), 16)
        if chain_id != int(anchor["chain_id"]):
            return fail("the RPC is chain %d, the anchor says chain %s" % (chain_id, anchor["chain_id"]))
        tx = call("eth_getTransactionReceipt", [tx_hash])
        if tx is None:
            return fail("transaction %s is not on this chain" % tx_hash)
        if int(tx["status"], 16) != 1:
            return fail("transaction %s reverted" % tx_hash)
        block = int(tx["blockNumber"], 16)
        if block != anchor["block_number"]:
            return fail("transaction %s is in block %d, not %d" % (tx_hash, block, anchor["block_number"]))
        events = [
            log for log in tx.get("logs") or []
            if len(log.get("topics") or []) >= 2 and str(log["topics"][0]).lower() == ROOT_ANCHORED_TOPIC
            and int(log["topics"][1], 16) == batch_id
        ]
        if not events:
            return fail("transaction %s emitted no RootAnchored for batch %d" % (tx_hash, batch_id))
        if anchor_contract is not None:
            events = [log for log in events if str(log.get("address", "")).lower() == anchor_contract.lower()]
            if not events:
                return fail("RootAnchored for batch %d was not emitted by the expected contract %s" % (batch_id, anchor_contract))
        event = events[0]
        contract = str(event["address"])
        if str(event.get("data", ""))[2:66].lower() != root:
            return fail("RootAnchored for batch %d carries another root than batch_root" % batch_id)
        stored = call("eth_call", [{"to": contract, "data": ROOT_OF_SELECTOR + "%064x" % batch_id}, "latest"])
        if str(stored)[2:66].lower() != root:
            return fail("rootOf(%d) of contract %s is not batch_root" % (batch_id, contract))
    except _RpcUnavailable as exc:
        return VerifyStep("anchor", NOT_CHECKED, where + " (batch proof checked); the RPC could not be queried (%s)" % exc)
    if anchor_contract is not None:
        trust = "the expected contract"
    else:
        trust = "the contract was not compared with the one Vottun publishes: pass --anchor-contract"
    return VerifyStep(
        "anchor", PASS,
        "%s: batch_root is anchored on chain %d by contract %s in block %d (RootAnchored and rootOf agree; %s)%s"
        % (where, chain_id, contract, block, trust, seal),
    )


def verify_receipt(
    receipt: Any, *, rpc_url: Optional[str] = None, trusted_keys: Optional[Iterable[str]] = None,
    anchor_contract: Optional[str] = None,
) -> VerifyReport:
    """Check a receipt. `rpc_url` (an RPC of the anchor's network) checks an anchor on its chain; `anchor_contract`
    (the LedgerAnchor address Vottun publishes for that network) must then be the contract that anchored it."""
    problems = _format_problems(receipt)
    if problems:
        return VerifyReport([VerifyStep("format", FAIL, "; ".join(problems))])
    r = receipt
    event, emitter, cp = r["event"], r["emitter"], r["checkpoint"]
    steps = [VerifyStep("format", PASS, "version 1, all fields present with the right types")]

    def key_ids() -> VerifyStep:
        bad = [
            who for who, k in (("emitter", emitter), ("checkpoint", cp)) if _key_id(k["public_key"]) != k["key_id"]
        ]
        if bad:
            return VerifyStep("key_ids", FAIL, "key_id is not the SHA-256 prefix of the public key: " + ", ".join(bad))
        if emitter["key_id"] == cp["key_id"]:
            return VerifyStep("key_ids", FAIL, "the emitter and the log must use different keys")
        return VerifyStep("key_ids", PASS, "key ids match their public keys and the two keys differ")

    def envelope() -> VerifyStep:
        if leaf_hash(canonical_bytes(event)).hex() != r["leaf_hash"]:
            return VerifyStep("envelope", FAIL, "the event does not hash to leaf_hash")
        return VerifyStep("envelope", PASS, "the event hashes to leaf_hash")

    def emitter_signature() -> VerifyStep:
        if not _check_signature(emitter["public_key"], emitter["signature"], bytes.fromhex(r["leaf_hash"])):
            return VerifyStep("emitter_signature", FAIL, "the emitter signature does not verify")
        return VerifyStep("emitter_signature", PASS, "the emitter signed leaf_hash")

    def checkpoint_signature() -> VerifyStep:
        signed = {k: cp[k] for k in _SIGNED_CHECKPOINT}
        if not _check_signature(cp["public_key"], cp["signature"], canonical_bytes(signed)):
            return VerifyStep("checkpoint_signature", FAIL, "the checkpoint signature does not verify")
        return VerifyStep("checkpoint_signature", PASS, "the log key signed the checkpoint")

    def same_log() -> VerifyStep:
        if cp["log_ref"] != event["log_ref"]:
            return VerifyStep("same_log", FAIL, "the checkpoint belongs to a different log than the event")
        return VerifyStep("same_log", PASS, "event and checkpoint are from the same log")

    def inclusion() -> VerifyStep:
        ok = verify_inclusion(
            bytes.fromhex(r["leaf_hash"]), r["leaf_index"], cp["tree_size"],
            [bytes.fromhex(p) for p in r["inclusion_proof"]], bytes.fromhex(cp["root_hash"]),
        )
        if not ok:
            return VerifyStep("inclusion", FAIL, "the proof does not lead leaf_hash to the checkpoint root")
        return VerifyStep("inclusion", PASS, "leaf %d is in the tree of %d leaves" % (r["leaf_index"], cp["tree_size"]))

    def content() -> VerifyStep:
        if "payload" not in r:
            return VerifyStep("content", NOT_CHECKED, "the receipt carries no payload; the content was not checked")
        payload = r["payload"]
        if "erased" in payload:
            return VerifyStep("content", UNAVAILABLE, "the content was erased; the event is still verified")
        mac = hmac.new(bytes.fromhex(payload["salt"]), canonical_bytes(payload["data"]), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac, event["commitment"]):
            return VerifyStep("content", FAIL, "the payload does not match the event commitment")
        return VerifyStep("content", PASS, "the payload matches the event commitment")

    def links() -> VerifyStep:
        # the trace is at payload.data.trace (the TraceRef of vottun.ai_usage/1: trace_id, parent_ref); the
        # links Vottun stores for a hosted event are copied from it, so both must name the same trace
        payload = r.get("payload")
        if payload is None:
            return VerifyStep("links", NOT_CHECKED, "the receipt carries no payload; the links are not signed and were not checked")
        if "erased" in payload:
            return VerifyStep("links", NOT_CHECKED, "the content was erased; the links are not signed and were not checked")
        if next(s.status for s in steps if s.name == "content") != PASS:
            return VerifyStep("links", NOT_CHECKED, "the payload does not match the event commitment, so it cannot confirm the links")
        trace = payload["data"].get("trace")
        if trace is not None and not isinstance(trace, dict):
            return VerifyStep("links", FAIL, "mismatch: payload.data.trace is not an object")
        trace = trace or {}
        expected = (trace.get("trace_id"), trace.get("parent_ref"))
        found = (r["links"]["trace_id"], r["links"]["parent_ref"])
        if found != expected:
            return VerifyStep("links", FAIL, "mismatch: links.trace_id/parent_ref do not match payload.data.trace")
        event_type = r["event"]["event_type"]
        if event_type in ("artifact.produced", "decision.reviewed"):
            wanted = _artifact_links_expected(event_type, payload["data"])
            if wanted is None:
                return VerifyStep("links", FAIL, "mismatch: the payload of a %s event does not follow the artifact contract" % event_type)
            have = (r["links"]["artifact_ref"], r["links"]["subject_ref"], r["links"]["verdict"])
            if have != wanted:
                return VerifyStep("links", FAIL, "mismatch: links.artifact_ref/subject_ref/verdict do not match the payload")
            return VerifyStep(
                "links", PASS,
                "links.trace_id, links.parent_ref and the artifact references match the payload of this %s event" % event_type,
            )
        return VerifyStep(
            "links", PASS,
            "links.trace_id and links.parent_ref match payload.data.trace (artifact_ref, subject_ref and verdict "
            "are not in the trace and were not compared)",
        )

    def approval() -> VerifyStep:
        payload = r.get("payload")
        if payload is None:
            return VerifyStep("approval", NOT_CHECKED, "the receipt carries no payload; the approval signature was not checked")
        if "erased" in payload:
            return VerifyStep("approval", NOT_CHECKED, "the content was erased; the approval signature was not checked")
        if next(s.status for s in steps if s.name == "content") != PASS:
            return VerifyStep("approval", NOT_CHECKED, "the payload does not match the event commitment, so it cannot show the approval")
        data = payload["data"]
        if not any(name in data for name in _APPROVAL_MARKERS):
            return VerifyStep("approval", NOT_CHECKED, "the payload is not a passkey approval; nothing was signed by an approver")
        problem = _approval_problem(event, data)
        if problem is not None:
            return VerifyStep("approval", FAIL, problem)
        return VerifyStep(
            "approval", PASS,
            "the approver's passkey (%s) signed SHA-256(mandate_ref || nonce) with the user verified" % data["algorithm"],
        )

    def key_trust() -> VerifyStep:
        if trusted_keys is None:
            return VerifyStep(
                "key_trust", NOT_CHECKED,
                "the keys were not compared with the ones published by Vottun; anyone can sign a receipt with their own key",
            )
        trusted = set(trusted_keys)
        missing = [who for who, k in (("emitter", emitter), ("log", cp)) if k["key_id"] not in trusted]
        if missing:
            return VerifyStep("key_trust", FAIL, "key not in the trusted set: " + ", ".join(missing))
        return VerifyStep("key_trust", PASS, "emitter and log keys are in the trusted set")

    def anchor() -> VerifyStep:
        a = r["anchor"]
        if a is None:
            return VerifyStep("anchor", NOT_CHECKED, "not anchored yet")
        proof = a["batch_proof"]
        if not verify_inclusion(
            leaf_hash(canonical_bytes(cp)), proof["leaf_index"], proof["tree_size"],
            [bytes.fromhex(p) for p in proof["path"]], bytes.fromhex(a["batch_root"]),
        ):
            return VerifyStep("anchor", FAIL, "the batch proof does not lead this checkpoint to batch_root")
        where = "the checkpoint is leaf %d of %d in batch %d" % (proof["leaf_index"], proof["tree_size"], a["batch_id"])
        seal = ""
        if a["timestamp_token"] is not None:
            kind = "eIDAS qualified" if a["timestamp_qualified"] else "not qualified"
            seal = (
                "; batch_root also carries an RFC 3161 timestamp token (%s) that this verifier does not check: its "
                "imprint is SHA-256 of the 32 bytes of batch_root" % kind
            )
        if a["network"] is None:
            return VerifyStep("anchor", NOT_CHECKED, where + " (batch proof checked); not anchored on a chain" + seal)
        if rpc_url is None:
            return VerifyStep(
                "anchor", NOT_CHECKED,
                where + " of network %s (batch proof checked); the chain was not queried: pass --rpc to compare "
                "batch_root with the RootAnchored event and rootOf" % a["network"] + seal,
            )
        return _chain_check(a, rpc_url, anchor_contract, where, seal)

    checks = [
        ("key_ids", key_ids), ("envelope", envelope), ("emitter_signature", emitter_signature),
        ("checkpoint_signature", checkpoint_signature), ("same_log", same_log), ("inclusion", inclusion),
        ("content", content),
    ]
    if "links" in r:  # a receipt without links reports exactly the steps it always did
        checks.append(("links", links))
    if event["event_type"] == "mandate.approved":  # only these receipts get the approval step
        checks.append(("approval", approval))
    checks += [("key_trust", key_trust), ("anchor", anchor)]
    for name, fn in checks:
        steps.append(_step(name, fn))
    return VerifyReport(steps)


def verify_mandate(
    event_receipt: Any, mandate_receipt: Any, *, trusted_keys: Optional[Iterable[str]] = None
) -> VerifyReport:
    """Check that the mandate an event cites is the one granted earlier in the same log.

    The report holds the event receipt's own steps, then the mandate receipt's steps prefixed with
    `mandate_receipt.`, then the mandate steps. An event with mandate_ref null cites no mandate: the
    `mandate` step is not_checked. A mandate step passes only after it was checked; anything the verifier
    could not check about a cited mandate is a failure.
    """
    trusted = None if trusted_keys is None else set(trusted_keys)  # read once, used for both receipts
    event_report = verify_receipt(event_receipt, trusted_keys=trusted)
    steps = list(event_report.steps)
    if not event_report.ok:
        steps.append(VerifyStep("mandate", FAIL, "the event receipt does not verify, so the mandate it cites cannot be checked"))
        return VerifyReport(steps)
    event = event_receipt["event"]
    if event["mandate_ref"] is None:
        steps.append(VerifyStep("mandate", NOT_CHECKED, "the event cites no mandate (mandate_ref is null)"))
        return VerifyReport(steps)

    mandate_report = verify_receipt(mandate_receipt, trusted_keys=trusted)
    steps += [VerifyStep("mandate_receipt." + s.name, s.status, s.detail) for s in mandate_report.steps]
    if not mandate_report.ok:
        steps.append(VerifyStep("mandate", FAIL, "the mandate receipt does not verify"))
        return VerifyReport(steps)
    m = mandate_receipt
    payload = m.get("payload")
    has_content = isinstance(payload, dict) and "data" in payload

    def mandate_payload() -> VerifyStep:
        if payload is None:
            return VerifyStep("mandate_payload", FAIL, "the mandate receipt carries no payload; get it with the payload")
        if not has_content:
            return VerifyStep("mandate_payload", FAIL, "the mandate content was erased; the mandate cannot be checked")
        # verify_receipt passed with a payload present, so its content step passed
        return VerifyStep("mandate_payload", PASS, "the mandate content matches its event commitment")

    def mandate_type() -> VerifyStep:
        if m["event"]["event_type"] != "mandate.granted":
            return VerifyStep("mandate_type", FAIL, "the mandate receipt is a %s event, not mandate.granted" % m["event"]["event_type"])
        return VerifyStep("mandate_type", PASS, "the mandate receipt is a mandate.granted event")

    def mandate_log() -> VerifyStep:
        if m["event"]["log_ref"] != event["log_ref"]:
            return VerifyStep("mandate_log", FAIL, "the mandate was granted in a different log than the event")
        return VerifyStep("mandate_log", PASS, "the mandate and the event are in the same log")

    def mandate_order() -> VerifyStep:
        if not m["leaf_index"] < event_receipt["leaf_index"]:
            return VerifyStep(
                "mandate_order", FAIL,
                "the mandate (leaf %d) was not recorded before the event (leaf %d)" % (m["leaf_index"], event_receipt["leaf_index"]),
            )
        return VerifyStep(
            "mandate_order", PASS,
            "the mandate (leaf %d) was recorded before the event (leaf %d)" % (m["leaf_index"], event_receipt["leaf_index"]),
        )

    def mandate_ref() -> VerifyStep:
        if not has_content:
            return VerifyStep("mandate_ref", FAIL, "there is no mandate content to compare with the event's mandate_ref")
        if hashlib.sha256(canonical_bytes(payload["data"])).hexdigest() != event["mandate_ref"]:
            return VerifyStep("mandate_ref", FAIL, "the mandate content does not hash to the event's mandate_ref")
        return VerifyStep("mandate_ref", PASS, "the mandate content hashes to the event's mandate_ref")

    for name, fn in (
        ("mandate_payload", mandate_payload), ("mandate_type", mandate_type), ("mandate_log", mandate_log),
        ("mandate_order", mandate_order), ("mandate_ref", mandate_ref),
    ):
        steps.append(_step(name, fn))
    return VerifyReport(steps)


def _is_hash(value: Any) -> bool:
    return isinstance(value, str) and _HEX32.fullmatch(value) is not None


def _checkpoint_problem(cp: Any) -> Optional[str]:
    if not isinstance(cp, dict) or set(cp) != _CHECKPOINT:
        return "not a checkpoint object with exactly the checkpoint fields"
    if cp["v"] != 1 or not isinstance(cp["log_ref"], str) or not _LOG_REF.fullmatch(cp["log_ref"]):
        return "v or log_ref are wrong"
    if not _is_int(cp["tree_size"], 1) or not _is_hash(cp["root_hash"]):
        return "tree_size or root_hash are wrong"
    if cp["previous_root_hash"] is not None and not _is_hash(cp["previous_root_hash"]):
        return "previous_root_hash is wrong"
    if not _is_str(cp["signed_at"], _TS) or not _is_str(cp["key_id"], _HEX16):
        return "signed_at or key_id are wrong"
    if not _is_str(cp["public_key"], _HEX32) or not _is_str(cp["signature"], _HEX64):
        return "public_key or signature are wrong"
    return None


def _utc(value: Any) -> Any:
    from datetime import datetime

    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def verify_checkpoints(checkpoints_file: Any, keys_file: Any) -> VerifyReport:
    """Check the `checkpoints.json` of an audit pack against the published `public_keys.json`.

    For every checkpoint: it has exactly the checkpoint fields, its key_id is the SHA-256 prefix of its public key,
    the log key signed the canonical checkpoint fields (same rule as the receipt's `checkpoint_signature`), and the
    key is one of the published `log` keys, with the same public key and not revoked before it signed. All
    checkpoints must be from one log with strictly growing tree sizes. With two or more, `consistency` checks the
    file's proof from the first to the last checkpoint (sizes and roots must be theirs) with `verify_consistency`;
    with fewer it is `not_checked`.
    """
    def fail(name: str, detail: str) -> VerifyReport:
        return VerifyReport([VerifyStep(name, FAIL, detail)])

    if not isinstance(checkpoints_file, dict) or not isinstance(checkpoints_file.get("checkpoints"), list):
        return fail("format", "checkpoints.json must be an object with a `checkpoints` list")
    keys_list = keys_file.get("keys") if isinstance(keys_file, dict) else None
    if not isinstance(keys_list, list) or not all(isinstance(k, dict) for k in keys_list):
        return fail("format", "the keys file must be an object with a `keys` list")
    cps = checkpoints_file["checkpoints"]
    if not cps:
        return fail("checkpoints", "the file holds no checkpoints")
    published = {k.get("key_id"): k for k in keys_list}
    steps = []
    for i, cp in enumerate(cps):
        name = "checkpoint[%d]" % i
        problem = _checkpoint_problem(cp)
        if problem is not None:
            steps.append(VerifyStep(name, FAIL, "format: " + problem))
            continue

        def one(cp=cp, name=name) -> VerifyStep:
            if _key_id(cp["public_key"]) != cp["key_id"]:
                return VerifyStep(name, FAIL, "key_id is not the SHA-256 prefix of the public key")
            signed = {k: cp[k] for k in _SIGNED_CHECKPOINT}
            if not _check_signature(cp["public_key"], cp["signature"], canonical_bytes(signed)):
                return VerifyStep(name, FAIL, "the checkpoint signature does not verify")
            key = published.get(cp["key_id"])
            if key is None or key.get("kind") != "log" or key.get("public_key") != cp["public_key"]:
                return VerifyStep(name, FAIL, "the signing key is not a published log key")
            revoked = key.get("revoked_at")
            if revoked is not None and _utc(revoked) <= _utc(cp["signed_at"]):
                return VerifyStep(name, FAIL, "the log key was revoked before it signed")
            return VerifyStep(name, PASS, "tree_size %d: signed by published log key %s" % (cp["tree_size"], cp["key_id"]))

        steps.append(_step(name, one))
    if any(s.status == FAIL for s in steps):
        return VerifyReport(steps + [VerifyStep("consistency", NOT_CHECKED, "not checked: a checkpoint failed")])

    def sequence() -> VerifyStep:
        if len({cp["log_ref"] for cp in cps}) != 1:
            return VerifyStep("same_log", FAIL, "the checkpoints belong to different logs")
        sizes = [cp["tree_size"] for cp in cps]
        if any(b <= a for a, b in zip(sizes, sizes[1:])):
            return VerifyStep("same_log", FAIL, "tree sizes do not grow strictly")
        return VerifyStep("same_log", PASS, "one log, tree sizes grow")

    def consistency() -> VerifyStep:
        if len(cps) < 2:
            return VerifyStep("consistency", NOT_CHECKED, "fewer than two checkpoints: there is no proof to check")
        proof = checkpoints_file.get("consistency_proof")
        if not isinstance(proof, dict):
            return VerifyStep("consistency", FAIL, "two or more checkpoints but no consistency_proof")
        first, last = cps[0], cps[-1]
        if (proof.get("old_size"), proof.get("new_size")) != (first["tree_size"], last["tree_size"]) or (
                proof.get("old_root_hash"), proof.get("new_root_hash")) != (first["root_hash"], last["root_hash"]):
            return VerifyStep("consistency", FAIL, "the proof is not from the first to the last checkpoint")
        path = proof.get("path")
        if not isinstance(path, list) or not all(_is_hash(p) for p in path):
            return VerifyStep("consistency", FAIL, "the proof path is not a list of hashes")
        if not verify_consistency(
            first["tree_size"], last["tree_size"], bytes.fromhex(first["root_hash"]),
            bytes.fromhex(last["root_hash"]), [bytes.fromhex(p) for p in path],
        ):
            return VerifyStep("consistency", FAIL, "the proof does not link the first root to the last")
        return VerifyStep(
            "consistency", PASS,
            "the tree of %d leaves is a prefix of the tree of %d leaves" % (first["tree_size"], last["tree_size"]),
        )

    steps.append(_step("same_log", sequence))
    steps.append(_step("consistency", consistency))
    return VerifyReport(steps)
