"""Capture SDK (Task 13): LedgerClient signs on the client's servers, keeps payload and salt in a local SQLite
store and uploads only envelopes + signatures (+ links) to the Ledger external API.

No network: the server is tests/ledger_fake_server.py (a port of the backend's validation) behind
httpx.MockTransport. Time is a FakeClock unless a test needs the background thread.
"""
from __future__ import annotations

import ast
import functools
import hashlib
import json
import logging
import os
import re
import sqlite3
import stat
import subprocess
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ledger_fake_server import FakeLedgerServer
from vottun_compliance.ledger import envelope as env
from vottun_compliance.ledger import store as store_module
from vottun_compliance.ledger.canonical import canonical_bytes
from vottun_compliance.ledger.client import (
    LedgerClient,
    LedgerUnavailable,
    init_store,
    new_trace_id,
)
from vottun_compliance.ledger.verify import verify_receipt

ROOT = Path(__file__).resolve().parent.parent
VECTORS = json.loads((ROOT / "tests" / "vectors" / "ledger_v1_vectors.json").read_text(encoding="utf-8"))
ACTIVATION_ID = "3f1c2a9e-5b7d-4c11-9e2f-0a1b2c3d4e5f"
BASE = "https://ledger.invalid"  # never the production URL, even behind MockTransport (.invalid never resolves)
SYSTEM = "agent-pricing"
ART = hashlib.sha256(b"the generated report").hexdigest()
NEW_ART = hashlib.sha256(b"the report after the human edit").hexdigest()


def session_ref(name: str) -> str:
    return hashlib.sha256(("ledger:session:" + name).encode()).hexdigest()


class FakeClock:
    """Wall clock and monotonic clock that only move when the test says so."""

    def __init__(self):
        self.wall = datetime(2026, 11, 18, 9, 30, 0, 123456, tzinfo=timezone.utc)
        self.mono = 5000.0

    def now(self) -> datetime:
        return self.wall

    def monotonic(self) -> float:
        return self.mono

    def advance(self, seconds: float) -> None:
        self.wall += timedelta(seconds=seconds)
        self.mono += seconds


def down_transport(calls=None) -> httpx.MockTransport:
    def handler(request):
        if calls is not None:
            calls.append(request.url.path)
        raise httpx.ConnectError("network is down", request=request)

    return httpx.MockTransport(handler)


@pytest.fixture
def api_key() -> str:
    return "vtn_live_" + os.urandom(16).hex()


@pytest.fixture
def server(api_key) -> FakeLedgerServer:
    return FakeLedgerServer(api_key, ACTIVATION_ID)


@pytest.fixture
def store_path(tmp_path, api_key, server) -> str:
    path = str(tmp_path / "ledger.db")
    init_store(api_key, ACTIVATION_ID, path, base_url=BASE, transport=server.transport)
    return path


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def make(api_key, server, store_path, clock):
    clients = []

    def factory(**kw):
        kw.setdefault("transport", server.transport)
        kw.setdefault("base_url", BASE)
        kw.setdefault("background", False)
        if not kw["background"]:
            kw.setdefault("clock", clock.now)
            kw.setdefault("monotonic", clock.monotonic)
        client = LedgerClient(kw.pop("api_key", api_key), ACTIVATION_ID, kw.pop("system_slug", SYSTEM),
                              kw.pop("store_path", store_path), **kw)
        clients.append(client)
        return client

    yield factory
    for c in clients:
        c.close()


def store_rows(path: str) -> list:
    conn = sqlite3.connect(path)
    try:
        return conn.execute("SELECT event_id, status, seq, event_type FROM events ORDER BY id").fetchall()
    finally:
        conn.close()


def walk_keys(value):
    if isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from walk_keys(v)
    elif isinstance(value, list):
        for v in value:
            yield from walk_keys(v)


def wait_until(predicate, seconds: float = 5.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return predicate()


# ---------------------------------------------------------------------------
# the 11 tests of the brief
# ---------------------------------------------------------------------------

def test_record_returns_without_network(make, server, store_path):
    calls = []
    quiet = make(transport=down_transport(calls))
    event_id = quiet.session("run-0").record("agent.run_started", {"step": 0}, actor="agent:pricing")
    assert calls == []  # record() made no network call at all
    assert uuid.UUID(event_id) and store_rows(store_path)[-1][:2] == (event_id, "pending")
    quiet.close()

    release = threading.Event()

    def hanging(request):  # the network hangs until the test releases it
        release.wait(10)
        return server.handler(request)

    client = make(transport=httpx.MockTransport(hanging), background=True)
    try:
        session = client.session("run-1")
        started = time.monotonic()
        ids = [session.record("agent.tool_called", {"step": i}, actor="agent:pricing") for i in range(3)]
        assert time.monotonic() - started < 1.0  # it did not wait for the hanging upload
        assert len(set(ids)) == 3
        assert {r[0]: r[1] for r in store_rows(store_path)}[ids[2]] == "pending"
    finally:
        release.set()
        client.close()
    assert set(ids) | {event_id} <= set(server.event_ids())  # uploaded once the network came back


def test_events_survive_restart_and_upload(make, server, store_path):
    first = make(transport=down_transport())
    session = first.session("run-1")
    a = session.record("agent.run_started", {"step": 1}, actor="agent:pricing")
    b = session.record("agent.tool_called", {"step": 2}, actor="agent:pricing")
    assert first.flush() == 0  # nothing reached the server, and nothing was raised
    first.close()
    assert server.event_ids() == []

    second = make()  # a new process on the same store
    c = second.session("run-1").record("agent.run_finished", {"step": 3}, actor="agent:pricing")
    assert second.flush() >= 3
    run = server.session_events(session_ref("run-1"))
    assert [e["envelope"]["event_id"] for e in run] == [a, b, c]
    assert [e["envelope"]["seq"] for e in run] == [1, 2, 3]  # the chain continued across the restart
    assert run[0]["envelope"]["prev_hash"] == "0" * 64
    assert [e["envelope"]["prev_hash"] for e in run[1:]] == [e["leaf_hash"] for e in run[:-1]]
    assert server.rejections == []
    assert {r[1] for r in store_rows(store_path)} == {"uploaded"}


def test_server_never_receives_payload(make, server, store_path):
    secret = "the-customer-wrote-this-" + os.urandom(8).hex()
    client = make()
    session = client.session("run-1")
    session.record("agent.model_called", {"note": secret, "trace": {"trace_id": new_trace_id()}}, actor="agent:pricing")
    session.record("artifact.produced", {"artifact_ref": ART, "media_type": "text/plain", "size_bytes": 12},
                   actor="agent:pricing")
    session.record("agent.run_finished", {"answer": secret}, actor="agent:pricing")
    session.close()
    assert client.flush() >= 4
    conn = sqlite3.connect(store_path)
    salts = [row[0] for row in conn.execute("SELECT salt FROM events")]
    conn.close()
    assert salts and all(salts)
    posted = [raw for method, path, raw in server.requests if method == "POST"]
    assert posted
    for raw in posted:
        assert secret.encode() not in raw
        for salt in salts:
            assert salt.encode() not in raw
        assert not {"payload", "salt", "data"} & set(walk_keys(json.loads(raw)))
    for item in server.sent_items:
        assert set(item) <= {"envelope", "signature", "key_id", "links"}


def test_retry_after_timeout_is_idempotent(make, server, store_path):
    client = make()
    session = client.session("run-1")
    ids = [session.record("agent.tool_called", {"step": i}, actor="agent:pricing") for i in range(3)]
    server.faults.append("timeout_after_store")  # the server stores the batch, the answer never arrives
    assert client.flush() == 0
    stored = len(server.events)
    assert stored == 4 and set(ids) <= set(server.event_ids())  # 3 events + the first heartbeat
    assert {r[1] for r in store_rows(store_path)} == {"pending"}

    assert client.flush() == 4  # the same batch again: duplicates are success
    assert len(server.events) == stored  # no new leaves
    assert server.responses[-1]["accepted"] == [] and server.responses[-1]["rejected"] == []
    assert set(server.responses[-1]["duplicates"]) >= set(ids)
    assert {r[1] for r in store_rows(store_path)} == {"uploaded"}
    assert client.flush() == 0  # nothing left


def test_session_close_reports_count(make, server):
    client = make()
    session = client.session("run-1")
    ids = [session.record("agent.tool_called", {"step": i}, actor="agent:pricing") for i in range(3)]
    session.close()
    client.flush()
    run = server.session_events(session_ref("run-1"))
    closed = run[-1]
    assert [e["envelope"]["event_id"] for e in run[:-1]] == ids
    assert closed["envelope"]["event_type"] == "session.closed"
    assert closed["envelope"]["seq"] == 4 and closed["envelope"]["prev_hash"] == run[2]["leaf_hash"]
    receipt = client.get_receipt(closed["envelope"]["event_id"])
    assert receipt["payload"]["data"] == {"event_count": 3}
    assert verify_receipt(receipt).ok
    assert server.closed_count_gaps() == []  # what the server reads (seq - 1) is what the SDK counted

    events_before = len(server.events)
    assert session.close() is None  # closing twice adds nothing
    with pytest.raises(ValueError):
        session.record("agent.tool_called", {}, actor="agent:pricing")
    with pytest.raises(ValueError):
        client.session("run-1").record("agent.tool_called", {}, actor="agent:pricing")
    client.flush()
    assert len(server.events) == events_before


def test_heartbeat_sent_every_interval(make, server, clock):
    client = make(heartbeat_seconds=300)
    client.flush()
    clock.advance(299)
    client.flush()
    assert len(server.of_type("system.heartbeat")) == 1
    clock.advance(1)
    client.flush()
    assert len(server.of_type("system.heartbeat")) == 2
    clock.advance(1000)  # a long silence sends one heartbeat, not a burst
    client.flush()
    client.flush()
    beats = server.of_type("system.heartbeat")
    assert len(beats) == 3
    assert len({b["envelope"]["session_ref"] for b in beats}) == 1
    assert [b["envelope"]["seq"] for b in beats] == [1, 2, 3]
    assert [b["envelope"]["occurred_at"] for b in beats] == [
        "2026-11-18T09:30:00.123Z", "2026-11-18T09:35:00.123Z", "2026-11-18T09:51:40.123Z",
    ]
    assert all(b["envelope"]["actor"] == "system:vottun-sdk" for b in beats)
    receipt = client.get_receipt(beats[-1]["envelope"]["event_id"])
    assert receipt["payload"]["data"] == {} and verify_receipt(receipt).ok


def test_on_failure_block_raises(make, server, store_path, monkeypatch, caplog):
    caplog.set_level(logging.INFO, logger="vottun_compliance.ledger")
    # 1. the network is down: recoverable, block never raises
    offline = make(on_failure="block", transport=down_transport())
    session = offline.session("run-1")
    session.record("agent.run_started", {}, actor="agent:pricing")
    assert offline.flush() == 0
    session.record("agent.tool_called", {}, actor="agent:pricing")
    offline.close()

    # 2. a 5xx and a 429 are recoverable too
    server.faults += [("status", 503, {}, {"code": "rate_limiter_unavailable", "message": "offline"})]
    flaky = make(on_failure="block")
    assert flaky.flush() == 0
    flaky.session("run-1").record("agent.tool_called", {}, actor="agent:pricing")
    flaky.close()

    # 3. the Ledger addon is off (409): block raises until the server takes events again
    server.addon = False
    blocked = make(on_failure="block")
    with pytest.raises(LedgerUnavailable):
        blocked.flush()
    with pytest.raises(LedgerUnavailable):
        blocked.session("run-2").record("agent.run_started", {}, actor="agent:pricing")
    server.addon = True
    assert blocked.flush() > 0
    blocked.session("run-2").record("agent.run_started", {}, actor="agent:pricing")  # unblocked
    blocked.close()

    # 4. a wrong API key (401) blocks as well
    bad_key = make(on_failure="block", api_key="vtn_live_wrong")
    bad_key.session("run-3").record("agent.run_started", {}, actor="agent:pricing")
    with pytest.raises(LedgerUnavailable):
        bad_key.flush()
    with pytest.raises(LedgerUnavailable):
        bad_key.session("run-3").record("agent.tool_called", {}, actor="agent:pricing")
    bad_key.close()

    # 5. the key is revoked: a permanent per-item rejection
    revoked = make(on_failure="block")
    server.revoke(revoked.key_id)
    revoked.session("run-4").record("agent.run_started", {}, actor="agent:pricing")
    with pytest.raises(LedgerUnavailable):
        revoked.flush()
    with pytest.raises(LedgerUnavailable):
        revoked.session("run-4").record("agent.tool_called", {}, actor="agent:pricing")
    with pytest.raises(LedgerUnavailable):
        revoked.session("run-4").close()
    assert "revoked_key" in {r[1] for r in store_rows_codes(store_path)}
    revoked.close()

    # the same revoked key with on_failure="continue": nothing raises, the rejection is logged
    tolerant = make(on_failure="continue")
    tolerant.session("run-5").record("agent.run_started", {}, actor="agent:pricing")
    tolerant.flush()
    tolerant.session("run-5").record("agent.tool_called", {}, actor="agent:pricing")
    assert "revoked_key" in caplog.text
    tolerant.close()

    # 6. the local store cannot be written: block raises, continue logs
    def broken_append(self, **kwargs):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(store_module.LedgerStore, "append", broken_append)
    disk_block = make(on_failure="block")
    with pytest.raises(LedgerUnavailable):
        disk_block.session("run-6").record("agent.run_started", {}, actor="agent:pricing")
    disk_continue = make(on_failure="continue")
    caplog.clear()
    disk_continue.session("run-6").record("agent.run_started", {}, actor="agent:pricing")
    assert "disk I/O error" in caplog.text

    # usage errors raise in both modes
    for client in (disk_block, disk_continue):
        with pytest.raises(ValueError):
            client.session("run-7").record("not.a.type", {}, actor="agent:pricing")
        with pytest.raises(ValueError):
            client.session("run-7").record("agent.run_started", {"cost": 0.5}, actor="agent:pricing")
        with pytest.raises(ValueError):
            client.session("run-7").record("agent.run_started", {}, actor="jane@example.com")


def store_rows_codes(path: str) -> list:
    conn = sqlite3.connect(path)
    try:
        return conn.execute("SELECT status, reject_code FROM events WHERE status = 'rejected'").fetchall()
    finally:
        conn.close()


def test_erase_keeps_receipt_verifiable(make, server, store_path):
    secret = "Muñoz ordered the tasting menu " + os.urandom(8).hex()
    client = make()
    trace_id = new_trace_id()
    event_id = client.session("run-1").record(
        "agent.tool_called", {"note": secret, "trace": {"trace_id": trace_id, "parent_ref": "span-7"}},
        actor="agent:pricing",
    )
    client.flush()
    before = client.get_receipt(event_id)
    report = verify_receipt(before)
    assert report.ok and report.links == "ok"
    assert {s.name: s.status for s in report.steps}["content"] == "pass"

    assert client.erase(event_id) is True
    assert client.erase(event_id) is False  # already erased
    assert client.erase(str(uuid.uuid4())) is False  # unknown
    after = client.get_receipt(event_id)
    assert after["payload"] == {"erased": True}
    assert after["event"] == before["event"]
    report = verify_receipt(after)
    assert report.ok
    assert {s.name: s.status for s in report.steps}["content"] == "unavailable"
    assert report.links == "not_checked"
    for path in Path(store_path).parent.iterdir():  # the text is gone from the files on disk
        assert secret.encode("utf-8") not in path.read_bytes(), path.name


def test_matches_shared_vectors(tmp_path):
    g = VECTORS["golden"]
    # the envelope builder against golden.event (occurred_at with offset and microseconds)
    row = g["event"]["row"]
    envelope = env.build_envelope(
        event_id=row["event_id"], log_ref=g["event"]["log_ref"], system_slug=row["system_slug"],
        session_ref=row["session_ref"], seq=row["seq"], prev_hash=row["prev_hash"], event_type=row["event_type"],
        actor=row["actor"], occurred_at=datetime.fromisoformat(row["occurred_at"]), mandate_ref=row["mandate_ref"],
        commitment=row["commitment"],
    )
    assert canonical_bytes(envelope).decode("utf-8") == g["event"]["canonical"]
    assert env.envelope_leaf_hash(envelope).hex() == g["event"]["leaf_hash"]
    signer = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(g["signer"]["seed_hex"]))
    assert signer.sign(env.envelope_leaf_hash(envelope)).hex() == g["event"]["signature"]

    # the commitment and the mandate reference
    r = g["receipt"]
    assert env.commitment(bytes.fromhex(r["payload"]["salt"]), r["payload"]["data"]) == r["event_row"]["commitment"]
    m = VECTORS["mandate"]
    assert canonical_bytes(env.mandate_object(m["input_row"])).decode("utf-8") == m["canonical_utf8"]
    assert env.mandate_ref(m["input_row"]) == m["mandate_ref"]

    # the path record() takes (store.append: chain state, commitment, envelope, signature) gives the golden event
    db_path = str(tmp_path / "vectors.db")
    store_module.LedgerStore(db_path).close()  # creates the schema
    event_row = r["event_row"]
    conn = sqlite3.connect(db_path)  # the session already holds seq 1 and 2, as in the golden row
    with conn:
        conn.execute("INSERT INTO sessions (session_ref, last_seq, last_leaf_hash, closed) VALUES (?, 2, ?, 0)",
                     (event_row["session_ref"], event_row["prev_hash"]))
    conn.close()
    local = store_module.LedgerStore(db_path)
    try:
        stored = local.append(
            session_ref=event_row["session_ref"], event_id=event_row["event_id"], log_ref=r["log_ref"],
            system_slug=event_row["system_slug"], event_type=event_row["event_type"], actor=event_row["actor"],
            occurred_at=datetime.fromisoformat(event_row["occurred_at"]), mandate_ref=event_row["mandate_ref"],
            salt=bytes.fromhex(r["payload"]["salt"]), payload=r["payload"]["data"], links=None,
            key_id=r["signers"]["emitter"]["key_id"], sign=signer.sign,
        )
    finally:
        local.close()
    assert stored["envelope"] == r["expected"]["event"]
    assert stored["leaf_hash"] == event_row["leaf_hash"] == r["expected"]["leaf_hash"]
    assert stored["signature"] == event_row["signature"] == r["expected"]["emitter"]["signature"]

    # occurred_at is truncated to milliseconds, never rounded (service._iso_ms)
    assert env.iso_ms(datetime(2026, 12, 31, 23, 59, 59, 999999, tzinfo=timezone.utc)) == "2026-12-31T23:59:59.999Z"
    assert env.iso_ms(datetime(2027, 1, 1, 5, 29, 59, 999500, tzinfo=timezone(timedelta(hours=5, minutes=30)))) ==         "2026-12-31T23:59:59.999Z"

    # log_ref and session_ref are the backend's formulas (db.make_log_ref, service.session_ref)
    assert env.make_log_ref(ACTIVATION_ID.upper()) == "lg_" + hashlib.sha256(ACTIVATION_ID.encode()).hexdigest()[:16]
    assert env.session_ref("run-1") == session_ref("run-1")


def test_links_sent_with_event(make, server):
    client = make()
    session = client.session("run-1")
    trace_id = new_trace_id()
    produced = session.record(
        "artifact.produced",
        {"artifact_ref": ART, "media_type": "text/markdown", "size_bytes": 120,
         "trace": {"trace_id": trace_id, "parent_ref": "span-1"}},
        actor="agent:writer",
    )
    reviewed = session.record(
        "decision.reviewed",
        {"subject_ref": ART, "verdict": "changed", "changed_artifact_ref": NEW_ART, "trace": {"trace_id": trace_id}},
        actor="user:usr_0123456789abcdef",
    )
    same = session.record(  # explicit links that agree with the payload are fine
        "artifact.produced", {"artifact_ref": NEW_ART, "media_type": "text/markdown", "size_bytes": 99},
        actor="agent:writer", links={"artifact_ref": NEW_ART},
    )
    tool = session.record("agent.tool_called", {"tool": "search"}, actor="agent:writer",
                          links={"subject_ref": ART})  # other types: passed through after validation
    plain = session.record("agent.run_finished", {}, actor="agent:writer")
    client.flush()
    assert server.rejections == []
    none = dict.fromkeys(("trace_id", "parent_ref", "artifact_ref", "subject_ref", "verdict"))
    assert server.item_for(produced)["links"] == {**none, "trace_id": trace_id, "parent_ref": "span-1", "artifact_ref": ART}
    assert server.item_for(reviewed)["links"] == {
        **none, "trace_id": trace_id, "artifact_ref": NEW_ART, "subject_ref": ART, "verdict": "changed"}
    assert server.item_for(same)["links"] == {**none, "artifact_ref": NEW_ART}
    assert server.item_for(tool)["links"] == {**none, "subject_ref": ART}
    assert "links" not in server.item_for(plain)
    for event_id in (produced, reviewed, same, tool):
        assert verify_receipt(client.get_receipt(event_id)).links == "ok"
    assert "links" not in client.get_receipt(plain)

    sent = len(server.sent_items)
    bad = [
        ("artifact.produced", {"artifact_ref": ART, "media_type": "text/plain", "size_bytes": 1}, {"artifact_ref": NEW_ART}),
        ("artifact.produced", {"media_type": "text/plain", "size_bytes": 1}, None),  # no artifact_ref
        ("artifact.produced", {"artifact_ref": ART, "media_type": "text/plain", "size_bytes": True}, None),
        ("artifact.produced", {"artifact_ref": ART, "media_type": "text/plain", "size_bytes": 1, "x": 1}, None),
        ("decision.reviewed", {"subject_ref": ART, "verdict": "approved", "changed_artifact_ref": NEW_ART}, None),
        ("decision.reviewed", {"subject_ref": ART, "verdict": "changed"}, None),
        ("decision.reviewed", {"subject_ref": ART, "verdict": "approved"}, {"verdict": "rejected"}),
        ("agent.tool_called", {"trace": {"trace_id": "0" * 32}}, None),
        ("agent.tool_called", {"trace": {"trace_id": trace_id, "parent_ref": "jane@example.com"}}, None),
        ("agent.tool_called", {"trace": "not-an-object"}, None),
        ("agent.tool_called", {}, {"parent_ref": "has space"}),
        ("agent.tool_called", {}, {"trace_id": trace_id}),  # the payload has no trace
        ("agent.tool_called", {"trace": {"trace_id": trace_id}}, {"trace_id": new_trace_id()}),
        ("agent.tool_called", {}, {}),
        ("agent.tool_called", {}, {"verdict": "maybe"}),
        ("agent.tool_called", {}, {"unknown": "x"}),
    ]
    for event_type, payload, links in bad:
        with pytest.raises(ValueError):
            session.record(event_type, payload, actor="agent:writer", links=links)
    client.flush()
    assert len(server.sent_items) == sent  # nothing was stored, so nothing was sent


def test_api_key_never_in_store_or_logs(tmp_path, api_key, server, caplog):
    caplog.set_level(logging.DEBUG)
    path = str(tmp_path / "ledger.db")
    init_store(api_key, ACTIVATION_ID, path, base_url=BASE, transport=server.transport)
    init_store(api_key, ACTIVATION_ID, path, base_url=BASE, transport=server.transport)  # idempotent
    secret = "payload-text-" + os.urandom(8).hex()
    client = LedgerClient(api_key, ACTIVATION_ID, SYSTEM, path, base_url=BASE, transport=server.transport,
                          background=False)
    session = client.session("run-1")
    first = session.record("agent.run_started", {"note": secret}, actor="agent:pricing")
    client.flush()
    client.get_receipt(first)
    server.faults += ["connect_error", ("status", 500, {}, {"code": "boom", "message": "boom"})]
    session.record("agent.tool_called", {"note": secret}, actor="agent:pricing")
    client.flush()
    client.flush()
    server.api_key = "vtn_live_rotated"  # the client's key is now refused (401)
    client.flush()
    assert api_key not in repr(client)
    client.close()
    assert "401" in caplog.text or "api_key_invalid" in caplog.text  # the failure was logged...
    assert api_key not in caplog.text  # ...without the key
    assert secret not in caplog.text  # and payloads are never logged
    files = [p for p in tmp_path.rglob("*") if p.is_file()]
    assert any(p.suffix == ".key" for p in files) and any(p.name == "ledger.db" for p in files)
    for p in files:
        assert api_key.encode() not in p.read_bytes(), p.name


# ---------------------------------------------------------------------------
# round trip and ruling 1
# ---------------------------------------------------------------------------

def test_round_trip_record_upload_receipt_verify(make, server):
    client = make()
    session = client.session("order-42")
    trace_id = new_trace_id()
    mandate = {"system_slug": SYSTEM, "version": 1, "scope": {"actions": ["price.set"]},
               "limits": {"max_discount_pct": 10}, "approver": "user:usr_0123456789abcdef", "justification": None}
    ids = [
        session.record("agent.run_started", {"input_sha256": ART, "trace": {"trace_id": trace_id}}, actor="agent:pricing"),
        session.record("agent.model_called", {"model": "m-1", "tokens": 812, "note": "Precio café ☕"},
                       actor="agent:pricing", mandate_ref=env.mandate_ref(mandate)),
        session.record("artifact.produced", {"artifact_ref": ART, "media_type": "application/json", "size_bytes": 2048,
                                             "trace": {"trace_id": trace_id, "parent_ref": "span-2"}},
                       actor="agent:pricing"),
        session.record("decision.reviewed", {"subject_ref": ART, "verdict": "approved"}, actor="user:usr_0123456789abcdef"),
    ]
    session.close()
    client.flush()
    assert server.rejections == []
    trusted = {client.key_id, server.log_key_id}
    for event_id in ids:
        receipt = client.get_receipt(event_id)
        assert "salt" in receipt["payload"] and "data" in receipt["payload"]
        report = verify_receipt(receipt, trusted_keys=trusted)
        assert report.ok, [(s.name, s.status, s.detail) for s in report.steps]
        statuses = {s.name: s.status for s in report.steps}
        assert statuses["content"] == "pass" and statuses["key_trust"] == "pass"
        assert receipt["event"] == server.by_id[event_id]["envelope"]
        if "links" in receipt:
            assert statuses["links"] == "pass"
    assert client.get_receipt(ids[1])["event"]["mandate_ref"] == env.mandate_ref(mandate)


def test_session_closed_seq_is_event_count_plus_one(make, server, store_path):
    client = make()
    empty = client.session("empty-run")
    empty.close()  # n = 0: seq 1, {"event_count": 0}
    two = client.session("two-run")
    two.record("agent.run_started", {}, actor="agent:pricing")
    two.record("agent.run_finished", {}, actor="agent:pricing")
    client.close()
    again = make()  # the count survives a restart
    resumed = again.session("two-run")
    resumed.record("agent.tool_called", {}, actor="agent:pricing")
    with resumed:
        resumed.record("agent.tool_called", {}, actor="agent:pricing")
    again.flush()
    [closed_empty] = server.session_events(session_ref("empty-run"))
    assert closed_empty["envelope"]["seq"] == 1 and closed_empty["envelope"]["prev_hash"] == "0" * 64
    assert again.get_receipt(closed_empty["envelope"]["event_id"])["payload"]["data"] == {"event_count": 0}
    run = server.session_events(session_ref("two-run"))
    assert [e["envelope"]["event_type"] for e in run][-1] == "session.closed"
    assert run[-1]["envelope"]["seq"] == 5
    assert again.get_receipt(run[-1]["envelope"]["event_id"])["payload"]["data"] == {"event_count": 4}
    assert server.closed_count_gaps() == []


# ---------------------------------------------------------------------------
# init, keys and the CLI
# ---------------------------------------------------------------------------

def test_init_writes_private_key_and_registers(tmp_path, api_key, server):
    path = str(tmp_path / "ledger.db")
    result = init_store(api_key, ACTIVATION_ID, path, base_url=BASE, transport=server.transport)
    key_file = Path(result["key_path"])
    assert key_file.exists() and key_file == Path(path + ".key").resolve()
    assert result["key_id"] in server.keys and server.client_mode
    assert result["log_ref"] == server.log_ref and result["deployment_mode"] == "client"
    if os.name == "posix":
        assert stat.S_IMODE(key_file.stat().st_mode) == 0o600
    else:  # Windows: the ACL is reduced to the current user (icacls), the POSIX bits do not apply
        listing = subprocess.run(["icacls", str(key_file)], capture_output=True, text=True, errors="replace").stdout
        grants = [line for line in listing.splitlines() if ":(" in line]
        assert len(grants) == 1 and os.environ["USERNAME"].lower() in grants[0].lower(), listing
    content = key_file.read_bytes()
    again = init_store(api_key, ACTIVATION_ID, path, base_url=BASE, transport=server.transport)  # a no-op
    assert again["key_id"] == result["key_id"] and key_file.read_bytes() == content
    assert len(server.keys) == 1
    with pytest.raises(ValueError):  # a store belongs to one activation
        init_store(api_key, str(uuid.uuid4()), path, base_url=BASE, transport=server.transport)


def test_client_needs_an_initialised_store(tmp_path, api_key, server):
    with pytest.raises(Exception) as info:
        LedgerClient(api_key, ACTIVATION_ID, SYSTEM, str(tmp_path / "nothing.db"), base_url=BASE,
                     transport=server.transport, background=False)
    assert "init" in str(info.value)


def test_cli_init_reads_api_key_from_env_only(tmp_path, api_key, server, monkeypatch, capsys):
    from vottun_compliance.ledger import cli
    from vottun_compliance.ledger import client as client_module

    monkeypatch.setattr(client_module, "init_store", functools.partial(init_store, transport=server.transport))
    path = str(tmp_path / "cli.db")
    monkeypatch.delenv("VOTTUN_LEDGER_API_KEY", raising=False)
    assert cli.main(["init", "--activation-id", ACTIVATION_ID, "--store", path, "--base-url", BASE]) == 2
    assert "VOTTUN_LEDGER_API_KEY" in capsys.readouterr().err and not server.keys
    with pytest.raises(SystemExit):  # there is no argument for the key
        cli.main(["init", "--activation-id", ACTIVATION_ID, "--store", path, "--api-key", api_key])
    monkeypatch.setenv("VOTTUN_LEDGER_API_KEY", api_key)
    assert cli.main(["init", "--activation-id", ACTIVATION_ID, "--store", path, "--base-url", BASE]) == 0
    out = capsys.readouterr()
    assert len(server.keys) == 1 and list(server.keys)[0] in out.out
    assert api_key not in out.out + out.err
    assert Path(path + ".key").exists()


def test_base_url_must_be_https_except_localhost(tmp_path, api_key, server, monkeypatch, capsys):
    """Final fix 14: the API key never travels in clear: a base URL that is not https is refused (http only for
    localhost / 127.0.0.1), by init_store, LedgerClient and `vottun-ledger init --base-url`; redirects are not followed."""
    from vottun_compliance.ledger import cli
    from vottun_compliance.ledger import client as client_module

    for bad in ("http://ledger.example.com", "ftp://ledger.example.com", "ledger.example.com", "http://localhost.evil.com"):
        with pytest.raises(ValueError, match="https"):
            init_store(api_key, ACTIVATION_ID, str(tmp_path / "bad.db"), base_url=bad, transport=server.transport)
        with pytest.raises(ValueError, match="https"):
            LedgerClient(api_key, ACTIVATION_ID, SYSTEM, str(tmp_path / "bad2.db"), base_url=bad,
                         transport=server.transport, background=False)
    assert not (tmp_path / "bad.db").exists() and not server.keys  # refused before anything is created or sent
    for ok in ("http://localhost:8000", "http://127.0.0.1:8000", "https://ledger.invalid"):
        init_store(api_key, ACTIVATION_ID, str(tmp_path / ("ok%d.db" % len(server.keys))), base_url=ok,
                   transport=server.transport)
    monkeypatch.setenv("VOTTUN_LEDGER_API_KEY", api_key)
    monkeypatch.setattr(client_module, "init_store", functools.partial(init_store, transport=server.transport))
    assert cli.main(["init", "--activation-id", ACTIVATION_ID, "--store", str(tmp_path / "c.db"),
                     "--base-url", "http://ledger.example.com"]) == 1
    assert "https" in capsys.readouterr().err
    with client_module._http_client("https://ledger.invalid", api_key, server.transport, 5) as http:
        assert http.follow_redirects is False


def test_envelope_rules_match_the_server(make, server):
    """Final fix 26 (and 23): the SDK takes what the server takes and refuses what it refuses: training.completed is
    recordable; decision.reviewed may carry Task 38's source / external_ref; payload integers beyond +-(2^53 - 1) are
    refused like the TypeScript SDK; system_slug follows the server's slug pattern."""
    client = make()
    session = client.session("rules-1")
    session.record("training.completed", {"user_ref": "usr_" + "ab" * 8, "course": "AI literacy",
                                          "completed_on": "2026-11-01"}, actor="user:usr_" + "ab" * 8)
    subject = hashlib.sha256(b"x").hexdigest()
    session.record("decision.reviewed", {"subject_ref": subject, "verdict": "approved", "source": "jira",
                                         "external_ref": "JIRA-123"}, actor="user:usr_" + "ab" * 8)
    for bad in ({"source": "email"}, {"external_ref": "has space"}, {"external_ref": ""}):
        with pytest.raises(ValueError, match="artifact contract"):
            session.record("decision.reviewed", {"subject_ref": subject, "verdict": "approved", **bad},
                           actor="user:usr_" + "ab" * 8)
    for big in (2**53, -(2**53), [1, {"n": 2**60}]):
        with pytest.raises(ValueError, match=r"2\^53"):
            session.record("agent.run_started", {"value": big}, actor="agent:x")
    session.record("agent.run_started", {"value": 2**53 - 1, "neg": -(2**53 - 1)}, actor="agent:x")
    assert client.flush() >= 3 and not server.rejections
    for slug in ("Agent Pricing", "-agent", "agent/x", "x" * 51):
        with pytest.raises(ValueError, match="system_slug"):
            make(system_slug=slug)


# ---------------------------------------------------------------------------
# upload behaviour
# ---------------------------------------------------------------------------

def test_429_retry_after_is_honoured(make, server, clock):
    client = make()
    client.session("run-1").record("agent.run_started", {}, actor="agent:pricing")
    server.faults.append(("status", 429, {"Retry-After": "30"}, {"code": "rate_limited", "message": "slow down"}))
    assert client.flush() == 0
    requests = server.events_requests()
    clock.advance(29)
    assert client.flush() == 0 and server.events_requests() == requests  # it did not knock before 30 s
    clock.advance(1)
    assert client.flush() == 2 and server.events_requests() == requests + 1


def test_batches_hold_at_most_500_events(make, server):
    client = make()
    session = client.session("bulk")
    for i in range(1203):
        session.record("agent.tool_called", {"i": i}, actor="agent:pricing")
    assert client.flush() == 1204  # + the heartbeat
    sizes = [len(json.loads(raw)["events"]) for m, p, raw in server.requests if p == "/api/v1/ledger/events"]
    assert sizes == [500, 500, 204]
    assert server.rejections == []


def test_background_thread_uploads_and_beats(make, server):
    client = make(background=True)
    event_id = client.session("run-1").record("agent.run_started", {}, actor="agent:pricing")
    assert wait_until(lambda: event_id in server.event_ids() and server.of_type("system.heartbeat"))
    client.close()


# ---------------------------------------------------------------------------
# packaging guarantees
# ---------------------------------------------------------------------------

def test_only_the_client_module_talks_to_the_network():
    network = {"httpx", "requests", "urllib", "urllib3", "http", "socket", "aiohttp", "ssl", "websockets"}
    folder = ROOT / "src" / "vottun_compliance" / "ledger"
    verifier = {"__init__.py", "canonical.py", "merkle.py", "verify.py", "cli.py"}
    for path in sorted(folder.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        absolute = set()
        # Task 10: the anchor check's JSON-RPC transport (httpx, imported inside verify._rpc_call, only with --rpc)
        rpc_transport = set()
        if path.name == "verify.py":
            for fn in ast.walk(tree):
                if isinstance(fn, ast.FunctionDef) and fn.name == "_rpc_call":
                    rpc_transport.update(id(n) for n in ast.walk(fn) if isinstance(n, ast.Import))
        for node in ast.walk(tree):
            if id(node) in rpc_transport:
                continue
            if isinstance(node, ast.Import):
                absolute.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                absolute.add((node.module or "").split(".")[0])
        if path.name != "client.py":
            assert not absolute & network, (path.name, absolute & network)
        if path.name in verifier:  # at module level the verifier never loads the capture client
            for node in tree.body:
                if isinstance(node, ast.ImportFrom) and node.level == 1:
                    assert node.module in ("canonical", "merkle", "verify", "envelope"), (path.name, node.module)


def test_user_agent_version_matches_pyproject():
    from vottun_compliance.ledger import client as client_module

    version = re.search(r'^version = "([^"]+)"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M).group(1)
    assert client_module.SDK_VERSION == version


# ---------------------------------------------------------------------------
# fix round 1: the key loads only to sign; a revoked key points to a new store
# ---------------------------------------------------------------------------

def test_erase_and_receipt_work_without_key_file(make, server, store_path, tmp_path, caplog):
    first = make()
    uploaded = first.session("run-1").record("agent.tool_called", {"note": "kept on our servers"}, actor="agent:pricing")
    assert first.flush() >= 1 and uploaded in server.event_ids()
    first.close()
    offline = make(transport=down_transport())  # this one never reaches the server: its event stays pending
    pending = offline.session("run-1").record("agent.run_finished", {"note": "not uploaded yet"}, actor="agent:pricing")
    offline.close()
    assert pending not in server.event_ids()
    beats_before = len(server.of_type("system.heartbeat"))

    key_file = Path(os.path.abspath(store_path + ".key"))
    retired = tmp_path / "elsewhere" / "retired.key"
    retired.parent.mkdir()
    key_file.rename(retired)  # the key file is gone (a revoked key, a retired machine)

    caplog.set_level(logging.WARNING, logger="vottun_compliance.ledger")
    client = make()  # opening needs no key
    assert client.key_id == next(iter(server.keys))
    assert client.flush() == 1 and pending in server.event_ids()  # flush uploads what was already signed
    assert len(server.of_type("system.heartbeat")) == beats_before  # no key, no heartbeat...
    assert str(key_file) in caplog.text  # ...and the log says why
    receipt = client.get_receipt(uploaded)
    assert receipt["payload"]["data"] == {"note": "kept on our servers"} and verify_receipt(receipt).ok
    assert client.erase(uploaded) is True
    erased = client.get_receipt(uploaded)
    assert erased["payload"] == {"erased": True} and verify_receipt(erased).ok

    for mode in ("continue", "block"):  # signing without the key is a usage error in both modes
        signing = make(on_failure=mode)
        with pytest.raises(ValueError) as info:
            signing.session("run-2").record("agent.run_started", {}, actor="agent:pricing")
        assert str(key_file) in str(info.value) and "new store" in str(info.value)
        with pytest.raises(ValueError):
            signing.session("run-1").close()
    events = len(server.events)
    client.flush()
    assert len(server.events) == events  # nothing was signed, nothing new was sent

    retired.rename(key_file)  # the file is back: signing works again on the same client
    client.session("run-2").record("agent.run_started", {}, actor="agent:pricing")
    assert client.flush() >= 1


def test_revoked_key_message_points_to_new_store(tmp_path, api_key, server, make, store_path):
    def check(message: str) -> None:
        lower = message.lower()
        assert "new store" in lower and "--store" in message
        assert "keep the old key file" in lower
        assert "move" not in lower and "init again" not in lower and "run init" not in lower

    key_id = next(iter(server.keys))
    server.revoke(key_id)
    with pytest.raises(Exception) as info:  # init on the same store, its key now revoked
        init_store(api_key, ACTIVATION_ID, store_path, base_url=BASE, transport=server.transport)
    check(str(info.value))
    assert key_id in str(info.value) and os.path.abspath(store_path + ".key") in str(info.value)

    client = make(on_failure="block")  # the batch answer revoked_key says the same
    client.session("run-1").record("agent.run_started", {}, actor="agent:pricing")
    with pytest.raises(LedgerUnavailable) as blocked:
        client.flush()
    assert "revoked_key" in str(blocked.value)
    check(str(blocked.value))

    # what the message says works: a new store gets a new key that the Ledger takes
    new_path = str(tmp_path / "new-ledger.db")
    fresh = init_store(api_key, ACTIVATION_ID, new_path, base_url=BASE, transport=server.transport)
    assert fresh["key_id"] != key_id and not server.keys[fresh["key_id"]]["revoked"]
    new_client = make(store_path=new_path)
    new_id = new_client.session("run-1").record("agent.run_started", {}, actor="agent:pricing")
    new_client.flush()
    assert new_id in server.event_ids() and server.rejections[-1]["code"] == "revoked_key"
