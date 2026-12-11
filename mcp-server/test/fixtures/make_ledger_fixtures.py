"""Build the cross-check fixtures of the JavaScript receipt verifier with the Python SDK.

Receipts come from the Python SDK's own test helpers (sdk-python/tests/test_ledger_verify.py: the golden receipt,
make_receipt, make_log_receipts, linked_receipt, artifact_receipt, approval_data, approval_receipt, _anchored, FakeRpc).
Each case stores the receipt as JSON text (exact numbers) and the report of the Python verifier
(vottun_compliance.ledger.verify.verify_receipt). test/ledger_verify.test.js asserts the JS report is the same, step by
step (name, status, detail).

    py -3.10 test/fixtures/make_ledger_fixtures.py           # (re)write ledger_cross_check.json
    py -3.10 test/fixtures/make_ledger_fixtures.py --check   # re-run Python on the stored receipts, compare

Run from mcp-server/. Needs cryptography and pytest (the helpers module imports it). The ES256 / EdDSA passkeys of the
approval cases are random: rewriting the file changes those receipts, not the expectations' shape.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent.parent
sys.path.insert(0, str(REPO / "sdk-python" / "src"))
sys.path.insert(0, str(REPO / "sdk-python" / "tests"))

import test_ledger_verify as T  # noqa: E402  (the SDK's test helpers)
from vottun_compliance.ledger import verify as verify_module  # noqa: E402
from vottun_compliance.ledger.verify import verify_receipt  # noqa: E402

OUT = HERE / "ledger_cross_check.json"
RPC_URL = "http://rpc.example.invalid"


def report_dict(report) -> dict:
    return {
        "ok": report.ok, "not_checked": report.not_checked, "links": report.links, "anchor": report.anchor,
        "approval": report.approval, "steps": [{"name": s.name, "status": s.status, "detail": s.detail} for s in report.steps],
    }


def run_python(receipt, trusted_keys=None, rpc=None, anchor_contract=None) -> dict:
    kwargs = {"trusted_keys": trusted_keys, "anchor_contract": anchor_contract}
    original = verify_module._rpc_call
    try:
        if rpc is not None:
            # a timestamp-only anchor never reaches the RPC; its fake is built from a chain anchor, as in the SDK test
            source = receipt if receipt["anchor"]["chain_id"] is not None else T._anchored()
            fake = T.FakeRpc(source)
            for key, value in rpc.items():
                if key == "boom":
                    fake.boom = OSError("connection refused") if value == "OSError" else RuntimeError(value)
                else:
                    setattr(fake, key, value)
            verify_module._rpc_call = fake
            kwargs["rpc_url"] = RPC_URL
        report = report_dict(verify_receipt(receipt, **kwargs))
        if rpc is not None:
            report["rpc_methods"] = [method for _, method, _ in fake.calls]
        return report
    finally:
        verify_module._rpc_call = original


def mutated(fn):
    r = T.fresh()
    fn(r)
    return r


def cases():
    G = T.fresh
    emitter_id = T.GOLDEN["emitter"]["key_id"]
    yield "valid_golden", G(), {}
    yield "valid_golden_trusted", G(), {"trusted_keys": sorted(T.BOTH_KEYS)}
    yield "untrusted_key", G(), {"trusted_keys": ["0123456789abcdef"]}
    yield "untrusted_key_empty_set", G(), {"trusted_keys": []}
    yield "only_emitter_key_trusted", G(), {"trusted_keys": [emitter_id]}
    yield "tampered_payload", mutated(lambda r: r["payload"]["data"].__setitem__("party_size", 5)), {}
    yield "tampered_payload_extra_key", mutated(lambda r: r["payload"]["data"].__setitem__("extra", 1)), {}
    yield "tampered_salt", mutated(lambda r: r["payload"].__setitem__("salt", T.flip_hex(r["payload"]["salt"]))), {}
    yield "tampered_event_seq", mutated(lambda r: r["event"].__setitem__("seq", 4)), {}
    yield "tampered_event_actor", mutated(lambda r: r["event"].__setitem__("actor", r["event"]["actor"] + "x")), {}
    yield "wrong_emitter_signature", mutated(lambda r: r["emitter"].__setitem__("signature", T.flip_hex(r["emitter"]["signature"]))), {}
    yield "wrong_checkpoint_signature", mutated(lambda r: r["checkpoint"].__setitem__("signature", T.flip_hex(r["checkpoint"]["signature"]))), {}
    yield "wrong_inclusion_proof", mutated(lambda r: r["inclusion_proof"].__setitem__(0, T.flip_hex(r["inclusion_proof"][0]))), {}
    yield "inclusion_proof_extra", mutated(lambda r: r["inclusion_proof"].append("cd" * 32)), {}
    yield "inclusion_proof_missing", mutated(lambda r: r["inclusion_proof"].pop()), {}
    yield "inclusion_proof_swapped", mutated(lambda r: r["inclusion_proof"].reverse()), {}
    yield "inclusion_proof_empty", mutated(lambda r: r["inclusion_proof"].clear()), {}
    yield "leaf_index_off_by_one", mutated(lambda r: r.__setitem__("leaf_index", r["leaf_index"] + 1)), {}
    yield "checkpoint_tree_size_changed", mutated(lambda r: r["checkpoint"].__setitem__("tree_size", 4)), {}
    yield "checkpoint_from_other_log", mutated(lambda r: r["checkpoint"].__setitem__("log_ref", "lg_" + "f" * 16)), {}
    yield "emitter_key_id_wrong", mutated(lambda r: r["emitter"].__setitem__("key_id", T.flip_hex(r["emitter"]["key_id"]))), {}

    def key_swap(r):
        other = "ab" * 32
        r["emitter"]["public_key"] = other
        r["emitter"]["key_id"] = T.hashlib.sha256(bytes.fromhex(other)).hexdigest()[:16]

    yield "self_consistent_emitter_key_swap", mutated(key_swap), {}
    same = T.make_receipt({"n": 1}, emitter=T.EMITTER_KEY, log=T.EMITTER_KEY)
    yield "same_key_for_emitter_and_log", same, {}

    # format
    yield "format_uppercase_leaf_hash", mutated(lambda r: r.__setitem__("leaf_hash", r["leaf_hash"].upper())), {}
    yield "format_extra_top_level_field", mutated(lambda r: r.__setitem__("note", "hello")), {}
    yield "format_extra_event_field", mutated(lambda r: r["event"].__setitem__("extra", 1)), {}
    yield "format_version_2", mutated(lambda r: r.__setitem__("version", 2)), {}
    yield "format_not_an_object", [], {}
    yield "format_empty_object", {}, {}
    yield "format_leaf_index_bool", mutated(lambda r: r.__setitem__("leaf_index", True)), {}
    yield "format_leaf_index_float", mutated(lambda r: r.__setitem__("leaf_index", 1.0)), {"text_only": True}
    yield "format_bad_anchor", mutated(lambda r: r.__setitem__("anchor", {"batch_id": 1})), {}

    def many(r):
        r["event"]["seq"] = 0
        r["event"]["occurred_at"] = "2026-10-30T12:00:00Z"
        r["emitter"]["signature"] = "zz"
        r["checkpoint"]["previous_root_hash"] = 7
        r["inclusion_proof"] = "nope"
        r["payload"] = {"salt": "x", "data": [], "more": 1}

    yield "format_many_problems", mutated(many), {}
    yield "format_erased_false", mutated(lambda r: r.__setitem__("payload", {"erased": False})), {}
    yield "format_bad_links", T.linked_receipt(links={"trace_id": "0" * 32, "parent_ref": "has space", "artifact_ref": "AB",
                                                      "subject_ref": None, "verdict": "maybe"}), {}

    # payload / content
    yield "no_payload", mutated(lambda r: r.pop("payload")), {}
    yield "erased_payload", mutated(lambda r: r.__setitem__("payload", {"erased": True})), {}
    yield "decimal_in_payload", mutated(lambda r: r["payload"]["data"].__setitem__("party_size", 4.5)), {}
    yield "decimal_1_0_in_payload", mutated(lambda r: r["payload"]["data"].__setitem__("party_size", 1.0)), {"text_only": True}
    yield "nan_in_payload", mutated(lambda r: r["payload"]["data"].__setitem__("party_size", float("nan"))), {"text_only": True}
    yield "big_integer_payload", T.make_receipt({"n": 2 ** 64 + 1, "m": -(2 ** 70)}), {"text_only": True}
    yield "non_ascii_payload", T.make_receipt({
        "name": "Café ñ \U0001f600", "￿": 1, "\U0001f600": 2, "a b": "x\u007fy", "ctrl": "\u0001\t\"\\/",
        "nested": {"z": [1, True, None, "é"], "a": {}},
    }), {}
    yield "lone_surrogate_in_payload", mutated(lambda r: r["payload"]["data"].__setitem__("s", "\ud800")), {}

    # links (Task 34) and artifact links (Task 35)
    yield "links_ok", T.linked_receipt(), {}
    yield "links_trace_mismatch", T.linked_receipt(links=dict(T.LINKS, trace_id=T.OTHER_TRACE_ID)), {}
    yield "links_parent_ref_null", T.linked_receipt(links=dict(T.LINKS, parent_ref=None)), {}
    links_no_payload = T.linked_receipt()
    del links_no_payload["payload"]
    yield "links_without_payload", links_no_payload, {}
    yield "links_trace_not_an_object", T.linked_receipt(data={"n": 1, "trace": 5}), {}
    tampered_links = T.linked_receipt()
    tampered_links["payload"]["data"]["n"] = 2
    yield "links_with_failed_commitment", tampered_links, {}
    yield "artifact_produced_ok", T.artifact_receipt("artifact.produced", T.PRODUCED, artifact_ref=T.ART), {}
    yield "artifact_produced_mismatch", T.artifact_receipt("artifact.produced", T.PRODUCED, artifact_ref=T.NEW_ART), {}
    yield "decision_changed_ok", T.artifact_receipt(
        "decision.reviewed", T.CHANGED, artifact_ref=T.NEW_ART, subject_ref=T.SUBJ, verdict="changed"), {}
    yield "decision_approved_with_changed_ref", T.artifact_receipt(
        "decision.reviewed", dict(T.APPROVED, changed_artifact_ref=T.NEW_ART), subject_ref=T.SUBJ, verdict="approved"), {}

    # passkey approvals (Task 17)
    yield "approval_es256_ok", T.approval_receipt(T.approval_data("ES256")), {}
    yield "approval_eddsa_ok", T.approval_receipt(T.approval_data("EdDSA")), {}
    yield "approval_wrong_challenge", T.approval_receipt(T.approval_data("ES256", challenge="x")), {}
    yield "approval_user_not_verified", T.approval_receipt(T.approval_data("EdDSA", flags=0x01)), {}
    yield "approval_user_not_present", T.approval_receipt(T.approval_data("EdDSA", flags=0x04)), {}
    yield "approval_not_webauthn_get", T.approval_receipt(T.approval_data("EdDSA", client_type="webauthn.create")), {}
    yield "approval_unsupported_algorithm", T.approval_receipt(dict(T.approval_data("ES256"), algorithm="ES384")), {}
    yield "approval_algorithm_int", T.approval_receipt(dict(T.approval_data("ES256"), algorithm=5)), {}
    yield "approval_algorithm_with_quote", T.approval_receipt(dict(T.approval_data("ES256"), algorithm="it's é\n")), {}
    yield "approval_bad_base64url", T.approval_receipt(dict(T.approval_data("EdDSA"), signature="!!")), {}
    no_nonce = T.approval_data("EdDSA")
    del no_nonce["nonce"]
    yield "approval_missing_field", T.approval_receipt(no_nonce), {}
    yield "approval_wrong_key_type", T.approval_receipt(dict(T.approval_data("EdDSA"), algorithm="ES256")), {}
    yield "approval_ed25519_key_for_es256", T.approval_receipt(dict(T.approval_data("ES256"), algorithm="EdDSA")), {}
    bad_sig = T.approval_data("ES256")
    raw = bytearray(T.base64.urlsafe_b64decode(bad_sig["signature"] + "=" * (-len(bad_sig["signature"]) % 4)))
    raw[-1] ^= 0x01
    bad_sig["signature"] = T._b64u(bytes(raw))
    yield "approval_bad_signature", T.approval_receipt(bad_sig), {}
    yield "approval_not_a_passkey_payload", T.approval_receipt({"note": "approved by email"}), {}
    yield "approval_approver_mismatch", T.approval_receipt(T.approval_data("EdDSA"), actor="user:usr_ffffffffffffffff"), {}

    # bigger trees
    leaves = [({"event_id": "bbbbbbbb-0000-4000-8000-00000000000%d" % i, "seq": i + 1}, {"i": i}, "%02x" % (i + 1) * 32)
              for i in range(5)]
    five = T.make_log_receipts(leaves)
    yield "five_leaf_log_leaf_4", five[4], {}
    yield "five_leaf_log_leaf_2", five[2], {}
    granted, booking = T.make_log_receipts([T.GRANTED_LEAF, T.BOOKING_LEAF])
    yield "mandate_granted_receipt", granted, {}
    yield "booking_citing_a_mandate", booking, {}

    # anchors (Ledger v2, Task 10)
    yield "anchor_offline", T._anchored(), {}
    yield "anchor_timestamp_only", T._anchored(network=False), {}
    yield "anchor_chain_only", T._anchored(token=False), {}

    def wrong_root(r):
        r["anchor"]["batch_root"] = T.node_hash(bytes.fromhex(T.OTHER_LEAF), bytes.fromhex(T.OTHER_LEAF)).hex()

    bad_root = T._anchored()
    wrong_root(bad_root)
    yield "anchor_bad_batch_proof", bad_root, {}
    yield "anchor_rpc_ok", T._anchored(), {"rpc": {}}
    yield "anchor_rpc_contract_ok", T._anchored(), {"rpc": {}, "anchor_contract": T.CONTRACT}
    yield "anchor_rpc_contract_mismatch", T._anchored(), {"rpc": {}, "anchor_contract": "0x" + "99" * 20}
    yield "anchor_rpc_wrong_chain", T._anchored(), {"rpc": {"chain_id": 8453}}
    yield "anchor_rpc_reverted", T._anchored(), {"rpc": {"status": "0x0"}}
    yield "anchor_rpc_wrong_block", T._anchored(), {"rpc": {"block": 123457}}
    yield "anchor_rpc_event_root", T._anchored(), {"rpc": {"event_root": "ab" * 32}}
    yield "anchor_rpc_event_batch", T._anchored(), {"rpc": {"event_batch": 8}}
    yield "anchor_rpc_stored_root", T._anchored(), {"rpc": {"stored_root": "ab" * 32}}
    yield "anchor_rpc_not_found", T._anchored(), {"rpc": {"found": False}}
    yield "anchor_rpc_unreachable", T._anchored(), {"rpc": {"boom": "OSError"}}
    yield "anchor_rpc_timestamp_only_not_queried", T._anchored(network=False), {"rpc": {}}


def build() -> list:
    out = []
    for name, receipt, opts in cases():
        trusted = opts.get("trusted_keys")
        rpc = opts.get("rpc")
        contract = opts.get("anchor_contract")
        text = json.dumps(receipt, ensure_ascii=True)
        # verify what was serialized, read back like the CLI reads a file
        parsed = json.loads(text, object_pairs_hook=_no_duplicates)
        expected = run_python(parsed, trusted, rpc, contract)
        out.append({
            "name": name, "receipt_text": text, "trusted_keys": trusted, "rpc": rpc, "anchor_contract": contract,
            "text_only": bool(opts.get("text_only")), "expected": expected,
        })
    return out


def _no_duplicates(pairs):
    seen = set()
    for key, _ in pairs:
        if key in seen:
            raise ValueError("duplicate key %r" % key)
        seen.add(key)
    return dict(pairs)


def check() -> int:
    data = json.loads(OUT.read_text(encoding="utf-8"))
    bad = 0
    for case in data["cases"]:
        receipt = json.loads(case["receipt_text"], object_pairs_hook=_no_duplicates)
        got = run_python(receipt, case["trusted_keys"], case["rpc"], case["anchor_contract"])
        if got != case["expected"]:
            bad += 1
            print("MISMATCH", case["name"])
    print("%d cases, %d mismatches" % (len(data["cases"]), bad))
    return 1 if bad else 0


if __name__ == "__main__":
    if "--check" in sys.argv:
        sys.exit(check())
    built = build()
    doc = {
        "note": "Generated by make_ledger_fixtures.py from the Python SDK test helpers; expected = Python verify_receipt.",
        "rpc_url": RPC_URL, "contract": T.CONTRACT, "anchorer": T.ANCHORER, "root_anchored_topic": verify_module.ROOT_ANCHORED_TOPIC,
        "cases": built,
    }
    OUT.write_text(json.dumps(doc, indent=1, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n")
    passed = sum(1 for c in built if c["expected"]["ok"])
    print("wrote %d cases (%d ok, %d failed) to %s" % (len(built), passed, len(built) - passed, OUT.name))
