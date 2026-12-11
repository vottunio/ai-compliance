"""verify_consistency (RFC 6962/9162) and `vottun-ledger verify-checkpoints`. Fixtures are built here with the SDK's
own hash helpers: a reference Merkle tree (RFC 6962 MTH and PROOF) and Ed25519-signed checkpoints."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import List

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vottun_compliance.ledger.canonical import canonical_bytes, leaf_hash, node_hash
from vottun_compliance.ledger.cli import main
from vottun_compliance.ledger.merkle import verify_consistency

LEAVES = [leaf_hash(b"event-%d" % i) for i in range(11)]


def split(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(leaves: List[bytes]) -> bytes:
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    k = split(len(leaves))
    return node_hash(mth(leaves[:k]), mth(leaves[k:]))


def proof(m: int, leaves: List[bytes], complete: bool = True) -> List[bytes]:
    n = len(leaves)
    if m == n:
        return [] if complete else [mth(leaves)]
    k = split(n)
    if m <= k:
        return proof(m, leaves[:k], complete) + [mth(leaves[k:])]
    return proof(m - k, leaves[k:], False) + [mth(leaves[:k])]


@pytest.mark.parametrize("old,new", [(1, 2), (3, 7), (4, 8), (5, 11), (7, 11), (8, 11), (1, 11)])
def test_verify_consistency_valid(old, new):
    old_root, new_root = mth(LEAVES[:old]), mth(LEAVES[:new])
    path = proof(old, LEAVES[:new])
    assert verify_consistency(old, new, old_root, new_root, path)
    assert verify_consistency(new, new, new_root, new_root, [])


def test_verify_consistency_rejects_tampered_root():
    old_root, new_root = mth(LEAVES[:3]), mth(LEAVES[:7])
    path = proof(3, LEAVES[:7])
    flipped = bytes([old_root[0] ^ 1]) + old_root[1:]
    assert not verify_consistency(3, 7, flipped, new_root, path)
    assert not verify_consistency(3, 7, old_root, flipped, path)
    assert not verify_consistency(3, 7, old_root, new_root, [bytes(32)] + path[1:])
    assert not verify_consistency(3, 7, old_root, new_root, path[:-1])
    assert not verify_consistency(3, 7, old_root, new_root, [])
    assert not verify_consistency(7, 3, new_root, old_root, path)
    assert not verify_consistency(3, 3, old_root, new_root, [])


# --- CLI ----------------------------------------------------------------------

LOG_REF = "lg_" + "ab" * 8


def make_files(tmp_path: Path, sizes=(3, 7)):
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    key_id = hashlib.sha256(bytes.fromhex(public)).hexdigest()[:16]
    cps, prev = [], None
    for i, size in enumerate(sizes):
        root = mth(LEAVES[:size]).hex()
        body = {"v": 1, "log_ref": LOG_REF, "tree_size": size, "root_hash": root, "previous_root_hash": prev,
                "signed_at": "2026-11-1%dT10:00:00.000Z" % (i + 1)}
        cps.append({**body, "key_id": key_id, "public_key": public,
                    "signature": key.sign(canonical_bytes(body)).hex()})
        prev = root
    data = {"log_ref": LOG_REF, "checkpoints": cps, "consistency_proof": None, "consistency_note": None}
    if len(cps) >= 2:
        data["consistency_proof"] = {
            "old_size": sizes[0], "new_size": sizes[-1], "old_root_hash": cps[0]["root_hash"],
            "new_root_hash": cps[-1]["root_hash"], "path": [p.hex() for p in proof(sizes[0], LEAVES[:sizes[-1]])],
        }
    keys = {"keys": [{"key_id": key_id, "kind": "log", "algorithm": "ed25519", "public_key": public,
                      "valid_from": "2026-01-01T00:00:00+00:00", "revoked_at": None}]}
    return data, keys


def run(tmp_path: Path, data, keys, capsys):
    cp, kf = tmp_path / "checkpoints.json", tmp_path / "public_keys.json"
    cp.write_text(json.dumps(data), encoding="utf-8")
    kf.write_text(json.dumps(keys), encoding="utf-8")
    code = main(["verify-checkpoints", str(cp), "--keys", str(kf)])
    return code, capsys.readouterr().out


def test_verify_checkpoints_cli_ok_and_failed(tmp_path, capsys):
    data, keys = make_files(tmp_path)
    code, out = run(tmp_path, data, keys, capsys)
    assert code == 0 and out.strip().splitlines()[-1] == "RESULT: ok", out
    assert "consistency" in out and "pass" in out

    # a tampered path
    bad = copy.deepcopy(data)
    bad["consistency_proof"]["path"][0] = "00" * 32
    code, out = run(tmp_path, bad, keys, capsys)
    assert code == 1 and out.strip().splitlines()[-1] == "RESULT: FAILED", out

    # a tampered checkpoint signature
    bad = copy.deepcopy(data)
    sig = bad["checkpoints"][0]["signature"]
    bad["checkpoints"][0]["signature"] = sig[:-1] + ("0" if sig[-1] != "0" else "1")
    code, out = run(tmp_path, bad, keys, capsys)
    assert code == 1 and "does not verify" in out and "RESULT: FAILED" in out

    # the key is not among the published ones
    code, out = run(tmp_path, data, {"keys": []}, capsys)
    assert code == 1 and "not a published log key" in out

    # a revoked key
    revoked = copy.deepcopy(keys)
    revoked["keys"][0]["revoked_at"] = "2026-11-01T00:00:00+00:00"
    code, out = run(tmp_path, data, revoked, capsys)
    assert code == 1 and "revoked" in out

    # fewer than two checkpoints: signatures verified, proof not_checked, still ok
    one, keys1 = make_files(tmp_path, sizes=(5,))
    code, out = run(tmp_path, one, keys1, capsys)
    assert code == 0 and "not_checked" in out and out.strip().splitlines()[-1].startswith("RESULT: ok"), out

    # unreadable input
    assert main(["verify-checkpoints", str(tmp_path / "missing.json"), "--keys", str(tmp_path / "public_keys.json")]) == 1
