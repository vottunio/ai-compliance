"""`vottun-ledger verify-checkpoints checkpoints.json --keys public_keys.json` (an audit pack's checkpoints),
`vottun-ledger verify receipt.json [--mandate-receipt mandate.json] [--rpc URL [--anchor-contract ADDRESS]]
[--trusted-key KEY_ID ...]`
and `vottun-ledger init --activation-id ID --store PATH [--key-file PATH] [--base-url URL]`.

`verify` works offline; only with `--rpc` (and a receipt anchored on a chain) does it query that RPC. `init` (capture SDK) creates the local store, generates the emitter key in a file only its
owner can read and registers the public key with the Ledger; the API key comes ONLY from the
VOTTUN_LEDGER_API_KEY environment variable, never from an argument. The capture client (and httpx) load only
for `init`.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, List, Optional, Tuple

from .verify import VerifyReport, verify_checkpoints, verify_mandate, verify_receipt


class DuplicateKeyError(ValueError):
    """The same key appears twice in one JSON object: parsers disagree on which value wins."""


def _no_duplicates(pairs: List[Tuple[str, Any]]) -> dict:
    seen = set()
    for key, _ in pairs:
        if key in seen:
            raise DuplicateKeyError("duplicate key %r in the receipt" % key)
        seen.add(key)
    return dict(pairs)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vottun-ledger", description="Verify AI Ledger receipts without Vottun.")
    sub = parser.add_subparsers(dest="command", required=True)
    v = sub.add_parser("verify", help="verify a receipt file")
    v.add_argument("receipt", help="path to the receipt JSON")
    v.add_argument(
        "--mandate-receipt", default=None, metavar="FILE",
        help="receipt (with payload) of the mandate.granted event the receipt cites; checks that mandate",
    )
    v.add_argument(
        "--rpc", default=None, metavar="URL",
        help="RPC of the anchor's network: compares batch_root with the RootAnchored event and rootOf of the contract",
    )
    v.add_argument(
        "--anchor-contract", default=None, metavar="ADDRESS",
        help="LedgerAnchor address Vottun publishes for that network; with --rpc it must be the contract that anchored",
    )
    v.add_argument(
        "--trusted-key", action="append", default=None, metavar="KEY_ID",
        help="key id published by Vottun; repeat for several. Without it the keys are not compared",
    )
    c = sub.add_parser(
        "verify-checkpoints",
        help="verify the checkpoints.json of an audit pack (log-key signatures and consistency proof)",
    )
    c.add_argument("checkpoints", help="path to checkpoints.json")
    c.add_argument("--keys", required=True, metavar="FILE", help="public_keys.json of the pack (Vottun's published keys)")
    i = sub.add_parser(
        "init", help="create the capture store, generate the emitter key and register it",
        description="The API key is read from the %s environment variable." % API_KEY_ENV,
    )
    i.add_argument("--activation-id", required=True, help="the activation the events belong to (uuid)")
    i.add_argument("--store", required=True, metavar="PATH", help="the local SQLite store to create or reuse")
    i.add_argument("--key-file", default=None, metavar="PATH", help="where the emitter key goes (default: PATH.key)")
    i.add_argument("--base-url", default=None, help="the Ledger API (default: https://app.aiact50.com)")
    return parser


API_KEY_ENV = "VOTTUN_LEDGER_API_KEY"


def _init(args: argparse.Namespace) -> int:
    api_key = os.environ.get(API_KEY_ENV, "").strip()
    if not api_key:
        print("set the API key in the %s environment variable (it is never taken as an argument)" % API_KEY_ENV,
              file=sys.stderr)
        return 2
    from . import client  # the capture client talks to the network; only `init` loads it

    try:
        result = client.init_store(
            api_key, args.activation_id, args.store, key_path=args.key_file,
            base_url=args.base_url or client.DEFAULT_BASE_URL,
        )
    except (client.LedgerError, ValueError) as exc:
        print("init failed: %s" % exc, file=sys.stderr)
        return 1
    print("key_id           %s" % result["key_id"])
    print("public_key       %s" % result["public_key"])
    print("key_file         %s" % result["key_path"])
    print("activation_id    %s" % result["activation_id"])
    print("log_ref          %s" % result["log_ref"])
    print("deployment_mode  %s" % result["deployment_mode"])
    return 0


def result_line(report: VerifyReport) -> str:
    """ok means no step failed; what was not checked is named so that ok is not read as more than it is."""
    if not report.ok:
        return "RESULT: FAILED"
    if report.not_checked:
        return "RESULT: ok (not checked: %s)" % ", ".join(report.not_checked)
    return "RESULT: ok"


_UNREADABLE = object()


def _read(path: str) -> Any:
    """The JSON in `path`; _UNREADABLE (and a message on stderr) if it cannot be read."""
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            return json.load(fh, object_pairs_hook=_no_duplicates)
    except DuplicateKeyError as exc:
        print("%s: %s" % (path, exc), file=sys.stderr)
    except (OSError, ValueError) as exc:  # ValueError covers bad JSON and bad UTF-8
        print("cannot read a receipt from %s: %s" % (path, exc.__class__.__name__), file=sys.stderr)
    return _UNREADABLE


def _printable(text: str) -> str:
    """Text the console can show: characters its encoding lacks are escaped, not a crash."""
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    return text.encode(encoding, "backslashreplace").decode(encoding)


def _mandate_lines(report: VerifyReport, mandate_receipt: Any) -> List[str]:
    """What the mandate says (version, limits, approver, justification), and whether that was verified."""
    payload = mandate_receipt.get("payload") if isinstance(mandate_receipt, dict) else None
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict):
        return []
    checked = {s.name: s.status for s in report.steps}
    verified = all(checked.get(n) == "pass" for n in ("mandate_payload", "mandate_type", "mandate_log", "mandate_order", "mandate_ref"))
    return [
        "mandate (%s): version %s, approver %s" % (
            "verified" if verified else "NOT verified", data.get("version"), data.get("approver"),
        ),
        "  limits: %s" % json.dumps(data.get("limits"), sort_keys=True, ensure_ascii=False),
        "  justification: %s" % data.get("justification"),
    ]


def _verify_checkpoints(args: argparse.Namespace) -> int:
    checkpoints = _read(args.checkpoints)
    if checkpoints is _UNREADABLE:
        return 1
    keys = _read(args.keys)
    if keys is _UNREADABLE:
        return 1
    report = verify_checkpoints(checkpoints, keys)
    width = max([22] + [len(st.name) + 1 for st in report.steps])
    for step in report.steps:
        print("%-*s %-12s %s" % (width, step.name, step.status, step.detail))
    print(result_line(report))
    return 0 if report.ok else 1


def main(argv: Optional[List[str]] = None) -> int:
    parser = _parser()
    args, unknown = parser.parse_known_args(argv)
    if unknown:  # never echoed: a mistyped `--api-key KEY` must not print the key
        parser.error("%d unrecognized argument(s), not shown; the API key is read only from %s" % (len(unknown), API_KEY_ENV))
    if args.command == "init":
        return _init(args)
    if args.command == "verify-checkpoints":
        return _verify_checkpoints(args)
    receipt = _read(args.receipt)
    if receipt is _UNREADABLE:
        return 1
    mandate_receipt = None
    if args.mandate_receipt is not None:
        mandate_receipt = _read(args.mandate_receipt)
        if mandate_receipt is _UNREADABLE:
            return 1
        report = verify_mandate(receipt, mandate_receipt, trusted_keys=args.trusted_key)
    else:
        report = verify_receipt(
            receipt, rpc_url=args.rpc, trusted_keys=args.trusted_key, anchor_contract=args.anchor_contract,
        )
    width = max([22] + [len(s.name) + 1 for s in report.steps])
    for step in report.steps:
        print("%-*s %-12s %s" % (width, step.name, step.status, step.detail))
    if args.mandate_receipt is not None:
        for line in _mandate_lines(report, mandate_receipt):
            print(_printable(line))
    print(result_line(report))
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
