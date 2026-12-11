"""AI Ledger: the independent receipt verifier, and the capture SDK (`LedgerClient`).

The verifier (verify, canonical, merkle) never imports the capture client: the client, which talks to the
network, loads only when one of its names is used.
"""
from .envelope import new_trace_id
from .verify import VerifyReport, VerifyStep, verify_mandate, verify_receipt

_CLIENT_NAMES = (
    "LedgerClient", "LedgerSession", "LedgerError", "LedgerUnavailable", "LedgerNotInitialized",
    "ReceiptNotFound", "ReceiptNotReady", "init_store",
)

__all__ = ["verify_receipt", "verify_mandate", "VerifyReport", "VerifyStep", "new_trace_id", *_CLIENT_NAMES]


def __getattr__(name: str):
    if name in _CLIENT_NAMES:
        from . import client

        return getattr(client, name)
    raise AttributeError("module %r has no attribute %r" % (__name__, name))
