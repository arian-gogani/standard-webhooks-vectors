#!/usr/bin/env python3
"""Runner for the OFFICIAL standardwebhooks Python reference library.

Loads the corpus, verifies every vector with the official library, and emits
the runner protocol (one JSON line per vector), so verify.py --compare can
measure agreement between the reference implementation and this corpus.

    ../../../.venv/bin/python run.py

The clock is monkeypatched to each vector's `now`, the same technique the
reference repo's own shared-vector loader uses, so no vector's verdict
depends on the wall clock.

Verdict mapping is deliberately three-way even though the protocol has two:
a WebhookVerificationError is a clean FAIL, while any other exception is a
FAIL whose class records the exception type (error:TypeName). Rejecting
malformed input and crashing on malformed input are different findings, and
folding them together would hide the second kind.
"""

from __future__ import annotations

import base64
import json
import os
import sys
from datetime import datetime, timezone, tzinfo

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))

import standardwebhooks.webhooks as swmod  # noqa: E402
from standardwebhooks.webhooks import (  # noqa: E402
    Webhook,
    WebhookAsymmetric,
    WebhookVerificationError,
)

CORPUS = json.load(open(os.path.join(ROOT, "vectors.json"), encoding="utf-8"))

_fixed_now = {"ts": 0}


class _FixedDatetime(datetime):
    @classmethod
    def now(cls, tz: tzinfo | None = None) -> "_FixedDatetime":
        return cls.fromtimestamp(_fixed_now["ts"], tz=tz)


swmod.datetime = _FixedDatetime


def decode_payload(vector: dict) -> bytes:
    if vector.get("payload_encoding", "utf8") == "base64":
        return base64.b64decode(vector["payload"])
    return vector["payload"].encode("utf-8")


def build_verifier(vector: dict):
    consumer = vector["consumer"]
    if consumer["scheme"] == "symmetric":
        return Webhook(CORPUS["keys"][consumer["secret_ref"]]["whsec"])
    return WebhookAsymmetric(
        consumer["endpoint_id"],
        [CORPUS["keys"][ref]["whpk"] for ref in consumer["public_key_refs"]],
    )


def recompute(vector: dict) -> dict:
    """Producer-side check: re-sign symmetric produced_by entries with the
    official library's own sign(). Asymmetric entries need the private key
    and the official library exposes no seed-based signer, so they are
    omitted; the compare harness skips missing entries."""
    out = {}
    headers = vector["headers"]
    msg_id = headers.get("webhook-id") or headers.get("Webhook-Id") or ""
    timestamp = headers.get("webhook-timestamp") or headers.get("Webhook-Timestamp") or ""
    for index, entry in enumerate(vector["signature_entries"]):
        produced = entry.get("produced_by")
        if not produced or produced["scheme"] != "symmetric":
            continue
        wh = Webhook(CORPUS["keys"][produced["key_ref"]]["whsec"])
        sign_ts = datetime.fromtimestamp(
            int(produced.get("timestamp", timestamp)), tz=timezone.utc
        )
        payload = (
            produced["payload"].encode("utf-8")
            if "payload" in produced
            else decode_payload(vector)
        )
        try:
            out[str(index)] = wh.sign(produced.get("msg_id", msg_id), sign_ts, payload)
        except Exception as exc:  # noqa: BLE001 - a signing crash is a result
            out[str(index)] = f"SIGN_ERROR:{type(exc).__name__}"
    return out


def main() -> None:
    for vector in CORPUS["vectors"]:
        _fixed_now["ts"] = vector["now"]
        try:
            wh = build_verifier(vector)
            wh.verify(decode_payload(vector), vector["headers"], json_parse=False)
            verdict, cls = "PASS", "ok"
        except WebhookVerificationError:
            verdict, cls = "FAIL", "signature_mismatch"
        except Exception as exc:  # noqa: BLE001 - the exception type IS the finding
            verdict, cls = "FAIL", f"error:{type(exc).__name__}"
        sys.stdout.write(
            json.dumps(
                {
                    "id": vector["id"],
                    "verdict": verdict,
                    "class": cls,
                    "recomputed": recompute(vector),
                }
            )
            + "\n"
        )


if __name__ == "__main__":
    main()
