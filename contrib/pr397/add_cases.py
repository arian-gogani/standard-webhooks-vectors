"""Additions to spec/test-vectors/generate.py, in that file's own idiom.

Run `python3 add_cases.py` to produce vectors_patched.json next to
vectors_orig.json, then diff the two: the only change must be added cases.

Two groups, deliberately separated because they carry different risk:

  SAFE      Both readings of a collision are accepted by every implementation
            today, so these document current behaviour and should pass as-is.

  PROBING   These may fail a current reference library. If they do, that is a
            finding to raise before merging a fixture, not something to slip
            into CI. Flagged rather than mixed in.
"""

import base64
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

# Verbatim from their generate.py
NOW = 1_700_000_000
SECRET = bytes(range(32))
OTHER_SECRET = bytes(range(100, 132))
KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64)))
OLD_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(64, 96)))
ENDPOINT = "ep_conformance"
BODY = '{"type":"contact.created","data":{"id":"example"}}'


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def public_key(key: Ed25519PrivateKey) -> str:
    return "whpk_" + b64(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


# The only change to their two helpers: msg_id becomes a parameter, so a
# signature can be produced over a message id other than the default. Their
# existing calls keep working unchanged because the default is "msg_1".
def v1(timestamp: int = NOW, body: str = BODY, key: bytes = SECRET, msg_id: str = "msg_1") -> str:
    content = f"{msg_id}.{timestamp}.".encode() + body.encode()
    return "v1," + b64(hmac.new(key, content, hashlib.sha256).digest())


def v2a(
    timestamp: int = NOW,
    body: str = BODY,
    key: Ed25519PrivateKey = KEY,
    endpoint: str = ENDPOINT,
    msg_id: str = "msg_1",
) -> str:
    content = f"{endpoint}.{msg_id}.{timestamp}.".encode() + body.encode()
    return "v2a," + b64(key.sign(hashlib.sha256(content).digest()))


# --------------------------------------------------------------------------
# The signed-content collision (standard-webhooks#406)
# --------------------------------------------------------------------------
#
# Signed content is msg_id + "." + timestamp + "." + body, with no length
# prefix and nothing forbidding "." inside msg_id. One byte string therefore
# reads as two different (msg_id, timestamp, body) triples, and a single
# signature authenticates both. Both timestamps sit inside the five-minute
# window, so neither case is rejected on tolerance.

COLLISION_TS_A = NOW - 60
COLLISION_TS_B = NOW + 60
COLLISION_BODY_B = BODY
COLLISION_BODY_A = f"{COLLISION_TS_B}.{COLLISION_BODY_B}"
COLLISION_MSG_A = "msg_1"
COLLISION_MSG_B = f"{COLLISION_MSG_A}.{COLLISION_TS_A}"


def _symmetric_content(msg_id: str, timestamp: int, body: str) -> bytes:
    return f"{msg_id}.{timestamp}.".encode() + body.encode()


def _asymmetric_content(endpoint: str, msg_id: str, timestamp: int, body: str) -> bytes:
    return f"{endpoint}.{msg_id}.{timestamp}.".encode() + body.encode()


# The construction is asserted, not assumed. If a future edit breaks the
# collision these assertions fail at generation time rather than silently
# emitting two unrelated cases.
assert _symmetric_content(COLLISION_MSG_A, COLLISION_TS_A, COLLISION_BODY_A) == _symmetric_content(
    COLLISION_MSG_B, COLLISION_TS_B, COLLISION_BODY_B
), "v1 collision construction is wrong"

assert _asymmetric_content(ENDPOINT, COLLISION_MSG_A, COLLISION_TS_A, COLLISION_BODY_A) == _asymmetric_content(
    ENDPOINT, COLLISION_MSG_B, COLLISION_TS_B, COLLISION_BODY_B
), "v2a collision construction is wrong"

V1_COLLISION_SIGNATURE = v1(COLLISION_TS_A, COLLISION_BODY_A, msg_id=COLLISION_MSG_A)
V2A_COLLISION_SIGNATURE = v2a(COLLISION_TS_A, COLLISION_BODY_A, msg_id=COLLISION_MSG_A)

assert V1_COLLISION_SIGNATURE == v1(
    COLLISION_TS_B, COLLISION_BODY_B, msg_id=COLLISION_MSG_B
), "the one v1 signature must cover both readings"

LARGE_BODY = '{"items":[' + ",".join(f'{{"i":{i}}}' for i in range(500)) + "]}"


def build(cases: list[dict[str, Any]]) -> None:
    symmetric = {"secret": "whsec_" + b64(SECRET)}
    asymmetric = {"endpoint_id": ENDPOINT, "public_keys": [public_key(KEY)]}

    def case(
        name: str,
        scheme: str,
        signature: str,
        expect: str,
        *,
        timestamp: int = NOW,
        body: str = BODY,
        msg_id: str = "msg_1",
        verifier: dict[str, Any] | None = None,
        missing: str | None = None,
        rename: dict[str, str] | None = None,
    ) -> None:
        headers = {
            "webhook-id": msg_id,
            "webhook-timestamp": str(timestamp),
            "webhook-signature": signature,
        }
        if missing is not None:
            del headers[missing]
        if rename is not None:
            headers = {rename.get(k, k): v for k, v in headers.items()}
        cases.append(
            {
                "id": f"{scheme}/{name}",
                "scheme": scheme,
                "verifier": verifier or (symmetric if scheme == "v1" else asymmetric),
                "body": body,
                "headers": headers,
                "expect": expect,
            }
        )

    # ---- SAFE: documents current behaviour (standard-webhooks#406) ----
    case(
        "signed-content-collision-as-signed",
        "v1",
        V1_COLLISION_SIGNATURE,
        "accept",
        timestamp=COLLISION_TS_A,
        body=COLLISION_BODY_A,
        msg_id=COLLISION_MSG_A,
    )
    case(
        "signed-content-collision-reparsed",
        "v1",
        V1_COLLISION_SIGNATURE,
        "accept",
        timestamp=COLLISION_TS_B,
        body=COLLISION_BODY_B,
        msg_id=COLLISION_MSG_B,
    )
    case(
        "signed-content-collision-as-signed",
        "v2a",
        V2A_COLLISION_SIGNATURE,
        "accept",
        timestamp=COLLISION_TS_A,
        body=COLLISION_BODY_A,
        msg_id=COLLISION_MSG_A,
    )
    case(
        "signed-content-collision-reparsed",
        "v2a",
        V2A_COLLISION_SIGNATURE,
        "accept",
        timestamp=COLLISION_TS_B,
        body=COLLISION_BODY_B,
        msg_id=COLLISION_MSG_B,
    )

    # ---- PROBING: may fail a current library; raise before merging ----
    case("non-numeric-timestamp", "v1", v1(), "reject", rename={}, timestamp=NOW)
    cases[-1]["headers"]["webhook-timestamp"] = "not-a-timestamp"

    case("empty-signature-header", "v1", "", "reject")
    case("large-body", "v1", v1(body=LARGE_BODY), "accept", body=LARGE_BODY)
    case(
        "mixed-case-header-names",
        "v1",
        v1(),
        "accept",
        rename={
            "webhook-id": "Webhook-Id",
            "webhook-timestamp": "Webhook-Timestamp",
            "webhook-signature": "Webhook-Signature",
        },
    )
    case("unparsable-base64-signature", "v2a", "v2a,!!!!not-base64!!!!", "reject")
    case("wrong-length-signature", "v2a", "v2a," + b64(b"\x11" * 63), "reject")
    case("unparsable-then-valid", "v2a", f"v2a,???? {v2a()}", "accept")


def main() -> None:
    here = Path(__file__).parent
    original = json.loads((here / "vectors_pr397_base.json").read_text(encoding="utf-8"))
    cases = list(original["cases"])
    before = len(cases)
    build(cases)
    original["cases"] = cases
    (here / "vectors_patched.json").write_text(
        json.dumps(original, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(f"cases: {before} -> {len(cases)} ({len(cases) - before} added)")
    print()
    print("collision proof:")
    print("  signed content (both readings):")
    print("   ", _symmetric_content(COLLISION_MSG_A, COLLISION_TS_A, COLLISION_BODY_A).decode())
    print(f"  reading A: id={COLLISION_MSG_A!r} ts={COLLISION_TS_A} body={COLLISION_BODY_A!r}")
    print(f"  reading B: id={COLLISION_MSG_B!r} ts={COLLISION_TS_B} body={COLLISION_BODY_B!r}")
    print("  one v1 signature covers both:", V1_COLLISION_SIGNATURE)
    print("  sha256 of signed content:",
          hashlib.sha256(_symmetric_content(COLLISION_MSG_A, COLLISION_TS_A, COLLISION_BODY_A)).hexdigest()[:32])


if __name__ == "__main__":
    main()
