#!/usr/bin/env python3
"""
Generator for the Standard Webhooks conformance corpus.

Writes `vectors.json`. Deterministic: no randomness, no clock reads, no network.
Running this twice produces byte-identical output, so the corpus can be
regenerated and diffed in review.

Zero dependencies. The ed25519 *signer* here is a pure-Python RFC 8032
implementation; the *verifier* lives in verify.py. The two are different
equations (signing builds S = r + H(R,A,M)*a mod q, verification checks
[S]B = R + [k]A'), so the corpus is cross-checked by two independent code
paths rather than one path agreeing with itself.

The signer is additionally pinned to RFC 8032 section 7.1 TEST 1, asserted at
import time. If that assertion fails, nothing else in this file is trustworthy.

    python3 generate.py          # write vectors.json
    python3 verify.py            # confirm every vector self-validates
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from verify import (  # noqa: E402  (path setup must precede this import)
    _BASE,
    _P,
    _Q,
    _modp_inv,
    _point_mul,
    asymmetric_content_hash,
    asymmetric_signed_content,
    ed25519_verify,
    sign_symmetric,
    symmetric_signed_content,
)

CORPUS_VERSION = "1.0.0"
SPEC_VERSION = "1.0.0"

# 2026-01-01T00:00:00Z. Fixed so every vector's `now` is reproducible.
NOW = 1767225600
TOLERANCE = 300


# ==========================================================================
# ed25519 signing, pure Python (RFC 8032 section 5.1.6)
# ==========================================================================


def _point_compress(point) -> bytes:
    zinv = _modp_inv(point[2])
    x = point[0] * zinv % _P
    y = point[1] * zinv % _P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _secret_expand(seed: bytes):
    if len(seed) != 32:
        raise ValueError("ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8   # clear the low three bits and everything above bit 253
    a |= 1 << 254         # set bit 254
    return a, h[32:]


def ed25519_public_key(seed: bytes) -> bytes:
    a, _ = _secret_expand(seed)
    return _point_compress(_point_mul(a, _BASE))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    a, prefix = _secret_expand(seed)
    public_key = _point_compress(_point_mul(a, _BASE))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _Q
    big_r = _point_compress(_point_mul(r, _BASE))
    k = int.from_bytes(hashlib.sha512(big_r + public_key + message).digest(), "little") % _Q
    s = (r + k * a) % _Q
    return big_r + int.to_bytes(s, 32, "little")


def _selftest_rfc8032() -> None:
    """RFC 8032 section 7.1, TEST 1 (empty message)."""
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    want_public = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    want_signature = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a3"
        "3bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    got_public = ed25519_public_key(seed)
    assert got_public == want_public, f"public key mismatch: {got_public.hex()}"
    got_signature = ed25519_sign(seed, b"")
    assert got_signature == want_signature, f"signature mismatch: {got_signature.hex()}"
    assert ed25519_verify(want_public, b"", want_signature), "verifier rejected RFC 8032 TEST 1"


_selftest_rfc8032()


# ==========================================================================
# Key material, derived deterministically from fixed labels
# ==========================================================================


def _derive(label: str) -> bytes:
    return hashlib.sha256(label.encode("utf-8")).digest()


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


SYMMETRIC_REFS = ("symmetric_primary", "symmetric_rotated", "symmetric_foreign")
ASYMMETRIC_REFS = ("asymmetric_primary", "asymmetric_rotated", "asymmetric_foreign")

KEYS: dict = {}
_SECRETS: dict = {}
_SEEDS: dict = {}

for _ref in SYMMETRIC_REFS:
    _raw = _derive(f"standard-webhooks-vectors/{CORPUS_VERSION}/secret/{_ref}")
    _SECRETS[_ref] = _raw
    KEYS[_ref] = {"kind": "symmetric", "whsec": "whsec_" + _b64(_raw)}

for _ref in ASYMMETRIC_REFS:
    _seed = _derive(f"standard-webhooks-vectors/{CORPUS_VERSION}/seed/{_ref}")
    _SEEDS[_ref] = _seed
    KEYS[_ref] = {
        "kind": "asymmetric",
        "whsk": "whsk_" + _b64(_seed),
        "whpk": "whpk_" + _b64(ed25519_public_key(_seed)),
    }

ENDPOINT_ID = "ep_7PqR2"


# ==========================================================================
# Vector construction
# ==========================================================================

VECTORS: list = []


def _entry_symmetric(ref: str, msg_id: str, timestamp: str, payload: bytes) -> str:
    return sign_symmetric(_SECRETS[ref], msg_id, timestamp, payload)


def _entry_asymmetric(ref: str, endpoint_id: str, msg_id: str, timestamp: str, payload: bytes) -> str:
    digest = asymmetric_content_hash(endpoint_id, msg_id, timestamp, payload)
    return "v2a," + _b64(ed25519_sign(_SEEDS[ref], digest))


def _canonical_timestamp(raw: str) -> str | None:
    """Mirror verify.py: parse strictly, then re-serialize from the integer."""
    if not raw:
        return None
    body = raw[1:] if raw[0] in "+-" else raw
    if not body or not body.isdigit() or not body.isascii():
        return None
    return str(int(raw))


def add(
    vector_id: str,
    *,
    scheme: str,
    payload: bytes,
    msg_id: str | None,
    timestamp: str | None,
    entries: list,
    expect: str,
    rejection_class: str | None = None,
    secret_ref: str = "symmetric_primary",
    public_key_refs: tuple = ("asymmetric_primary",),
    endpoint_id: str = ENDPOINT_ID,
    normative: bool = True,
    header_names: tuple = ("webhook-id", "webhook-timestamp", "webhook-signature"),
    signature_header: str | None = None,
    collides_with: str | None = None,
    note: str = "",
    omit: tuple = (),
) -> None:
    """Append one vector.

    `entries` is a list of (value, produced_by_or_None). `produced_by` is set
    only when the entry was produced by a published key and must therefore be
    reproducible by any implementation; verify.py recomputes exactly those.
    """
    id_name, ts_name, sig_name = header_names
    headers: dict = {}
    if "id" not in omit and msg_id is not None:
        headers[id_name] = msg_id
    if "timestamp" not in omit and timestamp is not None:
        headers[ts_name] = timestamp
    if "signature" not in omit:
        headers[sig_name] = (
            signature_header if signature_header is not None
            else " ".join(value for value, _ in entries)
        )

    consumer: dict = {"scheme": scheme, "tolerance_seconds": TOLERANCE}
    if scheme == "symmetric":
        consumer["secret_ref"] = secret_ref
    else:
        consumer["public_key_refs"] = list(public_key_refs)
        consumer["endpoint_id"] = endpoint_id

    # The signed content is only well defined once the timestamp parses, since
    # it is the re-serialized integer that gets signed, not the raw header.
    canonical = _canonical_timestamp(timestamp) if timestamp is not None else None
    signed_content_sha256 = None
    if canonical is not None and msg_id is not None:
        if scheme == "symmetric":
            content = symmetric_signed_content(msg_id, canonical, payload)
        else:
            content = asymmetric_signed_content(endpoint_id, msg_id, canonical, payload)
        signed_content_sha256 = hashlib.sha256(content).hexdigest()

    try:
        payload_text = payload.decode("utf-8")
        payload_encoding = "utf8"
    except UnicodeDecodeError:
        payload_text = _b64(payload)
        payload_encoding = "base64"

    vector: dict = {
        "id": vector_id,
        "note": note,
        "payload": payload_text,
        "payload_encoding": payload_encoding,
        "headers": headers,
        "now": NOW,
        "consumer": consumer,
        "signature_entries": [
            {"value": value, **({"produced_by": produced} if produced else {})}
            for value, produced in entries
        ],
        "signed_content_sha256": signed_content_sha256,
        "expect": expect,
        "normative": normative,
    }
    if rejection_class:
        vector["rejection_class"] = rejection_class
    if collides_with:
        vector["collides_with"] = collides_with
    VECTORS.append(vector)


def sym_produced(ref: str, msg_id: str, timestamp: str, payload: bytes | None = None) -> dict:
    out = {"scheme": "symmetric", "key_ref": ref, "msg_id": msg_id, "timestamp": timestamp}
    if payload is not None:
        out["payload"] = payload.decode("utf-8")
    return out


def asym_produced(
    ref: str, endpoint_id: str, msg_id: str, timestamp: str, payload: bytes | None = None
) -> dict:
    out = {
        "scheme": "asymmetric",
        "key_ref": ref,
        "endpoint_id": endpoint_id,
        "msg_id": msg_id,
        "timestamp": timestamp,
    }
    if payload is not None:
        out["payload"] = payload.decode("utf-8")
    return out


def simple_symmetric(
    vector_id: str,
    *,
    msg_id: str,
    timestamp: str,
    payload: bytes,
    ref: str = "symmetric_primary",
    sign_ref: str | None = None,
    sign_timestamp: str | None = None,
    sign_payload: bytes | None = None,
    expect: str = "PASS",
    rejection_class: str | None = None,
    normative: bool = True,
    note: str = "",
    **kwargs,
) -> None:
    """A one-entry symmetric vector whose entry is produced by a published key."""
    producing_ref = sign_ref or ref
    used_timestamp = sign_timestamp or _canonical_timestamp(timestamp) or timestamp
    used_payload = sign_payload if sign_payload is not None else payload
    value = _entry_symmetric(producing_ref, msg_id, used_timestamp, used_payload)
    # Only claim reproducibility when the entry really is this vector's own
    # published-key signature; a deliberately foreign or tampered entry is not
    # something another implementation should be able to recompute.
    reproducible = producing_ref == ref and expect == "PASS"
    produced = (
        sym_produced(
            producing_ref,
            msg_id,
            used_timestamp,
            used_payload if used_payload != payload else None,
        )
        if reproducible
        else None
    )
    add(
        vector_id,
        scheme="symmetric",
        payload=payload,
        msg_id=msg_id,
        timestamp=timestamp,
        entries=[(value, produced)],
        expect=expect,
        rejection_class=rejection_class,
        secret_ref=ref,
        normative=normative,
        note=note,
        **kwargs,
    )


def simple_asymmetric(
    vector_id: str,
    *,
    msg_id: str,
    timestamp: str,
    payload: bytes,
    sign_ref: str = "asymmetric_primary",
    public_key_refs: tuple = ("asymmetric_primary",),
    expect: str = "PASS",
    rejection_class: str | None = None,
    normative: bool = True,
    note: str = "",
    **kwargs,
) -> None:
    used_timestamp = _canonical_timestamp(timestamp) or timestamp
    value = _entry_asymmetric(sign_ref, ENDPOINT_ID, msg_id, used_timestamp, payload)
    produced = (
        asym_produced(sign_ref, ENDPOINT_ID, msg_id, used_timestamp)
        if expect == "PASS" and sign_ref in public_key_refs
        else None
    )
    add(
        vector_id,
        scheme="asymmetric",
        payload=payload,
        msg_id=msg_id,
        timestamp=timestamp,
        entries=[(value, produced)],
        expect=expect,
        rejection_class=rejection_class,
        public_key_refs=public_key_refs,
        normative=normative,
        note=note,
        **kwargs,
    )


BODY = b'{"type":"invoice.paid","data":{"id":"in_1","amount":2500}}'
TS_FRESH = str(NOW - 60)


# -- 1. Happy paths --------------------------------------------------------

simple_symmetric(
    "symmetric/basic",
    msg_id="msg_2abcDEF",
    timestamp=TS_FRESH,
    payload=BODY,
    note="Baseline symmetric (v1) verification. If an implementation fails this, "
         "nothing else in the corpus will be informative.",
)

simple_asymmetric(
    "asymmetric/basic",
    msg_id="msg_2abcDEF",
    timestamp=TS_FRESH,
    payload=BODY,
    note="Baseline asymmetric (v2a) verification. The signature is ed25519 over "
         "the SHA-256 of the signed content, not over the content itself.",
)


# -- 2. Multiple signature entries (key rotation) --------------------------

_rot_msg = "msg_rotate01"
add(
    "symmetric/rotation-second-entry-matches",
    scheme="symmetric",
    payload=BODY,
    msg_id=_rot_msg,
    timestamp=TS_FRESH,
    entries=[
        (_entry_symmetric("symmetric_foreign", _rot_msg, TS_FRESH, BODY), None),
        (
            _entry_symmetric("symmetric_primary", _rot_msg, TS_FRESH, BODY),
            sym_produced("symmetric_primary", _rot_msg, TS_FRESH),
        ),
    ],
    expect="PASS",
    note="Space-delimited multi-signature header for rotation. The consumer holds "
         "only the second secret, so an implementation that checks just the first "
         "entry fails this vector.",
)

add(
    "asymmetric/rotation-multiple-consumer-keys",
    scheme="asymmetric",
    payload=BODY,
    msg_id=_rot_msg,
    timestamp=TS_FRESH,
    entries=[
        (
            _entry_asymmetric("asymmetric_primary", ENDPOINT_ID, _rot_msg, TS_FRESH, BODY),
            asym_produced("asymmetric_primary", ENDPOINT_ID, _rot_msg, TS_FRESH),
        )
    ],
    expect="PASS",
    public_key_refs=("asymmetric_rotated", "asymmetric_primary"),
    note="One signature, two trusted public keys, and the matching key is second. "
         "The mirror image of the rotation case above.",
)


# -- 3. Unknown version identifiers must be skipped, not fatal -------------

_unk_msg = "msg_unknownver"
add(
    "symmetric/unknown-version-skipped",
    scheme="symmetric",
    payload=BODY,
    msg_id=_unk_msg,
    timestamp=TS_FRESH,
    entries=[
        ("v0," + _b64(b"\x00" * 32), None),
        (
            _entry_symmetric("symmetric_primary", _unk_msg, TS_FRESH, BODY),
            sym_produced("symmetric_primary", _unk_msg, TS_FRESH),
        ),
    ],
    expect="PASS",
    note="Forward compatibility: an entry with an unrecognised version prefix must "
         "be ignored rather than treated as a failure.",
)

add(
    "asymmetric/ignores-symmetric-entry",
    scheme="asymmetric",
    payload=BODY,
    msg_id=_unk_msg,
    timestamp=TS_FRESH,
    entries=[
        (_entry_symmetric("symmetric_primary", _unk_msg, TS_FRESH, BODY), None),
        (
            _entry_asymmetric("asymmetric_primary", ENDPOINT_ID, _unk_msg, TS_FRESH, BODY),
            asym_produced("asymmetric_primary", ENDPOINT_ID, _unk_msg, TS_FRESH),
        ),
    ],
    expect="PASS",
    note="A v1 entry alongside a v2a entry. An asymmetric verifier must not try to "
         "interpret the v1 entry, and must not stop at it.",
)

_only_unk = "msg_onlyunknown"
add(
    "symmetric/only-unknown-version",
    scheme="symmetric",
    payload=BODY,
    msg_id=_only_unk,
    timestamp=TS_FRESH,
    entries=[
        # The MAC is correct; only the version label is wrong. An implementation
        # that matches on the base64 while ignoring the identifier will wrongly pass.
        ("v0," + _entry_symmetric("symmetric_primary", _only_unk, TS_FRESH, BODY).split(",", 1)[1], None)
    ],
    expect="FAIL",
    rejection_class="signature_mismatch",
    note="The MAC bytes are genuinely correct but labelled v0. The version "
         "identifier is part of what must match, so this must be rejected.",
)


# -- 4. Wrong key and tampered payload ------------------------------------

simple_symmetric(
    "symmetric/foreign-key",
    msg_id="msg_foreignkey",
    timestamp=TS_FRESH,
    payload=BODY,
    sign_ref="symmetric_foreign",
    expect="FAIL",
    rejection_class="signature_mismatch",
    note="Well-formed signature under a secret the consumer does not hold.",
)

simple_symmetric(
    "symmetric/tampered-payload",
    msg_id="msg_tampered",
    timestamp=TS_FRESH,
    payload=b'{"type":"invoice.paid","data":{"id":"in_1","amount":9999}}',
    sign_payload=BODY,
    expect="FAIL",
    rejection_class="signature_mismatch",
    note="Signature was issued over amount 2500; the delivered body says 9999.",
)

simple_asymmetric(
    "asymmetric/foreign-key",
    msg_id="msg_foreignkey",
    timestamp=TS_FRESH,
    payload=BODY,
    sign_ref="asymmetric_foreign",
    expect="FAIL",
    rejection_class="signature_mismatch",
    note="Valid ed25519 signature under an untrusted key.",
)


# -- 5. Timestamp tolerance -----------------------------------------------

simple_symmetric(
    "timestamp/at-old-boundary",
    msg_id="msg_oldedge",
    timestamp=str(NOW - TOLERANCE),
    payload=BODY,
    expect="PASS",
    normative=False,
    note="Exactly `tolerance` seconds old. The spec does not state whether the "
         "boundary is inclusive, so this is advisory: verify.py treats it as "
         "inside the window. Disagreement here is a spec gap, not a bug.",
)

simple_symmetric(
    "timestamp/one-second-too-old",
    msg_id="msg_tooold",
    timestamp=str(NOW - TOLERANCE - 1),
    payload=BODY,
    expect="FAIL",
    rejection_class="timestamp_too_old",
    note="One second past the tolerance window. Every implementation must reject.",
)

simple_symmetric(
    "timestamp/at-new-boundary",
    msg_id="msg_newedge",
    timestamp=str(NOW + TOLERANCE),
    payload=BODY,
    expect="PASS",
    normative=False,
    note="Exactly `tolerance` seconds in the future. Advisory for the same reason "
         "as the old boundary.",
)

simple_symmetric(
    "timestamp/one-second-too-new",
    msg_id="msg_toonew",
    timestamp=str(NOW + TOLERANCE + 1),
    payload=BODY,
    expect="FAIL",
    rejection_class="timestamp_too_new",
    note="Future timestamps must be bounded too. An implementation that only "
         "checks for staleness passes everything with a far-future timestamp.",
)


# -- 6. Timestamp parsing and re-serialization ----------------------------
#
# The spec calls webhook-timestamp an "integer unix timestamp" but does not say
# whether the signed content carries the raw header bytes or the re-serialized
# integer. Both reference libraries sign time.Unix(), i.e. the re-serialized
# form, which is what verify.py does. These vectors isolate that choice.

simple_symmetric(
    "timestamp/plus-prefixed",
    msg_id="msg_plusprefix",
    timestamp="+" + TS_FRESH,
    payload=BODY,
    expect="PASS",
    normative=False,
    note="Header reads '+1767225540'. Go's strconv.ParseInt accepts a leading "
         "plus and Python's int() does too, so the value parses; the signature "
         "is then over the re-serialized '1767225540'. An implementation that "
         "echoes the raw header into the signed content computes a different MAC "
         "and fails. This is the sharpest re-serialization divergence in the corpus.",
)

simple_symmetric(
    "timestamp/leading-zeros",
    msg_id="msg_leadingzero",
    timestamp="0" + TS_FRESH,
    payload=BODY,
    expect="PASS",
    normative=False,
    note="Header reads '01767225540'. Same re-serialization question as the "
         "plus-prefixed case, reached through a different lax-parse path.",
)

simple_symmetric(
    "timestamp/whitespace-padded",
    msg_id="msg_wspad",
    timestamp=" " + TS_FRESH,
    payload=BODY,
    sign_timestamp=TS_FRESH,
    expect="FAIL",
    rejection_class="malformed_headers",
    normative=False,
    note="Header has a leading space. Python's int() strips whitespace and would "
         "accept this; Go's ParseInt rejects it. verify.py follows Go and treats "
         "it as malformed. A lax implementation passes this vector instead, which "
         "is a genuine interoperability split, not a defect in either.",
)

simple_symmetric(
    "timestamp/float-form",
    msg_id="msg_floatts",
    timestamp=TS_FRESH + ".0",
    payload=BODY,
    sign_timestamp=TS_FRESH,
    expect="FAIL",
    rejection_class="malformed_headers",
    normative=False,
    note="A float-shaped timestamp. Rejected as a non-integer here. An "
         "implementation parsing with float() accepts it.",
)

simple_symmetric(
    "timestamp/non-numeric",
    msg_id="msg_badts",
    timestamp="not-a-timestamp",
    payload=BODY,
    sign_timestamp=TS_FRESH,
    expect="FAIL",
    rejection_class="malformed_headers",
    note="Must be rejected as malformed before any signature work happens.",
)

simple_symmetric(
    "timestamp/unicode-digits",
    msg_id="msg_unicodets",
    timestamp="１７６７２２５５４０",
    payload=BODY,
    sign_timestamp=TS_FRESH,
    expect="FAIL",
    rejection_class="malformed_headers",
    note="Fullwidth digits. Python's str.isdigit() returns True for these and "
         "int() parses them, so a naive isdigit-then-int parser accepts a "
         "timestamp no other language will. verify.py adds an isascii() guard.",
)


# -- 7. Missing and empty headers -----------------------------------------

simple_symmetric(
    "headers/missing-id",
    msg_id="msg_missingid",
    timestamp=TS_FRESH,
    payload=BODY,
    expect="FAIL",
    rejection_class="malformed_headers",
    omit=("id",),
    note="webhook-id absent.",
)

simple_symmetric(
    "headers/missing-timestamp",
    msg_id="msg_missingts",
    timestamp=TS_FRESH,
    payload=BODY,
    expect="FAIL",
    rejection_class="malformed_headers",
    omit=("timestamp",),
    note="webhook-timestamp absent.",
)

simple_symmetric(
    "headers/missing-signature",
    msg_id="msg_missingsig",
    timestamp=TS_FRESH,
    payload=BODY,
    expect="FAIL",
    rejection_class="malformed_headers",
    omit=("signature",),
    note="webhook-signature absent.",
)

simple_symmetric(
    "headers/empty-signature",
    msg_id="msg_emptysig",
    timestamp=TS_FRESH,
    payload=BODY,
    signature_header="",
    expect="FAIL",
    rejection_class="malformed_headers",
    note="webhook-signature present but empty. Must not be treated as "
         "'no signatures to check, therefore fine'.",
)

simple_symmetric(
    "headers/mixed-case-names",
    msg_id="msg_mixedcase",
    timestamp=TS_FRESH,
    payload=BODY,
    header_names=("Webhook-Id", "Webhook-Timestamp", "Webhook-Signature"),
    expect="PASS",
    note="HTTP field names are case-insensitive (RFC 9110 section 5.1). An "
         "implementation doing an exact-case dictionary lookup fails this.",
)

_ws_msg = "msg_extraspace"
add(
    "headers/signature-extra-whitespace",
    scheme="symmetric",
    payload=BODY,
    msg_id=_ws_msg,
    timestamp=TS_FRESH,
    entries=[
        (
            _entry_symmetric("symmetric_primary", _ws_msg, TS_FRESH, BODY),
            sym_produced("symmetric_primary", _ws_msg, TS_FRESH),
        )
    ],
    signature_header="  " + _entry_symmetric("symmetric_primary", _ws_msg, TS_FRESH, BODY) + "  ",
    expect="PASS",
    normative=False,
    note="Leading, trailing and doubled spaces around a single valid entry. The "
         "spec says space-delimited without specifying folding, so tolerant "
         "splitting is advisory.",
)


# -- 8. Payload byte handling ---------------------------------------------

simple_symmetric(
    "payload/empty",
    msg_id="msg_emptybody",
    timestamp=TS_FRESH,
    payload=b"",
    note="Zero-length body. The signed content is still 'id.timestamp.' and must "
         "be signed and verified normally.",
)

simple_symmetric(
    "payload/utf8-multibyte",
    msg_id="msg_utf8",
    timestamp=TS_FRESH,
    payload='{"name":"café 日本語 😀","emoji_last":true}'.encode("utf-8"),
    note="Two-, three- and four-byte UTF-8 sequences. Catches implementations that "
         "sign a re-encoded or normalized string rather than the delivered bytes.",
)

simple_symmetric(
    "payload/invalid-utf8",
    msg_id="msg_rawbytes",
    timestamp=TS_FRESH,
    payload=bytes.fromhex("7b2261223a22") + bytes([0x80, 0xFE]) + bytes.fromhex("227d"),
    note="A body containing bytes that are not valid UTF-8 (0x80, 0xFE). Signing is "
         "defined over octets, so this must verify. An implementation whose verify "
         "function takes a string parameter will either throw or lossily replace "
         "these bytes and fail. Delivered here with payload_encoding=base64.",
)

simple_asymmetric(
    "payload/large-body",
    msg_id="msg_largebody",
    timestamp=TS_FRESH,
    payload=b'{"items":[' + b",".join(b'{"i":%d}' % i for i in range(500)) + b"]}",
    note="About 7 KB. Guards against buffer or chunking mistakes in the hash step.",
)


# -- 9. Malformed signature encodings ------------------------------------

_badb64_msg = "msg_badbase64"
add(
    "asymmetric/invalid-base64-signature",
    scheme="asymmetric",
    payload=BODY,
    msg_id=_badb64_msg,
    timestamp=TS_FRESH,
    entries=[("v2a,!!!!not-base64!!!!", None)],
    expect="FAIL",
    rejection_class="signature_mismatch",
    note="Undecodable base64 must be rejected without raising. An implementation "
         "that lets the decode error escape turns a bad request into a 500.",
)

add(
    "asymmetric/wrong-length-signature",
    scheme="asymmetric",
    payload=BODY,
    msg_id="msg_shortsig",
    timestamp=TS_FRESH,
    entries=[("v2a," + _b64(b"\x11" * 63), None)],
    expect="FAIL",
    rejection_class="signature_mismatch",
    note="63 bytes where ed25519 requires 64. Some libraries panic on a "
         "wrong-length signature slice.",
)

add(
    "asymmetric/invalid-base64-then-valid",
    scheme="asymmetric",
    payload=BODY,
    msg_id="msg_badthengood",
    timestamp=TS_FRESH,
    entries=[
        ("v2a,????", None),
        (
            _entry_asymmetric("asymmetric_primary", ENDPOINT_ID, "msg_badthengood", TS_FRESH, BODY),
            asym_produced("asymmetric_primary", ENDPOINT_ID, "msg_badthengood", TS_FRESH),
        ),
    ],
    expect="PASS",
    note="A malformed entry must not abort the scan before the valid entry is "
         "reached. This is the combination that makes a rotation window fail "
         "closed in practice.",
)


# -- 10. Signed-content ambiguity (the standard-webhooks issue #406 case) --
#
# Symmetric signed content is `msg_id + "." + timestamp + "." + payload`, with no
# length prefix and no constraint forbidding "." inside msg_id. The concatenation
# is therefore not uniquely parseable: one byte string can be read as two
# different (msg_id, timestamp, payload) triples, and a single MAC authenticates
# both. Preconditions are stated in the README; this is a structural defect in
# the signed-content construction, not a break of HMAC or ed25519.

_COL_MSG_A = "msg_29xT1kQ"
_COL_TS_A = str(NOW - 60)
_COL_TS_B = str(NOW + 60)
_COL_PAYLOAD_B = b'{"action":"refund","amount":4200}'
_COL_PAYLOAD_A = _COL_TS_B.encode() + b"." + _COL_PAYLOAD_B
_COL_MSG_B = _COL_MSG_A + "." + _COL_TS_A

assert symmetric_signed_content(_COL_MSG_A, _COL_TS_A, _COL_PAYLOAD_A) == \
    symmetric_signed_content(_COL_MSG_B, _COL_TS_B, _COL_PAYLOAD_B), \
    "symmetric collision construction is wrong"

_COL_VALUE = _entry_symmetric("symmetric_primary", _COL_MSG_A, _COL_TS_A, _COL_PAYLOAD_A)

add(
    "collision/symmetric-as-signed",
    scheme="symmetric",
    payload=_COL_PAYLOAD_A,
    msg_id=_COL_MSG_A,
    timestamp=_COL_TS_A,
    entries=[(_COL_VALUE, sym_produced("symmetric_primary", _COL_MSG_A, _COL_TS_A))],
    expect="PASS",
    collides_with="collision/symmetric-reparsed",
    note="The honest message. Its body happens to begin with a run of digits "
         "followed by a dot, which is the only precondition the reinterpretation "
         "below needs.",
)

add(
    "collision/symmetric-reparsed",
    scheme="symmetric",
    payload=_COL_PAYLOAD_B,
    msg_id=_COL_MSG_B,
    timestamp=_COL_TS_B,
    entries=[
        (
            _COL_VALUE,
            # Produced by signing the OTHER vector's inputs. verify.py recomputes
            # from these and must arrive at the identical header value, which is
            # what demonstrates the collision instead of asserting it.
            sym_produced("symmetric_primary", _COL_MSG_A, _COL_TS_A, _COL_PAYLOAD_A),
        )
    ],
    expect="PASS",
    collides_with="collision/symmetric-as-signed",
    note="Same webhook-signature, same signed content, different message id, "
         "different timestamp, and a different body. Both verify. The signature "
         "therefore does not bind the producer to a single interpretation of what "
         "was signed.",
)

_ACOL_MSG_A = "msg_44aZpL"
_ACOL_PAYLOAD_A = _COL_TS_B.encode() + b"." + _COL_PAYLOAD_B
_ACOL_MSG_B = _ACOL_MSG_A + "." + _COL_TS_A

assert asymmetric_signed_content(ENDPOINT_ID, _ACOL_MSG_A, _COL_TS_A, _ACOL_PAYLOAD_A) == \
    asymmetric_signed_content(ENDPOINT_ID, _ACOL_MSG_B, _COL_TS_B, _COL_PAYLOAD_B), \
    "asymmetric collision construction is wrong"

_ACOL_VALUE = _entry_asymmetric(
    "asymmetric_primary", ENDPOINT_ID, _ACOL_MSG_A, _COL_TS_A, _ACOL_PAYLOAD_A
)

add(
    "collision/asymmetric-as-signed",
    scheme="asymmetric",
    payload=_ACOL_PAYLOAD_A,
    msg_id=_ACOL_MSG_A,
    timestamp=_COL_TS_A,
    entries=[(_ACOL_VALUE, asym_produced("asymmetric_primary", ENDPOINT_ID, _ACOL_MSG_A, _COL_TS_A))],
    expect="PASS",
    collides_with="collision/asymmetric-reparsed",
    note="The asymmetric scheme prefixes endpoint_id, and verify.py refuses an "
         "endpoint_id containing a dot. That guard closes one boundary and leaves "
         "the msg_id/timestamp boundary open.",
)

add(
    "collision/asymmetric-reparsed",
    scheme="asymmetric",
    payload=_COL_PAYLOAD_B,
    msg_id=_ACOL_MSG_B,
    timestamp=_COL_TS_B,
    entries=[
        (
            _ACOL_VALUE,
            asym_produced(
                "asymmetric_primary", ENDPOINT_ID, _ACOL_MSG_A, _COL_TS_A, _ACOL_PAYLOAD_A
            ),
        )
    ],
    expect="PASS",
    collides_with="collision/asymmetric-as-signed",
    note="Adding endpoint_id to the front does not make the concatenation "
         "unambiguous. Sanitizing one field is not the same as framing the input.",
)


# ==========================================================================
# Emit
# ==========================================================================


def main() -> int:
    ids = [v["id"] for v in VECTORS]
    duplicates = {i for i in ids if ids.count(i) > 1}
    if duplicates:
        print(f"duplicate vector ids: {sorted(duplicates)}", file=sys.stderr)
        return 1

    for vector in VECTORS:
        other_id = vector.get("collides_with")
        if other_id and other_id not in ids:
            print(f"{vector['id']} collides_with unknown id {other_id}", file=sys.stderr)
            return 1

    generated_for = datetime.datetime.fromtimestamp(NOW, datetime.timezone.utc).isoformat()
    corpus = {
        "version": CORPUS_VERSION,
        "spec_version": SPEC_VERSION,
        "description": (
            "Conformance vectors for Standard Webhooks signature verification. "
            "Generated by generate.py; checked by verify.py. Every vector is "
            "deterministic and every published-key signature is recomputable."
        ),
        "reference_time": NOW,
        "reference_time_iso": generated_for,
        "tolerance_seconds": TOLERANCE,
        "keys": KEYS,
        "vectors": VECTORS,
    }

    path = os.path.join(HERE, "vectors.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(corpus, fh, indent=2, ensure_ascii=False, sort_keys=False)
        fh.write("\n")

    normative = sum(1 for v in VECTORS if v.get("normative", True))
    passes = sum(1 for v in VECTORS if v["expect"] == "PASS")
    reproducible = sum(
        1 for v in VECTORS for e in v["signature_entries"] if "produced_by" in e
    )
    print(f"wrote {path}")
    print(f"  {len(VECTORS)} vectors ({normative} normative, {len(VECTORS) - normative} advisory)")
    print(f"  {passes} expect PASS, {len(VECTORS) - passes} expect FAIL")
    print(f"  {reproducible} signature entries are recomputable from published keys")
    print(f"  reference time {NOW} ({generated_for})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
