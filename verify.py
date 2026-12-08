#!/usr/bin/env python3
"""
Reference verifier and corpus runner for the Standard Webhooks conformance corpus.

Zero dependencies: Python 3.8+ standard library only. ed25519 verification is a
pure-Python implementation of RFC 8032, so this file alone is enough to confirm
every vector in `vectors.json` without installing anything.

Usage:

    python3 verify.py                      # run the corpus, print a summary
    python3 verify.py --emit               # runner protocol: one JSON line per vector
    python3 verify.py --compare "node runners/node/run.mjs"
                                           # cross-check another language's runner
    python3 verify.py --verbose            # per-vector detail

Exit code is 0 only when every normative expectation held (and, with --compare,
when every runner agreed on every normative vector).
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import subprocess
import sys
import typing as t

HERE = os.path.dirname(os.path.abspath(__file__))
CORPUS_PATH = os.path.join(HERE, "vectors.json")

SYMMETRIC_IDENTIFIER = "v1"
ASYMMETRIC_IDENTIFIER = "v2a"

SECRET_PREFIX = "whsec_"
PRIVATE_KEY_PREFIX = "whsk_"
PUBLIC_KEY_PREFIX = "whpk_"


# --------------------------------------------------------------------------
# Rejection classes. See README "Rejection-reason vocabulary".
# --------------------------------------------------------------------------

CLASS_OK = "ok"
CLASS_MALFORMED_HEADERS = "malformed_headers"
CLASS_TIMESTAMP_TOO_OLD = "timestamp_too_old"
CLASS_TIMESTAMP_TOO_NEW = "timestamp_too_new"
CLASS_SIGNATURE_MISMATCH = "signature_mismatch"

REJECTION_CLASSES = (
    CLASS_OK,
    CLASS_MALFORMED_HEADERS,
    CLASS_TIMESTAMP_TOO_OLD,
    CLASS_TIMESTAMP_TOO_NEW,
    CLASS_SIGNATURE_MISMATCH,
)


# ==========================================================================
# ed25519 verification, pure Python (RFC 8032 section 5.1.7 reference form)
# ==========================================================================
#
# This is the cofactored verification equation [S]B = R + [k]A', the same one the
# RFC 8032 reference code uses. It differs from cofactorless verifiers (libsodium,
# ring) only for non-canonical encodings and small-order points. Every key and
# signature in this corpus is canonical, so all verifiers agree on every vector;
# the corpus deliberately contains no small-order or non-canonical edge cases,
# because the Standard Webhooks spec does not say which ed25519 variant is required.
# See README "Spec ambiguities found".

_P = 2**255 - 19
_Q = 2**252 + 27742317777372353535851937790883648493


def _modp_inv(x: int) -> int:
    return pow(x, _P - 2, _P)


_D = -121665 * _modp_inv(121666) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _recover_x(y: int, sign: int) -> t.Optional[int]:
    if y >= _P:
        return None
    x2 = (y * y - 1) * _modp_inv(_D * y * y + 1) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_G_Y = 4 * _modp_inv(5) % _P
_G_X = _recover_x(_G_Y, 0)
assert _G_X is not None
_BASE = (_G_X, _G_Y, 1, _G_X * _G_Y % _P)


def _point_add(p1, p2):
    a = (p1[1] - p1[0]) * (p2[1] - p2[0]) % _P
    b = (p1[1] + p1[0]) * (p2[1] + p2[0]) % _P
    c = 2 * p1[3] * p2[3] * _D % _P
    dd = 2 * p1[2] * p2[2] % _P
    e, f, g, h = b - a, dd - c, dd + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _point_mul(s: int, point):
    acc = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            acc = _point_add(acc, point)
        point = _point_add(point, point)
        s >>= 1
    return acc


def _point_equal(p1, p2) -> bool:
    if (p1[0] * p2[2] - p2[0] * p1[2]) % _P != 0:
        return False
    return (p1[1] * p2[2] - p2[1] * p1[2]) % _P == 0


def _point_decompress(data: bytes):
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Pure (non prehashed) ed25519 verification of `signature` over `message`."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_point = _point_decompress(public_key)
    if a_point is None:
        return False
    r_bytes, s_bytes = signature[:32], signature[32:]
    r_point = _point_decompress(r_bytes)
    if r_point is None:
        return False
    s = int.from_bytes(s_bytes, "little")
    if s >= _Q:
        return False
    k = int.from_bytes(hashlib.sha512(r_bytes + public_key + message).digest(), "little") % _Q
    return _point_equal(_point_mul(s, _BASE), _point_add(r_point, _point_mul(k, a_point)))


# ==========================================================================
# The reference verifier
# ==========================================================================


class Verdict(t.NamedTuple):
    ok: bool
    cls: str

    def as_str(self) -> str:
        return "PASS" if self.ok else "FAIL"


def _parse_integer_timestamp(raw: str) -> t.Optional[int]:
    """Strict integer parse, matching the Go reference library's strconv.ParseInt.

    The spec (webhook headers section) calls `webhook-timestamp` an "integer unix
    timestamp (seconds since epoch)", so anything that is not an optionally signed
    run of ASCII digits is malformed. Note the Python reference library is laxer
    here; see README "Spec ambiguities found".
    """
    if not raw:
        return None
    body = raw[1:] if raw[0] in "+-" else raw
    if not body or not body.isdigit() or not body.isascii():
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def symmetric_signed_content(msg_id: str, timestamp: str, payload: bytes) -> bytes:
    return f"{msg_id}.{timestamp}.".encode() + payload


def asymmetric_signed_content(endpoint_id: str, msg_id: str, timestamp: str, payload: bytes) -> bytes:
    return f"{endpoint_id}.{msg_id}.{timestamp}.".encode() + payload


def sign_symmetric(secret: bytes, msg_id: str, timestamp: str, payload: bytes) -> str:
    mac = hmac.new(secret, symmetric_signed_content(msg_id, timestamp, payload), hashlib.sha256).digest()
    return f"{SYMMETRIC_IDENTIFIER},{base64.b64encode(mac).decode()}"


def asymmetric_content_hash(endpoint_id: str, msg_id: str, timestamp: str, payload: bytes) -> bytes:
    if not endpoint_id or "." in endpoint_id:
        raise ValueError("endpoint id may not be empty or contain '.'")
    return hashlib.sha256(asymmetric_signed_content(endpoint_id, msg_id, timestamp, payload)).digest()


def verify(
    payload: bytes,
    headers: t.Mapping[str, str],
    *,
    scheme: str,
    now: int,
    tolerance_seconds: int,
    secret: t.Optional[bytes] = None,
    public_keys: t.Optional[t.Sequence[bytes]] = None,
    endpoint_id: t.Optional[str] = None,
) -> Verdict:
    """Verify a Standard Webhooks request. `now` is the Unix time to check against.

    Returns a Verdict; `cls` is one of REJECTION_CLASSES.
    """
    lowered = {k.lower(): v for k, v in headers.items()}
    msg_id = lowered.get("webhook-id")
    raw_timestamp = lowered.get("webhook-timestamp")
    signature_header = lowered.get("webhook-signature")
    if not msg_id or not raw_timestamp or not signature_header:
        return Verdict(False, CLASS_MALFORMED_HEADERS)

    timestamp = _parse_integer_timestamp(raw_timestamp)
    if timestamp is None:
        return Verdict(False, CLASS_MALFORMED_HEADERS)

    if timestamp < now - tolerance_seconds:
        return Verdict(False, CLASS_TIMESTAMP_TOO_OLD)
    if timestamp > now + tolerance_seconds:
        return Verdict(False, CLASS_TIMESTAMP_TOO_NEW)

    # The timestamp is re-serialized from the parsed integer, not echoed from the
    # header, which is what both reference libraries do (they sign time.Unix()).
    canonical_timestamp = str(timestamp)
    entries = [e for e in signature_header.split(" ") if e]

    if scheme == "symmetric":
        if secret is None:
            raise ValueError("symmetric verification needs a secret")
        expected = sign_symmetric(secret, msg_id, canonical_timestamp, payload).encode()
        for entry in entries:
            if hmac.compare_digest(expected, entry.encode()):
                return Verdict(True, CLASS_OK)
        return Verdict(False, CLASS_SIGNATURE_MISMATCH)

    if scheme == "asymmetric":
        if not public_keys or not endpoint_id:
            raise ValueError("asymmetric verification needs public keys and an endpoint id")
        digest = asymmetric_content_hash(endpoint_id, msg_id, canonical_timestamp, payload)
        for entry in entries:
            identifier, sep, encoded = entry.partition(",")
            if not sep or identifier != ASYMMETRIC_IDENTIFIER:
                continue
            try:
                signature = base64.b64decode(encoded, validate=True)
            except (binascii.Error, ValueError):
                continue
            if len(signature) != 64:
                continue
            for key in public_keys:
                if ed25519_verify(key, digest, signature):
                    return Verdict(True, CLASS_OK)
        return Verdict(False, CLASS_SIGNATURE_MISMATCH)

    raise ValueError(f"unknown scheme: {scheme}")


# ==========================================================================
# Corpus plumbing
# ==========================================================================


def load_corpus(path: str = CORPUS_PATH) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def decode_payload(vector: dict) -> bytes:
    encoding = vector.get("payload_encoding", "utf8")
    if encoding == "utf8":
        return vector["payload"].encode("utf-8")
    if encoding == "base64":
        return base64.b64decode(vector["payload"])
    raise ValueError(f"unknown payload_encoding: {encoding}")


def secret_bytes(corpus: dict, ref: str) -> bytes:
    entry = corpus["keys"][ref]
    return base64.b64decode(entry["whsec"][len(SECRET_PREFIX) :])


def public_key_bytes(corpus: dict, ref: str) -> bytes:
    entry = corpus["keys"][ref]
    return base64.b64decode(entry["whpk"][len(PUBLIC_KEY_PREFIX) :])


def private_seed_bytes(corpus: dict, ref: str) -> bytes:
    entry = corpus["keys"][ref]
    return base64.b64decode(entry["whsk"][len(PRIVATE_KEY_PREFIX) :])


def run_vector(corpus: dict, vector: dict) -> Verdict:
    consumer = vector["consumer"]
    scheme = consumer["scheme"]
    kwargs: t.Dict[str, t.Any] = {}
    if scheme == "symmetric":
        kwargs["secret"] = secret_bytes(corpus, consumer["secret_ref"])
    else:
        kwargs["public_keys"] = [public_key_bytes(corpus, r) for r in consumer["public_key_refs"]]
        kwargs["endpoint_id"] = consumer["endpoint_id"]
    return verify(
        decode_payload(vector),
        vector["headers"],
        scheme=scheme,
        now=vector["now"],
        tolerance_seconds=consumer["tolerance_seconds"],
        **kwargs,
    )


def recompute_signatures(corpus: dict, vector: dict) -> t.Dict[str, str]:
    """Recompute every signature entry the corpus says was produced by a published key.

    This is the producer-side (signing) half of the cross-language check: two
    implementations that agree here produce byte-identical `webhook-signature`
    values for the same inputs.
    """
    out: t.Dict[str, str] = {}
    payload = decode_payload(vector)
    msg_id = vector["headers"].get("webhook-id") or vector["headers"].get("Webhook-Id") or ""
    timestamp = vector["headers"].get("webhook-timestamp") or vector["headers"].get("Webhook-Timestamp") or ""
    for index, entry in enumerate(vector["signature_entries"]):
        produced_by = entry.get("produced_by")
        if not produced_by:
            continue
        sign_msg_id = produced_by.get("msg_id", msg_id)
        sign_timestamp = produced_by.get("timestamp", timestamp)
        sign_payload = payload
        if "payload" in produced_by:
            sign_payload = produced_by["payload"].encode("utf-8")
        if produced_by["scheme"] == "symmetric":
            secret = secret_bytes(corpus, produced_by["key_ref"])
            out[str(index)] = sign_symmetric(secret, sign_msg_id, sign_timestamp, sign_payload)
        else:
            # Signing needs the private key; a pure-Python ed25519 signer is out of
            # scope for the zero-dependency verifier, so the signature is checked by
            # verifying it against the matching public key instead.
            digest = asymmetric_content_hash(
                produced_by["endpoint_id"], sign_msg_id, sign_timestamp, sign_payload
            )
            key = public_key_bytes(corpus, produced_by["key_ref"])
            encoded = entry["value"].partition(",")[2]
            try:
                raw = base64.b64decode(encoded, validate=True)
            except (binascii.Error, ValueError):
                out[str(index)] = "INVALID_BASE64"
                continue
            ok = len(raw) == 64 and ed25519_verify(key, digest, raw)
            out[str(index)] = entry["value"] if ok else "VERIFY_FAILED"
    return out


def emit(corpus: dict) -> None:
    for vector in corpus["vectors"]:
        verdict = run_vector(corpus, vector)
        line = {
            "id": vector["id"],
            "verdict": verdict.as_str(),
            "class": verdict.cls,
            "recomputed": recompute_signatures(corpus, vector),
        }
        sys.stdout.write(json.dumps(line, sort_keys=True) + "\n")


def _read_runner(command: str) -> t.Dict[str, dict]:
    proc = subprocess.run(
        command, shell=True, cwd=HERE, capture_output=True, text=True, timeout=600
    )
    if proc.returncode != 0:
        raise RuntimeError(f"runner {command!r} exited {proc.returncode}:\n{proc.stderr.strip()}")
    results = {}
    for raw in proc.stdout.splitlines():
        raw = raw.strip()
        if not raw:
            continue
        record = json.loads(raw)
        results[record["id"]] = record
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--corpus", default=CORPUS_PATH)
    parser.add_argument("--emit", action="store_true", help="print the runner protocol (JSON lines)")
    parser.add_argument("--compare", action="append", default=[], metavar="CMD",
                        help="run another runner and cross-check its verdicts; repeatable")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    corpus = load_corpus(args.corpus)

    if args.emit:
        emit(corpus)
        return 0

    vectors = corpus["vectors"]
    tolerance = corpus["tolerance_seconds"]
    failures: t.List[str] = []
    advisories: t.List[str] = []
    class_mismatches: t.List[str] = []
    signature_failures: t.List[str] = []
    counts = {"PASS": 0, "FAIL": 0}

    print(f"Standard Webhooks conformance corpus {corpus['version']} "
          f"(spec {corpus['spec_version']}, tolerance {tolerance}s)")
    print(f"reference verifier: verify.py (pure Python, no dependencies)")
    print(f"{len(vectors)} vectors\n")

    for vector in vectors:
        verdict = run_vector(corpus, vector)
        expected = vector["expect"]
        counts[expected] += 1
        agreed = verdict.as_str() == expected
        normative = vector.get("normative", True)

        if not agreed:
            (failures if normative else advisories).append(
                f"{vector['id']}: expected {expected} ({vector.get('rejection_class')}), got {verdict.as_str()} ({verdict.cls})"
            )
        elif expected == "FAIL" and vector.get("rejection_class") and verdict.cls != vector["rejection_class"]:
            class_mismatches.append(
                f"{vector['id']}: expected class {vector['rejection_class']}, got {verdict.cls}"
            )

        recomputed = recompute_signatures(corpus, vector)
        for index, value in recomputed.items():
            declared = vector["signature_entries"][int(index)]["value"]
            if value != declared:
                signature_failures.append(f"{vector['id']} entry {index}: recomputed {value!r} != corpus {declared!r}")

        if args.verbose:
            mark = "ok " if agreed else ("ADV" if not normative else "ERR")
            flag = "" if normative else "  [non-normative]"
            print(f"  [{mark}] {vector['id']:<46} {expected:<4} {verdict.cls}{flag}")

    # Declared signature collisions (the issue #406 demonstration) must actually collide.
    collisions_checked = 0
    for vector in vectors:
        other_id = vector.get("collides_with")
        if not other_id:
            continue
        other = next(v for v in vectors if v["id"] == other_id)
        mine = vector["headers"]["webhook-signature"]
        theirs = other["headers"]["webhook-signature"]
        if mine != theirs:
            failures.append(f"{vector['id']}: declared collides_with {other_id} but signatures differ")
        elif vector["signed_content_sha256"] != other["signed_content_sha256"]:
            failures.append(f"{vector['id']}: declared collides_with {other_id} but signed content differs")
        else:
            collisions_checked += 1

    print(f"\nexpectations: {counts['PASS']} PASS, {counts['FAIL']} FAIL")
    print(f"signature entries recomputed and matched: "
          f"{sum(len(recompute_signatures(corpus, v)) for v in vectors) - len(signature_failures)}")
    print(f"declared signed-content collisions confirmed: {collisions_checked}")

    for label, items in (
        ("SIGNATURE MISMATCH", signature_failures),
        ("NORMATIVE FAILURES", failures),
    ):
        if items:
            print(f"\n{label}:")
            for item in items:
                print(f"  - {item}")

    if advisories:
        print("\nnon-normative disagreements (informational, not failures):")
        for item in advisories:
            print(f"  - {item}")
    if class_mismatches:
        print("\nrejection-class differences (informational, the spec mandates no taxonomy):")
        for item in class_mismatches:
            print(f"  - {item}")

    exit_code = 1 if (failures or signature_failures) else 0

    for command in args.compare:
        print(f"\ncross-checking runner: {command}")
        try:
            other = _read_runner(command)
        except Exception as exc:  # noqa: BLE001 - report and keep going
            print(f"  RUNNER ERROR: {exc}")
            exit_code = 1
            continue
        missing = [v["id"] for v in vectors if v["id"] not in other]
        disagreements = []
        advisory_disagreements = []
        sig_disagreements = []
        for vector in vectors:
            record = other.get(vector["id"])
            if record is None:
                continue
            mine = run_vector(corpus, vector)
            if record["verdict"] != mine.as_str():
                target = disagreements if vector.get("normative", True) else advisory_disagreements
                target.append(f"{vector['id']}: python={mine.as_str()} runner={record['verdict']}")
            for index, value in recompute_signatures(corpus, vector).items():
                theirs = record.get("recomputed", {}).get(index)
                if theirs is not None and theirs != value:
                    sig_disagreements.append(f"{vector['id']} entry {index}: python={value} runner={theirs}")
        print(f"  vectors reported: {len(other)}/{len(vectors)}")
        print(f"  verdict agreement: {len(vectors) - len(missing) - len(disagreements) - len(advisory_disagreements)}"
              f"/{len(vectors) - len(missing)}")
        print(f"  recomputed signature agreement: "
              f"{'all' if not sig_disagreements else f'{len(sig_disagreements)} differ'}")
        if missing:
            print(f"  MISSING: {', '.join(missing)}")
            exit_code = 1
        for item in disagreements:
            print(f"  DISAGREE: {item}")
        for item in sig_disagreements:
            print(f"  SIGNATURE DISAGREE: {item}")
        for item in advisory_disagreements:
            print(f"  disagree (non-normative): {item}")
        if disagreements or sig_disagreements:
            exit_code = 1

    print("\nRESULT:", "OK" if exit_code == 0 else "FAILED")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
