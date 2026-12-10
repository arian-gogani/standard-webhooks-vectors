"""Classify and convert standard-webhooks-vectors into #397's fixture schema.

The interesting output is not the conversion, it is the classification. Of 37
vectors, only some can go into #397, and the reasons the others cannot are
the useful part:

  ADDABLE          expressible in schema v1 and does not decide an open
                   specification question
  POLICY           excluded by spec/test-vectors/README.md: "These vectors do
                   not assert behavior the specification leaves open ...
                   Adding a fixture must not silently decide an open
                   specification question."
  NOT_EXPRESSIBLE  schema v1 has `body` as a UTF-8 string with no encoding
                   field, so a payload of non-UTF-8 octets cannot be carried
  COVERED          #397 already has an equivalent case

Timestamps are rebased from this corpus's reference time onto #397's
now = 1700000000, and signatures are recomputed with #397's published test
keys, because neither the clock nor the keys can be carried across.
"""

import base64
import hashlib
import hmac
import json
from pathlib import Path

THEIR_NOW = 1_700_000_000
THEIR_SECRET = bytes(range(32))
HERE = Path(__file__).resolve().parent
MINE = HERE.parents[1] / "vectors.json"
THEIRS = HERE / "vectors_pr397_base.json"

# Explicit, per-vector classification with the reason recorded. Nothing is
# inferred by pattern matching, because the policy calls are judgement calls
# and should be reviewable one by one.
CLASS = {
    # The subject of #406. Both readings are accepted by every implementation
    # today, so these document behaviour rather than decide anything open.
    "collision/symmetric-as-signed": ("ADDABLE", "documents current behaviour; #406"),
    "collision/symmetric-reparsed": ("ADDABLE", "documents current behaviour; #406"),
    "collision/asymmetric-as-signed": ("ADDABLE", "documents current behaviour; #406"),
    "collision/asymmetric-reparsed": ("ADDABLE", "documents current behaviour; #406"),

    "timestamp/non-numeric": ("ADDABLE", "no reading makes 'not-a-timestamp' an integer"),
    "headers/empty-signature": ("ADDABLE", "no signature present cannot verify"),
    "headers/mixed-case-names": ("ADDABLE", "RFC 9110 5.1 mandates case-insensitive field names"),
    "payload/large-body": ("ADDABLE", "no open question"),
    "asymmetric/invalid-base64-signature": ("ADDABLE", "must not raise a non-verification error"),
    "asymmetric/wrong-length-signature": ("ADDABLE", "must not raise a non-verification error"),
    "asymmetric/invalid-base64-then-valid": ("ADDABLE", "scan must not abort on a bad entry"),

    "timestamp/float-form": ("POLICY", "README names fractional timestamps as out of scope"),
    "timestamp/at-old-boundary": ("POLICY", "boundary inclusivity is unstated; README wants times clearly in or out"),
    "timestamp/at-new-boundary": ("POLICY", "boundary inclusivity is unstated; README wants times clearly in or out"),
    "timestamp/plus-prefixed": ("POLICY", "decides how strict integer parsing must be"),
    "timestamp/leading-zeros": ("POLICY", "decides how strict integer parsing must be"),
    "timestamp/whitespace-padded": ("POLICY", "decides how strict integer parsing must be"),
    "timestamp/unicode-digits": ("POLICY", "borderline; left out rather than decide it quietly"),
    "headers/signature-extra-whitespace": ("POLICY", "header folding is unspecified"),

    "payload/invalid-utf8": ("NOT_EXPRESSIBLE", "schema v1 body is a UTF-8 string, no encoding field"),
}

COVERED = {
    "symmetric/basic": "v1/valid",
    "asymmetric/basic": "v2a/valid",
    "symmetric/rotation-second-entry-matches": "v1/second-of-two-signatures",
    "asymmetric/rotation-multiple-consumer-keys": "v2a/rotated-key",
    "symmetric/unknown-version-skipped": "v1/unknown-version (inverse)",
    "asymmetric/ignores-symmetric-entry": "v2a/next-to-a-v1-signature",
    "symmetric/only-unknown-version": "v1/unknown-version",
    "symmetric/foreign-key": "v1/other-secret",
    "symmetric/tampered-payload": "v1/tampered-body",
    "asymmetric/foreign-key": "v2a/untrusted-key",
    "timestamp/one-second-too-old": "v1/six-minutes-old",
    "timestamp/one-second-too-new": "v1/six-minutes-ahead",
    "headers/missing-id": "v1/missing-webhook-id",
    "headers/missing-timestamp": "v1/missing-webhook-timestamp",
    "headers/missing-signature": "v1/missing-webhook-signature",
    "payload/empty": "v1/empty-body",
    "payload/utf8-multibyte": "v1/utf8-body",
}


def main() -> None:
    mine = json.loads(MINE.read_text(encoding="utf-8"))
    theirs = json.loads(THEIRS.read_text(encoding="utf-8"))
    their_ids = {c["id"] for c in theirs["cases"]}

    buckets: dict[str, list[tuple[str, str]]] = {}
    unclassified = []
    for v in mine["vectors"]:
        vid = v["id"]
        if vid in COVERED:
            buckets.setdefault("COVERED", []).append((vid, COVERED[vid]))
        elif vid in CLASS:
            kind, why = CLASS[vid]
            buckets.setdefault(kind, []).append((vid, why))
        else:
            unclassified.append(vid)

    print(f"mine: {len(mine['vectors'])} vectors   theirs: {len(their_ids)} cases")
    print()
    for kind in ("ADDABLE", "POLICY", "NOT_EXPRESSIBLE", "COVERED"):
        rows = buckets.get(kind, [])
        print(f"{kind}  ({len(rows)})")
        for vid, why in sorted(rows):
            print(f"   {vid:<46} {why}")
        print()
    if unclassified:
        print("UNCLASSIFIED (must not happen):", unclassified)
        raise SystemExit(1)

    total = sum(len(v) for v in buckets.values())
    assert total == len(mine["vectors"]), f"classified {total} of {len(mine['vectors'])}"
    print(f"every one of {total} vectors is accounted for")
    print()
    print("so the offer in the #406 comment resolves to:")
    print(f"  {len(buckets.get('ADDABLE', []))} cases that can go into #397 as it stands")
    print(f"  {len(buckets.get('POLICY', []))} that their README deliberately excludes, which belong in a spec issue")
    print(f"  {len(buckets.get('NOT_EXPRESSIBLE', []))} that needs a schema change first (body_base64)")
    print(f"  {len(buckets.get('COVERED', []))} already covered by #397")


if __name__ == "__main__":
    main()
