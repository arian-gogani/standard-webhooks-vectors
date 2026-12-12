# Standard Webhooks conformance corpus

37 test vectors for [Standard Webhooks](https://www.standardwebhooks.com/)
signature verification, plus two independent verifiers that agree on all of
them.

```
python3 verify.py                                      # run the corpus
python3 verify.py --compare "node runners/node/run.mjs"  # cross-language check
python3 generate.py                                    # regenerate vectors.json
```

No dependencies, in either language. The Python verifier includes a pure-Python
ed25519 implementation, so `verify.py` alone is enough to check every vector
without installing anything.

## Why this exists

Standard Webhooks specifies a signature scheme but ships no conformance
vectors. The consequence is the usual one: every implementation is tested
against itself, agreement across languages is assumed rather than measured, and
the places where the spec is silent get resolved differently by different
authors without anyone noticing.

This corpus is an attempt to make those disagreements visible. Every vector
states what it expects and why. Vectors covering behaviour the spec does not
actually mandate are marked `"normative": false` and reported separately, so a
disagreement there reads as a spec gap rather than as someone's bug.

## What is actually proven here, and what is not

**Proven.** Two implementations, one Python and one JavaScript, written against
the spec rather than translated from each other, agree on all 37 verdicts and
produce byte-identical signatures for all 21 recomputable entries. The ed25519
signer in `generate.py` is pinned to RFC 8032 section 7.1 TEST 1, asserted at
import time, so the key material is checked against the standard's own
published vector rather than against itself.

**Measured against the official reference libraries** (2026-12-10/11, from the
standard-webhooks repository at HEAD, runners in `runners/official/`):

| implementation | verdict agreement | signatures recomputed |
|---|---|---|
| official Go | 37/37 | 21/21 byte-identical |
| official Rust | 37/37 | 21/21 byte-identical |
| official JavaScript | 35/37 | 21/21 byte-identical |
| official Python | 34/37 | 21/21 byte-identical |
| official Ruby | 34/37 | 21/21 byte-identical |

Seven implementations now produce byte-identical signatures for all 21
recomputable entries: the two here plus the five official libraries. And all
five official libraries accept both readings of all four `collision/*`
vectors, so the signed-content ambiguity is demonstrated against the
reference implementations themselves, not just against this repo's verifiers.

**Nearly every divergence is timestamp-header parsing**, and the five
reference libraries split into exactly two camps on it, which is the more
useful way to see it. The compiled languages with strict stdlib integer
parsing (Go's `strconv.ParseInt`, Rust's `str::parse::<i64>()`) agree with
each other on every case. The three dynamic-language parsers each diverge in
their own direction:

| header | Python | JS | Ruby | Go | Rust |
|---|---|---|---|---|---|
| `" 1767225540"` (leading space) | accept | accept | accept | reject | reject |
| `"01767225540"` (leading zero) | accept | accept | **mis-parses** | accept | accept |
| `"1767225540.0"` (float form) | accept | accept | reject | reject | reject |
| `"１７６７２２５５４０"` (fullwidth) | accept | reject | reject | reject | reject |

The mechanisms are one line each: Python parses with `float()`
(`webhooks.py:57`), JavaScript with `parseInt(_, 10)` (`index.ts:108`), Ruby
with `Integer()` (`util.rb:29`), Go with `strconv.ParseInt` (`webhook.go:186`),
Rust with `str::parse::<i64>()` (`lib.rs:179`). Five libraries, five parsers,
three distinct acceptance behaviors: loose (Python, JS), strict (Go, Rust),
and the Ruby octal quirk below.

Ruby's is the one worth staring at. `Integer("01767225540")` does not reject
the leading zero and does not read it as decimal: it reads it as **octal**,
yielding `266152800`, a different and much smaller timestamp that then fails
the tolerance window. Every other library either rejects the input or parses
it as decimal. Ruby silently reinterprets it. A leading zero is exactly the
kind of thing a zero-padded or hand-built producer emits, and it is the only
case in the whole corpus where a library neither accepts nor cleanly rejects,
but authenticates a *different* timestamp than the bytes say.

Ruby has one more divergence the others do not: it reads header keys
case-sensitively (`headers["webhook-id"]`), so the mixed-case-names vector
fails unless headers are lowercased upstream. The Python, JS, Go and Rust
paths all normalize (Rust's `http::HeaderMap` is case-insensitive by
construction). HTTP field names are case-insensitive (RFC 9110 section 5.1),
so this is a real interop edge if the library is handed raw header casing.

All five re-serialize the parsed integer into the signed content, so these
differences surface only for producers emitting nonstandard headers, but a
message accepted by a Python consumer and rejected by a Go consumer (or
silently mis-timestamped by a Ruby one) is still an interoperability split
between reference implementations.

Two honest caveats on the green numbers. Go and Rust both score 37/37, and
that includes the advisory timestamp vectors because this corpus's strict
parse was explicitly modelled on Go's `strconv.ParseInt`; Rust's
`str::parse::<i64>()` happens to make the same choices, so the two strict
libraries agreeing with the corpus is partly by construction. It is still a
real result that the two compiled-stdlib parsers agree with each other while
the three dynamic ones each do not. And the fullwidth-digit vector is marked
normative here while the official Python library accepts it; the spec says
only "integer unix timestamp", so that marking may be too strict, and the
vector may belong in the advisory group.

Also measured: none of the five libraries crashes on any vector. Undecodable
base64, a 63-byte ed25519 signature, an empty signature header, and a
malformed entry followed by a valid one are all rejected with the library's
own verification error, never an unhandled exception or panic. (Ruby's
`verify` runs `JSON.parse` on the body after the signature check passes, so
the runner treats a post-verify parse/encoding error as the PASS it is; the
non-JSON and non-UTF-8 payload vectors exercise this. Rust is the cleanest of
the set: it verifies raw `&[u8]` and takes `now` as a parameter, so its runner
needs neither a clock patch nor a parser workaround.)

**Still not measured.** C#, Java, Kotlin, PHP and Elixir. Both in-repo
verifiers also still share an author; the official-library agreement above is
the stronger evidence. Five of the nine official libraries are now covered.

One further caveat worth stating rather than hiding: `generate.py` imports
`sign_symmetric` and `symmetric_signed_content` from `verify.py`, so the
symmetric half of the corpus agreeing with the Python verifier is tautological.
The Node runner is what makes that half meaningful, because it reimplements
both from scratch.

## Adding a runner

This is the part the corpus most needs from other people, so the protocol is
deliberately trivial. A runner reads `vectors.json`, verifies each vector, and
writes one JSON object per line to stdout:

```json
{"id": "symmetric/basic", "verdict": "PASS", "class": "ok", "recomputed": {"0": "v1,..."}}
```

`verdict` is `PASS` or `FAIL`. `class` is one of the rejection classes below;
if your implementation has no taxonomy, emit `ok` or `signature_mismatch` and
the class differences get reported as informational rather than as failures.
`recomputed` only needs entries for signature entries carrying `produced_by`.

Then point the reference verifier at it:

```
python3 verify.py --compare "your-command-here"
```

It reports verdict agreement, signature agreement, and lists every
disagreement. `runners/node/run.mjs` is about 200 lines with no dependencies
and is the model to copy. Wrapping an existing library is usually shorter,
since the library already does the verification and the runner only has to
translate its result into the two fields above.

## Corpus layout

`vectors.json` has a `keys` table and a `vectors` array. Each vector carries:

| field | meaning |
|---|---|
| `id` | stable identifier, grouped by prefix |
| `note` | why the vector exists and what it catches |
| `payload`, `payload_encoding` | the body; `base64` when the body is not valid UTF-8 |
| `headers` | exactly the headers as delivered, including deliberate case and whitespace |
| `now` | the Unix time to verify against, so results never depend on the clock |
| `consumer` | scheme, tolerance, and which key material the receiver holds |
| `signature_entries` | each entry, with `produced_by` when it must be reproducible |
| `signed_content_sha256` | digest of the bytes that get signed, or `null` if undefined |
| `expect`, `rejection_class` | `PASS`/`FAIL` and, for failures, which class |
| `normative` | `false` where the spec does not mandate the behaviour |
| `collides_with` | another vector with an identical signature |

`produced_by` is the load-bearing field. An entry carrying it was produced by a
published key, so any implementation must be able to recompute it exactly; both
verifiers do, and a mismatch is a hard failure. Deliberately foreign, tampered
or malformed entries omit it, because nothing should be able to reproduce
those.

## Rejection-reason vocabulary

The spec mandates no taxonomy, so these are this corpus's own and differences
are reported as informational rather than as failures:

`ok`, `malformed_headers`, `timestamp_too_old`, `timestamp_too_new`,
`signature_mismatch`.

The distinction that matters is `malformed_headers` versus
`signature_mismatch`: rejecting a malformed timestamp before doing any
signature work is the difference between a 400 and a 500.

## Spec ambiguities found

These are the seven advisory vectors. Each is a place where two good-faith
implementations can diverge while both remain defensible.

**Timestamp re-serialization.** The spec calls `webhook-timestamp` an "integer
unix timestamp" but does not say whether the signed content carries the raw
header bytes or the integer re-serialized. Both reference libraries sign
`time.Unix()`, i.e. the re-serialized form, which is what the verifiers here
do. `timestamp/plus-prefixed` is the sharpest case: a header of `+1767225540`
parses fine in both Go and Python, and the signature is then computed over
`1767225540`. An implementation that echoes the raw header computes a different
MAC and fails. `timestamp/leading-zeros` reaches the same divergence by a
different route.

**How strict is "integer".** Go's `strconv.ParseInt` rejects a leading space;
Python's `int()` strips it. `timestamp/whitespace-padded` and
`timestamp/float-form` are rejected here, following Go, and a Python-style lax
parser accepts them. Neither is wrong under the spec as written.
`timestamp/unicode-digits` is a trap specific to Python: `str.isdigit()`
returns true for fullwidth digits and `int()` parses them, so an
isdigit-then-int parser accepts a timestamp no other language will. JavaScript
gets this right for free because `[0-9]` is ASCII by definition.

**Tolerance boundary inclusivity.** The spec gives a tolerance without saying
whether the boundary is inside the window. `timestamp/at-old-boundary` and
`timestamp/at-new-boundary` treat it as inclusive. The one-second-beyond
vectors are normative; the exact-boundary ones are not.

**Signature header whitespace.** The spec says space-delimited without
specifying folding, so `headers/signature-extra-whitespace` tolerates leading,
trailing and doubled spaces.

**Which ed25519.** The spec does not say whether verification is cofactored or
cofactorless. These differ only for non-canonical encodings and small-order
points, so the corpus deliberately contains none of those; every key and
signature here is canonical and all verifiers agree. A corpus that did include
them would be testing an unspecified choice.

## Signed-content ambiguity

Four vectors, forming two pairs, demonstrate something structural rather than
ambiguous.

Symmetric signed content is `msg_id + "." + timestamp + "." + payload`. There
is no length prefix and nothing forbids `.` inside `msg_id`. The concatenation
is therefore not uniquely parseable: one byte string can be read as two
different `(msg_id, timestamp, payload)` triples, and a single MAC
authenticates both.

```
signed content:  msg_29xT1kQ.1767225540.1767225660.{"action":"refund","amount":4200}

reading A        msg_id  msg_29xT1kQ
                 ts      1767225540
                 payload 1767225660.{"action":"refund","amount":4200}

reading B        msg_id  msg_29xT1kQ.1767225540
                 ts      1767225660
                 payload {"action":"refund","amount":4200}
```

Both verify under the same `webhook-signature`. `collision/symmetric-reparsed`
declares its entry as `produced_by` the *other* vector's inputs, so both
verifiers recompute it from those inputs and arrive at the identical header
value. The collision is therefore demonstrated rather than asserted.

The asymmetric pair shows that prefixing `endpoint_id` does not fix this. The
verifiers here refuse an `endpoint_id` containing a dot, which closes that one
boundary and leaves the `msg_id`/`timestamp` boundary open. Sanitizing one
field is not the same as framing the input.

**Stated precisely, because the distinction matters.** This is a defect in the
signed-content construction, not a break of HMAC-SHA256 or ed25519, and it is
not a way to forge a signature from nothing. It requires an honest producer to
have signed a payload that begins with a run of digits followed by a dot, and
the attacker can then present that same signature as authenticating the
remainder of the body under a different message id and timestamp. Most JSON
webhook bodies start with `{`, so for most deployments the precondition does
not arise. Bodies that do start with a numeric prefix and a separator are not
exotic though: newline-delimited log shipping, version-prefixed envelopes, and
anything that puts a sequence number in front of a record.

The fix is length-prefixed or otherwise unambiguous framing, or simply
forbidding `.` in `msg_id`. The cheap mitigation available to implementers
today is to reject a `webhook-id` containing a dot.

This is filed upstream as
[standard-webhooks#406](https://github.com/standard-webhooks/standard-webhooks/issues/406);
these vectors are the reproduction for it.

## One case that cannot be a vector

An `endpoint_id` containing `.` would be the natural way to probe the other
half of the asymmetric construction, but both verifiers *raise* on it rather
than returning a verdict, so a vector would crash the runner instead of
producing a comparable result. It is documented here instead. An implementation
that silently accepts a dotted `endpoint_id` has the same ambiguity at that
boundary too.

## Coverage

| group | vectors | what it covers |
|---|---|---|
| `symmetric/*` | 6 | v1 baseline, rotation, unknown versions, foreign key, tampered body |
| `asymmetric/*` | 7 | v2a baseline, multi-key consumers, malformed signature encodings |
| `timestamp/*` | 10 | tolerance window, boundaries, and every parsing divergence found |
| `headers/*` | 6 | missing, empty, mixed-case, and whitespace-padded headers |
| `payload/*` | 4 | empty, multibyte UTF-8, invalid UTF-8, 7 KB body |
| `collision/*` | 4 | the signed-content ambiguity above |

The vectors most likely to catch a real implementation, in order:
`payload/invalid-utf8` (signing is defined over octets, and a verify function
that takes a string parameter cannot do it), `headers/mixed-case-names` (HTTP
field names are case-insensitive per RFC 9110 section 5.1),
`symmetric/rotation-second-entry-matches` (stopping at the first entry breaks
every rotation window), and `asymmetric/invalid-base64-then-valid` (the same
bug with an exception attached).

## Regenerating

`generate.py` is deterministic: no randomness, no clock reads, no network. All
key material is derived by SHA-256 over fixed labels, and the reference time is
pinned to 1767225600. Running it twice produces byte-identical output, so
`vectors.json` can be regenerated and diffed in review.

The keys are published in full, private halves included. They exist only to
make these vectors reproducible and must never be used for anything.

## Licence

MIT. Take the vectors, the verifier, or both.
