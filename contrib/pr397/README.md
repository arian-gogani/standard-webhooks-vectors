# Contributing these vectors to standard-webhooks#397

[PR #397](https://github.com/standard-webhooks/standard-webhooks/pull/397) by
@phlppgdfry predates this corpus by five days and puts shared vectors in the
official repo, loaded by the Python, JavaScript, Rust, Ruby and Go test
suites. It is the right home. Nothing here proposes an alternative to it.

## What is in this directory

`convert.py` classifies all 37 vectors in this corpus against #397 and
accounts for every one of them:

| bucket | count | meaning |
|---|---|---|
| ADDABLE | 11 | expressible in schema v1 and decides no open spec question |
| POLICY | 8 | #397's README excludes these deliberately |
| NOT_EXPRESSIBLE | 1 | schema v1 `body` is a UTF-8 string with no encoding field |
| COVERED | 17 | #397 already has an equivalent |

`add_cases.py` emits the 11 addable cases in #397's own generator idiom, so
the contribution is a patch to `spec/test-vectors/generate.py` rather than a
JSON blob. Run it against `vectors_pr397_base.json` and diff: no existing
case, the challenges, or the metadata changes.

## The policy exclusions are not oversights

#397's README states:

> These vectors do not assert behavior the specification leaves open, such as
> fractional timestamps, unprefixed secrets, or the deprecated `v1a` scheme.
> Adding a fixture must not silently decide an open specification question.

That rules out the exact-boundary cases, the float-shaped timestamp, and the
three lax-parsing cases. Those findings are real but a fixture is the wrong
instrument for them: they belong in spec text, which is what
[#406](https://github.com/standard-webhooks/standard-webhooks/issues/406) is
for. Timestamp re-serialization in particular, where `+1700000000` parses in
both Go and Python and the signature then covers the re-serialized integer,
is a spec gap rather than a library bug.

## The collision cases carry the least risk

They are the subject of #406 and they document what every implementation does
today, so they should pass as-is rather than turning a fixture PR into a bug
report. Their construction is asserted at generation time, and both readings
were cross-checked with `verify.py` in this repository, which was written
independently of #397's generator:

```
v1/signed-content-collision-as-signed   PASS  id='msg_1'
v1/signed-content-collision-reparsed    PASS  id='msg_1.1699999940'
v2a/signed-content-collision-as-signed  PASS  id='msg_1'
v2a/signed-content-collision-reparsed   PASS  id='msg_1.1699999940'
```

One signature, two different bodies, two different message ids, both accepted.

## The other seven may fail, and that is the point

`non-numeric-timestamp`, `empty-signature-header`, `large-body`,
`mixed-case-header-names`, `unparsable-base64-signature`,
`wrong-length-signature` and `unparsable-then-valid` assert things the spec
settles, but a current reference library may still fail them. #397's loader
contract requires rejected cases to raise the library's own verification
error, so a `binascii` error or a panic fails the test.

If any of these fail, that is a finding to raise before merging, not
something to land quietly in five CI pipelines. They are grouped separately
in `add_cases.py` for that reason.
