#!/usr/bin/env node
// Runner for the OFFICIAL standardwebhooks JavaScript reference library.
//
// Loads the corpus, verifies every vector with the official library's built
// dist, and emits the runner protocol so verify.py --compare can measure
// agreement. Run from the repo root:
//
//     node runners/official/node/run.mjs
//
// Expects the reference checkout built at ~/github/sw-reference
// (cd libraries/javascript && npm install && npm run build).
//
// The clock is faked by overriding Date.now per vector, since the library
// reads Math.floor(Date.now() / 1000). Same intent as the Python runner's
// datetime monkeypatch: no verdict may depend on the wall clock.
//
// Same three-way verdict mapping as the Python runner: the library's
// WebhookVerificationError is a clean FAIL; any other thrown error is a
// FAIL whose class records the error name, because rejecting malformed
// input and crashing on it are different findings.

import { readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))
const ROOT = join(HERE, '..', '..', '..')
const LIB = join(homedir(), 'github', 'sw-reference', 'libraries', 'javascript', 'dist', 'index.mjs')

const { Webhook, WebhookAsymmetric, WebhookVerificationError } = await import(LIB)

const corpus = JSON.parse(readFileSync(join(ROOT, 'vectors.json'), 'utf8'))

const realNow = Date.now.bind(Date)
let fixedNowSeconds = 0
Date.now = () => fixedNowSeconds * 1000

function decodePayload(vector) {
  if ((vector.payload_encoding ?? 'utf8') === 'base64') {
    return Buffer.from(vector.payload, 'base64')
  }
  return Buffer.from(vector.payload, 'utf8')
}

function buildVerifier(vector) {
  const consumer = vector.consumer
  if (consumer.scheme === 'symmetric') {
    return new Webhook(corpus.keys[consumer.secret_ref].whsec)
  }
  return new WebhookAsymmetric(
    consumer.endpoint_id,
    consumer.public_key_refs.map((ref) => corpus.keys[ref].whpk)
  )
}

function recompute(vector) {
  // Producer-side check for symmetric produced_by entries, using the official
  // library's own sign(). Asymmetric signing needs the private key and a
  // different class; omitted, and the compare harness skips missing entries.
  const out = {}
  const headers = vector.headers
  const headerMsgId = headers['webhook-id'] ?? headers['Webhook-Id'] ?? ''
  const headerTimestamp = headers['webhook-timestamp'] ?? headers['Webhook-Timestamp'] ?? ''
  vector.signature_entries.forEach((entry, index) => {
    const produced = entry.produced_by
    if (!produced || produced.scheme !== 'symmetric') return
    const wh = new Webhook(corpus.keys[produced.key_ref].whsec)
    const ts = new Date(parseInt(produced.timestamp ?? headerTimestamp, 10) * 1000)
    const body =
      produced.payload !== undefined ? Buffer.from(produced.payload, 'utf8') : decodePayload(vector)
    try {
      out[String(index)] = wh.sign(produced.msg_id ?? headerMsgId, ts, body)
    } catch (err) {
      out[String(index)] = `SIGN_ERROR:${err?.constructor?.name ?? 'unknown'}`
    }
  })
  return out
}

for (const vector of corpus.vectors) {
  fixedNowSeconds = vector.now
  let verdict, cls
  try {
    const wh = buildVerifier(vector)
    wh.verify(decodePayload(vector), vector.headers, { jsonParse: false })
    verdict = 'PASS'
    cls = 'ok'
  } catch (err) {
    if (err instanceof WebhookVerificationError) {
      verdict = 'FAIL'
      cls = 'signature_mismatch'
    } else {
      verdict = 'FAIL'
      cls = `error:${err?.constructor?.name ?? 'unknown'}`
    }
  }
  process.stdout.write(
    JSON.stringify({ id: vector.id, verdict, class: cls, recomputed: recompute(vector) }) + '\n'
  )
}

Date.now = realNow
