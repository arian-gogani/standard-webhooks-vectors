#!/usr/bin/env node
//
// Independent Node implementation of Standard Webhooks verification, written
// against the specification rather than translated from verify.py. It shares no
// code with the Python reference and uses Node's built-in crypto for both
// HMAC-SHA256 and ed25519, so agreement between the two is evidence that the
// corpus describes the protocol and not one implementation's habits.
//
// Emits the runner protocol: one JSON object per line, per vector.
//
//     node runners/node/run.mjs
//     python3 verify.py --compare "node runners/node/run.mjs"
//
// No dependencies.

import { createHmac, createPublicKey, createHash, verify as cryptoVerify, timingSafeEqual } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))
const ROOT = join(HERE, '..', '..')

const SYMMETRIC_IDENTIFIER = 'v1'
const ASYMMETRIC_IDENTIFIER = 'v2a'

const CLASS_OK = 'ok'
const CLASS_MALFORMED_HEADERS = 'malformed_headers'
const CLASS_TIMESTAMP_TOO_OLD = 'timestamp_too_old'
const CLASS_TIMESTAMP_TOO_NEW = 'timestamp_too_new'
const CLASS_SIGNATURE_MISMATCH = 'signature_mismatch'

// ---------------------------------------------------------------------------
// Primitives
// ---------------------------------------------------------------------------

// The spec calls webhook-timestamp an "integer unix timestamp". Accept only an
// optional sign followed by ASCII digits. Note that [0-9] here is ASCII-only by
// definition, which is why the fullwidth-digit vector is rejected without any
// special-casing; Python needs an explicit isascii() guard to match.
const INTEGER_RE = /^[+-]?[0-9]+$/

function parseIntegerTimestamp(raw) {
  if (typeof raw !== 'string' || !INTEGER_RE.test(raw)) return null
  const value = Number(raw)
  return Number.isSafeInteger(value) ? value : null
}

// Standard base64 only, no URL alphabet, no stray characters. Node's
// Buffer.from(s, 'base64') silently skips anything it does not recognise, so
// the shape has to be checked before decoding or an invalid signature decodes
// to plausible-looking bytes.
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/

function decodeStrictBase64(text) {
  if (text.length % 4 !== 0 || !BASE64_RE.test(text)) return null
  const raw = Buffer.from(text, 'base64')
  return raw.toString('base64') === text ? raw : null
}

function signedContent(prefixParts, payload) {
  return Buffer.concat([Buffer.from(prefixParts.join('.') + '.', 'utf8'), payload])
}

function symmetricSignedContent(msgId, timestamp, payload) {
  return signedContent([msgId, timestamp], payload)
}

function asymmetricSignedContent(endpointId, msgId, timestamp, payload) {
  if (!endpointId || endpointId.includes('.')) {
    throw new Error("endpoint id may not be empty or contain '.'")
  }
  return signedContent([endpointId, msgId, timestamp], payload)
}

function signSymmetric(secret, msgId, timestamp, payload) {
  const mac = createHmac('sha256', secret).update(symmetricSignedContent(msgId, timestamp, payload)).digest()
  return `${SYMMETRIC_IDENTIFIER},${mac.toString('base64')}`
}

function asymmetricContentHash(endpointId, msgId, timestamp, payload) {
  return createHash('sha256').update(asymmetricSignedContent(endpointId, msgId, timestamp, payload)).digest()
}

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex')

function ed25519PublicKey(raw) {
  return createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
    format: 'der',
    type: 'spki',
  })
}

function constantTimeEqualStrings(a, b) {
  const left = Buffer.from(a, 'utf8')
  const right = Buffer.from(b, 'utf8')
  if (left.length !== right.length) return false
  return timingSafeEqual(left, right)
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

function verifyRequest({ payload, headers, scheme, now, toleranceSeconds, secret, publicKeys, endpointId }) {
  const lowered = Object.create(null)
  for (const [name, value] of Object.entries(headers)) lowered[name.toLowerCase()] = value

  const msgId = lowered['webhook-id']
  const rawTimestamp = lowered['webhook-timestamp']
  const signatureHeader = lowered['webhook-signature']
  if (!msgId || !rawTimestamp || !signatureHeader) {
    return { ok: false, cls: CLASS_MALFORMED_HEADERS }
  }

  const timestamp = parseIntegerTimestamp(rawTimestamp)
  if (timestamp === null) return { ok: false, cls: CLASS_MALFORMED_HEADERS }

  if (timestamp < now - toleranceSeconds) return { ok: false, cls: CLASS_TIMESTAMP_TOO_OLD }
  if (timestamp > now + toleranceSeconds) return { ok: false, cls: CLASS_TIMESTAMP_TOO_NEW }

  // Re-serialized from the parsed integer, not echoed from the header. See the
  // timestamp/* vectors: this is the one choice the spec leaves open that
  // changes the bytes being signed.
  const canonicalTimestamp = String(timestamp)
  const entries = signatureHeader.split(' ').filter((entry) => entry.length > 0)

  if (scheme === 'symmetric') {
    const expected = signSymmetric(secret, msgId, canonicalTimestamp, payload)
    for (const entry of entries) {
      if (constantTimeEqualStrings(expected, entry)) return { ok: true, cls: CLASS_OK }
    }
    return { ok: false, cls: CLASS_SIGNATURE_MISMATCH }
  }

  if (scheme === 'asymmetric') {
    const digest = asymmetricContentHash(endpointId, msgId, canonicalTimestamp, payload)
    for (const entry of entries) {
      const comma = entry.indexOf(',')
      if (comma < 0) continue
      if (entry.slice(0, comma) !== ASYMMETRIC_IDENTIFIER) continue
      const signature = decodeStrictBase64(entry.slice(comma + 1))
      if (signature === null || signature.length !== 64) continue
      for (const key of publicKeys) {
        if (cryptoVerify(null, digest, key, signature)) return { ok: true, cls: CLASS_OK }
      }
    }
    return { ok: false, cls: CLASS_SIGNATURE_MISMATCH }
  }

  throw new Error(`unknown scheme: ${scheme}`)
}

// ---------------------------------------------------------------------------
// Corpus plumbing
// ---------------------------------------------------------------------------

const corpus = JSON.parse(readFileSync(join(ROOT, 'vectors.json'), 'utf8'))

function decodePayload(vector) {
  const encoding = vector.payload_encoding ?? 'utf8'
  if (encoding === 'utf8') return Buffer.from(vector.payload, 'utf8')
  if (encoding === 'base64') return Buffer.from(vector.payload, 'base64')
  throw new Error(`unknown payload_encoding: ${encoding}`)
}

function stripPrefix(value, prefix) {
  if (!value.startsWith(prefix)) throw new Error(`expected ${prefix} prefix: ${value}`)
  return Buffer.from(value.slice(prefix.length), 'base64')
}

const secretBytes = (ref) => stripPrefix(corpus.keys[ref].whsec, 'whsec_')
const publicKeyRaw = (ref) => stripPrefix(corpus.keys[ref].whpk, 'whpk_')

function runVector(vector) {
  const consumer = vector.consumer
  const common = {
    payload: decodePayload(vector),
    headers: vector.headers,
    scheme: consumer.scheme,
    now: vector.now,
    toleranceSeconds: consumer.tolerance_seconds,
  }
  if (consumer.scheme === 'symmetric') {
    return verifyRequest({ ...common, secret: secretBytes(consumer.secret_ref) })
  }
  return verifyRequest({
    ...common,
    publicKeys: consumer.public_key_refs.map((ref) => ed25519PublicKey(publicKeyRaw(ref))),
    endpointId: consumer.endpoint_id,
  })
}

function recomputeSignatures(vector) {
  const out = {}
  const payload = decodePayload(vector)
  const headers = vector.headers
  const headerMsgId = headers['webhook-id'] ?? headers['Webhook-Id'] ?? ''
  const headerTimestamp = headers['webhook-timestamp'] ?? headers['Webhook-Timestamp'] ?? ''

  vector.signature_entries.forEach((entry, index) => {
    const producedBy = entry.produced_by
    if (!producedBy) return
    const msgId = producedBy.msg_id ?? headerMsgId
    const timestamp = producedBy.timestamp ?? headerTimestamp
    const body = producedBy.payload !== undefined ? Buffer.from(producedBy.payload, 'utf8') : payload

    if (producedBy.scheme === 'symmetric') {
      out[String(index)] = signSymmetric(secretBytes(producedBy.key_ref), msgId, timestamp, body)
      return
    }
    // Asymmetric signing needs the private key; the corpus checks the declared
    // signature by verifying it against the matching public key instead, which
    // is what the Python reference does too.
    const digest = asymmetricContentHash(producedBy.endpoint_id, msgId, timestamp, body)
    const encoded = entry.value.slice(entry.value.indexOf(',') + 1)
    const signature = decodeStrictBase64(encoded)
    if (signature === null) {
      out[String(index)] = 'INVALID_BASE64'
      return
    }
    const key = ed25519PublicKey(publicKeyRaw(producedBy.key_ref))
    const ok = signature.length === 64 && cryptoVerify(null, digest, key, signature)
    out[String(index)] = ok ? entry.value : 'VERIFY_FAILED'
  })
  return out
}

for (const vector of corpus.vectors) {
  const verdict = runVector(vector)
  process.stdout.write(
    JSON.stringify({
      id: vector.id,
      verdict: verdict.ok ? 'PASS' : 'FAIL',
      class: verdict.cls,
      recomputed: recomputeSignatures(vector),
    }) + '\n'
  )
}
