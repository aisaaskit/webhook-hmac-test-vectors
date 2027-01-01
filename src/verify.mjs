const encoder = new TextEncoder()

function toBytes(input) {
  if (input instanceof Uint8Array) return input
  if (input instanceof ArrayBuffer) return new Uint8Array(input)
  if (typeof input === 'string') return encoder.encode(input)
  throw new TypeError('Payload must be a string, Uint8Array, or ArrayBuffer')
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}

export function hexToBytes(hex) {
  const clean = String(hex ?? '').trim().toLowerCase()
  if (!clean || clean.length % 2 !== 0 || !/^[0-9a-f]+$/.test(clean)) return null
  const out = new Uint8Array(clean.length / 2)
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

export function bytesToBase64(bytes) {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64')
  }
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin)
}

export function base64ToBytes(b64) {
  const clean = String(b64 ?? '').trim()
  if (!clean) return null
  try {
    if (typeof Buffer !== 'undefined') {
      const buf = Buffer.from(clean, 'base64')
      return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
    }
    const bin = atob(clean)
    const out = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i)
    return out
  } catch {
    return null
  }
}

/**
 * Constant-time equality over arbitrary Uint8Arrays (WebCrypto / CF Workers / Node safe).
 */
export function timingSafeEqualBytes(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false
  if (a.length !== b.length || a.length === 0) return false
  let diff = 0
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i]
  }
  return diff === 0
}

export async function hmacSha256(secret, message) {
  const key = await crypto.subtle.importKey(
    'raw',
    toBytes(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  )
  const sig = await crypto.subtle.sign('HMAC', key, toBytes(message))
  return new Uint8Array(sig)
}

function concatBytes(prefixStr, rawBody) {
  const p = encoder.encode(prefixStr)
  const b = toBytes(rawBody)
  const out = new Uint8Array(p.length + b.length)
  out.set(p, 0)
  out.set(b, p.length)
  return out
}

/**
 * Stripe: `Stripe-Signature: t=<unix>,v1=<hex>[,v1=<rotated_hex>]`
 * Signed payload: `${t}.${rawBody}`
 */
export async function verifyStripeWebhook({
  rawBody,
  signatureHeader,
  secret,
  toleranceSec = 300,
  nowSec = Math.floor(Date.now() / 1000),
}) {
  if (!signatureHeader || !secret) {
    return { ok: false, provider: 'stripe', reason: 'missing_header_or_secret' }
  }
  let timestamp = null
  const v1Sigs = []
  for (const part of String(signatureHeader).split(',')) {
    const idx = part.indexOf('=')
    if (idx <= 0) continue
    const k = part.slice(0, idx).trim()
    const v = part.slice(idx + 1).trim()
    if (k === 't') timestamp = Number.parseInt(v, 10)
    else if (k === 'v1' && v) v1Sigs.push(v)
  }
  if (!Number.isFinite(timestamp) || v1Sigs.length === 0) {
    return { ok: false, provider: 'stripe', reason: 'malformed_signature_header' }
  }
  if (toleranceSec > 0 && Math.abs(nowSec - timestamp) > toleranceSec) {
    return {
      ok: false,
      provider: 'stripe',
      reason: 'timestamp_outside_tolerance',
      timestamp,
      skewSec: Math.abs(nowSec - timestamp),
    }
  }
  const expected = await hmacSha256(secret, concatBytes(`${timestamp}.`, rawBody))
  for (const hex of v1Sigs) {
    const candidate = hexToBytes(hex)
    if (candidate && timingSafeEqualBytes(expected, candidate)) {
      return { ok: true, provider: 'stripe', timestamp, matchedSignatures: v1Sigs.length }
    }
  }
  return { ok: false, provider: 'stripe', reason: 'signature_mismatch', timestamp }
}

/**
 * GitHub: `X-Hub-Signature-256: sha256=<hex>`
 * Signed payload: raw body bytes
 */
export async function verifyGitHubWebhook({ rawBody, signatureHeader, secret }) {
  if (!signatureHeader || !secret) {
    return { ok: false, provider: 'github', reason: 'missing_header_or_secret' }
  }
  const trimmed = String(signatureHeader).trim()
  if (!trimmed.startsWith('sha256=')) {
    return { ok: false, provider: 'github', reason: 'missing_sha256_prefix' }
  }
  const candidate = hexToBytes(trimmed.slice('sha256='.length))
  if (!candidate) {
    return { ok: false, provider: 'github', reason: 'invalid_hex' }
  }
  const expected = await hmacSha256(secret, rawBody)
  const ok = timingSafeEqualBytes(expected, candidate)
  return ok
    ? { ok: true, provider: 'github' }
    : { ok: false, provider: 'github', reason: 'signature_mismatch' }
}

/**
 * Paddle Billing: `Paddle-Signature: ts=<unix>;h1=<hex>[;h1=<rotated_hex>]`
 * Signed payload: `${ts}:${rawBody}`
 */
export async function verifyPaddleWebhook({
  rawBody,
  signatureHeader,
  secret,
  toleranceSec = 300,
  nowSec = Math.floor(Date.now() / 1000),
}) {
  if (!signatureHeader || !secret) {
    return { ok: false, provider: 'paddle', reason: 'missing_header_or_secret' }
  }
  let ts = null
  const h1Sigs = []
  for (const part of String(signatureHeader).split(';')) {
    const idx = part.indexOf('=')
    if (idx <= 0) continue
    const k = part.slice(0, idx).trim()
    const v = part.slice(idx + 1).trim()
    if (k === 'ts') ts = Number.parseInt(v, 10)
    else if (k === 'h1' && v) h1Sigs.push(v)
  }
  if (!Number.isFinite(ts) || h1Sigs.length === 0) {
    return { ok: false, provider: 'paddle', reason: 'malformed_signature_header' }
  }
  if (toleranceSec > 0 && Math.abs(nowSec - ts) > toleranceSec) {
    return {
      ok: false,
      provider: 'paddle',
      reason: 'timestamp_outside_tolerance',
      timestamp: ts,
      skewSec: Math.abs(nowSec - ts),
    }
  }
  const expected = await hmacSha256(secret, concatBytes(`${ts}:`, rawBody))
  for (const hex of h1Sigs) {
    const candidate = hexToBytes(hex)
    if (candidate && timingSafeEqualBytes(expected, candidate)) {
      return { ok: true, provider: 'paddle', timestamp: ts }
    }
  }
  return { ok: false, provider: 'paddle', reason: 'signature_mismatch', timestamp: ts }
}

/**
 * Shopify: `X-Shopify-Hmac-Sha256: <base64>`
 * Signed payload: raw body bytes
 */
export async function verifyShopifyWebhook({ rawBody, signatureHeader, secret }) {
  if (!signatureHeader || !secret) {
    return { ok: false, provider: 'shopify', reason: 'missing_header_or_secret' }
  }
  const candidate = base64ToBytes(signatureHeader)
  if (!candidate) {
    return { ok: false, provider: 'shopify', reason: 'invalid_base64' }
  }
  const expected = await hmacSha256(secret, rawBody)
  const ok = timingSafeEqualBytes(expected, candidate)
  return ok
    ? { ok: true, provider: 'shopify' }
    : { ok: false, provider: 'shopify', reason: 'signature_mismatch' }
}
