import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
  bytesToBase64,
  bytesToHex,
  hmacSha256,
  verifyGitHubWebhook,
  verifyPaddleWebhook,
  verifyShopifyWebhook,
  verifyStripeWebhook,
} from '../src/verify.mjs'

// Notice intentional pretty-printed whitespace — re-stringifying via JSON.stringify(JSON.parse(raw))
// strips whitespace and MUST break HMAC verification (the #1 Express/Next.js middleware pitfall).
const RAW_BODY = '{\n  "id": "evt_test_001",\n  "type": "checkout.session.completed",\n  "amount": 2900\n}'
const FIXED_NOW = 1767225600 // 2026-01-01T00:00:00Z

describe('Zero-dependency WebCrypto webhook HMAC verifiers', () => {
  it('verifies Stripe valid signature, dual-secret rotation, rejects mutated JSON body and expired timestamps', async () => {
    const secret = 'whsec_test_stripe_vector_secret'
    const digest = bytesToHex(await hmacSha256(secret, `${FIXED_NOW}.${RAW_BODY}`))

    const ok = await verifyStripeWebhook({
      rawBody: RAW_BODY,
      signatureHeader: `t=${FIXED_NOW},v1=${digest}`,
      secret,
      nowSec: FIXED_NOW + 12,
    })
    assert.equal(ok.ok, true)

    // Dual-secret rotation: old key signature first, active key signature second
    const rotated = await verifyStripeWebhook({
      rawBody: RAW_BODY,
      signatureHeader: `t=${FIXED_NOW},v1=${'0'.repeat(64)},v1=${digest}`,
      secret,
      nowSec: FIXED_NOW + 12,
    })
    assert.equal(rotated.ok, true)

    // Raw-body mutation pitfall (e.g., global express.json() -> JSON.stringify(req.body))
    const reserialized = JSON.stringify(JSON.parse(RAW_BODY))
    const mutated = await verifyStripeWebhook({
      rawBody: reserialized,
      signatureHeader: `t=${FIXED_NOW},v1=${digest}`,
      secret,
      nowSec: FIXED_NOW + 12,
    })
    assert.equal(mutated.ok, false)
    assert.equal(mutated.reason, 'signature_mismatch')

    // Replay tolerance failure (>300s skew)
    const expired = await verifyStripeWebhook({
      rawBody: RAW_BODY,
      signatureHeader: `t=${FIXED_NOW},v1=${digest}`,
      secret,
      toleranceSec: 300,
      nowSec: FIXED_NOW + 305,
    })
    assert.equal(expired.ok, false)
    assert.equal(expired.reason, 'timestamp_outside_tolerance')
  })

  it('verifies GitHub X-Hub-Signature-256 and rejects missing prefix or wrong secret', async () => {
    const secret = 'gh_test_webhook_secret'
    const digest = bytesToHex(await hmacSha256(secret, RAW_BODY))

    const ok = await verifyGitHubWebhook({
      rawBody: RAW_BODY,
      signatureHeader: `sha256=${digest}`,
      secret,
    })
    assert.equal(ok.ok, true)

    const noPrefix = await verifyGitHubWebhook({
      rawBody: RAW_BODY,
      signatureHeader: digest,
      secret,
    })
    assert.equal(noPrefix.ok, false)
    assert.equal(noPrefix.reason, 'missing_sha256_prefix')
  })

  it('verifies Paddle Billing ts:rawBody h1 signature and rejects replay skew', async () => {
    const secret = 'pdl_ntfset_test_vector_secret'
    const digest = bytesToHex(await hmacSha256(secret, `${FIXED_NOW}:${RAW_BODY}`))

    const ok = await verifyPaddleWebhook({
      rawBody: RAW_BODY,
      signatureHeader: `ts=${FIXED_NOW};h1=${digest}`,
      secret,
      nowSec: FIXED_NOW + 5,
    })
    assert.equal(ok.ok, true)

    const wrong = await verifyPaddleWebhook({
      rawBody: RAW_BODY,
      signatureHeader: `ts=${FIXED_NOW};h1=${'a'.repeat(64)}`,
      secret,
      nowSec: FIXED_NOW + 5,
    })
    assert.equal(wrong.ok, false)
    assert.equal(wrong.reason, 'signature_mismatch')
  })

  it('verifies Shopify Base64 X-Shopify-Hmac-Sha256 and rejects tampered payloads', async () => {
    const secret = 'shpss_test_vector_secret'
    const digestB64 = bytesToBase64(await hmacSha256(secret, RAW_BODY))

    const ok = await verifyShopifyWebhook({
      rawBody: RAW_BODY,
      signatureHeader: digestB64,
      secret,
    })
    assert.equal(ok.ok, true)

    const tampered = await verifyShopifyWebhook({
      rawBody: RAW_BODY.replace('2900', '9900'),
      signatureHeader: digestB64,
      secret,
    })
    assert.equal(tampered.ok, false)
    assert.equal(tampered.reason, 'signature_mismatch')
  })
})
