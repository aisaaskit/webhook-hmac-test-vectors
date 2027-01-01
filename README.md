# webhook-hmac-test-vectors

Zero-dependency **WebCrypto (`crypto.subtle`)** HMAC-SHA256 webhook signature verifiers and deterministic test vectors for **Stripe**, **GitHub**, **Paddle**, and **Shopify** — runnable identically on **Cloudflare Workers**, **Node.js 20+**, **Deno**, and **Bun**.

## Provider Signature Quick Reference

| Provider | Header | Signed Input | Encoding | Replay Timestamp |
|---|---|---|---|---|
| **Stripe** | `Stripe-Signature: t=<unix>,v1=<hex>` | `${t}.${rawBody}` | lowercase hex (supports multiple `v1=` during key rotation) | Yes (default `300s`) |
| **GitHub** | `X-Hub-Signature-256: sha256=<hex>` | `rawBody` | lowercase hex with `sha256=` prefix | No |
| **Paddle** | `Paddle-Signature: ts=<unix>;h1=<hex>` | `${ts}:${rawBody}` | lowercase hex (supports multiple `h1=`) | Yes (default `300s`) |
| **Shopify** | `X-Shopify-Hmac-Sha256: <base64>` | `rawBody` | standard Base64 | No |

## Run the Deterministic Test Suite

```bash
npm test
```

The test suite covers valid signatures across all 4 providers, Stripe dual-secret rotation, replay tolerance rejection (`>300s`), and the #1 production pitfall: mutating raw payload bytes via `JSON.stringify(JSON.parse(rawBody))`.

## Usage Example (Cloudflare Workers / Hono / Next.js)

```js
import { verifyStripeWebhook } from './src/verify.mjs'

export async function POST(request, env) {
  // Always read the exact raw bytes/text BEFORE parsing JSON
  const rawBody = await request.text()
  const result = await verifyStripeWebhook({
    rawBody,
    signatureHeader: request.headers.get('stripe-signature'),
    secret: env.STRIPE_WEBHOOK_SECRET,
    toleranceSec: 300,
  })
  if (!result.ok) {
    return Response.json({ error: result.reason }, { status: 401 })
  }
  const event = JSON.parse(rawBody)
  return Response.json({ received: true, id: event.id })
}
```

## Express Raw-Body Pitfall Fix

Register `express.raw()` **before** any global `express.json()` middleware:

```js
app.post('/webhooks/stripe', express.raw({ type: 'application/json' }), async (req, res) => {
  const result = await verifyStripeWebhook({
    rawBody: new Uint8Array(req.body),
    signatureHeader: req.headers['stripe-signature'],
    secret: process.env.STRIPE_WEBHOOK_SECRET,
  })
  if (!result.ok) return res.status(401).json(result)
  res.json({ received: true })
})
```

## Hosted Inspector & MCP Debugging for Coding Agents

If you want a zero-login browser bin that runs these WebCrypto checks automatically, exports SSRF-safe replay cURL commands, and exposes a hosted `/api/mcp` server so Cursor or Claude Code can inspect live webhook deliveries directly without copy-pasting JSON, join the **WebhookLab** early-access preview:

→ [WebhookLab Early Access](https://aisaaskit.app/early-access/webhooklab?utm_source=github&utm_medium=readme&utm_content=dist-7f0b6774d830&ak_pl=readme_cta)

## License

MIT
