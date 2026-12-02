# razorpay-lite

[![CI](https://github.com/0xHooman/razorpay-lite/actions/workflows/ci.yml/badge.svg)](https://github.com/0xHooman/razorpay-lite/actions/workflows/ci.yml)
![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178C6?logo=typescript&logoColor=white) ![deps](https://img.shields.io/badge/dependencies-0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

A small Razorpay client for Node 18+ with no dependencies. It covers orders, signature checks, webhooks and trial subscriptions, and it's written so the server, not the browser, decides whether something was paid.

It was extracted from the billing module of a production SaaS.

## Why not the official SDK?

The official SDK is fine. This one is smaller and typed, and it builds in the checks people usually get wrong:

- **Constant-time signature checks that never crash.** A wrong-length signature returns `false`. Calling `crypto.timingSafeEqual` directly throws on a length mismatch, which turns a forged webhook into a 500 error instead of a 401.
- **The right string for each signature:**
  - payment: `order_id|payment_id` with the key secret
  - subscription: `payment_id|subscription_id`, the other way round
  - webhook: the **raw** body with the **webhook** secret
- **Amounts are integers in paise.** `createOrder({ amount: 4.99 })` throws instead of quietly charging ₹0.05. `toPaise()` converts without float drift.
- **`confirmPaid` reads the order back from Razorpay**, so a tampered browser can't claim a bigger basket than it paid for.
- **Trial subscriptions** start the real charge after N days, with a small authorisation add-on now.

## Use

```ts
import express from 'express';
import { Razorpay, toPaise } from 'razorpay-lite';

const rp = new Razorpay({
  keyId: process.env.RAZORPAY_KEY_ID!,
  keySecret: process.env.RAZORPAY_KEY_SECRET!,
  webhookSecret: process.env.RAZORPAY_WEBHOOK_SECRET!,
});

const app = express();

app.post('/checkout', express.json(), async (req, res) => {
  const order = await rp.createOrder({ amount: toPaise(1099), receipt: `cart_${req.body.cartId}`, notes: { cartId: req.body.cartId } });
  res.json({ orderId: order.id, keyId: rp.keyId });   // never send the secret
});

app.post('/checkout/verify', express.json(), async (req, res) => {
  const { razorpay_order_id, razorpay_payment_id, razorpay_signature } = req.body;
  if (!rp.verifyPaymentSignature(razorpay_order_id, razorpay_payment_id, razorpay_signature)) return res.sendStatus(400);
  const { paid, order } = await rp.confirmPaid(razorpay_order_id, toPaise(1099));
  if (!paid) return res.sendStatus(402);
  await fulfil(order.notes.cartId);
  res.sendStatus(200);
});

// Webhooks need the RAW body.
app.post('/webhooks/razorpay', express.raw({ type: 'application/json' }), (req, res) => {
  if (!rp.verifyWebhook(req.body, req.header('X-Razorpay-Signature') || '')) return res.sendStatus(401);
  const event = JSON.parse(req.body.toString('utf8'));
  // handle event.event === 'payment.captured' etc. idempotently (webhooks retry)
  res.sendStatus(200);
});
```

## Test

```bash
npm install
npm test
```

## Licence

MIT
