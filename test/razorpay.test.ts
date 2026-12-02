import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { hmacMatches, Razorpay, RazorpayError, toPaise } from '../src/index';

const sign = (secret: string, payload: string) => createHmac('sha256', secret).update(payload).digest('hex');

function client(handler: (url: string, init: any) => Response = () => new Response('{}')) {
  const calls: { url: string; init: any }[] = [];
  const rp = new Razorpay({
    keyId: 'rzp_test_key',
    keySecret: 'key_secret',
    webhookSecret: 'hook_secret',
    fetch: (async (url: string, init: any) => { calls.push({ url, init }); return handler(url, init); }) as any,
  });
  return { rp, calls };
}

test('toPaise avoids float drift', () => {
  assert.equal(toPaise(19.99), 1999);
  assert.equal(toPaise(1099), 109900);
  assert.throws(() => toPaise(-1));
});

test('payment signature: order_id|payment_id with the key secret', () => {
  const { rp } = client();
  const sig = sign('key_secret', 'order_1|pay_1');
  assert.equal(rp.verifyPaymentSignature('order_1', 'pay_1', sig), true);
  assert.equal(rp.verifyPaymentSignature('order_1', 'pay_2', sig), false);
});

test('subscription signature uses payment_id|subscription_id (reversed order)', () => {
  const { rp } = client();
  assert.equal(rp.verifySubscriptionSignature('pay_1', 'sub_1', sign('key_secret', 'pay_1|sub_1')), true);
  assert.equal(rp.verifySubscriptionSignature('pay_1', 'sub_1', sign('key_secret', 'sub_1|pay_1')), false);
});

test('webhook signature uses the raw body and the webhook secret', () => {
  const { rp } = client();
  const raw = '{"event":"payment.captured"}';
  assert.equal(rp.verifyWebhook(raw, sign('hook_secret', raw)), true);
  assert.equal(rp.verifyWebhook(Buffer.from(raw), sign('hook_secret', raw)), true);
  assert.equal(rp.verifyWebhook(raw, sign('key_secret', raw)), false);
});

test('a wrong-length or empty signature is false, never an exception', () => {
  const { rp } = client();
  assert.equal(rp.verifyWebhook('{}', 'short'), false);
  assert.equal(rp.verifyWebhook('{}', ''), false);
  assert.equal(hmacMatches('', 'x', 'y'), false);
});

test('createOrder sends basic auth and INR by default', async () => {
  const { rp, calls } = client(() => new Response(JSON.stringify({ id: 'order_1', amount: 50000 })));
  const order = await rp.createOrder({ amount: 50000, receipt: 'r1' });
  assert.equal(order.id, 'order_1');
  assert.equal(calls[0].init.headers.Authorization, 'Basic ' + Buffer.from('rzp_test_key:key_secret').toString('base64'));
  assert.equal(JSON.parse(calls[0].init.body).currency, 'INR');
});

test('createOrder rejects rupee amounts passed by mistake', () => {
  const { rp } = client();
  assert.throws(() => rp.createOrder({ amount: 4.99, receipt: 'r' }), /paise/);
});

test('API errors become RazorpayError with the status', async () => {
  const { rp } = client(() => new Response(JSON.stringify({ error: { description: 'Bad request' } }), { status: 400 }));
  await assert.rejects(rp.getOrder('x'), (e: any) => e instanceof RazorpayError && e.status === 400 && /Bad request/.test(e.message));
});

test('confirmPaid trusts Razorpay, not the browser', async () => {
  const { rp } = client(() => new Response(JSON.stringify({ id: 'o', status: 'paid', amount_paid: 50000 })));
  assert.equal((await rp.confirmPaid('o', 50000)).paid, true);
  assert.equal((await rp.confirmPaid('o', 90000)).paid, false);
});

test('trial subscriptions start later and carry the authorisation add-on', async () => {
  const { rp, calls } = client(() => new Response(JSON.stringify({ id: 'sub_1' })));
  await rp.createSubscription({ planId: 'plan_1', trialDays: 7, authAmount: 200 });
  const body = JSON.parse(calls[0].init.body);
  assert.ok(body.start_at > Date.now() / 1000 + 6 * 86400);
  assert.equal(body.addons[0].item.amount, 200);
});
