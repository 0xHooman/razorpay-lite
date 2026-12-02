import { createHmac, timingSafeEqual } from 'node:crypto';

export interface RazorpayOptions {
  keyId: string;
  keySecret: string;
  /** Set in Dashboard -> Webhooks. Different from the key secret. */
  webhookSecret?: string;
  baseUrl?: string;
  /** Injectable for tests. Defaults to the global fetch (Node 18+). */
  fetch?: typeof fetch;
}

export class RazorpayError extends Error {
  constructor(message: string, readonly status: number, readonly body?: unknown) {
    super(message);
    this.name = 'RazorpayError';
  }
}

export interface Order {
  id: string;
  entity: 'order';
  amount: number;
  amount_paid: number;
  amount_due: number;
  currency: string;
  receipt: string;
  status: 'created' | 'attempted' | 'paid';
  notes: Record<string, string>;
}

/** Rupees (or any 2-decimal currency) to the smallest unit, without float drift. */
export function toPaise(amount: number): number {
  if (!Number.isFinite(amount) || amount < 0) throw new Error(`invalid amount: ${amount}`);
  return Math.round(amount * 100);
}

/** HMAC-SHA256 hex, compared in constant time. A wrong-length signature is false, not an exception. */
export function hmacMatches(secret: string, payload: string | Buffer, signature: string): boolean {
  if (!secret || !signature) return false;
  const expected = Buffer.from(createHmac('sha256', secret).update(payload).digest('hex'));
  const given = Buffer.from(String(signature));
  return expected.length === given.length && timingSafeEqual(expected, given);
}

/**
 * A small, dependency-free Razorpay client: orders, signature checks and
 * subscriptions. Every check that decides "was this paid?" happens on the
 * server, never trusting what the browser reports.
 */
export class Razorpay {
  private readonly base: string;
  private readonly fetchImpl: typeof fetch;
  private readonly auth: string;

  constructor(private readonly opts: RazorpayOptions) {
    if (!opts.keyId || !opts.keySecret) throw new Error('Razorpay: keyId and keySecret are required');
    this.base = opts.baseUrl || 'https://api.razorpay.com/v1';
    this.fetchImpl = opts.fetch || fetch;
    this.auth = 'Basic ' + Buffer.from(`${opts.keyId}:${opts.keySecret}`).toString('base64');
  }

  /** Safe to send to the browser (Checkout needs it). The secret never is. */
  get keyId(): string {
    return this.opts.keyId;
  }

  private async request<T>(method: 'GET' | 'POST', path: string, body?: unknown): Promise<T> {
    const res = await this.fetchImpl(`${this.base}${path}`, {
      method,
      headers: { Authorization: this.auth, ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    const data: any = await res.json().catch(() => ({}));
    if (!res.ok) throw new RazorpayError(data?.error?.description || `HTTP ${res.status}`, res.status, data);
    return data as T;
  }

  // ── Orders ────────────────────────────────────────────────────────────────

  createOrder(o: { amount: number; currency?: string; receipt: string; notes?: Record<string, string> }): Promise<Order> {
    if (!Number.isInteger(o.amount) || o.amount < 100) {
      throw new Error('amount must be an integer in the smallest unit (paise), at least 100');
    }
    return this.request('POST', '/orders', { currency: 'INR', ...o });
  }

  getOrder(orderId: string): Promise<Order> {
    return this.request('GET', `/orders/${encodeURIComponent(orderId)}`);
  }

  /**
   * Checkout success handler: razorpay_signature = HMAC(order_id|payment_id, key_secret).
   * Verify this on the server before marking anything paid.
   */
  verifyPaymentSignature(orderId: string, paymentId: string, signature: string): boolean {
    return hmacMatches(this.opts.keySecret, `${orderId}|${paymentId}`, signature);
  }

  /**
   * The amount comes from Razorpay, not the browser. Use the order's `notes`
   * (written when you created it) to know what it was for, so a tampered
   * client cannot claim a bigger basket than it paid for.
   */
  async confirmPaid(orderId: string, expectedAmount: number): Promise<{ paid: boolean; order: Order }> {
    const order = await this.getOrder(orderId);
    return { paid: order.status === 'paid' && order.amount_paid >= expectedAmount, order };
  }

  // ── Webhooks ──────────────────────────────────────────────────────────────

  /**
   * X-Razorpay-Signature = HMAC(raw request body, webhook secret).
   * Pass the RAW body bytes: re-serialised JSON will not match.
   */
  verifyWebhook(rawBody: string | Buffer, signature: string): boolean {
    return hmacMatches(this.opts.webhookSecret || '', rawBody, signature);
  }

  // ── Subscriptions ─────────────────────────────────────────────────────────

  createPlan(p: { name: string; amount: number; currency?: string; period: 'daily' | 'weekly' | 'monthly' | 'yearly'; interval: number; description?: string }) {
    return this.request<{ id: string }>('POST', '/plans', {
      period: p.period,
      interval: p.interval,
      item: { name: p.name, amount: p.amount, currency: p.currency || 'INR', description: p.description || p.name },
    });
  }

  /**
   * A subscription whose first real charge happens after `trialDays`.
   * `authAmount` (paise) is charged now as an add-on to authorise the mandate.
   */
  createSubscription(s: { planId: string; totalCount?: number; trialDays?: number; authAmount?: number; currency?: string; notes?: Record<string, string> }) {
    const body: Record<string, unknown> = {
      plan_id: s.planId,
      total_count: s.totalCount ?? 12,
      quantity: 1,
      customer_notify: 1,
      notes: s.notes || {},
    };
    if (s.trialDays && s.trialDays > 0) body.start_at = Math.floor(Date.now() / 1000) + s.trialDays * 86400;
    if (s.authAmount && s.authAmount > 0) {
      body.addons = [{ item: { name: 'Authorisation charge', amount: s.authAmount, currency: s.currency || 'INR' } }];
    }
    return this.request<{ id: string; short_url: string; status: string }>('POST', '/subscriptions', body);
  }

  fetchSubscription(id: string) {
    return this.request<any>('GET', `/subscriptions/${encodeURIComponent(id)}`);
  }

  cancelSubscription(id: string, atCycleEnd = true) {
    return this.request<any>('POST', `/subscriptions/${encodeURIComponent(id)}/cancel`, { cancel_at_cycle_end: atCycleEnd ? 1 : 0 });
  }

  /** Subscription checkout: signature = HMAC(payment_id|subscription_id, key_secret). Note the order. */
  verifySubscriptionSignature(paymentId: string, subscriptionId: string, signature: string): boolean {
    return hmacMatches(this.opts.keySecret, `${paymentId}|${subscriptionId}`, signature);
  }
}
