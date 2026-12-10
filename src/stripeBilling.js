import express from 'express';
import Stripe from 'stripe';

/** Web subscriptions (Stripe Checkout). Entitlements reuse billing_entitlements with platform 'stripe'. */
export const SITE_URL = 'https://payaviator.app';
export const STRIPE_PLATFORM = 'stripe';
export const stripeEntitlementKey = subId => `stripe_sub:${subId}`;

/**
 * Map a Stripe subscription status onto the Play-style states isEntitlementActive() already understands,
 * so /api/billing/status keeps exactly the same shape for both stores.
 */
export function stripeState(sub) {
  switch (sub?.status) {
    case 'active': case 'trialing': return sub.cancel_at_period_end ? 'SUBSCRIPTION_STATE_CANCELED' : 'SUBSCRIPTION_STATE_ACTIVE';
    case 'past_due': return 'SUBSCRIPTION_STATE_IN_GRACE_PERIOD'; // Stripe is retrying the card
    case 'unpaid': return 'SUBSCRIPTION_STATE_ON_HOLD';
    case 'paused': return 'SUBSCRIPTION_STATE_PAUSED';
    case 'incomplete': return 'SUBSCRIPTION_STATE_PENDING';
    case 'canceled': case 'incomplete_expired': return 'SUBSCRIPTION_STATE_EXPIRED';
    default: return 'SUBSCRIPTION_STATE_UNSPECIFIED';
  }
}

/** Period end lives on the item in API 2025-03-31+; older versions put it on the subscription. */
export function stripePeriodEnd(sub) {
  const t = sub?.items?.data?.[0]?.current_period_end ?? sub?.current_period_end;
  return Number.isFinite(t) ? new Date(t * 1000).toISOString() : null;
}

export function entitlementFromStripe(sub, userId) {
  return {
    tokenHash: stripeEntitlementKey(sub.id), userId, platform: STRIPE_PLATFORM,
    productId: sub?.items?.data?.[0]?.price?.id || 'stripe',
    state: stripeState(sub), expiresAt: stripePeriodEnd(sub),
  };
}

export function createStripeClient(secretKey) { return new Stripe(secretKey); }

const idOf = v => (v && typeof v === 'object' ? v.id : v) || null;

/** Event types the webhook acts on. The Stripe dashboard endpoint should subscribe to exactly these. */
export const STRIPE_HANDLED_EVENTS = Object.freeze([
  'checkout.session.completed',
  'customer.subscription.created',
  'customer.subscription.updated',
  'customer.subscription.deleted',
  'invoice.paid',
  'invoice.payment_failed',
]);
const HANDLED = new Set(STRIPE_HANDLED_EVENTS);

/** Signature timestamp tolerance (seconds). Stripe's default; pinned so a library change cannot widen the replay window. */
export const STRIPE_SIGNATURE_TOLERANCE_SEC = 300;

/** true = live key, false = test key, null = unknown prefix. */
export function stripeKeyLivemode(key) {
  const k = String(key || '');
  if (/^(sk|rk)_live_/.test(k)) return true;
  if (/^(sk|rk)_test_/.test(k)) return false;
  return null;
}

const EVENT_ID_RE = /^evt_[A-Za-z0-9_]{1,250}$/;

/** Public webhook route (must be mounted before any JSON body parser). */
export function stripeWebhookRoute(app, { config, store, stripe, log, limiter }) {
  const ready = () => Boolean(config.stripe?.configured && stripe);
  const keyLive = stripeKeyLivemode(config.stripe?.secretKey);
  // Same-process guard: a redelivery that arrives while the first delivery is still being handled gets 503 so Stripe
  // retries it later (by then the first delivery is marked processed, or failed and the retry re-runs it).
  const inFlight = new Set();
  app.post('/api/billing/stripe/webhook', limiter, express.raw({ type: '*/*', limit: '1mb' }), async (req, res) => {
    if (!ready()) return res.status(503).json({ error: 'stripe_not_configured', code: 'STRIPE_NOT_CONFIGURED' });
    let event;
    try {
      if (!Buffer.isBuffer(req.body)) throw new Error('raw body unavailable');
      event = stripe.webhooks.constructEvent(req.body, req.get('stripe-signature') || '', config.stripe.webhookSecret, STRIPE_SIGNATURE_TOLERANCE_SEC);
    } catch (e) {
      log.warn('stripe webhook rejected', { reason: e.message });
      return res.status(400).json({ error: 'invalid_signature', code: 'INVALID_SIGNATURE' });
    }
    if (!event || typeof event !== 'object' || !EVENT_ID_RE.test(String(event.id || '')) || typeof event.type !== 'string') {
      log.warn('stripe webhook rejected', { reason: 'bad_event_shape' });
      return res.status(400).json({ error: 'invalid_event', code: 'INVALID_EVENT' });
    }
    // A test-mode event must never change live entitlements (and vice versa), even if the signing secrets were mixed up.
    if (keyLive !== null && typeof event.livemode === 'boolean' && event.livemode !== keyLive) {
      log.warn('stripe webhook ignored: livemode mismatch', { type: event.type, event_livemode: event.livemode });
      return res.json({ received: true, ignored: 'livemode_mismatch' });
    }
    // Events the backend does not act on are acknowledged without a Stripe API call or a database write.
    if (!HANDLED.has(event.type)) return res.json({ received: true, ignored: true });
    if (inFlight.has(event.id)) {
      log.info('stripe webhook concurrent duplicate deferred', { type: event.type });
      return res.status(503).json({ error: 'webhook_in_progress' }); // Stripe retries
    }
    inFlight.add(event.id);
    try {
      if (await store.hasStripeEvent(event.id)) return res.json({ received: true, duplicate: true });
      await handleStripeEvent(event, { store, stripe, log });
      await store.markStripeEvent(event.id, event.type);
      res.json({ received: true });
    } catch (e) {
      log.error('stripe webhook failed', { type: event.type, error_message: e.message });
      res.status(500).json({ error: 'webhook_failed' }); // Stripe retries
    } finally {
      inFlight.delete(event.id);
    }
  });
}

/**
 * Decide which PayAviator user a Stripe subscription belongs to.
 * The customer -> user mapping written by our own checkout is authoritative. Subscription/invoice metadata is only a
 * fallback, and only while that subscription has no entitlement yet: otherwise metadata edited in the Stripe dashboard
 * (or copied from another subscription) could move or overwrite another user's entitlement.
 */
async function resolveUid(sub, uidHint, { store }) {
  const customer = idOf(sub.customer);
  const mapped = customer ? await store.getUserByStripeCustomer(customer) : null;
  if (mapped) return { uid: mapped, customer };
  const existing = await store.getEntitlementByTokenHash(stripeEntitlementKey(sub.id));
  if (existing?.userId) return { uid: existing.userId, customer };
  return { uid: uidHint || sub.metadata?.uid || null, customer };
}

async function upsertFromSubscription(subId, uidHint, deps) {
  const { store, stripe, log } = deps;
  if (!subId) return;
  // Always re-read the subscription so out-of-order events cannot roll the state back.
  const sub = await stripe.subscriptions.retrieve(subId);
  const { uid, customer } = await resolveUid(sub, uidHint, deps);
  if (!uid) { log.warn('stripe subscription with unknown uid', { subscription: sub.id }); return; }
  const ent = entitlementFromStripe(sub, uid);
  await store.putEntitlement(ent);
  // Link the customer for the billing portal only if the entitlement really belongs to this uid (putEntitlement
  // refuses to move an entitlement to a different user).
  const stored = await store.getEntitlementByTokenHash(ent.tokenHash);
  if (customer && (!stored || stored.userId === uid) && (await store.getStripeCustomer(uid)) !== customer) {
    try { await store.putStripeCustomer(uid, customer); }
    catch (e) {
      // customer_id is UNIQUE: the customer is already linked to another user. Keep the entitlement result, log, no retry storm.
      if (e?.code !== '23505') throw e;
      log.warn('stripe customer already linked to another user', { subscription: sub.id });
    }
  }
  log.info('stripe entitlement updated', { state: ent.state });
}

export async function handleStripeEvent(event, deps) {
  const o = event.data?.object || {};
  switch (event.type) {
    case 'checkout.session.completed': {
      if (o.mode !== 'subscription') return;
      // The customer link is written by upsertFromSubscription after ownership is checked.
      return upsertFromSubscription(idOf(o.subscription), o.client_reference_id || o.metadata?.uid, deps);
    }
    case 'customer.subscription.created':
    case 'customer.subscription.updated':
    case 'customer.subscription.deleted':
      return upsertFromSubscription(o.id, o.metadata?.uid, deps);
    case 'invoice.payment_failed':
    case 'invoice.paid':
      return upsertFromSubscription(idOf(o.subscription) || idOf(o.parent?.subscription_details?.subscription), o.parent?.subscription_details?.metadata?.uid, deps);
    default: return; // acknowledged, ignored
  }
}

/** Signed-in routes, mounted on the /api/billing router. */
export function stripeRoutes(router, { config, store, stripe, log, summary }) {
  const ready = () => Boolean(config.stripe?.configured && stripe);
  const nc = res => res.status(503).json({ error: 'stripe_not_configured', code: 'STRIPE_NOT_CONFIGURED' });

  router.post('/stripe/checkout', async (req, res) => {
    if (!ready()) return nc(res);
    const plan = String(req.body?.plan || 'monthly').toLowerCase();
    const price = plan === 'yearly' ? config.stripe.priceYearly : plan === 'monthly' ? config.stripe.priceMonthly : null;
    if (!price) return res.status(400).json({ error: 'unknown_plan', code: 'UNKNOWN_PLAN' });
    try {
      const s = await summary(req.userId);
      if (s.plan !== 'free') return res.status(409).json({ error: 'already_premium', code: 'ALREADY_PREMIUM', source: s.source });
      const customer = await store.getStripeCustomer(req.userId);
      const rawEmail = req.authClaims?.email;
      const email = typeof rawEmail === 'string' && /^[^\s@]+@[^\s@]+$/.test(rawEmail) ? rawEmail : null;
      const session = await stripe.checkout.sessions.create({
        mode: 'subscription',
        line_items: [{ price, quantity: 1 }],
        client_reference_id: req.userId,
        metadata: { uid: req.userId },
        subscription_data: { metadata: { uid: req.userId } },
        payment_method_types: ['card'], // cards only (no Klarna / BNPL / bank debits)
        ...(customer ? { customer } : (email ? { customer_email: email } : {})),
        success_url: `${SITE_URL}/billing/success?session_id={CHECKOUT_SESSION_ID}`,
        cancel_url: `${SITE_URL}/billing/cancel`,
      });
      res.json({ url: session.url, id: session.id });
    } catch (e) {
      log.error('stripe checkout failed', { error_message: e.message });
      res.status(502).json({ error: 'checkout_failed', code: 'CHECKOUT_FAILED' });
    }
  });

  router.post('/stripe/portal', async (req, res) => {
    if (!ready()) return nc(res);
    try {
      const customer = await store.getStripeCustomer(req.userId);
      if (!customer) return res.status(404).json({ error: 'no_stripe_customer', code: 'NO_STRIPE_CUSTOMER' });
      const session = await stripe.billingPortal.sessions.create({ customer, return_url: `${SITE_URL}/account` });
      res.json({ url: session.url });
    } catch (e) {
      log.error('stripe portal failed', { error_message: e.message });
      res.status(502).json({ error: 'portal_failed', code: 'PORTAL_FAILED' });
    }
  });
}
