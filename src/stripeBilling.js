import express from 'express';
import Stripe from 'stripe';
import { VOIDED_STATE } from './rtdn.js';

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
  // Refunds and chargebacks (access gating only; we never refund or cancel anything ourselves).
  'charge.refunded',
  'charge.dispute.created',
  'charge.dispute.closed',
]);

/** Stored state while a card dispute is open. Not entitled. Only charge.dispute.closed can lift it. */
export const DISPUTED_STATE = 'SUBSCRIPTION_STATE_DISPUTED';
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

/**
 * A revoked entitlement must not be silently restored by the next ordinary subscription event.
 * - DISPUTED stays disputed until charge.dispute.closed says otherwise.
 * - VOIDED (full refund / lost dispute) stays voided until Stripe reports a LATER paid period: a newer period end
 *   AND subscription status active/trialing (a renewal that is only past_due/unpaid does not count). Same rule as Play.
 */
function applyRevocation(ent, prev, sub) {
  if (!prev || prev.userId !== ent.userId) return ent;
  if (prev.state === DISPUTED_STATE) return { ...ent, state: DISPUTED_STATE, expiresAt: prev.expiresAt || ent.expiresAt };
  if (prev.state === VOIDED_STATE) {
    const voidedUntil = prev.expiresAt ? new Date(prev.expiresAt).getTime() : 0;
    const newExpiry = ent.expiresAt ? new Date(ent.expiresAt).getTime() : 0;
    const paid = sub?.status === 'active' || sub?.status === 'trialing';
    if (!(paid && newExpiry > voidedUntil + 60e3)) return { ...ent, state: VOIDED_STATE, expiresAt: prev.expiresAt || ent.expiresAt };
  }
  return ent;
}

async function upsertFromSubscription(subId, uidHint, deps) {
  const { store, stripe, log } = deps;
  if (!subId) return;
  // Always re-read the subscription so out-of-order events cannot roll the state back.
  const sub = await stripe.subscriptions.retrieve(subId);
  const { uid, customer } = await resolveUid(sub, uidHint, deps);
  if (!uid) { log.warn('stripe subscription with unknown uid', { subscription: sub.id }); return; }
  const prev = await store.getEntitlementByTokenHash(stripeEntitlementKey(sub.id));
  const ent = applyRevocation(entitlementFromStripe(sub, uid), prev, sub);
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

// ---------- Refunds and chargebacks ----------

const isPermissionError = e => e?.type === 'StripePermissionError' || e?.statusCode === 403;
const isFullRefund = c => c?.refunded === true || (Number(c?.amount) > 0 && Number(c?.amount_refunded) >= Number(c?.amount));

/**
 * Find the PayAviator Stripe entitlement a charge belongs to, the same way the subscription handlers do
 * (invoice -> subscription -> stored entitlement owner; customer link as the fallback).
 * Returns { ent, subId, invoiceId } or null. Never throws for "not ours"; real API errors propagate so Stripe retries.
 */
async function findEntitlementForCharge({ invoiceId, paymentIntent, chargeId, customer }, { store, stripe, log }) {
  let inv = invoiceId || null;
  if (!inv && paymentIntent && stripe.invoicePayments?.list) {
    try {
      const r = await stripe.invoicePayments.list({ payment: { type: 'payment_intent', payment_intent: paymentIntent }, limit: 1 });
      inv = idOf(r?.data?.[0]?.invoice);
    } catch (e) { if (!isPermissionError(e)) throw e; log.warn('stripe key cannot read invoice payments; falling back to customer link'); }
  }
  if (inv) {
    let invoice = null;
    try { invoice = await stripe.invoices.retrieve(inv); }
    catch (e) { if (!isPermissionError(e)) throw e; log.warn('stripe key cannot read invoices; falling back to customer link'); }
    const subId = idOf(invoice?.subscription) || idOf(invoice?.parent?.subscription_details?.subscription);
    if (subId) {
      const ent = await store.getEntitlementByTokenHash(stripeEntitlementKey(subId));
      if (ent) return { ent, subId, invoiceId: inv };
    }
  }
  let cust = customer || null;
  if (!cust && chargeId) {
    try { cust = idOf((await stripe.charges.retrieve(chargeId))?.customer); }
    catch (e) { if (!isPermissionError(e)) throw e; log.warn('stripe key cannot read charges'); }
  }
  const uid = cust ? await store.getUserByStripeCustomer(cust) : null;
  if (uid) {
    const mine = (await store.getEntitlements(uid)).filter(e => e.platform === STRIPE_PLATFORM);
    if (mine.length === 1) return { ent: mine[0], subId: mine[0].tokenHash.replace(/^stripe_sub:/, ''), invoiceId: inv };
    if (mine.length > 1) log.warn('stripe charge maps to several subscriptions; no access change', { count: mine.length });
  }
  return null;
}

/** Write a revocation state, keeping the paid-through date (or now if unknown). */
async function setRevoked(ent, state, { store }) {
  await store.putEntitlement({ ...ent, platform: STRIPE_PLATFORM, state, expiresAt: ent.expiresAt || new Date().toISOString() });
}

/** Full refund: revoke now. Partial refund: log only. Refund of an older (not the latest) invoice: log only. */
async function onChargeRefunded(charge, deps) {
  const { store, stripe, log } = deps;
  if (!isFullRefund(charge)) {
    log.info('stripe partial refund logged; no access change', { amount: charge.amount, amount_refunded: charge.amount_refunded, currency: charge.currency });
    return 'partial_refund_logged';
  }
  const hit = await findEntitlementForCharge({ invoiceId: idOf(charge.invoice), paymentIntent: idOf(charge.payment_intent), chargeId: charge.id, customer: idOf(charge.customer) }, deps);
  if (!hit) { log.info('stripe refund not linked to a PayAviator subscription; ignored'); return 'unknown_charge'; }
  if (hit.invoiceId) {
    const sub = await stripe.subscriptions.retrieve(hit.subId);
    const latest = idOf(sub.latest_invoice);
    if (latest && latest !== hit.invoiceId) {
      log.info('stripe refund is for an older invoice; no access change', { subscription: hit.subId });
      return 'older_invoice_refunded';
    }
  }
  if (hit.ent.state === VOIDED_STATE) return 'already_revoked';
  await setRevoked(hit.ent, VOIDED_STATE, deps);
  log.info('stripe full refund: access revoked', { subscription: hit.subId, user_id: hit.ent.userId });
  return 'revoked_refund';
}

/** Dispute opened (a real chargeback, not a bank inquiry): revoke now, remember it is disputed. */
async function onDisputeCreated(d, deps) {
  const { log } = deps;
  if (String(d.status || '').startsWith('warning_')) {
    log.info('stripe dispute inquiry (warning) logged; no access change', { status: d.status });
    return 'inquiry_logged';
  }
  const hit = await findEntitlementForCharge({ paymentIntent: idOf(d.payment_intent), chargeId: idOf(d.charge) }, deps);
  if (!hit) { log.info('stripe dispute not linked to a PayAviator subscription; ignored'); return 'unknown_charge'; }
  if (hit.ent.state === VOIDED_STATE || hit.ent.state === DISPUTED_STATE) return 'already_revoked';
  await setRevoked(hit.ent, DISPUTED_STATE, deps);
  log.info('stripe dispute opened: access revoked', { subscription: hit.subId, user_id: hit.ent.userId });
  return 'revoked_dispute';
}

/**
 * Dispute closed. lost -> stays revoked (VOIDED, until a later paid period). won / inquiry closed -> restore only if the
 * subscription is otherwise still active and paid; if not, stay revoked until a later paid period.
 */
async function onDisputeClosed(d, deps) {
  const { store, stripe, log } = deps;
  const hit = await findEntitlementForCharge({ paymentIntent: idOf(d.payment_intent), chargeId: idOf(d.charge) }, deps);
  if (!hit) { log.info('stripe dispute not linked to a PayAviator subscription; ignored'); return 'unknown_charge'; }
  const status = String(d.status || '');
  if (status === 'lost') {
    if (hit.ent.state === VOIDED_STATE) return 'already_revoked';
    await setRevoked(hit.ent, VOIDED_STATE, deps);
    log.info('stripe dispute lost: access stays revoked', { subscription: hit.subId, user_id: hit.ent.userId });
    return 'lost_revoked';
  }
  if (status !== 'won' && status !== 'warning_closed' && status !== 'prevented') {
    log.warn('stripe dispute closed with unexpected status; no access change', { status });
    return 'unexpected_status';
  }
  if (hit.ent.state !== DISPUTED_STATE) return 'not_disputed'; // nothing was revoked for a dispute (or it is already voided)
  const sub = await stripe.subscriptions.retrieve(hit.subId);
  const stillPaid = sub.status === 'active' || sub.status === 'trialing';
  if (!stillPaid) {
    await setRevoked(hit.ent, VOIDED_STATE, deps); // restores on the next paid period
    log.info('stripe dispute won but subscription not active and paid; access stays revoked', { subscription: hit.subId, status: sub.status });
    return 'won_not_paid';
  }
  await store.putEntitlement(entitlementFromStripe(sub, hit.ent.userId));
  log.info('stripe dispute won: access restored', { subscription: hit.subId, user_id: hit.ent.userId });
  return 'restored';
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
    case 'charge.refunded': return onChargeRefunded(o, deps);
    case 'charge.dispute.created': return onDisputeCreated(o, deps);
    case 'charge.dispute.closed': return onDisputeClosed(o, deps);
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
