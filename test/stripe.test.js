import { test } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import Stripe from 'stripe';
import { SignJWT } from 'jose';
import { buildApp, testConfig, JWT_SECRET } from './helpers.js';
import { MemoryStore } from '../src/store.js';
import { VOIDED_STATE } from '../src/rtdn.js';
import { stripeState, stripePeriodEnd, stripeEntitlementKey, STRIPE_HANDLED_EVENTS, stripeKeyLivemode, DISPUTED_STATE } from '../src/stripeBilling.js';

const WHSEC = 'whsec_test_secret_for_unit_tests_only';
const ENV = { STRIPE_SECRET_KEY: 'sk_test_dummy', STRIPE_WEBHOOK_SECRET: WHSEC, STRIPE_PRICE_MONTHLY: 'price_month', STRIPE_PRICE_YEARLY: 'price_year' };
const webhooks = new Stripe('sk_test_dummy').webhooks; // offline signing/verification helpers only
const token = (sub, claims = {}) => new SignJWT({ email_verified: true, ...claims }).setProtectedHeader({ alg: 'HS256' }).setSubject(sub).setIssuedAt().setExpirationTime('5m').sign(new TextEncoder().encode(JWT_SECRET));
const future = (days = 30) => Math.floor(Date.now() / 1000) + days * 86400;

function fakeStripe(subs = {}) {
  const calls = [];
  return {
    calls, subs, webhooks,
    checkout: { sessions: { create: async p => { calls.push(['checkout', p]); return { id: 'cs_1', url: 'https://checkout.stripe.com/c/cs_1' }; } } },
    billingPortal: { sessions: { create: async p => { calls.push(['portal', p]); return { url: 'https://billing.stripe.com/p/1' }; } } },
    subscriptions: { retrieve: async id => { calls.push(['retrieve', id]); if (!subs[id]) throw new Error('no such sub'); return subs[id]; } },
  };
}
const sub = (o = {}) => ({ id: 'sub_1', customer: 'cus_1', status: 'active', cancel_at_period_end: false, metadata: { uid: 'u1' },
  items: { data: [{ price: { id: 'price_month' }, current_period_end: future() }] }, ...o });

function setup({ env = ENV, subs = { sub_1: sub() }, store = new MemoryStore(), extra = {} } = {}) {
  const stripe = fakeStripe(subs);
  const { app } = buildApp({ config: testConfig({ ...env, ...extra }), store, stripe });
  return { app, store, stripe };
}
function send(app, event, secret = WHSEC) {
  const payload = JSON.stringify(event);
  const header = webhooks.generateTestHeaderString({ payload, secret });
  return request(app).post('/api/billing/stripe/webhook').set('Stripe-Signature', header).set('Content-Type', 'application/json').send(payload);
}
const completed = (id = 'evt_1') => ({ id, type: 'checkout.session.completed', data: { object: { mode: 'subscription', client_reference_id: 'u1', metadata: { uid: 'u1' }, customer: 'cus_1', subscription: 'sub_1' } } });
const status = async (app, uid = 'u1') => (await request(app).get('/api/billing/status').set('Authorization', `Bearer ${await token(uid)}`)).body;

test('no STRIPE_* vars: all stripe routes 503 stripe_not_configured; status unchanged', async () => {
  const { app } = setup({ env: {} });
  const auth = `Bearer ${await token('u1')}`;
  for (const p of ['/api/billing/stripe/checkout', '/api/billing/stripe/portal']) {
    const r = await request(app).post(p).set('Authorization', auth).send({});
    assert.equal(r.status, 503); assert.equal(r.body.error, 'stripe_not_configured');
  }
  assert.equal((await request(app).post('/api/billing/stripe/webhook').send('{}')).status, 503);
  const s = await status(app);
  assert.equal(s.plan, 'free'); assert.equal(s.source, null); assert.equal(s.stripeConfigured, false);
});

test('partial Stripe config is not configured and warns', () => {
  const c = testConfig({ STRIPE_SECRET_KEY: 'sk_test_x' });
  assert.equal(c.stripe.configured, false);
  assert.equal(testConfig(ENV).stripe.configured, true);
});

test('checkout requires auth and creates a subscription session bound to the uid', async () => {
  const { app, stripe } = setup();
  assert.equal((await request(app).post('/api/billing/stripe/checkout').send({})).status, 401);
  const r = await request(app).post('/api/billing/stripe/checkout').set('Authorization', `Bearer ${await token('u1')}`).send({ plan: 'yearly' });
  assert.equal(r.status, 200); assert.equal(r.body.url, 'https://checkout.stripe.com/c/cs_1');
  const p = stripe.calls[0][1];
  assert.equal(p.mode, 'subscription'); assert.equal(p.client_reference_id, 'u1'); assert.equal(p.metadata.uid, 'u1');
  assert.equal(p.subscription_data.metadata.uid, 'u1'); assert.deepEqual(p.line_items, [{ price: 'price_year', quantity: 1 }]);
  assert.match(p.success_url, /^https:\/\/payaviator\.app\//); assert.match(p.cancel_url, /^https:\/\/payaviator\.app\//);
  const m = await request(app).post('/api/billing/stripe/checkout').set('Authorization', `Bearer ${await token('u1')}`).send({});
  assert.equal(stripe.calls[1][1].line_items[0].price, 'price_month', 'monthly is the default'); assert.equal(m.status, 200);
  assert.equal((await request(app).post('/api/billing/stripe/checkout').set('Authorization', `Bearer ${await token('u1')}`).send({ plan: 'weekly' })).status, 400);
  assert.deepEqual(p.payment_method_types, ['card']); assert.equal(p.customer_email, undefined, 'no email claim -> no customer_email');
});

test('checkout passes customer_email for new customers, customer for existing ones', async () => {
  const { app, store, stripe } = setup();
  await request(app).post('/api/billing/stripe/checkout').set('Authorization', `Bearer ${await token('u1', { email: 'a@b.co' })}`).send({});
  let p = stripe.calls[0][1]; assert.equal(p.customer_email, 'a@b.co'); assert.equal(p.customer, undefined);
  await store.putStripeCustomer('u1', 'cus_1');
  await request(app).post('/api/billing/stripe/checkout').set('Authorization', `Bearer ${await token('u1', { email: 'a@b.co' })}`).send({});
  p = stripe.calls[1][1]; assert.equal(p.customer, 'cus_1'); assert.equal(p.customer_email, undefined);
  assert.deepEqual(p.payment_method_types, ['card']);
});

test('webhook rejects bad / missing signatures', async () => {
  const { app } = setup();
  assert.equal((await send(app, completed(), 'whsec_wrong')).status, 400);
  assert.equal((await request(app).post('/api/billing/stripe/webhook').set('Content-Type', 'application/json').send(JSON.stringify(completed()))).status, 400);
});

test('checkout.session.completed unlocks premium (source stripe) and is idempotent', async () => {
  const { app, store, stripe } = setup();
  assert.equal((await send(app, completed())).status, 200);
  const s = await status(app);
  assert.equal(s.plan, 'premium'); assert.equal(s.source, 'stripe'); assert.equal(s.limit, null);
  assert.equal(s.productId, 'price_month'); assert.equal(s.state, 'SUBSCRIPTION_STATE_ACTIVE'); assert.ok(s.expiresAt);
  assert.equal(s.cancelAtPeriodEnd, false); assert.equal(s.periodEnd, s.expiresAt);
  assert.equal(await store.getStripeCustomer('u1'), 'cus_1');
  const dup = await send(app, completed());
  assert.equal(dup.status, 200); assert.equal(dup.body.duplicate, true);
  assert.equal(stripe.calls.filter(c => c[0] === 'retrieve').length, 1, 'duplicate event not reprocessed');
  // already premium -> checkout refused
  const r = await request(app).post('/api/billing/stripe/checkout').set('Authorization', `Bearer ${await token('u1')}`).send({});
  assert.equal(r.status, 409); assert.equal(r.body.source, 'stripe');
});

test('subscription.updated (cancel at period end) keeps premium; deleted ends it', async () => {
  const { app, stripe } = setup();
  await send(app, completed());
  stripe.subs.sub_1 = sub({ cancel_at_period_end: true });
  await send(app, { id: 'evt_2', type: 'customer.subscription.updated', data: { object: stripe.subs.sub_1 } });
  let s = await status(app); assert.equal(s.plan, 'premium'); assert.equal(s.state, 'SUBSCRIPTION_STATE_CANCELED');
  assert.equal(s.cancelAtPeriodEnd, true); assert.ok(s.periodEnd);
  stripe.subs.sub_1 = sub({ status: 'canceled', metadata: {} });
  await send(app, { id: 'evt_3', type: 'customer.subscription.deleted', data: { object: stripe.subs.sub_1 } });
  s = await status(app); assert.equal(s.plan, 'free'); assert.equal(s.source, null); assert.equal(s.limit, 1);
  assert.equal(s.cancelAtPeriodEnd, false); assert.equal(s.periodEnd, null);
});

test('invoice.payment_failed -> grace period while Stripe retries, then unpaid -> free', async () => {
  const { app, stripe } = setup();
  await send(app, completed());
  stripe.subs.sub_1 = sub({ status: 'past_due' });
  await send(app, { id: 'evt_4', type: 'invoice.payment_failed', data: { object: { parent: { subscription_details: { subscription: 'sub_1' } } } } });
  let s = await status(app); assert.equal(s.plan, 'premium'); assert.equal(s.state, 'SUBSCRIPTION_STATE_IN_GRACE_PERIOD');
  stripe.subs.sub_1 = sub({ status: 'unpaid' });
  await send(app, { id: 'evt_5', type: 'invoice.payment_failed', data: { object: { subscription: 'sub_1' } } });
  s = await status(app); assert.equal(s.plan, 'free');
});

test('subscription event resolves uid via stored customer when metadata is missing; unknown uid is acked', async () => {
  const { app, store, stripe } = setup({ subs: { sub_9: sub({ id: 'sub_9', customer: 'cus_9', metadata: {} }) } });
  await store.putStripeCustomer('u9', 'cus_9');
  assert.equal((await send(app, { id: 'evt_6', type: 'customer.subscription.updated', data: { object: stripe.subs.sub_9 } })).status, 200);
  assert.equal((await status(app, 'u9')).source, 'stripe');
  stripe.subs.sub_x = sub({ id: 'sub_x', customer: 'cus_x', metadata: {} });
  assert.equal((await send(app, { id: 'evt_7', type: 'customer.subscription.updated', data: { object: stripe.subs.sub_x } })).status, 200);
});

test('handler failure returns 500 and the event is not marked processed (Stripe retries)', async () => {
  const { app, store } = setup({ subs: {} });
  assert.equal((await send(app, completed('evt_f'))).status, 500);
  assert.equal(await store.hasStripeEvent('evt_f'), false);
});

test('active Play OR active Stripe is premium; no migration needed between them', async () => {
  const store = new MemoryStore();
  const { app } = setup({ store });
  await store.putEntitlement({ tokenHash: 'playhash', userId: 'u1', productId: 'payaviator_premium', platform: 'google_play', state: 'SUBSCRIPTION_STATE_ACTIVE', expiresAt: new Date(Date.now() + 86400e3).toISOString() });
  const ps = await status(app); assert.equal(ps.source, 'play'); assert.equal(ps.cancelAtPeriodEnd, false); assert.equal(ps.periodEnd, null);
  await store.putEntitlement({ tokenHash: 'playhash', userId: 'u1', productId: 'payaviator_premium', platform: 'google_play', state: 'SUBSCRIPTION_STATE_EXPIRED', expiresAt: new Date(Date.now() - 1000).toISOString() });
  assert.equal((await status(app)).plan, 'free');
  await send(app, completed());
  const s = await status(app); assert.equal(s.plan, 'premium'); assert.equal(s.source, 'stripe');
});

test('comp accounts report source comp', async () => {
  const { app } = setup({ extra: { COMP_FIREBASE_UIDS: 'owner1' } });
  const s = await status(app, 'owner1'); assert.equal(s.plan, 'comp'); assert.equal(s.source, 'comp');
});

test('portal: 404 without customer, session after checkout', async () => {
  const { app, stripe } = setup();
  const auth = `Bearer ${await token('u1')}`;
  assert.equal((await request(app).post('/api/billing/stripe/portal').set('Authorization', auth).send({})).status, 404);
  await send(app, completed());
  const r = await request(app).post('/api/billing/stripe/portal').set('Authorization', auth).send({});
  assert.equal(r.status, 200); assert.equal(r.body.url, 'https://billing.stripe.com/p/1');
  assert.equal(stripe.calls.find(c => c[0] === 'portal')[1].customer, 'cus_1');
});

test('state + period-end mapping', () => {
  assert.equal(stripeState({ status: 'trialing' }), 'SUBSCRIPTION_STATE_ACTIVE');
  assert.equal(stripeState({ status: 'incomplete' }), 'SUBSCRIPTION_STATE_PENDING');
  assert.equal(stripeState({ status: 'incomplete_expired' }), 'SUBSCRIPTION_STATE_EXPIRED');
  assert.equal(stripePeriodEnd({ current_period_end: 1700000000 }), new Date(1700000000e3).toISOString());
  assert.equal(stripePeriodEnd({}), null);
  assert.equal(stripeEntitlementKey('sub_1'), 'stripe_sub:sub_1');
});

test('stripe event ids are purged after 30 days', async () => {
  const s = new MemoryStore();
  await s.markStripeEvent('old', 't'); s.stripeEvents.get('old').at = Date.now() - 31 * 86400e3;
  await s.markStripeEvent('new', 't');
  assert.equal(await s.purgeStripeEvents(30), 1);
  assert.equal(await s.hasStripeEvent('old'), false); assert.equal(await s.hasStripeEvent('new'), true);
});

// ---------- Stripe hardening (Dec 10, 2026) ----------

const LIVE_ENV = { ...ENV, STRIPE_SECRET_KEY: 'sk_live_dummy' };

test('handled event list is exactly the six subscription events plus refund/dispute events', () => {
  assert.deepEqual([...STRIPE_HANDLED_EVENTS].sort(), [
    'charge.dispute.closed', 'charge.dispute.created', 'charge.refunded',
    'checkout.session.completed', 'customer.subscription.created', 'customer.subscription.deleted',
    'customer.subscription.updated', 'invoice.paid', 'invoice.payment_failed',
  ]);
  assert.equal(stripeKeyLivemode('sk_live_x'), true);
  assert.equal(stripeKeyLivemode('rk_live_x'), true);
  assert.equal(stripeKeyLivemode('sk_test_x'), false);
  assert.equal(stripeKeyLivemode('rk_test_x'), false);
  assert.equal(stripeKeyLivemode(''), null);
});

test('signature over exact raw bytes: re-serialized / altered body is rejected; stale timestamp is rejected', async () => {
  const { app, store } = setup();
  const payload = JSON.stringify(completed('evt_raw'));
  const header = webhooks.generateTestHeaderString({ payload, secret: WHSEC });
  // Same JSON content, different bytes (extra space) -> signature mismatch.
  const altered = payload.replace('{', '{ ');
  const r1 = await request(app).post('/api/billing/stripe/webhook').set('Stripe-Signature', header).set('Content-Type', 'application/json').send(altered);
  assert.equal(r1.status, 400);
  // Correctly signed but 10 minutes old -> outside the 5-minute tolerance.
  const old = webhooks.generateTestHeaderString({ payload, secret: WHSEC, timestamp: Math.floor(Date.now() / 1000) - 600 });
  const r2 = await request(app).post('/api/billing/stripe/webhook').set('Stripe-Signature', old).set('Content-Type', 'application/json').send(payload);
  assert.equal(r2.status, 400);
  assert.equal(await store.hasStripeEvent('evt_raw'), false);
  // Exact bytes, fresh -> ok.
  const r3 = await request(app).post('/api/billing/stripe/webhook').set('Stripe-Signature', header).set('Content-Type', 'application/json').send(payload);
  assert.equal(r3.status, 200);
});

test('unhandled event types are acknowledged and ignored without Stripe calls or event rows', async () => {
  const { app, store, stripe } = setup();
  for (const [i, type] of ['charge.succeeded', 'charge.dispute.funds_withdrawn', 'payment_intent.succeeded', 'customer.created'].entries()) {
    const r = await send(app, { id: `evt_ign_${i}`, type, data: { object: { id: 'ch_1' } } });
    assert.equal(r.status, 200); assert.equal(r.body.ignored, true);
    assert.equal(await store.hasStripeEvent(`evt_ign_${i}`), false);
  }
  assert.equal(stripe.calls.length, 0);
});

test('test-mode event on a live key is ignored (and live event on a test key)', async () => {
  const live = setup({ env: LIVE_ENV });
  let r = await send(live.app, { ...completed('evt_tm'), livemode: false });
  assert.equal(r.status, 200); assert.equal(r.body.ignored, 'livemode_mismatch');
  assert.equal((await status(live.app)).plan, 'free');
  r = await send(live.app, { ...completed('evt_lm'), livemode: true });
  assert.equal(r.status, 200); assert.equal((await status(live.app)).plan, 'premium');

  const tst = setup();
  r = await send(tst.app, { ...completed('evt_lm2'), livemode: true });
  assert.equal(r.body.ignored, 'livemode_mismatch');
  assert.equal((await status(tst.app)).plan, 'free');
});

test('signed payload without a valid event id is rejected', async () => {
  const { app } = setup();
  for (const id of [undefined, '', 'not_an_event', 42]) {
    const r = await send(app, { id, type: 'checkout.session.completed', data: { object: {} } });
    assert.equal(r.status, 400); assert.equal(r.body.error, 'invalid_event');
  }
});

test('concurrent duplicate delivery: second gets 503 (Stripe retries), event processed once', async () => {
  const { app, store, stripe } = setup();
  let release; const gate = new Promise(r => { release = r; });
  const orig = stripe.subscriptions.retrieve;
  stripe.subscriptions.retrieve = async id => { await gate; return orig(id); };
  const first = send(app, completed('evt_cc')).then(r => r);
  await new Promise(r => setTimeout(r, 50));
  const second = await send(app, completed('evt_cc'));
  assert.equal(second.status, 503);
  release();
  assert.equal((await first).status, 200);
  const third = await send(app, completed('evt_cc'));
  assert.equal(third.status, 200); assert.equal(third.body.duplicate, true);
  assert.equal(stripe.calls.filter(c => c[0] === 'retrieve').length, 1);
  assert.equal(await store.hasStripeEvent('evt_cc'), true);
});

test('metadata edited to another uid cannot take over a subscription already linked to its customer', async () => {
  const { app, store, stripe } = setup();
  await send(app, completed()); // u1 <-> cus_1, entitlement stripe_sub:sub_1 owned by u1
  stripe.subs.sub_1 = sub({ status: 'canceled', metadata: { uid: 'attacker' } });
  const r = await send(app, { id: 'evt_steal', type: 'customer.subscription.updated', data: { object: stripe.subs.sub_1 } });
  assert.equal(r.status, 200);
  const ent = await store.getEntitlementByTokenHash('stripe_sub:sub_1');
  assert.equal(ent.userId, 'u1');
  assert.equal(ent.state, 'SUBSCRIPTION_STATE_EXPIRED', 'state still follows Stripe for the real owner');
  assert.equal(await store.getUserByStripeCustomer('cus_1'), 'u1');
  assert.equal(await store.getStripeCustomer('attacker'), null);
});

test('checkout session for a customer already linked to another user does not relink the customer', async () => {
  const { app, store } = setup();
  await store.putStripeCustomer('u1', 'cus_1');
  const r = await send(app, { id: 'evt_relink', type: 'checkout.session.completed', data: { object: { mode: 'subscription', client_reference_id: 'u2', customer: 'cus_1', subscription: 'sub_1' } } });
  assert.equal(r.status, 200);
  assert.equal(await store.getUserByStripeCustomer('cus_1'), 'u1');
  assert.equal((await store.getEntitlementByTokenHash('stripe_sub:sub_1')).userId, 'u1');
});

// ---------- Refunds and chargebacks ----------

/** App with a paid subscription for u1 (sub_1 / cus_1 / invoice in_1 / pi_1 / ch_1) and a fake Stripe that can answer the lookups. */
async function paid({ env = ENV, invoicePayments = true, latestInvoice = 'in_1', invoiceReadable = true } = {}) {
  const ctx = setup({ env, subs: { sub_1: sub({ latest_invoice: latestInvoice }) } });
  const { stripe } = ctx;
  stripe.invoices = { retrieve: async id => {
    stripe.calls.push(['invoice', id]);
    if (!invoiceReadable) { const e = new Error('permission'); e.type = 'StripePermissionError'; throw e; }
    return { id, parent: { subscription_details: { subscription: 'sub_1' } } };
  } };
  if (invoicePayments) stripe.invoicePayments = { list: async p => { stripe.calls.push(['invoicePayments', p]); return { data: p.payment.payment_intent === 'pi_1' ? [{ invoice: 'in_1' }] : [] }; } };
  stripe.charges = { retrieve: async id => { stripe.calls.push(['charge', id]); return id === 'ch_1' ? { id, customer: 'cus_1', payment_intent: 'pi_1' } : { id, customer: 'cus_other', payment_intent: 'pi_other' }; } };
  assert.equal((await send(ctx.app, completed('evt_paid'))).status, 200);
  assert.equal((await status(ctx.app)).plan, 'premium');
  return ctx;
}
let evn = 0;
const refund = (o = {}) => ({ id: `evt_rf_${++evn}`, type: 'charge.refunded', data: { object: { id: 'ch_1', amount: 399, amount_refunded: 399, refunded: true, currency: 'usd', customer: 'cus_1', payment_intent: 'pi_1', ...o } } });
const dispute = (type, st, o = {}) => ({ id: `evt_dp_${++evn}`, type, data: { object: { id: 'dp_1', charge: 'ch_1', payment_intent: 'pi_1', status: st, ...o } } });
const entOf = (store, id = 'sub_1') => store.getEntitlementByTokenHash(`stripe_sub:${id}`);

test('full refund revokes Plus immediately (state VOIDED, same as Play voids); idempotent on redelivery', async () => {
  const { app, store, stripe } = await paid();
  const ev = refund();
  assert.equal((await send(app, ev)).status, 200);
  const s = await status(app); assert.equal(s.plan, 'free'); assert.equal(s.source, null);
  assert.equal((await entOf(store)).state, VOIDED_STATE);
  assert.equal((await send(app, ev)).body.duplicate, true);
  // a different event id for the same refund is a no-op too
  assert.equal((await send(app, refund())).status, 200);
  assert.equal((await entOf(store)).state, VOIDED_STATE);
  assert.ok(stripe.calls.some(c => c[0] === 'invoicePayments'), 'charge mapped via payment_intent -> invoice');
});

test('full refund detected by amount_refunded >= amount even if refunded flag is absent', async () => {
  const { app } = await paid();
  await send(app, refund({ refunded: false, amount_refunded: 399 }));
  assert.equal((await status(app)).plan, 'free');
});

test('partial refund: logged only, access unchanged', async () => {
  const { app, store } = await paid();
  const r = await send(app, refund({ refunded: false, amount_refunded: 100 }));
  assert.equal(r.status, 200);
  assert.equal((await status(app)).plan, 'premium');
  assert.equal((await entOf(store)).state, 'SUBSCRIPTION_STATE_ACTIVE');
});

test('partial refund that later becomes a full refund revokes on the final event', async () => {
  const { app } = await paid();
  await send(app, refund({ refunded: false, amount_refunded: 100 }));
  assert.equal((await status(app)).plan, 'premium');
  await send(app, refund({ refunded: true, amount_refunded: 399 }));
  assert.equal((await status(app)).plan, 'free');
});

test('refund of an OLDER invoice does not revoke the current paid period', async () => {
  const { app } = await paid({ latestInvoice: 'in_2' });
  await send(app, refund());
  assert.equal((await status(app)).plan, 'premium');
});

test('refund maps via charge.invoice (older API versions) and via customer link when invoice reads are not permitted', async () => {
  const a = await paid();
  await send(a.app, refund({ invoice: 'in_1' }));
  assert.equal((await status(a.app)).plan, 'free');
  assert.ok(!a.stripe.calls.some(c => c[0] === 'invoicePayments'), 'charge.invoice used directly');

  const b = await paid({ invoiceReadable: false });
  await send(b.app, refund());
  assert.equal((await status(b.app)).plan, 'free', 'fallback: customer -> user -> its single stripe entitlement');
});

test('refund / dispute for something that is not a PayAviator subscription is acked and changes nothing', async () => {
  const { app, store } = await paid();
  const r1 = await send(app, refund({ customer: 'cus_other', payment_intent: 'pi_other', id: 'ch_other' }));
  assert.equal(r1.status, 200);
  const r2 = await send(app, dispute('charge.dispute.created', 'needs_response', { charge: 'ch_other', payment_intent: 'pi_other' }));
  assert.equal(r2.status, 200);
  assert.equal((await entOf(store)).state, 'SUBSCRIPTION_STATE_ACTIVE');
  assert.equal((await status(app)).plan, 'premium');
});

test('dispute opened revokes immediately; later subscription events do not restore it', async () => {
  const { app, store, stripe } = await paid();
  assert.equal((await send(app, dispute('charge.dispute.created', 'needs_response'))).status, 200);
  assert.equal((await entOf(store)).state, DISPUTED_STATE);
  assert.equal((await status(app)).plan, 'free');
  // Stripe still says active; ordinary events must not lift the revocation.
  await send(app, { id: 'evt_u1', type: 'customer.subscription.updated', data: { object: stripe.subs.sub_1 } });
  await send(app, { id: 'evt_u2', type: 'invoice.paid', data: { object: { subscription: 'sub_1' } } });
  assert.equal((await entOf(store)).state, DISPUTED_STATE);
  assert.equal((await status(app)).plan, 'free');
});

test('dispute inquiry (warning_*) is logged only, no revocation', async () => {
  const { app } = await paid();
  await send(app, dispute('charge.dispute.created', 'warning_needs_response'));
  assert.equal((await status(app)).plan, 'premium');
});

test('dispute won: restores only while the subscription is still active and paid', async () => {
  const { app, store, stripe } = await paid();
  await send(app, dispute('charge.dispute.created', 'needs_response'));
  assert.equal((await status(app)).plan, 'free');
  await send(app, dispute('charge.dispute.closed', 'won'));
  const s = await status(app); assert.equal(s.plan, 'premium'); assert.equal(s.source, 'stripe');
  assert.equal((await entOf(store)).state, 'SUBSCRIPTION_STATE_ACTIVE');
  // closing again is a no-op
  await send(app, dispute('charge.dispute.closed', 'won'));
  assert.equal((await status(app)).plan, 'premium');
  assert.ok(stripe.calls.length > 0);
});

test('dispute won but subscription is past_due / canceled: stays revoked, comes back only with a later paid period', async () => {
  for (const st of ['past_due', 'canceled', 'unpaid']) {
    const { app, store, stripe } = await paid();
    await send(app, dispute('charge.dispute.created', 'needs_response'));
    stripe.subs.sub_1 = sub({ status: st, latest_invoice: 'in_1' });
    await send(app, dispute('charge.dispute.closed', 'won'));
    assert.equal((await status(app)).plan, 'free', st);
    assert.equal((await entOf(store)).state, VOIDED_STATE, st);
  }
  // later paid renewal (new period end, status active) restores it
  const { app, store, stripe } = await paid();
  await send(app, dispute('charge.dispute.created', 'needs_response'));
  stripe.subs.sub_1 = sub({ status: 'past_due' });
  await send(app, dispute('charge.dispute.closed', 'won'));
  assert.equal((await status(app)).plan, 'free');
  stripe.subs.sub_1 = sub({ status: 'past_due', items: { data: [{ price: { id: 'price_month' }, current_period_end: future(60) }] } });
  await send(app, { id: 'evt_r1', type: 'invoice.payment_failed', data: { object: { subscription: 'sub_1' } } });
  assert.equal((await status(app)).plan, 'free', 'renewal that is not paid does not restore');
  stripe.subs.sub_1 = sub({ items: { data: [{ price: { id: 'price_month' }, current_period_end: future(60) }] } });
  await send(app, { id: 'evt_r2', type: 'invoice.paid', data: { object: { subscription: 'sub_1' } } });
  assert.equal((await status(app)).plan, 'premium');
  assert.equal((await entOf(store)).state, 'SUBSCRIPTION_STATE_ACTIVE');
});

test('dispute lost: stays revoked, also after later ordinary events', async () => {
  const { app, store, stripe } = await paid();
  await send(app, dispute('charge.dispute.created', 'needs_response'));
  await send(app, dispute('charge.dispute.closed', 'lost'));
  assert.equal((await entOf(store)).state, VOIDED_STATE);
  await send(app, { id: 'evt_l1', type: 'customer.subscription.updated', data: { object: stripe.subs.sub_1 } });
  assert.equal((await status(app)).plan, 'free');
  assert.equal((await entOf(store)).state, VOIDED_STATE);
});

test('lost dispute without a prior created event (endpoint added late) still revokes', async () => {
  const { app } = await paid();
  await send(app, dispute('charge.dispute.closed', 'lost'));
  assert.equal((await status(app)).plan, 'free');
});

test('won dispute never restores a refunded subscription; refund during an open dispute makes it permanent', async () => {
  const { app, store } = await paid();
  await send(app, dispute('charge.dispute.created', 'needs_response'));
  await send(app, refund());
  assert.equal((await entOf(store)).state, VOIDED_STATE);
  await send(app, dispute('charge.dispute.closed', 'won'));
  assert.equal((await status(app)).plan, 'free');
  assert.equal((await entOf(store)).state, VOIDED_STATE);
});

test('refunded sub: ordinary events keep it revoked until a later PAID period; unpaid renewal does not restore', async () => {
  const { app, store, stripe } = await paid();
  await send(app, refund());
  await send(app, { id: 'evt_o1', type: 'invoice.paid', data: { object: { subscription: 'sub_1' } } });
  assert.equal((await status(app)).plan, 'free');
  stripe.subs.sub_1 = sub({ status: 'past_due', items: { data: [{ price: { id: 'price_month' }, current_period_end: future(60) }] } });
  await send(app, { id: 'evt_o2', type: 'invoice.payment_failed', data: { object: { subscription: 'sub_1' } } });
  assert.equal((await status(app)).plan, 'free');
  stripe.subs.sub_1 = sub({ items: { data: [{ price: { id: 'price_month' }, current_period_end: future(60) }] } });
  await send(app, { id: 'evt_o3', type: 'invoice.paid', data: { object: { subscription: 'sub_1' } } });
  assert.equal((await status(app)).plan, 'premium');
  assert.equal((await entOf(store)).state, 'SUBSCRIPTION_STATE_ACTIVE');
});

test('refund/dispute events: bad signature rejected, test-mode event on a live key ignored, no Stripe cancel/refund calls made', async () => {
  const { app, stripe } = await paid({ env: LIVE_ENV });
  const ev = refund();
  assert.equal((await send(app, ev, 'whsec_wrong')).status, 400);
  assert.equal((await status(app)).plan, 'premium');
  const r = await send(app, { ...refund(), livemode: false });
  assert.equal(r.body.ignored, 'livemode_mismatch');
  assert.equal((await status(app)).plan, 'premium');
  await send(app, { ...refund(), livemode: true });
  assert.equal((await status(app)).plan, 'free');
  assert.ok(!stripe.calls.some(c => /cancel|refund|update/i.test(c[0])), 'access gating only: no cancel/refund calls');
});

test('refund and dispute handlers do not touch another user: only the owner of the charge loses access', async () => {
  const { app, store } = await paid();
  await store.putEntitlement({ tokenHash: 'stripe_sub:sub_2', userId: 'u2', productId: 'price_month', platform: 'stripe', state: 'SUBSCRIPTION_STATE_ACTIVE', expiresAt: new Date(Date.now() + 86400e3).toISOString() });
  await store.putStripeCustomer('u2', 'cus_2');
  await send(app, refund());
  assert.equal((await status(app, 'u1')).plan, 'free');
  assert.equal((await status(app, 'u2')).plan, 'premium');
});

test('Stripe API failure in a refund handler returns 500 and is retried (event not marked)', async () => {
  const { app, store, stripe } = await paid();
  stripe.invoices.retrieve = async () => { throw new Error('stripe down'); };
  const ev = refund();
  assert.equal((await send(app, ev)).status, 500);
  assert.equal(await store.hasStripeEvent(ev.id), false);
  assert.equal((await status(app)).plan, 'premium');
});
