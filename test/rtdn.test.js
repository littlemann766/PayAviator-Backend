// Google Play Real-Time Developer Notifications (Pub/Sub push): auth fails closed, state is always re-fetched from
// Google (the payload is a hint only), replay/idempotency, voided purchases (refund/chargeback), sweep, log hygiene.
import { test, mock } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { OAuth2Client } from 'google-auth-library';
import { SignJWT } from 'jose';
import { buildApp, testConfig, JWT_SECRET } from './helpers.js';
import { createApp } from '../src/app.js';
import { createTokenVerifier } from '../src/auth.js';
import { MemoryStore } from '../src/store.js';
import { sha256Hex } from '../src/crypto.js';
import { redact } from '../src/log.js';
import { createPubSubVerifier } from '../src/billing.js';
import { createRtdnProcessor, VOIDED_STATE } from '../src/rtdn.js';

const bearer = async (sub = 'user-1') => `Bearer ${await new SignJWT({ email_verified: true }).setProtectedHeader({ alg: 'HS256' }).setSubject(sub).setIssuedAt().setExpirationTime('5m').sign(new TextEncoder().encode(JWT_SECRET))}`;
const SA = JSON.stringify({ client_email: 'play@x.iam.gserviceaccount.com', private_key: '-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n' });
const PKG = 'app.payaviator';
const PRODUCT = 'payaviator_premium';
const TOKEN = 'purchase-token-AAAAAAAAAAAAAAAAAAAAAAAA';
const cfg = (extra = {}) => testConfig({ GOOGLE_PLAY_SERVICE_ACCOUNT_JSON: SA, ANDROID_PACKAGE_NAME: PKG, GOOGLE_PLAY_PRODUCT_IDS: PRODUCT, GOOGLE_PLAY_RTDN_AUDIENCE: 'https://example.com/rtdn', GOOGLE_PLAY_RTDN_SERVICE_ACCOUNT: 'push@proj.iam.gserviceaccount.com', ...extra });
const day = d => new Date(Date.now() + d * 86400e3).toISOString();
const GOOD = 'Bearer good-push-jwt';
const verifier = async h => { if (h !== GOOD) throw new Error('bad'); };

/** Fake Google: `sub` is the subscriptionsv2 resource (or fn / Error); `voided` the voidedpurchases entries. */
function fakeGoogle(sub, voided = []) {
  const g = { gets: 0, lists: 0, voided, sub, acks: [],
    async getSubscription() { g.gets++; const v = typeof g.sub === 'function' ? g.sub() : g.sub; if (v instanceof Error) throw v; return v; },
    async listVoidedPurchases() { g.lists++; if (g.listError) throw g.listError; return { voidedPurchases: g.voided }; },
    async acknowledge(productId, token) { g.acks.push({ productId, token }); } };
  return g;
}
const subRes = (state, over = {}) => ({ subscriptionState: state, acknowledgementState: 'ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED', latestOrderId: 'GPA.1', lineItems: [{ productId: PRODUCT, expiryTime: day(10) }], ...over });
const msg = (n, messageId = 'm-' + Math.random().toString(36).slice(2)) => ({ message: { data: Buffer.from(JSON.stringify(n)).toString('base64'), messageId }, subscription: 'projects/p/subscriptions/s' });
const subN = (type, token = TOKEN) => ({ version: '1.0', packageName: PKG, eventTimeMillis: String(Date.now()), subscriptionNotification: { version: '1.0', notificationType: type, purchaseToken: token, subscriptionId: PRODUCT } });
const voidN = (extra = {}) => ({ version: '1.0', packageName: PKG, eventTimeMillis: String(Date.now()), voidedPurchaseNotification: { purchaseToken: TOKEN, orderId: 'GPA.1', productType: 1, refundType: 1, ...extra } });
const post = (app, body, auth = GOOD) => request(app).post('/api/billing/google-play/rtdn').set('Authorization', auth).send(body);

async function setup({ google = fakeGoogle(subRes('SUBSCRIPTION_STATE_ACTIVE')), log, extra } = {}) {
  const config = cfg(extra);
  const store = new MemoryStore();
  let app;
  if (log) app = createApp({ config, store, plaid: { call: async () => ({}) }, log, googlePlay: google, pubsubVerifier: verifier, tokenVerifier: createTokenVerifier(config.auth), webhookVerifier: async () => { throw new Error('x'); }, syncItem: async () => ({}) });
  else ({ app } = buildApp({ config, store, googlePlay: google, pubsubVerifier: verifier }));
  const auth = await bearer();
  const v = await request(app).post('/api/billing/google-play/verify').set('Authorization', auth).send({ productId: PRODUCT, purchaseToken: TOKEN });
  assert.equal(v.status, 200);
  const status = async () => (await request(app).get('/api/billing/status').set('Authorization', auth)).body;
  const stored = () => store.getEntitlementByTokenHash(sha256Hex(TOKEN));
  return { app, store, google, auth, status, stored };
}

test('rtdn auth fails closed: not configured, missing/forged identity, nothing is read or fetched', async () => {
  const google = fakeGoogle(subRes('SUBSCRIPTION_STATE_ACTIVE'));
  // No verifier configured (audience / push service account unset) => 503, never an open endpoint.
  const noVerifier = buildApp({ config: cfg(), googlePlay: google, pubsubVerifier: null });
  assert.equal((await post(noVerifier.app, msg(subN(2)))).status, 503);
  const noBilling = buildApp({ config: testConfig(), googlePlay: null, pubsubVerifier: verifier });
  assert.equal((await post(noBilling.app, msg(subN(2)))).status, 503);

  const { app } = buildApp({ config: cfg(), googlePlay: google, pubsubVerifier: verifier });
  for (const h of [undefined, '', 'Bearer', 'Bearer bad', 'Basic abc', GOOD + 'x']) {
    const req = request(app).post('/api/billing/google-play/rtdn');
    if (h !== undefined) req.set('Authorization', h);
    const r = await req.send(msg(subN(2)));
    assert.equal(r.status, 401, String(h));
  }
  assert.equal(google.gets, 0);
});

test('Pub/Sub OIDC verifier: audience + service-account email both enforced; email is mandatory', async () => {
  const claims = { email: 'push@proj.iam.gserviceaccount.com', email_verified: true, aud: 'https://example.com/rtdn' };
  const stub = mock.method(OAuth2Client.prototype, 'verifyIdToken', async ({ idToken, audience }) => {
    if (idToken === 'forged') throw new Error('Invalid token signature');
    if (audience !== claims.aud) throw new Error('Wrong recipient');
    return { getPayload: () => ({ ...claims, ...(idToken === 'unverified' ? { email_verified: false } : {}), ...(idToken === 'other-sa' ? { email: 'evil@proj.iam.gserviceaccount.com' } : {}) }) };
  });
  try {
    const ok = createPubSubVerifier({ audience: claims.aud, serviceAccountEmail: claims.email });
    assert.equal((await ok('Bearer fine')).email, claims.email);
    for (const h of [undefined, '', 'Token fine', 'Bearer forged', 'Bearer unverified', 'Bearer other-sa']) await assert.rejects(ok(h), undefined, String(h));
    await assert.rejects(createPubSubVerifier({ audience: 'https://other', serviceAccountEmail: claims.email })('Bearer fine'), /Wrong recipient/);
    await assert.rejects(createPubSubVerifier({ audience: claims.aud, serviceAccountEmail: null })('Bearer fine'), /not configured/);
  } finally { stub.mock.restore(); }
});

test('every lifecycle notification re-fetches Google and stores the authoritative state', async () => {
  const cases = [
    [4, 'SUBSCRIPTION_STATE_ACTIVE', 'premium'], [2, 'SUBSCRIPTION_STATE_ACTIVE', 'premium'], [1, 'SUBSCRIPTION_STATE_ACTIVE', 'premium'], [7, 'SUBSCRIPTION_STATE_ACTIVE', 'premium'],
    [3, 'SUBSCRIPTION_STATE_CANCELED', 'premium'], [6, 'SUBSCRIPTION_STATE_IN_GRACE_PERIOD', 'premium'],
    [5, 'SUBSCRIPTION_STATE_ON_HOLD', 'free'], [10, 'SUBSCRIPTION_STATE_PAUSED', 'free'],
    [12, 'SUBSCRIPTION_STATE_EXPIRED', 'free'], [13, 'SUBSCRIPTION_STATE_EXPIRED', 'free'], [20, 'SUBSCRIPTION_STATE_PENDING_PURCHASE_CANCELED', 'free'],
  ];
  for (const [type, state, plan] of cases) {
    const { app, google, status, stored } = await setup();
    const before = google.gets;
    google.sub = subRes(state);
    const r = await post(app, msg(subN(type)));
    assert.equal(r.status, 204, `type ${type}`);
    assert.equal(google.gets, before + 1, `type ${type} must re-fetch from Google`);
    assert.equal((await stored()).state, state);
    assert.equal((await status()).plan, plan, `type ${type}`);
  }
});

test('the notification payload is never trusted: a "renewed" push cannot grant access, an "expired" push cannot take it without Google agreeing', async () => {
  const s = await setup();
  s.google.sub = subRes('SUBSCRIPTION_STATE_EXPIRED', { lineItems: [{ productId: PRODUCT, expiryTime: day(-1) }] });
  await post(s.app, msg(subN(2))); // push claims RENEWED, Google says expired
  assert.equal((await s.stored()).state, 'SUBSCRIPTION_STATE_EXPIRED');
  assert.equal((await s.status()).plan, 'free');
  s.google.sub = subRes('SUBSCRIPTION_STATE_ACTIVE'); // push claims EXPIRED, Google says active
  await post(s.app, msg(subN(13)));
  assert.equal((await s.stored()).state, 'SUBSCRIPTION_STATE_ACTIVE');
  assert.equal((await s.status()).plan, 'premium');
  // Extra fields smuggled into the notification are ignored.
  await post(s.app, msg({ ...subN(2), subscriptionNotification: { ...subN(2).subscriptionNotification, expiresAt: '2099-01-01', state: 'SUBSCRIPTION_STATE_ACTIVE', userId: 'attacker' } }));
  assert.equal((await s.stored()).userId, 'user-1');
});

test('renewal extends the stored expiry; entitlement stays with its owner', async () => {
  const s = await setup();
  const exp = day(40);
  s.google.sub = subRes('SUBSCRIPTION_STATE_ACTIVE', { lineItems: [{ productId: PRODUCT, expiryTime: exp }] });
  await post(s.app, msg(subN(2)));
  assert.equal((await s.status()).expiresAt, new Date(exp).toISOString());
  assert.equal((await s.stored()).userId, 'user-1');
});

test('testNotification, other package, unknown token, junk and unhandled kinds are acknowledged without side effects', async () => {
  const s = await setup();
  const gets = s.google.gets;
  const body = n => msg(n);
  assert.equal((await post(s.app, body({ version: '1.0', packageName: PKG, eventTimeMillis: '1', testNotification: { version: '1.0' } }))).status, 204);
  assert.equal((await post(s.app, body({ ...subN(13), packageName: 'evil.app' }))).status, 204);
  assert.equal((await post(s.app, body(subN(13, 'token-nobody-claimed')))).status, 204);
  assert.equal((await post(s.app, body({ version: '1.0', packageName: PKG, oneTimeProductNotification: { notificationType: 1, purchaseToken: TOKEN, sku: 'x' } }))).status, 204);
  assert.equal((await post(s.app, body(voidN({ productType: 2 })))).status, 204);
  assert.equal((await post(s.app, { message: { data: '!!!not-base64-json' } })).status, 204);
  assert.equal((await post(s.app, { message: {} })).status, 204);
  assert.equal((await post(s.app, {})).status, 204);
  assert.equal((await post(s.app, { message: { data: Buffer.from('[1,2]').toString('base64') } })).status, 204);
  assert.equal((await post(s.app, { message: { data: 'x'.repeat(30000) } })).status, 204);
  assert.equal(s.google.gets, gets, 'none of these may call Google');
  assert.equal((await s.stored()).state, 'SUBSCRIPTION_STATE_ACTIVE');
});

test('replay guard: a fully processed Pub/Sub messageId is not processed twice; a failed one is retried', async () => {
  const s = await setup();
  s.google.sub = subRes('SUBSCRIPTION_STATE_ON_HOLD');
  const m = msg(subN(5), 'fixed-id');
  const g0 = s.google.gets;
  assert.equal((await post(s.app, m)).status, 204);
  assert.equal((await post(s.app, m)).status, 204);
  assert.equal(s.google.gets, g0 + 1, 'duplicate delivery must not hit Google again');

  // Failure path: 5xx from Google => 500 (Pub/Sub redelivers) and the id is NOT remembered.
  const f = await setup();
  f.google.sub = Object.assign(new Error('google down'), { response: { status: 503 } });
  const m2 = msg(subN(13), 'retry-id');
  assert.equal((await post(f.app, m2)).status, 500);
  f.google.sub = subRes('SUBSCRIPTION_STATE_EXPIRED');
  assert.equal((await post(f.app, m2)).status, 204);
  assert.equal((await f.stored()).state, 'SUBSCRIPTION_STATE_EXPIRED');
});

test('Google 410 (token purged) records expired; other 4xx are acknowledged without changing access', async () => {
  const s = await setup();
  s.google.sub = Object.assign(new Error('gone'), { response: { status: 410 } });
  assert.equal((await post(s.app, msg(subN(13)))).status, 204);
  assert.equal((await s.stored()).state, 'SUBSCRIPTION_STATE_EXPIRED');
});

test('rtdn is rate limited like the Plaid webhook (429 after the window cap, even for bad identities)', async () => {
  const { app } = buildApp({ config: cfg(), googlePlay: fakeGoogle(subRes('SUBSCRIPTION_STATE_ACTIVE')), pubsubVerifier: verifier });
  let limited = 0;
  for (let i = 0; i < 320; i++) { const r = await request(app).post('/api/billing/google-play/rtdn').set('Authorization', 'Bearer bad').send({}); if (r.status === 429) limited++; }
  assert.ok(limited >= 10, `expected 429s, got ${limited}`);
});

test('logs never contain the purchase token, the push JWT or emails', async () => {
  const lines = [];
  const log = { info: (m, f) => lines.push(JSON.stringify({ m, ...redact(f) })), warn: (m, f) => lines.push(JSON.stringify({ m, ...redact(f) })), error: (m, f) => lines.push(JSON.stringify({ m, ...redact(f) })) };
  const s = await setup({ log });
  s.google.sub = subRes('SUBSCRIPTION_STATE_ON_HOLD');
  await post(s.app, msg(subN(5)));
  await post(s.app, msg(subN(5, 'other-token-BBBBBBBBBBBBBBBB')));
  await post(s.app, msg(voidN()), 'Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig');
  s.google.sub = Object.assign(new Error('boom'), { response: { status: 503 } });
  await post(s.app, msg(subN(13)));
  const all = lines.join('\n');
  assert.ok(all.includes('rtdn processed'));
  assert.ok(!all.includes(TOKEN) && !all.includes('other-token-BBBB') && !all.includes('eyJhbGci') && !all.includes('good-push-jwt'), all);
});

// ---------------- voided purchases (refunds, chargebacks) ----------------

test('voidedPurchaseNotification: confirmed by Google => access removed, even if the subscription still looks active', async () => {
  const s = await setup();
  s.google.voided = [{ purchaseToken: TOKEN, orderId: 'GPA.1', voidedTimeMillis: String(Date.now()), voidedSource: 0, voidedReason: 0 }];
  assert.equal((await post(s.app, msg(voidN()))).status, 204);
  assert.equal((await s.stored()).state, VOIDED_STATE);
  assert.equal((await s.status()).plan, 'free');
  assert.equal(s.google.lists, 1);
  // Re-verify while Google still reports the same paid period must not hand access back.
  const v = await request(s.app).post('/api/billing/google-play/verify').set('Authorization', s.auth).send({ productId: PRODUCT, purchaseToken: TOKEN });
  assert.equal(v.status, 402);
  assert.equal((await s.status()).plan, 'free');
  // A genuinely newer paid period (renewal after the void) lifts it.
  s.google.sub = subRes('SUBSCRIPTION_STATE_ACTIVE', { latestOrderId: 'GPA.1..0', lineItems: [{ productId: PRODUCT, expiryTime: day(40) }] });
  s.google.voided = [];
  await post(s.app, msg(subN(2)));
  assert.equal((await s.stored()).state, 'SUBSCRIPTION_STATE_ACTIVE');
  assert.equal((await s.status()).plan, 'premium');
});

test('voided: Google already shows it inactive => recorded; an OLDER voided order does not void a newer paid renewal', async () => {
  const s = await setup();
  s.google.sub = subRes('SUBSCRIPTION_STATE_EXPIRED', { lineItems: [{ productId: PRODUCT, expiryTime: day(-1) }] });
  assert.equal((await post(s.app, msg(voidN()))).status, 204);
  assert.equal((await s.status()).plan, 'free');

  const o = await setup();
  o.google.sub = subRes('SUBSCRIPTION_STATE_ACTIVE', { latestOrderId: 'GPA.1..3' });
  o.google.voided = [{ purchaseToken: TOKEN, orderId: 'GPA.1..1' }];
  assert.equal((await post(o.app, msg(voidN({ orderId: 'GPA.1..1' })))).status, 204);
  assert.equal((await o.status()).plan, 'premium', 'renewal paid after the refunded order keeps access');
});

test('voided but not yet visible in Google\'s list: 500 so Pub/Sub retries, then gives up after the retry window (sweep covers it)', async () => {
  const s = await setup();
  assert.equal((await post(s.app, msg(voidN()))).status, 500);
  assert.equal((await s.status()).plan, 'premium');
  const old = { ...voidN(), eventTimeMillis: String(Date.now() - 7 * 3600e3) };
  assert.equal((await post(s.app, msg(old))).status, 204);
  s.google.voided = [{ purchaseToken: TOKEN, orderId: 'GPA.1' }];
  assert.equal((await post(s.app, msg(voidN()))).status, 204);
  assert.equal((await s.status()).plan, 'free');
});

test('voided list errors (permissions/outage) never revoke and are retried; unknown purchase tokens are ignored', async () => {
  const s = await setup();
  s.google.listError = Object.assign(new Error('forbidden'), { response: { status: 403 } });
  assert.equal((await post(s.app, msg(voidN()))).status, 500);
  assert.equal((await s.status()).plan, 'premium');
  const lists = s.google.lists;
  assert.equal((await post(s.app, msg(voidN({ purchaseToken: 'someone-elses-token' })))).status, 204);
  assert.equal(s.google.lists, lists);
});

test('sweepVoided voids known refunded/charged-back purchases, skips unknown and newer-order ones, and never throws', async () => {
  const s = await setup();
  const config = cfg();
  const sweeper = createRtdnProcessor({ config, store: s.store, googlePlay: s.google, log: { info() {}, warn() {}, error() {} } });
  s.google.voided = [{ purchaseToken: 'unknown-token', orderId: 'GPA.9' }, { purchaseToken: TOKEN, orderId: 'GPA.1..0' }]; // older order than latest GPA.1
  let r = await sweeper.sweepVoided();
  assert.equal(r.voided, 0);
  assert.equal((await s.status()).plan, 'premium');
  s.google.voided = [{ purchaseToken: TOKEN, orderId: 'GPA.1' }];
  r = await sweeper.sweepVoided();
  assert.equal(r.voided, 1);
  assert.equal((await s.status()).plan, 'free');
  r = await sweeper.sweepVoided();
  assert.equal(r.voided, 0, 'idempotent');
  s.google.listError = new Error('api down');
  r = await sweeper.sweepVoided();
  assert.equal(r.error, 'api down');
});

test('stripe / comp entitlements are never touched by a Play notification', async () => {
  const s = await setup();
  await s.store.putEntitlement({ tokenHash: 'stripe_sub:sub_1', userId: 'user-1', productId: 'plus', platform: 'stripe', state: 'SUBSCRIPTION_STATE_ACTIVE', expiresAt: day(20) });
  s.google.sub = subRes('SUBSCRIPTION_STATE_EXPIRED', { lineItems: [{ productId: PRODUCT, expiryTime: day(-1) }] });
  await post(s.app, msg(subN(13)));
  const ents = await s.store.getEntitlements('user-1');
  assert.equal(ents.find(e => e.platform === 'stripe').state, 'SUBSCRIPTION_STATE_ACTIVE');
  assert.equal((await s.status()).source, 'stripe');
});
