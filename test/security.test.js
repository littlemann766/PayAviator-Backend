// Security regression tests (Dec 2026 self-run review): cross-user access on current AND legacy
// userId-in-path routes, deleted/disabled-account tokens, Plaid webhook replay and forged-kid amplification,
// client-supplied metadata limits, fuzzed input.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import request from 'supertest';
import { SignJWT, generateKeyPair, exportJWK } from 'jose';
import { buildApp, testConfig, fakePlaid, JWT_SECRET } from './helpers.js';
import { MemoryStore } from '../src/store.js';
import { createTokenVerifier } from '../src/auth.js';
import { withAccountStatusCheck } from '../src/accountStatus.js';
import { createWebhookVerifier } from '../src/webhookVerify.js';
import { loadConfig } from '../src/config.js';

const tok = (sub, claims = { email_verified: true }) => new SignJWT(claims).setProtectedHeader({ alg: 'HS256' }).setSubject(sub).setIssuedAt().setExpirationTime('5m').sign(new TextEncoder().encode(JWT_SECRET));
const bearer = async (sub, c) => `Bearer ${await tok(sub, c)}`;

async function twoUsers() {
  const store = new MemoryStore();
  const plaid = fakePlaid({
    accountsGet: () => ({ accounts: [{ account_id: 'acc-b', name: 'Bob checking', mask: '0000', type: 'depository', balances: { current: 1 } }] }),
    itemGet: () => ({ item: {} }),
    itemRemove: () => ({}),
    linkTokenCreate: () => ({ link_token: 'link-sandbox-x' }),
  });
  const built = buildApp({ store, plaid });
  await store.putItem({ userId: 'bob', itemId: 'item-bob', accessToken: 'access-sandbox-bob', institutionName: 'Bob Bank' });
  return { ...built, A: await bearer('alice'), B: await bearer('bob') };
}

test('BOLA: alice cannot read or change bob\'s data on any current or legacy route', async () => {
  const { app, store, plaid, A } = await twoUsers();
  const deny = [
    ['get', '/api/plaid/accounts/bob'], ['get', '/api/plaid/transactions/bob'], ['get', '/api/plaid/transactions-status/bob'],
    ['get', '/api/plaid/hosted-status/bob'], ['post', '/api/plaid/accounts/bob/refresh'], ['delete', '/api/plaid/items/bob/item-bob'],
  ];
  for (const [m, p] of deny) {
    const r = await request(app)[m](p).set('Authorization', A).send({});
    assert.equal(r.status, 403, `${m} ${p}`);
    assert.equal(r.body.code, 'USER_MISMATCH');
  }
  for (const p of ['/api/plaid/create-link-token', '/api/plaid/exchange-public-token', '/api/plaid/update-link-token', '/api/plaid/update-complete']) {
    const r = await request(app).post(p).set('Authorization', A).send({ userId: 'bob', item_id: 'item-bob', public_token: 'public-sandbox-x' });
    assert.equal(r.status, 403, p);
  }
  // Knowing bob's item_id is not enough either (no userId in the request at all).
  assert.equal((await request(app).post('/api/plaid/update-link-token').set('Authorization', A).send({ item_id: 'item-bob' })).status, 404);
  assert.equal((await request(app).post('/api/plaid/update-complete').set('Authorization', A).send({ item_id: 'item-bob' })).status, 404);
  assert.equal((await request(app).post('/api/plaid/accounts/refresh').set('Authorization', A).send({ item_id: 'item-bob' })).status, 404);
  const del = await request(app).delete('/api/plaid/items/item-bob').set('Authorization', A);
  assert.equal(del.status, 200); // idempotent "not yours / not found" no-op
  const mine = await request(app).get('/api/plaid/accounts').set('Authorization', A);
  assert.deepEqual(mine.body.accounts, []);
  await request(app).delete('/api/plaid/user').set('Authorization', A);
  assert.ok(await store.getItemById('item-bob'), 'bob\'s item survives alice\'s actions');
  assert.ok(!plaid.calls.some(c => c.req?.access_token === 'access-sandbox-bob'), 'bob\'s access token never used for alice');
});

test('legacy route with the caller\'s own uid still works (old app builds)', async () => {
  const { app, B } = await twoUsers();
  const r = await request(app).get('/api/plaid/accounts/bob').set('Authorization', B);
  assert.equal(r.status, 200);
  assert.equal(r.body.accounts.length, 1);
});

test('responses never contain Plaid access tokens or encrypted token blobs', async () => {
  const { app, B } = await twoUsers();
  for (const p of ['/api/plaid/accounts', '/api/plaid/transactions?refresh=0', '/api/plaid/transactions-status', '/api/billing/status']) {
    const r = await request(app).get(p).set('Authorization', B);
    assert.doesNotMatch(JSON.stringify(r.body), /access-(sandbox|production)|enc:v1/, p);
  }
});

test('token checks: alg none, wrong secret, expired, wrong audience/issuer rejected', async () => {
  const cfg = testConfig({ AUTH_JWT_ISSUER: 'https://iss.example', AUTH_JWT_AUDIENCE: 'payaviator' });
  const { app } = buildApp({ config: cfg });
  const key = new TextEncoder().encode(JWT_SECRET);
  const good = () => new SignJWT({}).setProtectedHeader({ alg: 'HS256' }).setSubject('u1').setIssuer('https://iss.example').setAudience('payaviator').setIssuedAt();
  const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');
  const cases = {
    none: `${b64({ alg: 'none' })}.${b64({ sub: 'u1', iss: 'https://iss.example', aud: 'payaviator', exp: Math.floor(Date.now() / 1000) + 600 })}.`,
    wrongSecret: await good().setExpirationTime('5m').sign(new TextEncoder().encode('x'.repeat(48))),
    expired: await good().setExpirationTime(Math.floor(Date.now() / 1000) - 120).sign(key),
    wrongAud: await new SignJWT({}).setProtectedHeader({ alg: 'HS256' }).setSubject('u1').setIssuer('https://iss.example').setAudience('other-project').setExpirationTime('5m').sign(key),
    wrongIss: await new SignJWT({}).setProtectedHeader({ alg: 'HS256' }).setSubject('u1').setIssuer('https://securetoken.google.com/other').setAudience('payaviator').setExpirationTime('5m').sign(key),
    noSub: await new SignJWT({}).setProtectedHeader({ alg: 'HS256' }).setIssuer('https://iss.example').setAudience('payaviator').setExpirationTime('5m').sign(key),
  };
  for (const [name, t] of Object.entries(cases)) {
    assert.equal((await request(app).get('/api/billing/status').set('Authorization', `Bearer ${t}`)).status, 401, name);
  }
  assert.equal((await request(app).get('/api/billing/status').set('Authorization', `Bearer ${await good().setExpirationTime('5m').sign(key)}`)).status, 200);
});

function lookupStub(answer) {
  const calls = [];
  const fetchImpl = async (url, opts) => {
    calls.push(JSON.parse(opts.body).idToken);
    const a = typeof answer === 'function' ? answer() : answer;
    if (a instanceof Error) throw a;
    return { status: a.status, json: async () => a.body };
  };
  return { calls, fetchImpl };
}

test('account status: deleted, disabled and revoked accounts get 401; healthy cached; Google outage fails open', async () => {
  const cfg = testConfig();
  const base = createTokenVerifier(cfg.auth);
  const mk = answer => { const s = lookupStub(answer); return { ...s, app: buildApp({ config: cfg, tokenVerifier: withAccountStatusCheck(base, { apiKey: 'AIza' + 'x'.repeat(35), fetchImpl: s.fetchImpl }) }).app }; };
  const status = async (app, t) => (await request(app).get('/api/billing/status').set('Authorization', `Bearer ${t}`)).status;
  const now = Math.floor(Date.now() / 1000);

  let s = mk({ status: 400, body: { error: { message: 'USER_NOT_FOUND' } } });
  const t1 = await tok('u1', { email_verified: true, auth_time: now });
  assert.equal(await status(s.app, t1), 401);
  assert.equal(await status(s.app, t1), 401);
  assert.equal(s.calls.length, 1, 'deny cached');

  s = mk({ status: 400, body: { error: { message: 'USER_DISABLED' } } });
  assert.equal(await status(s.app, t1), 401);

  s = mk({ status: 200, body: { users: [{ localId: 'u1', disabled: true }] } });
  assert.equal(await status(s.app, t1), 401);

  s = mk({ status: 200, body: { users: [{ localId: 'u1', validSince: String(now + 100) }] } });
  assert.equal(await status(s.app, t1), 401, 'signed out everywhere after this token');

  s = mk({ status: 200, body: { users: [{ localId: 'someone-else' }] } });
  assert.equal(await status(s.app, t1), 401, 'token/user mismatch');

  s = mk({ status: 200, body: { users: [{ localId: 'u1', validSince: String(now - 100) }] } });
  assert.equal(await status(s.app, t1), 200);
  assert.equal(await status(s.app, t1), 200);
  assert.equal(s.calls.length, 1, 'ok cached');
  assert.equal(await status(s.app, 'junk'), 401);
  assert.equal(s.calls.length, 1, 'junk never reaches Google');

  s = mk(new Error('ECONNRESET'));
  assert.equal(await status(s.app, t1), 200, 'network failure fails open');
  s = mk({ status: 503, body: {} });
  assert.equal(await status(s.app, t1), 200, 'Google 5xx fails open');
  s = mk({ status: 429, body: { error: { message: 'QUOTA_EXCEEDED' } } });
  assert.equal(await status(s.app, t1), 200, 'quota fails open');
});

test('config: FIREBASE_WEB_API_KEY enables the account check only when well-formed', () => {
  const base = { PLAID_ENV: 'sandbox', FIREBASE_PROJECT_ID: 'payaviator-app', FREE_TIER_FINGERPRINT_SECRET: 'test-free-tier-secret-0123456789abcdef' };
  assert.equal(loadConfig(base).config.auth.accountCheckApiKey, null);
  assert.equal(loadConfig({ ...base, FIREBASE_WEB_API_KEY: 'nope' }).config.auth.accountCheckApiKey, null);
  const k = 'AIza' + 'A'.repeat(35);
  assert.equal(loadConfig({ ...base, FIREBASE_WEB_API_KEY: k }).config.auth.accountCheckApiKey, k);
});

// ---------- Plaid webhooks ----------
const { publicKey, privateKey } = await generateKeyPair('ES256');
const jwk = { ...(await exportJWK(publicKey)), kid: 'kid-1', alg: 'ES256', use: 'sig', created_at: 1, expired_at: null };
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const sign = (body, kid = 'kid-1', key = privateKey) => new SignJWT({ request_body_sha256: sha(body) }).setProtectedHeader({ alg: 'ES256', kid, typ: 'JWT' }).setIssuedAt().sign(key);

test('Plaid webhook: an exact replay of a verified delivery is acknowledged but not processed twice', async () => {
  const verifier = createWebhookVerifier({ fetchKey: async kid => (kid === 'kid-1' ? jwk : null) });
  const synced = [];
  const { app, store } = buildApp({ webhookVerifier: verifier, syncItem: async item => { synced.push(item.itemId); return {}; } });
  await store.putItem({ userId: 'u1', itemId: 'item-1', accessToken: 'access-sandbox-1' });
  const body = JSON.stringify({ webhook_type: 'TRANSACTIONS', webhook_code: 'SYNC_UPDATES_AVAILABLE', item_id: 'item-1' });
  const jwt = await sign(body);
  const r1 = await request(app).post('/api/plaid/webhook').set('Content-Type', 'application/json').set('Plaid-Verification', jwt).send(body);
  const r2 = await request(app).post('/api/plaid/webhook').set('Content-Type', 'application/json').set('Plaid-Verification', jwt).send(body);
  await new Promise(r => setTimeout(r, 20));
  assert.equal(r1.status, 200); assert.equal(r2.status, 200); assert.equal(r2.body.duplicate, true);
  assert.deepEqual(synced, ['item-1']);
  // A fresh signature (Plaid retry) is processed normally.
  await new Promise(r => setTimeout(r, 1100));
  await request(app).post('/api/plaid/webhook').set('Content-Type', 'application/json').set('Plaid-Verification', await sign(body)).send(body);
  await new Promise(r => setTimeout(r, 20));
  assert.equal(synced.length, 2);
});

test('Plaid webhook: forged kids do not become a stream of Plaid key lookups', async () => {
  let fetches = 0;
  const verifier = createWebhookVerifier({ fetchKey: async () => { fetches++; return null; }, maxKeyFetchesPerMinute: 5 });
  const other = await generateKeyPair('ES256');
  const body = '{}';
  await assert.rejects(verifier(Buffer.from(body), await sign(body, 'evil-1', other.privateKey)), /unknown_key/);
  await assert.rejects(verifier(Buffer.from(body), await sign(body, 'evil-1', other.privateKey)), /key_fetch_failed/);
  assert.equal(fetches, 1, 'same forged kid is not fetched again for a minute');
  for (let i = 2; i < 12; i++) await assert.rejects(verifier(Buffer.from(body), await sign(body, `evil-${i}`, other.privateKey)));
  assert.ok(fetches <= 5, `global key-fetch throttle (got ${fetches})`);
  await assert.rejects(verifier(Buffer.from(body), await sign(body, 'k'.repeat(200), other.privateKey)), /bad_kid/);
});

test('Plaid webhook: non-object JSON bodies are rejected', async () => {
  const { app } = buildApp({ webhookVerifier: async () => ({}) });
  for (const b of ['null', '[]', '"x"', '7']) {
    assert.equal((await request(app).post('/api/plaid/webhook').set('Content-Type', 'application/json').set('Plaid-Verification', 'x').send(b)).status, 401, b);
  }
});

// ---------- input ----------
test('client-supplied institution metadata is clipped to short strings', async () => {
  const store = new MemoryStore();
  const plaid = fakePlaid({ itemPublicTokenExchange: () => ({ access_token: 'access-sandbox-n', item_id: 'item-n' }) });
  const { app } = buildApp({ store, plaid, config: testConfig({ COMP_FIREBASE_UIDS: 'compuser' }) });
  const r = await request(app).post('/api/plaid/exchange-public-token').set('Authorization', await bearer('compuser'))
    .send({ public_token: 'public-sandbox-n', metadata: { institution: { name: 'N'.repeat(5000), institution_id: { evil: true } } } });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  const item = await store.getItemById('item-n');
  assert.equal(item.institutionName.length, 200);
  assert.ok(!item.institutionId, 'object institution_id dropped');
});

test('fuzz: random/hostile bodies, params and headers never cause 5xx or stack traces', async () => {
  const { app, B } = await twoUsers();
  const rnd = n => crypto.randomBytes(n).toString('latin1');
  const hostile = [null, 0, -1, 1e308, true, [], {}, '', ' ', '\u0000', '../../etc/passwd', "' OR 1=1 --", '"; DROP TABLE plaid_items; --',
    '<script>alert(1)</script>', '{{7*7}}', '${7*7}', { $gt: '' }, { __proto__: { admin: true } }, 'x'.repeat(10000), ['a', 'b'], rnd(64)];
  const routes = [['post', '/api/plaid/update-link-token'], ['post', '/api/plaid/update-complete'], ['post', '/api/plaid/exchange-public-token'],
    ['post', '/api/plaid/accounts/refresh'], ['post', '/api/billing/google-play/verify'], ['post', '/api/sync/push'], ['post', '/api/devices/fcm'], ['delete', '/api/devices/fcm']];
  for (const [m, p] of routes) for (const v of hostile) {
    const r = await request(app)[m](p).set('Authorization', B).send({ item_id: v, public_token: v, metadata: v, productId: v, purchaseToken: v, items: v, token: v, platform: v });
    assert.ok(r.status < 500 || [502, 503].includes(r.status), `${m} ${p} ${JSON.stringify(v)?.slice(0, 40)} -> ${r.status}`);
    assert.doesNotMatch(r.text, /node_modules|at [\w.]+ \(/, 'no stack traces');
  }
  for (const q of ['limit=-1', 'limit=abc', 'limit[]=1', 'limit=99999999999999999999', 'refresh[$ne]=0', 'since=1e400', 'since[]=1']) {
    for (const p of ['/api/plaid/transactions?refresh=0&', '/api/sync/changes?']) {
      const r = await request(app).get(p + q).set('Authorization', B);
      assert.ok(r.status < 500, `${p}${q} -> ${r.status}`);
    }
  }
  for (const raw of ['{', '{"a":', '\u0000\u0001', '[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]']) {
    const r = await request(app).post('/api/plaid/update-complete').set('Authorization', B).set('Content-Type', 'application/json').send(raw);
    assert.ok(r.status < 500, `raw ${JSON.stringify(raw).slice(0, 20)} -> ${r.status}`);
  }
  const big = await request(app).post('/api/plaid/update-complete').set('Authorization', B).set('Content-Type', 'application/json').send(JSON.stringify({ item_id: 'x'.repeat(150 * 1024) }));
  assert.equal(big.status, 413);
  for (const h of ['Bearer', 'Bearer  ', 'Basic dXNlcjpwYXNz', `Bearer ${'a'.repeat(20000)}`, 'Bearer a b', 'bearer\ttoken']) {
    const r = await request(app).get('/api/billing/status').set('Authorization', h);
    assert.ok([401, 431].includes(r.status), h.slice(0, 20)); // 431 = header too large (Node limit)
  }
});
