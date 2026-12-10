import crypto from 'node:crypto';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { rateLimit, ipKeyGenerator } from 'express-rate-limit';
import { requireAuth, enforceUserMatch } from './auth.js';
import { clientError, plaidErrorInfo, itemErrorCode, statusForItemError, ITEM_STATUS } from './plaid.js';
import { sha256Hex } from './crypto.js';
import { handleWebhook } from './webhooks.js';
import { plaidContextMiddleware } from './plaidLog.js';
import { accountFingerprints, deviceFingerprint, readDeviceId, gateError } from './freeTier.js';
import { checkVerdict } from './integrity.js';
import { stripeRoutes, stripeWebhookRoute } from './stripeBilling.js';
import { FREE_BANK_LIMIT, PAUSE_REASON, billingSummary, entitlementFromPurchase, isEntitlementActive, applyPause, isPaused } from './billing.js';
import { SYNC_LIMITS } from './cloudSync.js';
import { createRtdnProcessor, decodeEnvelope } from './rtdn.js';
import { isValidFcmToken, PLATFORMS } from './push.js';

/** Items in these states cannot be used until the user completes update mode. */
const BLOCKED_STATUSES = new Set([ITEM_STATUS.LOGIN_REQUIRED, ITEM_STATUS.REVOKED]);

export function physicalAccountKey(a, institutionName = '') {
  const norm = v => String(v || '').trim().toLowerCase().replace(/\s+/g, ' ');
  const mask = norm(a?.mask);
  const institution = norm(institutionName || a?.institution_name || a?.institution);
  const type = norm(a?.type), subtype = norm(a?.subtype), name = norm(a?.official_name || a?.name);
  // Institution + last four + account class identifies the same physical account
  // across duplicate Plaid Items/reconnections; fall back to account_id without a mask.
  return mask ? [institution, mask, type, subtype, name].join('|') : String(a?.account_id || [institution, type, subtype, name].join('|'));
}

export function itemSummary(i) {
  return {
    item_id: i.itemId,
    institution_id: i.institutionId,
    institution_name: i.institutionName,
    status: i.status,
    error_code: i.errorCode,
    paused: i.status === ITEM_STATUS.PAUSED,
    pause_reason: i.status === ITEM_STATUS.PAUSED ? PAUSE_REASON : null,
    needs_update: i.status !== ITEM_STATUS.PAUSED && (BLOCKED_STATUSES.has(i.status) || i.status === ITEM_STATUS.PENDING_EXPIRATION || i.status === ITEM_STATUS.PENDING_DISCONNECT || i.newAccountsAvailable),
    new_accounts_available: i.newAccountsAvailable,
  };
}

function decorateAccount(a, item, meta = {}) {
  const isCredit = String(a?.type || '').toLowerCase() === 'credit';
  const current = Number(a?.balances?.current);
  const available = Number(a?.balances?.available);
  const directLimit = Number(a?.balances?.limit);
  // Never manufacture a credit limit from current + available.
  const creditLimit = isCredit && Number.isFinite(directLimit) && directLimit > 0 ? directLimit : null;
  const balanceUsed = isCredit && Number.isFinite(current) ? Math.max(0, current) : null;
  const availableCredit = isCredit
    ? (Number.isFinite(available) && available >= 0 ? available
      : (creditLimit != null && balanceUsed != null ? Math.max(0, creditLimit - balanceUsed) : null))
    : null;
  const utilization = isCredit && creditLimit > 0 && balanceUsed != null ? Math.max(0, Math.min(100, (balanceUsed / creditLimit) * 100)) : null;
  return {
    ...a,
    credit_limit: creditLimit,
    balance_used: balanceUsed,
    available_credit: availableCredit,
    utilization_percent: utilization,
    balance_source: meta.source || 'plaid_accounts_get',
    balance_as_of: new Date(meta.asOf || Date.now()).toISOString(),
    item_id: item.itemId,
    institution_id: item.institutionId,
    institution_name: item.institutionName || 'Connected institution',
    item_status: item.status,
  };
}

export function createApp({ config, store, plaid, tokenVerifier, webhookVerifier, syncItem, log, health = () => ({}), googlePlay = null, pubsubVerifier = null, integrity = null, stripe = null, notifyReconnect = null }) {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', config.trustProxy);

  app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
  const allowed = new Set(config.corsOrigins);
  app.use(cors({
    origin: (origin, cb) => cb(null, !origin || allowed.has(origin)),
    methods: ['GET', 'POST', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Accept', 'Authorization', 'X-Device-Id', 'X-Play-Integrity-Token', 'X-Link-Session-Id'],
    maxAge: 600,
  }));
  app.use((req, res, next) => { res.setHeader('Cache-Control', 'no-store'); next(); });

  // ---------- Public endpoints ----------
  const publicLimiter = rateLimit({ windowMs: 60 * 1000, limit: 120, standardHeaders: 'draft-8', legacyHeaders: false });

  app.get('/', publicLimiter, (_req, res) => res.json({ status: 'ok', app: 'PayAviator', version: config.appVersion }));
  app.get('/api/health', publicLimiter, (_req, res) => res.json({
    status: 'ok', app: 'PayAviator', version: config.appVersion, plaidEnvironment: config.plaid.env,
    plaidConfigured: config.plaid.configured, webhookConfigured: Boolean(config.plaid.webhookUrl), rtdnConfigured: Boolean(googlePlay && pubsubVerifier), ...health(),
  }));

  // OAuth/app-to-app handoff page for Hosted Link: immediately returns to the app's custom scheme.
  app.get('/plaid/oauth-redirect', publicLimiter, (_req, res) => {
    const nonce = crypto.randomBytes(16).toString('base64');
    const target = JSON.stringify(config.plaid.oauthReturnUri);
    res.set('Content-Security-Policy', `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'`);
    res.type('html').send(`<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="0;url=${config.plaid.oauthReturnUri}"><title>Returning to PayAviator</title></head><body style="font-family:sans-serif;background:#071521;color:white;padding:32px">Returning to PayAviator…<script nonce="${nonce}">location.replace(${target});</script></body></html>`);
  });

  // Plaid webhooks: raw body is required to verify request_body_sha256.
  // Replay guard: a verified Plaid-Verification JWT is accepted once; an identical re-send inside the
  // 5-minute signature window is acknowledged (200) but not processed again.
  const seenWebhooks = new Map(); // sha256(jwt) -> expiry ms
  const webhookLimiter = rateLimit({ windowMs: 60 * 1000, limit: 300, standardHeaders: 'draft-8', legacyHeaders: false });
  app.post('/api/plaid/webhook', webhookLimiter, express.raw({ type: '*/*', limit: '1mb' }), async (req, res) => {
    let payload, jwtHash;
    try {
      await webhookVerifier(req.body, req.get('plaid-verification'));
      payload = JSON.parse(req.body.toString('utf8'));
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new Error('bad_payload');
      jwtHash = sha256Hex(`${req.get('plaid-verification')}|${sha256Hex(req.body)}`); // signature + exact body
    } catch (e) {
      log.warn('webhook rejected', { reason: e.message });
      return res.status(401).json({ error: 'invalid_webhook' });
    }
    const t = Date.now();
    if ((seenWebhooks.get(jwtHash) || 0) > t) {
      log.warn('webhook replay ignored', { webhook_type: payload.webhook_type, webhook_code: payload.webhook_code, item_id: payload.item_id });
      return res.json({ received: true, duplicate: true });
    }
    if (seenWebhooks.size > 5000) for (const [k, exp] of seenWebhooks) if (exp <= t) seenWebhooks.delete(k);
    seenWebhooks.set(jwtHash, t + 6 * 60 * 1000);
    try {
      const { background } = await handleWebhook(payload, { store, syncItem, log, isPaused: itemIsPaused, notifyReconnect, refreshBalances });
      res.json({ received: true });
      background?.catch(e => log.error('webhook background task failed', { item_id: payload.item_id, ...plaidErrorInfo(e) }));
    } catch (e) {
      log.error('webhook handling failed', { webhook_type: payload?.webhook_type, webhook_code: payload?.webhook_code, item_id: payload?.item_id, ...plaidErrorInfo(e) });
      res.status(500).json({ error: 'webhook_failed' }); // Plaid will retry.
    }
  });

  // ---------- Google Play Real-time Developer Notifications (Pub/Sub push; public, OIDC-verified) ----------
  const summaryOpts = { compUids: config.billing?.compUids || new Set(), founderUids: config.billing?.founderUids || new Set() };
  /** The user's items with the Plus-ended pause rule applied (see billing.applyPause). Nothing is stored. */
  async function pausedAwareItems(userId) {
    const [items, s] = await Promise.all([store.getItems(userId), billingSummary(store, userId, Date.now(), summaryOpts)]);
    return applyPause(items, s.plan === 'premium' || s.plan === 'comp');
  }
  const itemIsPaused = async item => isPaused((await pausedAwareItems(item.userId)).find(i => i.itemId === item.itemId));
  const pausedBody = item => ({ error: 'This bank is paused until Plus is active again.', code: 'ITEM_PAUSED', item_id: item.itemId, pause_reason: PAUSE_REASON });
  const billingReady = () => Boolean(config.billing?.configured && googlePlay);
  const notConfigured = res => res.status(503).json({ error: 'billing_not_configured', code: 'BILLING_NOT_CONFIGURED' });

  const rtdn = googlePlay ? createRtdnProcessor({ config, store, googlePlay, log }) : null;
  /** Fetch a purchase from Google, store it for userId, supersede a linked old token. Returns the entitlement. */
  const refreshPurchase = args => rtdn.refreshPurchase(args);

  // Google Play Real-Time Developer Notifications (Pub/Sub push). Fails closed: no verifier/config => 503, bad or missing
  // OIDC identity => 401 before anything is read. The payload is only a hint; process() re-fetches state from Google.
  // Replay guard: a Pub/Sub messageId that was fully processed is acknowledged (204) without being processed again.
  const seenRtdn = new Map(); // messageId -> expiry ms
  const rtdnLimiter = rateLimit({ windowMs: 60 * 1000, limit: 300, standardHeaders: 'draft-8', legacyHeaders: false });
  app.post('/api/billing/google-play/rtdn', rtdnLimiter, express.json({ limit: '64kb' }), async (req, res) => {
    if (!billingReady() || !pubsubVerifier) return notConfigured(res);
    try { await pubsubVerifier(req.get('authorization')); } catch (e) {
      log.warn('rtdn rejected', { reason: e.message });
      return res.status(401).json({ error: 'invalid_push', code: 'INVALID_PUSH' });
    }
    // Ack (2xx) anything we cannot or do not act on, so Pub/Sub stops redelivering it.
    const env = decodeEnvelope(req.body);
    if (!env) { log.warn('rtdn ignored', { outcome: 'undecodable' }); return res.status(204).end(); }
    const t = Date.now();
    if (env.messageId && (seenRtdn.get(env.messageId) || 0) > t) { log.info('rtdn replay ignored', { message_id: env.messageId }); return res.status(204).end(); }
    try {
      await rtdn.process(env.notification, { messageId: env.messageId });
      if (env.messageId) {
        if (seenRtdn.size > 5000) for (const [k, exp] of seenRtdn) if (exp <= t) seenRtdn.delete(k);
        seenRtdn.set(env.messageId, t + 60 * 60 * 1000);
      }
      res.status(204).end();
    } catch (e) {
      if (!e.retry) log.error('rtdn processing failed', { message_id: env.messageId, status: e?.response?.status || e?.status, error_message: e.message });
      res.status(500).json({ error: 'rtdn_failed' }); // Pub/Sub will retry with backoff.
    }
  });

  // ---------- Stripe webhook (public, signature-verified, raw body) ----------
  stripeWebhookRoute(app, { config, store, stripe, log, limiter: publicLimiter });

  // ---------- Billing API (signed-in) ----------
  const billing = express.Router();
  billing.use(rateLimit({ windowMs: config.rateLimit.windowMs, limit: config.rateLimit.max, standardHeaders: 'draft-8', legacyHeaders: false }));
  billing.use(express.json({ limit: '100kb' }));
  billing.use(requireAuth(tokenVerifier, { log }));

  billing.get('/status', async (req, res) => {
    try {
      const s = await billingSummary(store, req.userId, Date.now(), summaryOpts);
      res.json({ ...s, billingConfigured: billingReady(), stripeConfigured: Boolean(config.stripe?.configured && stripe) });
    } catch (e) {
      log.error('billing status failed', { error_message: e.message });
      res.status(500).json({ error: 'Could not load plan.', code: 'BILLING_STATUS_FAILED' });
    }
  });

  billing.post('/google-play/verify', async (req, res) => {
    if (!billingReady()) return notConfigured(res);
    const productId = typeof req.body?.productId === 'string' ? req.body.productId.trim() : '';
    const purchaseToken = typeof req.body?.purchaseToken === 'string' ? req.body.purchaseToken.trim() : '';
    if (!productId || !purchaseToken || purchaseToken.length > 4096 || productId.length > 200) return res.status(400).json({ error: 'missing_purchase', code: 'MISSING_PURCHASE' });
    if (config.billing.productIds.length && !config.billing.productIds.includes(productId)) return res.status(400).json({ error: 'unknown_product', code: 'UNKNOWN_PRODUCT' });
    try {
      const owner = await store.getEntitlementByTokenHash(sha256Hex(purchaseToken));
      if (owner && owner.userId !== req.userId) return res.status(409).json({ error: 'purchase_in_use', code: 'PURCHASE_IN_USE' });
      const ent = await refreshPurchase({ userId: req.userId, productId, purchaseToken });
      if (!ent.productMatches) return res.status(400).json({ error: 'product_mismatch', code: 'PRODUCT_MISMATCH' });
      const active = isEntitlementActive(ent);
      if (active && !ent.acknowledged) {
        // Google refunds unacknowledged purchases after 3 days; failure here is retried on the next verify.
        try { await googlePlay.acknowledge(productId, purchaseToken); } catch (e) { log.error('purchase acknowledge failed', { error_message: e.message }); }
      }
      res.status(active ? 200 : 402).json({
        ...(active ? {} : { error: 'subscription_inactive', code: 'SUBSCRIPTION_INACTIVE' }),
        ...(await billingSummary(store, req.userId, Date.now(), summaryOpts)), subscriptionState: ent.state,
      });
    } catch (e) {
      const st = e?.response?.status || e?.status;
      if (st === 400 || st === 404 || st === 410) return res.status(400).json({ error: 'invalid_purchase', code: 'INVALID_PURCHASE' });
      log.error('google play verify failed', { status: st, error_message: e.message });
      res.status(502).json({ error: 'verify_failed', code: 'VERIFY_FAILED' });
    }
  });

  stripeRoutes(billing, { config, store, stripe, log, summary: uid => billingSummary(store, uid, Date.now(), summaryOpts) });

  app.use('/api/billing', billing);

  // ---------- Cloud sync (signed-in; separate router so the 512 KB body limit applies to /api/sync only) ----------
  const syncRouter = express.Router();
  syncRouter.use(rateLimit({ windowMs: config.rateLimit.windowMs, limit: config.rateLimit.max * 2, standardHeaders: 'draft-8', legacyHeaders: false })); // per-IP, before auth
  syncRouter.use(express.json({ limit: SYNC_LIMITS.bodyLimit }));
  syncRouter.use(requireAuth(tokenVerifier, { log }));
  syncRouter.use((req, res, next) => {
    if (config.auth?.mode !== 'disabled' && req.authClaims?.email_verified !== true) return res.status(403).json({ error: 'Verify your email first.', code: 'EMAIL_NOT_VERIFIED' });
    next();
  });
  const syncUserKey = req => req.userId || ipKeyGenerator(req.ip);
  syncRouter.use(rateLimit({ windowMs: config.rateLimit.windowMs, limit: config.rateLimit.max, keyGenerator: syncUserKey, standardHeaders: 'draft-8', legacyHeaders: false }));
  const pushLimiter = rateLimit({ windowMs: config.rateLimit.windowMs, limit: Number(config.rateLimit.syncPushMax) || 60, keyGenerator: syncUserKey, standardHeaders: 'draft-8', legacyHeaders: false });
  const syncFail = (res, e, ctx) => { log.error(ctx, { error_message: e.message }); res.status(500).json({ error: 'Sync is temporarily unavailable.', code: 'SYNC_FAILED' }); };

  // userId only ever comes from the verified token (req.userId); any userId in query/body is ignored.
  syncRouter.get('/changes', async (req, res) => {
    const since = req.query.since === undefined ? 0 : Number(req.query.since);
    const limit = req.query.limit === undefined ? SYNC_LIMITS.maxChangesLimit : Number(req.query.limit);
    if (!Number.isSafeInteger(since) || since < 0 || !Number.isSafeInteger(limit) || limit < 1) return res.status(400).json({ error: 'Invalid since or limit.', code: 'INVALID_QUERY' });
    try { res.json(await store.syncChanges(req.userId, since, Math.min(limit, SYNC_LIMITS.maxChangesLimit))); }
    catch (e) { syncFail(res, e, 'sync changes failed'); }
  });

  syncRouter.post('/push', pushLimiter, async (req, res) => {
    const items = req.body?.items;
    if (!Array.isArray(items)) return res.status(400).json({ error: 'items must be an array.', code: 'INVALID_BODY' });
    if (items.length > SYNC_LIMITS.maxPushItems) return res.status(413).json({ error: `At most ${SYNC_LIMITS.maxPushItems} items per push.`, code: 'TOO_MANY_ITEMS', max: SYNC_LIMITS.maxPushItems });
    try { res.json({ results: await store.syncPush(req.userId, items) }); }
    catch (e) { syncFail(res, e, 'sync push failed'); }
  });

  syncRouter.delete('/all', pushLimiter, async (req, res) => {
    try { res.json({ deleted: await store.syncDeleteAll(req.userId) }); }
    catch (e) { syncFail(res, e, 'sync delete failed'); }
  });
  app.use('/api/sync', syncRouter);

  // ---------- Device push tokens (signed-in; works without Plaid configured) ----------
  const devices = express.Router();
  devices.use(rateLimit({ windowMs: config.rateLimit.windowMs, limit: config.rateLimit.max, standardHeaders: 'draft-8', legacyHeaders: false }));
  devices.use(express.json({ limit: '16kb' }));
  devices.use(requireAuth(tokenVerifier, { log }));
  devices.use(rateLimit({ windowMs: config.rateLimit.windowMs, limit: 60, keyGenerator: req => req.userId || ipKeyGenerator(req.ip), standardHeaders: 'draft-8', legacyHeaders: false }));
  const maxTokens = config.push?.maxTokensPerUser || 10;
  const badToken = res => res.status(400).json({ error: 'invalid_token', code: 'INVALID_FCM_TOKEN' });

  devices.post('/fcm', async (req, res) => {
    const token = req.body?.token;
    if (!isValidFcmToken(token)) return badToken(res);
    const platform = req.body?.platform === undefined || req.body?.platform === null ? 'android' : req.body.platform;
    if (typeof platform !== 'string' || !PLATFORMS.has(platform)) return res.status(400).json({ error: 'invalid_platform', code: 'INVALID_PLATFORM' });
    try {
      const { count, evicted } = await store.upsertFcmToken(req.userId, token, platform, maxTokens);
      log.info('fcm token registered', { user_id: req.userId, platform, devices: count, evicted });
      res.json({ registered: true, devices: count, max_devices: maxTokens, push_configured: Boolean(notifyReconnect) });
    } catch (e) {
      log.error('fcm token register failed', { user_id: req.userId, error_message: e.message });
      res.status(500).json({ error: 'register_failed', code: 'FCM_REGISTER_FAILED' });
    }
  });

  devices.delete('/fcm', async (req, res) => {
    // Prefer JSON body; fall back to ?token= when the body has no token (common for DELETE clients).
    const token = req.body?.token ?? req.query?.token;
    if (!isValidFcmToken(token)) return badToken(res);
    try {
      const removed = await store.deleteFcmToken(req.userId, token);
      log.info('fcm token unregistered', { user_id: req.userId, removed });
      res.json({ unregistered: true, removed });
    } catch (e) {
      log.error('fcm token unregister failed', { user_id: req.userId, error_message: e.message });
      res.status(500).json({ error: 'unregister_failed', code: 'FCM_UNREGISTER_FAILED' });
    }
  });
  app.use('/api/devices', devices);

  // ---------- Authenticated API ----------
  const api = express.Router();
  api.use(rateLimit({ windowMs: config.rateLimit.windowMs, limit: config.rateLimit.max * 2, standardHeaders: 'draft-8', legacyHeaders: false })); // per-IP, before auth
  api.use(express.json({ limit: '100kb' }));
  api.use(requireAuth(tokenVerifier, { log }));
  api.use(plaidContextMiddleware); // user_ref + optional link_session_id on every Plaid log line
  const userKey = req => req.userId || ipKeyGenerator(req.ip);
  api.use(rateLimit({ windowMs: config.rateLimit.windowMs, limit: config.rateLimit.max, keyGenerator: userKey, standardHeaders: 'draft-8', legacyHeaders: false }));
  const linkLimiter = rateLimit({ windowMs: config.rateLimit.windowMs, limit: config.rateLimit.linkMax, keyGenerator: userKey, standardHeaders: 'draft-8', legacyHeaders: false });
  api.use((req, res, next) => {
    if (config.plaid.configured) return next();
    res.status(503).json({ error: 'Plaid credentials are not configured on the PayAviator backend.', code: 'PLAID_NOT_CONFIGURED' });
  });

  const fail = (res, e, ctx, message, code, status = 502) => {
    log.error(ctx, plaidErrorInfo(e));
    res.status(status).json(clientError(e, message, code));
  };

  function linkTokenRequest(userId, extra) {
    return {
      user: { client_user_id: userId },
      client_name: config.plaid.clientName,
      country_codes: config.plaid.countryCodes,
      language: 'en',
      hosted_link: { completion_redirect_uri: config.plaid.completionRedirectUri, is_mobile_app: true, url_lifetime_seconds: 1800 },
      ...(config.plaid.redirectUri ? { redirect_uri: config.plaid.redirectUri } : {}),
      ...(config.plaid.webhookUrl ? { webhook: config.plaid.webhookUrl } : {}),
      ...extra,
    };
  }

  const linkResponse = d => ({ link_token: d.link_token, hosted_link_url: d.hosted_link_url || null, expiration: d.expiration || null, request_id: d.request_id || null });

  const isGateError = e => Boolean(e?.body && [400, 402, 403, 503].includes(e.status));

  /**
   * Checks before a NEW bank link (never update mode): verified email, plan limit, and for the free
   * tier a per-device slot (ANDROID_ID, HMAC'd) and, when PLAY_INTEGRITY_ENFORCE=true, a valid
   * Play Integrity verdict bound to sha256(androidId|uid). Subscribers skip all of it.
   */
  async function checkIntegrity(req, deviceId, userId) {
    if (!config.integrity.configured || !integrity) throw gateError(503, { error: 'integrity_not_configured', code: 'INTEGRITY_NOT_CONFIGURED' });
    const deny = reason => gateError(403, { error: 'integrity_failed', code: 'INTEGRITY_FAILED', reason });
    const token = String(req.get('x-play-integrity-token') || '').trim();
    if (!token) throw deny('token_missing');
    if (token.length > 8192) throw deny('token_invalid');
    let payload;
    try { payload = await integrity.decode(token); } catch (e) {
      log.warn('integrity decode failed', { user_id: userId, error_message: e.message });
      throw deny('token_invalid');
    }
    const reason = checkVerdict(payload, { packageName: config.integrity.packageName, deviceId, uid: userId });
    if (reason) { log.warn('integrity check failed', { user_id: userId, reason }); throw deny(reason); }
  }

  async function linkGate(req, userId) {
    if (config.auth?.mode !== 'disabled' && req.authClaims?.email_verified !== true) {
      throw gateError(403, { error: 'email_not_verified', code: 'EMAIL_NOT_VERIFIED' });
    }
    const s = await billingSummary(store, userId, Date.now(), summaryOpts);
    if (s.plan === 'premium' || s.plan === 'comp') return { free: false }; // comp/owner: no limit, no device/fingerprint/integrity, no claim
    const limitBody = reason => ({ error: 'subscription_required', code: 'SUBSCRIPTION_REQUIRED', limit: FREE_BANK_LIMIT, linked: s.linkedBanks, ...(reason ? { reason } : {}) });
    if (s.linkedBanks >= FREE_BANK_LIMIT) throw gateError(402, limitBody());
    if (!config.freeTier?.configured) throw gateError(503, { error: 'free_tier_not_configured', code: 'FREE_TIER_NOT_CONFIGURED' });
    const dev = readDeviceId(req);
    if (dev.missing) throw gateError(400, { error: 'device_id_required', code: 'DEVICE_ID_REQUIRED' });
    if (dev.invalid) throw gateError(400, { error: 'device_id_invalid', code: 'DEVICE_ID_INVALID' });
    const deviceId = dev.id;
    if (config.integrity?.enforce) await checkIntegrity(req, deviceId, userId);
    const device = deviceFingerprint(config.freeTier.secret, deviceId);
    if (await store.findFreeTierConflict(userId, [device], config.freeTier.cooldownDays)) throw gateError(402, limitBody('device_already_used_free'));
    return { free: true, device, limitBody };
  }

  api.post('/plaid/create-link-token', linkLimiter, enforceUserMatch, async (req, res) => {
    try { await linkGate(req, req.userId); } catch (e) {
      if (isGateError(e)) return res.status(e.status).json(e.body);
      log.error('bank limit check failed', { error_message: e.message });
      return res.status(500).json({ error: 'Could not check your plan.', code: 'BILLING_CHECK_FAILED' });
    }
    try {
      const d = await plaid.call('linkTokenCreate', linkTokenRequest(req.userId, {
        products: ['transactions'],
        transactions: { days_requested: config.plaid.daysRequested },
      }));
      await store.putPending(req.userId, d.link_token, { mode: 'add' });
      res.json(linkResponse(d));
    } catch (e) { fail(res, e, 'link token create failed', 'Could not start a bank connection.', 'LINK_TOKEN_FAILED'); }
  });

  // Update mode: re-authenticate an existing Item (ITEM_LOGIN_REQUIRED etc.) or add new accounts.
  api.post('/plaid/update-link-token', linkLimiter, enforceUserMatch, async (req, res) => {
    const itemId = String(req.body?.item_id || '');
    if (!itemId) return res.status(400).json({ error: 'Missing item_id.', code: 'MISSING_ITEM_ID' });
    let item;
    try { item = (await pausedAwareItems(req.userId)).find(i => i.itemId === itemId); } catch (e) { return res.status(500).json({ error: 'Could not check your plan.', code: 'BILLING_CHECK_FAILED' }); }
    if (!item) return res.status(404).json({ error: 'Connection not found.', code: 'ITEM_NOT_FOUND' });
    if (isPaused(item)) return res.status(402).json(pausedBody(item));
    try {
      const d = await plaid.call('linkTokenCreate', linkTokenRequest(req.userId, {
        access_token: item.accessToken, // update mode: no products
        ...(item.newAccountsAvailable ? { update: { account_selection_enabled: true } } : {}),
      }), { ctx: { itemId } });
      await store.putPending(req.userId, d.link_token, { mode: 'update', itemId });
      res.json({ ...linkResponse(d), mode: 'update', item_id: itemId });
    } catch (e) { fail(res, e, 'update link token create failed', 'Could not start reconnecting this bank.', 'LINK_TOKEN_FAILED'); }
  });

  async function exchangeOnce(req, userId, publicToken, metadata = {}) {
    const hash = sha256Hex(publicToken);
    const prior = await store.getExchanged(hash);
    if (prior) {
      if (prior.userId !== userId) throw Object.assign(new Error('public token belongs to another user'), { status: 403 });
      return { connected: true, item_id: prior.itemId, institution: metadata?.institution?.name || null, duplicate_exchange: true };
    }
    const gate = await linkGate(req, userId); // before exchange: no new Plaid Item is created over the limit
    const ex = await plaid.call('itemPublicTokenExchange', { public_token: publicToken }, { idempotent: false, ctx: { userId } });
    const institution = metadata?.institution || {};
    let fps = [];
    if (gate.free) {
      // Fingerprint the real accounts BEFORE storing this as the user's free bank.
      const removeAtPlaid = () => plaid.call('itemRemove', { access_token: ex.access_token }, { ctx: { itemId: ex.item_id } })
        .catch(e => log.error('item remove after free-tier rejection failed', { item_id: ex.item_id, ...plaidErrorInfo(e) }));
      let acc;
      try { acc = await plaid.call('accountsGet', { access_token: ex.access_token }, { ctx: { itemId: ex.item_id } }); } catch (e) { await removeAtPlaid(); throw e; }
      const instId = acc?.item?.institution_id || institution.institution_id || institution.id || '';
      fps = accountFingerprints(config.freeTier.secret, instId, acc?.accounts || []);
      if (await store.findFreeTierConflict(userId, fps, config.freeTier.cooldownDays)) {
        await removeAtPlaid();
        log.warn('free-tier link rejected: account already used', { user_id: userId });
        throw gateError(402, gate.limitBody('account_already_used_free'));
      }
    }
    // metadata comes from the client: keep it to short strings so it cannot bloat rows or carry objects.
    const clip = (v, n) => (typeof v === 'string' ? v.slice(0, n) : '');
    await store.putItem({
      userId, itemId: ex.item_id, accessToken: ex.access_token,
      institutionId: clip(institution.institution_id || institution.id, 100), institutionName: clip(institution.name, 200),
    });
    if (gate.free) await store.claimFreeTier(userId, ex.item_id, [...fps, gate.device]);
    await store.markExchanged(hash, userId, ex.item_id);
    log.info('item linked', { user_id: userId, item_id: ex.item_id, request_id: ex.request_id });
    return { connected: true, item_id: ex.item_id, institution: clip(institution.name, 200) || null };
  }

  /** Completes update mode once Plaid reports the Item healthy again. */
  async function completeUpdate(userId, itemId) {
    const item = (await store.getItems(userId)).find(i => i.itemId === itemId);
    if (!item) return { ok: false, status: 404, body: { error: 'Connection not found.', code: 'ITEM_NOT_FOUND' } };
    const d = await plaid.call('itemGet', { access_token: item.accessToken }, { ctx: { itemId: item.itemId } });
    const err = d?.item?.error;
    if (err && err.error_code) {
      await store.setItemStatus(itemId, statusForItemError(err.error_code, err.error_code_reason), err.error_code);
      return { ok: false, status: 409, body: { error: err.display_message || 'This bank still needs attention.', code: err.error_code } };
    }
    await store.setItemStatus(itemId, ITEM_STATUS.GOOD, null);
    if (item.newAccountsAvailable) await store.setNewAccountsAvailable(itemId, false);
    return { ok: true, body: { connected: true, pending: false, status: 'success', mode: 'update', item_id: itemId, institution: item.institutionName || null } };
  }

  api.get(['/plaid/hosted-status', '/plaid/hosted-status/:userId'], enforceUserMatch, async (req, res) => {
    const userId = req.userId;
    try {
      const pending = await store.getPending(userId);
      if (!pending) return res.json({ connected: false, pending: false, status: 'missing', error: 'No pending bank connection was found.' });

      const data = await plaid.call('linkTokenGet', { link_token: pending.linkToken });
      const sessions = Array.isArray(data.link_sessions) ? data.link_sessions : [];
      if (!sessions.length) return res.json({ connected: false, pending: true, status: 'waiting_for_session' });

      if (pending.mode === 'update') {
        const succeeded = sessions.some(s => s?.on_success || s?.results?.item_add_results?.length);
        const finished = sessions.some(s => s?.finished_at);
        if (succeeded || finished) {
          const out = await completeUpdate(userId, pending.itemId);
          if (out.ok || finished) await store.clearPending(userId);
          if (out.ok) return res.json(out.body);
          if (finished && !succeeded) return res.json({ connected: false, pending: false, status: 'exited', mode: 'update', item_id: pending.itemId, error: out.body.error, code: out.body.code });
          return res.json({ connected: false, pending: !finished, status: finished ? 'failed' : 'pending', mode: 'update', item_id: pending.itemId, error: out.body.error, code: out.body.code });
        }
        return res.json({ connected: false, pending: true, status: 'pending', mode: 'update' });
      }

      // Add mode: exchange every successful result across all sessions; exchanges are idempotent.
      const results = [];
      for (const s of sessions) {
        const adds = Array.isArray(s?.results?.item_add_results) ? s.results.item_add_results : [];
        if (adds.length) results.push(...adds.map(r => ({ publicToken: r?.public_token, metadata: r?.metadata || { institution: r?.institution || null, accounts: r?.accounts || [] } })));
        else if (s?.on_success?.public_token) results.push({ publicToken: s.on_success.public_token, metadata: s.on_success.metadata || {} });
      }
      const connectedItems = [];
      let limitHit = null;
      for (const r of results) {
        if (!r.publicToken) continue;
        try {
          connectedItems.push(await exchangeOnce(req, userId, r.publicToken, r.metadata)); // throws -> pending kept, safe to retry
        } catch (e) {
          if (e.status === 402 && connectedItems.length) { limitHit = e.body; continue; }
          throw e;
        }
      }
      if (connectedItems.length) {
        await store.clearPending(userId);
        return res.json({ connected: true, pending: false, status: 'success', count: connectedItems.length, institution: connectedItems[0]?.institution || null, items: connectedItems, ...(limitHit ? { skipped: limitHit } : {}) });
      }

      const last = sessions[sessions.length - 1];
      if (sessions.every(s => s?.finished_at)) {
        const exit = last?.on_exit || last?.exit || {};
        const exitErr = exit?.error || {};
        const message = exitErr.display_message || null;
        await store.clearPending(userId);
        return res.json({
          connected: false, pending: false, status: exitErr.error_code ? 'failed' : 'exited',
          error: message || (exitErr.error_code ? 'The bank connection could not be completed.' : 'The bank connection was closed before an account was connected.'),
          code: exitErr.error_code || null, link_session_id: last?.link_session_id || null,
        });
      }
      return res.json({ connected: false, pending: true, status: 'pending' });
    } catch (e) {
      if (e.status === 403) return res.status(403).json({ error: 'Forbidden.', code: 'USER_MISMATCH' });
      if (isGateError(e)) {
        await store.clearPending(userId).catch(() => {});
        return res.status(e.status).json({ connected: false, pending: false, status: e.body.error, ...e.body });
      }
      const pd = e?.response?.data || {};
      const pmsg = String(pd.error_message || pd.display_message || '');
      if (['INVALID_LINK_TOKEN', 'INVALID_PUBLIC_TOKEN'].includes(pd.error_code) || /expired|invalid.*token/i.test(pmsg)) {
        await store.clearPending(userId).catch(() => {});
        log.warn('hosted link expired; pending cleared', { user_id: userId, ...plaidErrorInfo(e) });
        return res.json({ connected: false, pending: false, status: 'expired', error: 'The previous bank connection expired. Tap Connect again to start a fresh one.', plaid_error_code: pd.error_code || 'INVALID_LINK_TOKEN' });
      }
      log.error('hosted status failed', { user_id: userId, ...plaidErrorInfo(e) });
      res.status(502).json({ connected: false, pending: true, status: 'error', ...clientError(e, 'Could not read the bank connection result. Please try again.', 'HOSTED_STATUS_FAILED') });
    }
  });

  api.post('/plaid/exchange-public-token', enforceUserMatch, async (req, res) => {
    if (!req.body?.public_token) return res.status(400).json({ error: 'Missing public token.', code: 'MISSING_PUBLIC_TOKEN' });
    try {
      const out = await exchangeOnce(req, req.userId, String(req.body.public_token), req.body.metadata || {});
      await store.clearPending(req.userId);
      res.json(out);
    } catch (e) {
      if (isGateError(e)) return res.status(e.status).json(e.body);
      if (e.status === 403) return res.status(403).json({ error: 'Forbidden.', code: 'USER_MISMATCH' });
      fail(res, e, 'public token exchange failed', 'Could not finish connecting this bank.', 'TOKEN_EXCHANGE_FAILED');
    }
  });

  // For non-hosted Link flows: call after update mode onSuccess.
  api.post('/plaid/update-complete', enforceUserMatch, async (req, res) => {
    const itemId = String(req.body?.item_id || '');
    if (!itemId) return res.status(400).json({ error: 'Missing item_id.', code: 'MISSING_ITEM_ID' });
    try {
      const out = await completeUpdate(req.userId, itemId);
      await store.clearPending(req.userId);
      res.status(out.ok ? 200 : out.status).json(out.body);
    } catch (e) { fail(res, e, 'update complete failed', 'Could not confirm the reconnection.', 'UPDATE_COMPLETE_FAILED'); }
  });

  // ---------- Balances: free accountsGet by default, live accountsBalanceGet ($0.10) only on a capped manual refresh ----------
  const LB = config.liveBalance || { cooldownSec: 900, itemDailyCap: 3, itemMonthlyCap: 10, userDailyCap: 5, freeUserDailyCap: 0, globalDailyCap: 200 };
  const liveFresh = b => b && b.source === 'plaid_balance_get' && Date.now() - b.asOf < LB.cooldownSec * 1000;
  const itemErr = (item, e) => ({ item_id: item.itemId, institution_name: item.institutionName || 'Connected institution', ...e });

  /** Webhook-driven refresh: free accountsGet stored as 'webhook_refresh'; never overwrites a still-fresh live balance. */
  async function refreshBalances(item) {
    const cached = (await store.getBalances([item.itemId])).get(item.itemId);
    if (liveFresh(cached)) return;
    const d = await plaid.call('accountsGet', { access_token: item.accessToken }, { ctx: { itemId: item.itemId } });
    await store.putBalances(item.itemId, d.accounts, 'webhook_refresh', Date.now());
  }

  /** wantLive: Set of item ids the caller asked to refresh live (null for a plain GET). Returns the response body + refresh report. */
  async function loadAccounts(userId, wantLive = null) {
    const items = await pausedAwareItems(userId);
    const report = { performed: [], skipped: [] };
    if (!items.length) return { body: { accounts: [], items: [], errors: [] }, report };
    let plan = 'free';
    if (wantLive) plan = (await billingSummary(store, userId, Date.now(), summaryOpts)).plan;
    const limits = { cooldownSec: LB.cooldownSec, itemDailyCap: LB.itemDailyCap, itemMonthlyCap: LB.itemMonthlyCap, globalDailyCap: LB.globalDailyCap, userCap: plan === 'premium' ? LB.userDailyCap : LB.freeUserDailyCap };
    const cache = await store.getBalances(items.map(i => i.itemId));
    const accounts = [], errors = [];
    const add = (list, item, meta) => { for (const a of list) accounts.push(decorateAccount(a, item, meta)); };
    for (const item of items) {
      if (isPaused(item)) { errors.push(itemErr(item, { code: 'ITEM_PAUSED', message: 'Paused. Resubscribe to Plus to sync this bank.', needs_update: false, paused: true, pause_reason: PAUSE_REASON })); continue; }
      if (BLOCKED_STATUSES.has(item.status)) { errors.push(itemErr(item, { code: item.errorCode || item.status, message: 'Reconnect this bank to refresh its balance.', needs_update: true })); continue; }
      const cached = cache.get(item.itemId);
      try {
        let liveDone = false;
        if (wantLive?.has(item.itemId)) {
          const r = await store.reserveLiveCall(userId, item.itemId, plan, limits);
          if (!r.ok) {
            report.skipped.push({ item_id: item.itemId, reason: r.reason, ...(r.retryAfterSec ? { retry_after_sec: r.retryAfterSec } : {}) });
            log.info('live balance denied', { user_id: userId, item_id: item.itemId, reason: r.reason, plan });
          } else {
            try {
              const d = await plaid.call('accountsBalanceGet', { access_token: item.accessToken }, { idempotent: false, ctx: { itemId: item.itemId } });
              const asOf = Date.now();
              await store.putBalances(item.itemId, d.accounts, 'plaid_balance_get', asOf);
              await store.finishLiveCall(r.id, 'success');
              log.info('live balance call', { user_id: userId, item_id: item.itemId, plan, outcome: 'success' });
              add(d.accounts, item, { source: 'plaid_balance_get', asOf });
              report.performed.push({ item_id: item.itemId });
              liveDone = true;
            } catch (e) {
              const code = itemErrorCode(e) || e?.response?.data?.error_code || 'BALANCE_FAILED';
              await store.finishLiveCall(r.id, 'error', String(code).slice(0, 64)).catch(() => {});
              log.warn('live balance call', { user_id: userId, item_id: item.itemId, plan, outcome: 'error', ...plaidErrorInfo(e) });
              report.skipped.push({ item_id: item.itemId, reason: 'live_failed_fallback' });
              if (itemErrorCode(e)) throw e; // login required etc: handled below like an accountsGet failure
            }
          }
        }
        if (liveDone) continue;
        if (liveFresh(cached)) { add(cached.accounts, item, { source: cached.source, asOf: cached.asOf }); continue; }
        const d = await plaid.call('accountsGet', { access_token: item.accessToken }, { ctx: { itemId: item.itemId } });
        const asOf = Date.now();
        await store.putBalances(item.itemId, d.accounts, 'plaid_accounts_get', asOf).catch(e => log.warn('balance cache write failed', { item_id: item.itemId, error_message: e.message }));
        add(d.accounts, item, { source: 'plaid_accounts_get', asOf });
      } catch (e) {
        const code = itemErrorCode(e);
        if (code) { item.status = statusForItemError(code, e?.response?.data?.error_code_reason); item.errorCode = code; await store.setItemStatus(item.itemId, item.status, code); }
        log.error('accounts get failed', { item_id: item.itemId, ...plaidErrorInfo(e) });
        if (!code && cached) { add(cached.accounts, item, { source: cached.source, asOf: cached.asOf }); continue; } // transient: last known balance, honest balance_as_of
        errors.push(itemErr(item, { code: code || 'ACCOUNTS_FAILED', message: e?.response?.data?.error_message || 'A fresh balance is temporarily unavailable.', needs_update: Boolean(code && item.status === ITEM_STATUS.LOGIN_REQUIRED) }));
      }
    }
    const uniqueAccounts = [...new Map(accounts.map(a => [physicalAccountKey(a, a.institution_name), a])).values()];
    return { body: { accounts: uniqueAccounts, items: items.map(itemSummary), errors }, report };
  }

  api.get(['/plaid/accounts', '/plaid/accounts/:userId'], enforceUserMatch, async (req, res) => {
    try { res.json((await loadAccounts(req.userId)).body); }
    catch (e) {
      log.error('accounts failed', plaidErrorInfo(e));
      res.status(500).json({ error: 'Could not load accounts.', code: 'ACCOUNTS_FAILED' });
    }
  });

  // Manual "Refresh" tap: live balance (billable) for Plus users within the caps; everything else falls back to the free path.
  // Body (optional): {item_id?: string}; without it every active bank is a candidate (each still limited individually).
  api.post(['/plaid/accounts/refresh', '/plaid/accounts/:userId/refresh'], enforceUserMatch, async (req, res) => {
    try {
      const only = req.body?.item_id ? String(req.body.item_id) : null;
      const items = await pausedAwareItems(req.userId);
      const ids = new Set(items.map(i => i.itemId).filter(id => !only || id === only));
      if (only && !ids.size) return res.status(404).json({ error: 'Unknown bank.', code: 'ITEM_NOT_FOUND' });
      const { body, report } = await loadAccounts(req.userId, ids);
      const counts = await store.liveCallCounts(req.userId);
      const plan = report.skipped.some(s => s.reason === 'plan_not_eligible') ? 'not_eligible' : 'eligible';
      res.json({ ...body, refresh: { ...report, live_enabled: plan === 'eligible', user_calls_today: counts.userDay, limits: { cooldown_sec: LB.cooldownSec, item_daily: LB.itemDailyCap, item_monthly: LB.itemMonthlyCap, user_daily: LB.userDailyCap } } });
    } catch (e) {
      log.error('accounts refresh failed', plaidErrorInfo(e));
      res.status(500).json({ error: 'Could not refresh balances.', code: 'ACCOUNTS_REFRESH_FAILED' });
    }
  });

  /** Calls /item/remove; "already gone" at Plaid counts as removed. Throws on other errors. */
  async function removeAtPlaid(item) {
    try {
      await plaid.call('itemRemove', { access_token: item.accessToken }, { ctx: { itemId: item.itemId } });
    } catch (e) {
      const code = e?.response?.data?.error_code;
      if (!['ITEM_NOT_FOUND', 'INVALID_ACCESS_TOKEN'].includes(code)) throw e;
      log.warn('item already removed at Plaid', { item_id: item.itemId, ...plaidErrorInfo(e) });
    }
  }

  async function removeItem(userId, item) {
    await removeAtPlaid(item);
    await store.deleteItem(userId, item.itemId); // also deletes its transactions
    log.info('item removed', { user_id: userId, item_id: item.itemId });
  }

  api.delete(['/plaid/items/:itemId', '/plaid/items/:userId/:itemId'], enforceUserMatch, async (req, res) => {
    const item = (await store.getItems(req.userId)).find(x => x.itemId === req.params.itemId);
    if (!item) return res.json({ disconnected: true });
    try {
      await removeItem(req.userId, item);
      res.json({ disconnected: true });
    } catch (e) {
      // Keep the row so the Item is not orphaned (and still billed) at Plaid.
      fail(res, e, 'item remove failed', 'Could not disconnect this bank right now. Please try again.', 'DISCONNECT_FAILED');
    }
  });

  // Account deletion: removes every Item at Plaid, then deletes all of the user's stored data
  // (items, transactions, pending links, exchanged-token rows) in one DB transaction.
  // Items whose /item/remove failed are kept (with their rows) so the call can be retried.
  api.delete('/plaid/user', async (req, res) => {
    try {
      const items = await store.getItems(req.userId);
      const failed = [];
      for (const item of items) {
        try { await removeAtPlaid(item); }
        catch (e) { log.error('item remove failed', { item_id: item.itemId, ...plaidErrorInfo(e) }); failed.push(item.itemId); }
      }
      await store.deleteUserData(req.userId, { keepItemIds: failed });
      log.info('user data deleted', { user_id: req.userId, removed: items.length - failed.length, failed: failed.length });
      res.status(failed.length ? 502 : 200).json({ removed: items.length - failed.length, failed_item_ids: failed });
    } catch (e) {
      log.error('user deletion failed', { user_id: req.userId, ...plaidErrorInfo(e) });
      res.status(500).json({ error: 'Could not delete account data. Please try again.', code: 'USER_DELETE_FAILED' });
    }
  });

  api.get(['/plaid/transactions', '/plaid/transactions/:userId'], enforceUserMatch, async (req, res) => {
    try {
      const items = await pausedAwareItems(req.userId);
      const refresh = !['0', 'false'].includes(String(req.query.refresh ?? '1'));
      const sync = [], errors = [];
      if (refresh) {
        for (const item of items) {
          if (isPaused(item)) { errors.push({ item_id: item.itemId, institution_name: item.institutionName || 'Connected institution', code: 'ITEM_PAUSED', needs_update: false, paused: true, pause_reason: PAUSE_REASON }); continue; }
          if (BLOCKED_STATUSES.has(item.status)) { errors.push({ item_id: item.itemId, institution_name: item.institutionName || 'Connected institution', code: item.errorCode || item.status, needs_update: true }); continue; }
          try { sync.push(await syncItem(item)); }
          catch (e) {
            log.error('transactions sync failed', { item_id: item.itemId, ...plaidErrorInfo(e) });
            const c = clientError(e, 'Transaction sync failed.', 'TRANSACTIONS_SYNC_FAILED');
            errors.push({ item_id: item.itemId, institution_name: item.institutionName || 'Connected institution', code: c.code, message: c.error, needs_update: Boolean(itemErrorCode(e)) });
          }
        }
      }
      res.json({ transactions: await store.storedTransactions(req.userId, req.query.limit || 250), fetched_at: new Date().toISOString(), sync, errors });
    } catch (e) {
      log.error('transactions failed', plaidErrorInfo(e));
      res.status(500).json({ error: 'Could not load transactions.', code: 'TRANSACTIONS_FAILED' });
    }
  });

  api.get(['/plaid/transactions-status', '/plaid/transactions-status/:userId'], enforceUserMatch, async (req, res) => {
    try {
      const items = await pausedAwareItems(req.userId), status = [];
      for (const item of items) {
        if (isPaused(item)) { status.push({ ...itemSummary(item), billed_products: [], available_products: [], has_transactions_cursor: Boolean(item.transactionsCursor) }); continue; } // no Plaid call
        try {
          const d = await plaid.call('itemGet', { access_token: item.accessToken }, { ctx: { itemId: item.itemId } });
          status.push({ ...itemSummary(item), billed_products: d?.item?.billed_products || [], available_products: d?.item?.available_products || [], has_transactions_cursor: Boolean(item.transactionsCursor) });
        } catch (e) {
          log.error('item get failed', { item_id: item.itemId, ...plaidErrorInfo(e) });
          status.push({ ...itemSummary(item), ...clientError(e, 'Unable to read connection status.', 'ITEM_STATUS_FAILED') });
        }
      }
      res.json({ items: status });
    } catch (e) {
      log.error('transactions status failed', plaidErrorInfo(e));
      res.status(500).json({ error: 'Could not load status.', code: 'TRANSACTIONS_STATUS_FAILED' });
    }
  });

  app.use('/api', api);

  app.use((_req, res) => res.status(404).json({ error: 'Not found.', code: 'NOT_FOUND' }));
  // eslint-disable-next-line no-unused-vars
  app.use((err, _req, res, _next) => {
    const status = err?.status || err?.statusCode || 500;
    // 4xx (e.g. malformed JSON) messages can echo request body fragments: log only the type.
    log.error('unhandled error', { type: err?.type || err?.name, status, ...(status >= 500 ? { error_message: err?.message } : {}) });
    res.status(status >= 400 && status < 600 ? status : 500).json({ error: status < 500 ? 'Bad request.' : 'Internal error.', code: status < 500 ? 'BAD_REQUEST' : 'INTERNAL' });
  });

  return app;
}
