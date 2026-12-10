import { sha256Hex } from './crypto.js';
import { entitlementFromPurchase, isEntitlementActive } from './billing.js';

/**
 * Google Play Real-Time Developer Notifications (RTDN) over Pub/Sub push.
 *
 * Rule: the notification only says "something changed for this purchase token". We never trust its contents for
 * access decisions: every actionable notification triggers a fresh subscriptionsv2.get (and, for voided purchases, a
 * voidedpurchases.list check) with the service account, and THAT answer is what gets stored.
 */

/** subscriptionNotification.notificationType -> name (log only). */
export const SUBSCRIPTION_NOTIFICATION_TYPES = {
  1: 'SUBSCRIPTION_RECOVERED', 2: 'SUBSCRIPTION_RENEWED', 3: 'SUBSCRIPTION_CANCELED', 4: 'SUBSCRIPTION_PURCHASED',
  5: 'SUBSCRIPTION_ON_HOLD', 6: 'SUBSCRIPTION_IN_GRACE_PERIOD', 7: 'SUBSCRIPTION_RESTARTED', 8: 'SUBSCRIPTION_PRICE_CHANGE_CONFIRMED',
  9: 'SUBSCRIPTION_DEFERRED', 10: 'SUBSCRIPTION_PAUSED', 11: 'SUBSCRIPTION_PAUSE_SCHEDULE_CHANGED', 12: 'SUBSCRIPTION_REVOKED',
  13: 'SUBSCRIPTION_EXPIRED', 17: 'SUBSCRIPTION_ITEMS_CHANGED', 18: 'SUBSCRIPTION_CANCELLATION_SCHEDULED', 19: 'SUBSCRIPTION_PRICE_CHANGE_UPDATED',
  20: 'SUBSCRIPTION_PENDING_PURCHASE_CANCELED', 22: 'SUBSCRIPTION_PRICE_STEP_UP_CONSENT_UPDATED',
};

/** State stored when Google reports the purchase as voided (refund / chargeback). Never entitled. */
export const VOIDED_STATE = 'SUBSCRIPTION_STATE_VOIDED';

const VOIDED_LOOKBACK_MS = 29 * 86400e3; // voidedpurchases.list only reaches 30 days back
const RETRY_WINDOW_MS = 6 * 3600e3;       // after this, an unconfirmable voided notification is acknowledged (the sweep catches it)

/**
 * Fetch a purchase from Google, store it for userId, supersede a linked old token. Returns the entitlement.
 * A purchase previously confirmed VOIDED stays voided until Google reports a LATER paid period (a new renewal).
 */
export function createPurchaseRefresher({ store, googlePlay }) {
  return async function refreshPurchase({ userId, productId, purchaseToken }) {
    const p = await googlePlay.getSubscription(purchaseToken);
    let ent = entitlementFromPurchase(p, productId);
    const tokenHash = sha256Hex(purchaseToken);
    const prev = await store.getEntitlementByTokenHash(tokenHash);
    if (prev && prev.userId === userId && prev.state === VOIDED_STATE) {
      const voidedUntil = prev.expiresAt ? new Date(prev.expiresAt).getTime() : 0;
      const newExpiry = ent.expiresAt ? new Date(ent.expiresAt).getTime() : 0;
      if (!(newExpiry > voidedUntil + 60e3)) ent = { ...ent, state: VOIDED_STATE, expiresAt: prev.expiresAt || ent.expiresAt };
    }
    await store.putEntitlement({ tokenHash, userId, productId, state: ent.state, expiresAt: ent.expiresAt });
    if (ent.linkedPurchaseToken) {
      const old = await store.getEntitlementByTokenHash(sha256Hex(ent.linkedPurchaseToken));
      if (old && old.userId === userId) await store.putEntitlement({ ...old, state: 'SUPERSEDED' });
    }
    return { ...ent, tokenHash };
  };
}

/** Decode a Pub/Sub push envelope into the developer notification, or null if it is not one we can read. */
export function decodeEnvelope(body) {
  const msg = body?.message;
  if (!msg || typeof msg !== 'object' || typeof msg.data !== 'string' || msg.data.length > 20000) return null;
  try {
    const n = JSON.parse(Buffer.from(msg.data, 'base64').toString('utf8'));
    return n && typeof n === 'object' && !Array.isArray(n) ? { notification: n, messageId: typeof msg.messageId === 'string' ? msg.messageId : null } : null;
  } catch { return null; }
}

/** A voided entry only counts if it is for the subscription's latest order (a later paid renewal is not voided). */
const voidsLatestOrder = (v, token, latestOrderId) => v?.purchaseToken === token && (!latestOrderId || !v.orderId || v.orderId === latestOrderId);
const nonEmpty = v => typeof v === 'string' && v.length > 0 && v.length <= 4096;
const playStatus = e => e?.response?.status || e?.status || e?.code;

export function createRtdnProcessor({ config, store, googlePlay, log, now = () => Date.now() }) {
  const refreshPurchase = createPurchaseRefresher({ store, googlePlay });

  /** Re-fetch the authoritative subscription state for a claimed token and store it. */
  async function refreshKnown(known, purchaseToken, productId) {
    try {
      return await refreshPurchase({ userId: known.userId, productId: productId || known.productId, purchaseToken });
    } catch (e) {
      const st = playStatus(e);
      // 410 = Google no longer keeps that token (expired long ago): safe to record as expired.
      if (st === 410) {
        await store.putEntitlement({ ...known, state: 'SUBSCRIPTION_STATE_EXPIRED' });
        return { state: 'SUBSCRIPTION_STATE_EXPIRED', expiresAt: known.expiresAt };
      }
      throw e;
    }
  }

  /** Look the token up in Google's voided-purchases list: 'latest' (voids the current order), 'older' (an earlier order only) or null. */
  async function voidedStatus(purchaseToken, latestOrderId) {
    const startTime = now() - VOIDED_LOOKBACK_MS;
    let pageToken, sawOlder = false;
    for (let page = 0; page < 20; page++) {
      const r = await googlePlay.listVoidedPurchases({ startTime, pageToken });
      for (const v of r?.voidedPurchases || []) {
        if (v?.purchaseToken !== purchaseToken) continue;
        if (voidsLatestOrder(v, purchaseToken, latestOrderId)) return 'latest';
        sawOlder = true;
      }
      pageToken = r?.tokenPagination?.nextPageToken;
      if (!pageToken) break;
    }
    return sawOlder ? 'older' : null;
  }

  async function markVoided(known, expiresAt) {
    await store.putEntitlement({ ...known, state: VOIDED_STATE, expiresAt: expiresAt || known.expiresAt || new Date(now()).toISOString() });
  }

  /**
   * Handle one decoded notification. Returns {outcome, retry?}. Throws only for retryable failures (caller replies 500).
   * outcome is for logs/tests; nothing here ever contains the purchase token.
   */
  async function process(n, { messageId = null } = {}) {
    const base = { message_id: messageId };
    if (n.packageName !== config.billing.packageName) { log.warn('rtdn ignored', { ...base, outcome: 'wrong_package' }); return { outcome: 'wrong_package' }; }

    if (n.testNotification) { log.info('rtdn test notification received', { ...base, version: String(n.testNotification.version || '').slice(0, 20) }); return { outcome: 'test' }; }

    const sub = n.subscriptionNotification;
    if (sub) {
      const typeName = SUBSCRIPTION_NOTIFICATION_TYPES[sub.notificationType] || `UNKNOWN_${Number(sub.notificationType) || 0}`;
      if (!nonEmpty(sub.purchaseToken)) { log.warn('rtdn ignored', { ...base, outcome: 'no_token' }); return { outcome: 'no_token' }; }
      const known = await store.getEntitlementByTokenHash(sha256Hex(sub.purchaseToken));
      // Not claimed by a user yet (the app's /verify will fetch current state when it is), or not a Play entitlement.
      if (!known || (known.platform && known.platform !== 'google_play')) { log.info('rtdn ignored', { ...base, notification_type: typeName, outcome: 'unknown_token' }); return { outcome: 'unknown_token' }; }
      const ent = await refreshKnown(known, sub.purchaseToken, typeof sub.subscriptionId === 'string' && sub.subscriptionId.length <= 200 ? sub.subscriptionId : null);
      log.info('rtdn processed', { ...base, notification_type: typeName, state: ent.state, entitled: isEntitlementActive(ent), user_id: known.userId });
      return { outcome: 'refreshed', state: ent.state };
    }

    const v = n.voidedPurchaseNotification;
    if (v) {
      if (Number(v.productType) === 2) { log.info('rtdn ignored', { ...base, notification_type: 'VOIDED_ONE_TIME', outcome: 'one_time_product' }); return { outcome: 'one_time_product' }; }
      if (!nonEmpty(v.purchaseToken)) { log.warn('rtdn ignored', { ...base, outcome: 'no_token' }); return { outcome: 'no_token' }; }
      const known = await store.getEntitlementByTokenHash(sha256Hex(v.purchaseToken));
      if (!known || (known.platform && known.platform !== 'google_play')) { log.info('rtdn ignored', { ...base, notification_type: 'VOIDED_PURCHASE', outcome: 'unknown_token' }); return { outcome: 'unknown_token' }; }
      const ent = await refreshKnown(known, v.purchaseToken, null);
      const vs = await voidedStatus(v.purchaseToken, ent.latestOrderId);
      if (vs === 'older') {
        log.info('rtdn processed', { ...base, notification_type: 'VOIDED_PURCHASE', state: ent.state, entitled: isEntitlementActive(ent), outcome: 'older_order_voided', user_id: known.userId });
        return { outcome: 'older_order_voided', state: ent.state };
      }
      if (vs === 'latest') {
        await markVoided(known, ent.expiresAt);
        log.info('rtdn processed', { ...base, notification_type: 'VOIDED_PURCHASE', refund_type: Number(v.refundType) || null, state: VOIDED_STATE, entitled: false, user_id: known.userId });
        return { outcome: 'voided', state: VOIDED_STATE };
      }
      if (!isEntitlementActive(ent)) {
        log.info('rtdn processed', { ...base, notification_type: 'VOIDED_PURCHASE', state: ent.state, entitled: false, user_id: known.userId });
        return { outcome: 'already_inactive', state: ent.state };
      }
      // Google says voided but its API does not show it yet: let Pub/Sub retry for a while, then rely on the sweep.
      const evt = Number(n.eventTimeMillis);
      if (Number.isFinite(evt) && now() - evt > RETRY_WINDOW_MS) { log.warn('rtdn voided unconfirmed, giving up', { ...base }); return { outcome: 'voided_unconfirmed' }; }
      log.warn('rtdn voided not yet confirmed, will retry', { ...base });
      const err = new Error('voided_unconfirmed'); err.retry = true; throw err;
    }

    log.info('rtdn ignored', { ...base, outcome: 'unhandled_type', kinds: Object.keys(n).filter(k => /Notification$/.test(k)).slice(0, 5) });
    return { outcome: 'unhandled_type' };
  }

  /**
   * Safety net: list recent voided purchases from Google and void any we know about. Catches a missed/never-sent
   * notification (chargebacks especially). Never throws; returns counts.
   */
  async function sweepVoided() {
    const out = { checked: 0, voided: 0, error: null };
    try {
      const startTime = now() - 3 * 86400e3;
      let pageToken;
      for (let page = 0; page < 20; page++) {
        const r = await googlePlay.listVoidedPurchases({ startTime, pageToken });
        for (const v of r?.voidedPurchases || []) {
          if (!nonEmpty(v?.purchaseToken)) continue;
          out.checked++;
          const known = await store.getEntitlementByTokenHash(sha256Hex(v.purchaseToken));
          if (!known || (known.platform && known.platform !== 'google_play') || known.state === VOIDED_STATE) continue;
          // Re-check authoritatively; a later paid renewal (different latest order) is not voided.
          let ent = null;
          try { ent = await refreshKnown(known, v.purchaseToken, null); } catch { /* keep going: the list itself is authoritative */ }
          if (!voidsLatestOrder(v, v.purchaseToken, ent?.latestOrderId)) continue;
          await markVoided(known, ent?.expiresAt || known.expiresAt);
          out.voided++;
          log.info('voided purchase swept', { user_id: known.userId });
        }
        pageToken = r?.tokenPagination?.nextPageToken;
        if (!pageToken) break;
      }
    } catch (e) {
      out.error = e.message;
      log.error('voided sweep failed', { status: playStatus(e), error_message: e.message });
    }
    return out;
  }

  return { process, sweepVoided, refreshPurchase };
}
