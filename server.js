import 'dotenv/config';
import { loadConfig, ConfigError } from './src/config.js';
import { log } from './src/log.js';
import { createTokenVerifier } from './src/auth.js';
import { withAccountStatusCheck } from './src/accountStatus.js';
import { createPlaidClient } from './src/plaid.js';
import { instrumentPlaid } from './src/plaidLog.js';
import { createWebhookVerifier } from './src/webhookVerify.js';
import { PgStore, MemoryStore } from './src/store.js';
import { createSyncer } from './src/sync.js';
import { createApp } from './src/app.js';
import { createMessagingClient, createReconnectNotifier } from './src/push.js';
import { createIntegrityClient } from './src/integrity.js';
import { createStripeClient } from './src/stripeBilling.js';
import { createGooglePlayClient, createPubSubVerifier } from './src/billing.js';
import { createRtdnProcessor } from './src/rtdn.js';

let config, warnings;
try {
  ({ config, warnings } = loadConfig(process.env));
} catch (e) {
  if (e instanceof ConfigError) {
    console.error(e.message);
    process.exit(1);
  }
  throw e;
}
for (const w of warnings) log.warn(w);

const plaid = instrumentPlaid(createPlaidClient(config.plaid, { log }), log); // one plaid_api JSON line per call

let store;
let dbReady = false;
let storageKind = 'memory';
if (config.db) {
  const pgStore = new PgStore(config.db, config.tokenEncryptionKey, { log, oldKey: config.tokenEncryptionKeyOld });
  try {
    await pgStore.init();
    store = pgStore;
    dbReady = true;
    storageKind = 'postgres';
    log.info('database ready');
  } catch (e) {
    if (config.isProduction) {
      log.error('database unavailable in production; refusing to start with in-memory storage', { error_message: e.message });
      process.exit(1);
    }
    log.warn('database unavailable; using in-memory storage (sandbox only)', { error_message: e.message });
    await pgStore.close().catch(() => {});
  }
}
if (!store) {
  if (config.isProduction) { log.error('in-memory storage is not allowed in production'); process.exit(1); }
  store = new MemoryStore(config.tokenEncryptionKey);
  storageKind = config.db ? 'memory-fallback' : 'memory';
}

const tokenVerifier = config.auth?.mode === 'firebase' && config.auth.accountCheckApiKey
  ? withAccountStatusCheck(createTokenVerifier(config.auth), { apiKey: config.auth.accountCheckApiKey, log })
  : createTokenVerifier(config.auth);
if (config.auth?.mode === 'firebase' && !config.auth.accountCheckApiKey) log.warn('FIREBASE_WEB_API_KEY not set: deleted/disabled accounts keep API access until their ID token expires (max 1h)');
const webhookVerifier = createWebhookVerifier({
  fetchKey: async kid => (await plaid.call('webhookVerificationKeyGet', { key_id: kid })).key,
});
const syncItem = createSyncer({ store, plaid, log });

if (!config.freeTier.configured) log.error('FREE_TIER_FINGERPRINT_SECRET missing/invalid: free-tier bank links return 503 free_tier_not_configured (subscribers unaffected)');
// Purge free-tier hashes whose 30-day (FREE_TIER_COOLDOWN_DAYS) cooldown has ended, plus Stripe event ids
// older than 30 days: on startup and hourly. Lookups also ignore expired hashes, so the 30 days hold between runs.
const purgeFreeTier = () => Promise.all([store.purgeFreeTier(config.freeTier.cooldownDays), store.purgeStripeEvents(30)])
  .then(([n, ev]) => { if (n || ev) log.info('purged expired anti-abuse hashes / stripe events', { count: n, stripe_events: ev }); })
  .catch(e => log.error('free-tier purge failed', { error_message: e.message }));
purgeFreeTier();
// Cloud-sync tombstones older than 90 days: on startup and hourly.
const purgeSync = () => store.purgeSyncTombstones()
  .then(n => { if (n) log.info('purged old sync tombstones', { count: n }); })
  .catch(e => log.error('sync tombstone purge failed', { error_message: e.message }));
purgeSync();
setInterval(purgeSync, 60 * 60 * 1000).unref();
setInterval(purgeFreeTier, 60 * 60 * 1000).unref();

const integrity = config.integrity.configured ? createIntegrityClient(config.integrity) : null;
const googlePlay = config.billing.configured ? createGooglePlayClient(config.billing) : null;
const pubsubVerifier = config.billing.configured && config.billing.rtdnAudience && config.billing.rtdnServiceAccountEmail
  ? createPubSubVerifier({ audience: config.billing.rtdnAudience, serviceAccountEmail: config.billing.rtdnServiceAccountEmail })
  : null;
if (config.billing.configured && !pubsubVerifier) log.warn('rtdn_not_configured: set GOOGLE_PLAY_RTDN_AUDIENCE and GOOGLE_PLAY_RTDN_SERVICE_ACCOUNT; /api/billing/google-play/rtdn returns 503');
if (googlePlay && config.billing.voidedSweep) {
  // Safety net for refunds/chargebacks whose notification was missed: on startup (after 1 min) and hourly.
  const sweeper = createRtdnProcessor({ config, store, googlePlay, log });
  const sweep = () => sweeper.sweepVoided().then(r => { if (r.voided || r.error) log.info('voided sweep done', r); });
  setTimeout(sweep, 60 * 1000).unref();
  setInterval(sweep, 60 * 60 * 1000).unref();
}
if (!googlePlay) log.warn('billing_not_configured: /api/billing/google-play/* return 503; free one-bank limit still enforced');

const stripe = config.stripe.configured ? createStripeClient(config.stripe.secretKey) : null;
if (!stripe) log.warn('stripe_not_configured: /api/billing/stripe/* return 503');

let messaging = null;
try { messaging = await createMessagingClient(config.push); }
catch (e) { log.error('fcm init failed; bank-reconnect pushes disabled', { error_message: e.message }); }
if (messaging) log.info('fcm push ready', { project_id: config.push.projectId, credential_source: config.push.credentialSource });
const notifyReconnect = messaging ? createReconnectNotifier({ store, messaging, log, dedupeMs: config.push.dedupeHours * 3600 * 1000 }) : null;

const app = createApp({
  config, store, plaid, tokenVerifier, webhookVerifier, syncItem, log, googlePlay, pubsubVerifier, integrity, stripe, notifyReconnect,
  health: () => ({ storage: storageKind, databaseReady: dbReady, pushConfigured: Boolean(messaging) }),
});

const server = app.listen(config.port, '0.0.0.0', () => {
  log.info('PayAviator backend listening', {
    version: config.appVersion, port: config.port, plaid_env: config.plaid.env,
    plaid_configured: config.plaid.configured, storage: storageKind, auth_mode: config.auth.mode,
  });
});

function shutdown(signal) {
  log.info('shutting down', { signal });
  server.close(() => store.close().finally(() => process.exit(0)));
  setTimeout(() => process.exit(1), 10000).unref();
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
