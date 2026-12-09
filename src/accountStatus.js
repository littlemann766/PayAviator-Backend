import crypto from 'node:crypto';
import { AuthError } from './auth.js';

/**
 * Closes the "valid JWT for a deleted / disabled / signed-out-everywhere account" gap.
 * A Firebase ID token stays cryptographically valid for up to 1 hour after the account is deleted or
 * disabled, or its sessions are revoked. This wrapper asks Firebase Auth (accounts:lookup, called with
 * the token itself and the project's public Web API key, so no service-account secret is needed) whether
 * the account behind the token is still usable, and caches the answer per token.
 *
 * - Definitive "no" (USER_NOT_FOUND, USER_DISABLED, revoked, invalid) -> 401, cached.
 * - Network error / Google 5xx / quota -> fail OPEN (logged), so a Google hiccup never locks testers out;
 *   the signature, issuer, audience and expiry checks have already passed by then.
 */
const DENY = new Set(['USER_NOT_FOUND', 'USER_DISABLED', 'TOKEN_EXPIRED', 'INVALID_ID_TOKEN', 'CREDENTIAL_TOO_OLD_LOGIN_AGAIN', 'INVALID_IDP_RESPONSE']);

export function withAccountStatusCheck(verify, { apiKey, fetchImpl = globalThis.fetch, ttlMs = 10 * 60 * 1000, denyTtlMs = 60 * 60 * 1000, timeoutMs = 3000, maxEntries = 20000, log = null, now = () => Date.now() } = {}) {
  if (!verify || !apiKey) return verify;
  const cache = new Map(); // sha256(token) -> { ok, reason, until }
  const url = `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(apiKey)}`;
  const remember = (k, v) => {
    if (cache.size >= maxEntries) cache.delete(cache.keys().next().value);
    cache.set(k, v);
  };

  async function lookup(token) {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), timeoutMs);
    try {
      const r = await fetchImpl(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ idToken: token }), signal: ctl.signal });
      const j = await r.json().catch(() => ({}));
      return { status: r.status, j };
    } finally { clearTimeout(timer); }
  }

  return async function verifyWithStatus(token) {
    const res = await verify(token); // signature / iss / aud / exp first: never call Google for junk tokens
    const k = crypto.createHash('sha256').update(token).digest('hex');
    const hit = cache.get(k);
    if (hit && hit.until > now()) {
      if (!hit.ok) throw new AuthError(`account_${hit.reason}`);
      return res;
    }
    let out;
    try { out = await lookup(token); } catch (e) {
      log?.warn('account status check unavailable; allowing', { reason: e?.name === 'AbortError' ? 'timeout' : 'network' });
      return res;
    }
    const msg = String(out.j?.error?.message || '').split(/[ :]/)[0];
    if (out.status >= 400) {
      if (out.status < 500 && DENY.has(msg)) {
        remember(k, { ok: false, reason: msg.toLowerCase(), until: now() + denyTtlMs });
        throw new AuthError(`account_${msg.toLowerCase()}`);
      }
      log?.warn('account status check failed; allowing', { status: out.status, reason: msg || 'unknown' });
      return res;
    }
    const u = Array.isArray(out.j?.users) ? out.j.users[0] : null;
    let reason = null;
    if (!u || u.localId !== res.userId) reason = 'user_not_found';
    else if (u.disabled) reason = 'user_disabled';
    else {
      // Sessions revoked (revokeRefreshTokens / password change) after this token's sign-in.
      const validSince = Number(u.validSince);
      const authTime = Number(res.claims?.auth_time);
      if (Number.isFinite(validSince) && Number.isFinite(authTime) && authTime < validSince) reason = 'token_revoked';
    }
    if (reason) {
      remember(k, { ok: false, reason, until: now() + denyTtlMs });
      throw new AuthError(`account_${reason}`);
    }
    remember(k, { ok: true, until: now() + ttlMs });
    return res;
  };
}
