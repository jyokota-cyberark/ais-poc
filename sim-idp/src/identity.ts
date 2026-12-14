import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import {
  type Claims,
  escapeHtml,
  eventPoster,
  fp,
  isMain,
  newKey,
  now,
  random,
  readBody,
  readClient,
  redirect,
  remoteKeys,
  required,
  s256,
  secretMatches,
  sendHtml,
  sendJson,
  signJwt,
  stableId,
  verifyJwt,
} from './lib.js';

// SIMULATED Idira Identity: the identity cloud for PEOPLE. It signs the user in (federating to the company IdP), keeps the user's
// session and grant, owns users and groups, files the user's IdP refresh token in Token Storage, and signs the composite.
//
// It knows nothing about agents beyond what Idira SAI tells it: it never sees an SVID. It issues a composite only to Idira SAI, by
// RFC 8693 token exchange: subject = the user's sign-in token, actor = a statement Idira SAI signed naming the agent it verified.
//
// The composite has EXACTLY the shape the real tenant issues (measured on the dev tenant, 2026-12-02,
// airs-ais-design/handoff/idira-exchange-probe-result.md), so the checks exercise the same code path as a real-tenant run:
//   - issuer `${base}/${appId}/`, the app's own issuer; audience = the app's client id; `scope` empty; no refresh token;
//   - `act` = { sub } only: the statement's other claims are dropped;
//   - the actor must be a statement from the registered issuer, signed with its key, whose `sub` starts with spiffe://
//     (the tenant's "NHI identification for actor" script); anything else is refused with the tenant's own error text.

const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const JWT_TYPE = 'urn:ietf:params:oauth:token-type:jwt';

export interface IdentityConfig {
  port: number;
  /** Public base URL. Sign-in tokens are issued as `${base}/${appId}/`; the composite as `${base}`. */
  base: string;
  /** The OIDC app Idira SAI signs users in through (a confidential client). */
  saiApp: { appId: string; clientId: string; clientSecret: string; redirectUris: string[] };
  users: Array<{ email: string; groups: string[] }>;
  signInTokenTtlSeconds: number;
  compositeTtlSeconds: number;
  /** The trusted token issuer for Idira SAI's agent statements: the issuer URI and its keys. */
  sai: { issuer: string; jwksUrl: string; eventsUrl?: string };
  /** Federation to the company IdP (simulated Okta). Unset: Idira-only users, nothing is filed. */
  okta?: { url: string; federationSecret: string };
  /** Token Storage (the Token Module's ingest endpoint), where the IdP refresh token is filed at sign-in. */
  vault?: { url: string; ingestToken: string };
  eventsUrl?: string;
}

interface User {
  email: string;
  sub: string;
  active: boolean;
  groups: string[];
}

export function createIdentity(config: IdentityConfig) {
  const key = newKey();
  const emit = eventPoster(config.eventsUrl, 'identity');
  const users = new Map<string, User>(config.users.map((u) => [u.email, { ...u, sub: stableId(`user:${u.email}`), active: true }]));
  const bySub = (sub: string) => [...users.values()].find((u) => u.sub === sub);
  const sessions = new Map<string, { email: string; until: number }>(); // browser cookie at Identity
  const codes = new Map<string, { email: string; clientId: string; redirectUri: string; challenge: string; until: number }>();
  const grants = new Map<string, { email: string; clientId: string }>(); // the user's grant: Identity refresh token -> user
  const lastSignIn = new Map<string, Claims>();
  const issued: Array<{ at: string; sub: string; act: string; sha256: string; exp: string }> = [];
  const refused: Array<{ at: string; why: string }> = [];
  const saiVerify = remoteKeys(config.sai.jwksUrl);
  const signInIssuer = (appId: string) => `${config.base}/${appId}/`;
  const saiApp = config.saiApp;

  const sessionUser = (req: IncomingMessage) => {
    const sid = /(?:^|;\s*)idira_sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1];
    const s = sid ? sessions.get(sid) : undefined;
    const u = s && s.until > Date.now() ? users.get(s.email) : undefined;
    return u?.active ? u : undefined;
  };

  // Federation: the company IdP signs the user in and returns a refresh token (offline access). Identity files it in Token Storage
  // under its own issuer and the user's subject, and keeps none itself.
  const federate = async (u: User) => {
    if (!config.okta || !config.vault) return;
    try {
      const r = await fetch(`${config.okta.url}/federation/sign-in`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${config.okta.federationSecret}` }, body: JSON.stringify({ email: u.email, sub: u.sub }), signal: AbortSignal.timeout(5000) });
      const { refresh_token: refreshToken } = (await r.json()) as { refresh_token?: string };
      if (!refreshToken) throw new Error(`Okta answered ${r.status}`);
      const v = await fetch(`${config.vault.url}/v1/refresh-tokens`, { method: 'PUT', headers: { 'content-type': 'application/json', authorization: `Bearer ${config.vault.ingestToken}` }, body: JSON.stringify({ issuer: signInIssuer(saiApp.appId), sub: u.sub, refreshToken }), signal: AbortSignal.timeout(5000) });
      emit('vault', v.ok ? 'Idira Identity filed the Okta refresh token in Token Storage (it keeps none)' : `Token Storage refused the filing (${v.status})`, { user: u.email }, 'vault');
    } catch (e) {
      emit('vault', `The Okta refresh token was not filed: ${String((e as Error).message ?? e)}`);
    }
  };

  const issueCode = (res: ServerResponse, u: User, p: { clientId: string; redirectUri: string; challenge: string; state?: string | null }, headers: Record<string, string> = {}) => {
    const code = random();
    codes.set(code, { email: u.email, clientId: p.clientId, redirectUri: p.redirectUri, challenge: p.challenge, until: Date.now() + 300_000 });
    const target = new URL(p.redirectUri);
    target.searchParams.set('code', code);
    if (p.state) target.searchParams.set('state', p.state);
    return redirect(res, target.toString(), headers);
  };

  const signInToken = (u: User, clientId: string) => {
    const t = now();
    // The real tenant's access token claims: app_id, aud, auth_time, exp, iat, iss, scope, sub, unique_name (no email).
    const token = signJwt(key, { iss: signInIssuer(saiApp.appId), sub: u.sub, unique_name: u.email, aud: clientId, app_id: saiApp.appId, auth_time: t, scope: 'openid email profile', iat: t, exp: t + config.signInTokenTtlSeconds, jti: random(12) });
    lastSignIn.set(u.email, { iss: signInIssuer(saiApp.appId), sub: u.sub, unique_name: u.email, aud: clientId });
    return token;
  };

  const refuse = (res: ServerResponse, why: string, error = 'invalid_grant') => {
    refused.push({ at: new Date().toISOString(), why });
    if (refused.length > 200) refused.shift();
    emit('composite', `Idira Identity refused to issue a composite: ${why}`, { answered: `HTTP 400 ${error}` }, 'sai');
    return sendJson(res, 400, { error, error_description: why });
  };

  const authorizeParams = (q: URLSearchParams | Record<string, string | undefined>) => {
    const get = (n: string) => (q instanceof URLSearchParams ? q.get(n) : q[n]) ?? '';
    return { clientId: get('client_id'), redirectUri: get('redirect_uri'), challenge: get('code_challenge'), method: get('code_challenge_method') || 'S256', state: get('state') };
  };
  const validAuthorize = (appId: string, p: ReturnType<typeof authorizeParams>) =>
    appId === saiApp.appId && p.clientId === saiApp.clientId && saiApp.redirectUris.includes(p.redirectUri) && p.method === 'S256' && Boolean(p.challenge);

  const signInPage = (appId: string, p: ReturnType<typeof authorizeParams>) => {
    const hidden = Object.entries({ client_id: p.clientId, redirect_uri: p.redirectUri, code_challenge: p.challenge, code_challenge_method: 'S256', state: p.state })
      .map(([n, v]) => `<input type="hidden" name="${n}" value="${escapeHtml(v)}">`)
      .join('');
    return `<!doctype html><title>Idira Identity (simulated)</title>
<body style="font-family:system-ui;background:#0b1220;color:#e6edf7;display:grid;place-items:center;min-height:100vh;margin:0">
<form method="post" action="/OAuth2/Authorize/${escapeHtml(appId)}" style="background:#121a2b;padding:2rem 2.5rem;border-radius:14px;width:24rem;box-shadow:0 10px 40px #0008">
<div style="font-size:.75rem;letter-spacing:.12em;color:#60a5fa">SIMULATED IDIRA IDENTITY</div>
<h2 style="margin:.4rem 0 1.2rem">Sign in</h2>${hidden}
<label style="font-size:.85rem;color:#9fb0c8">Email<br><input name="email" value="${escapeHtml(config.users[0]?.email ?? '')}" style="width:100%;padding:.6rem;margin:.3rem 0 1rem;border-radius:8px;border:1px solid #2a3a5a;background:#0b1220;color:#e6edf7"></label>
<p style="font-size:.8rem;color:#9fb0c8">${config.okta ? 'Federated to your company IdP (simulated Okta). ' : ''}MFA is skipped in the simulation.</p>
<button style="width:100%;padding:.7rem;border:0;border-radius:8px;background:#3b82f6;color:white;font-weight:600">Sign in</button>
</form></body>`;
  };

  /** The confidential client is Idira SAI. Nobody else may redeem codes, refresh, ask for a composite or read the directory. */
  const isSai = (req: IncomingMessage, form: URLSearchParams) => {
    const [id, secret] = readClient(req, form);
    return id === saiApp.clientId && secretMatches(secret, saiApp.clientSecret);
  };

  const setActive = async (email: string, active: boolean) => {
    const u = users.get(email);
    if (!u) return undefined;
    u.active = active;
    if (!active) {
      for (const [sid, s] of sessions) if (s.email === email) sessions.delete(sid);
      for (const [rt, g] of grants) if (g.email === email) grants.delete(rt);
    }
    if (config.okta) await fetch(`${config.okta.url}/federation/active`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${config.okta.federationSecret}` }, body: JSON.stringify({ email, active }), signal: AbortSignal.timeout(5000) }).catch(() => undefined);
    // CAEP-style: tell Idira SAI the user's session ended, so it drops the user's composites and pushes the revocation on.
    if (!active && config.sai.eventsUrl) await fetch(config.sai.eventsUrl, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${saiApp.clientSecret}` }, body: JSON.stringify({ event: 'session-revoked', sub: u.sub, email }), signal: AbortSignal.timeout(5000) }).catch(() => undefined);
    emit('directory', `${email} ${active ? 'enabled' : 'disabled'} in Idira Identity`, undefined, 'sai');
    return u;
  };

  const token = async (req: IncomingMessage, res: ServerResponse, appId: string, form: URLSearchParams) => {
    const grant = form.get('grant_type');
    if (appId !== saiApp.appId) return sendJson(res, 400, { error: 'invalid_client' });
    if (!isSai(req, form)) return sendJson(res, 401, { error: 'invalid_client' });

    if (grant === 'authorization_code') {
      const c = codes.get(form.get('code') ?? '');
      codes.delete(form.get('code') ?? '');
      const u = c ? users.get(c.email) : undefined;
      if (!c || !u?.active || c.until < Date.now() || c.redirectUri !== form.get('redirect_uri') || s256(form.get('code_verifier') ?? '') !== c.challenge) return sendJson(res, 400, { error: 'invalid_grant' });
      const refreshToken = `idt-rt-${random()}`;
      grants.set(refreshToken, { email: u.email, clientId: saiApp.clientId });
      return sendJson(res, 200, { access_token: signInToken(u, saiApp.clientId), token_type: 'Bearer', expires_in: config.signInTokenTtlSeconds, refresh_token: refreshToken });
    }

    // The user's grant: renewable while the user is active, whatever the browser session does.
    if (grant === 'refresh_token') {
      const g = grants.get(form.get('refresh_token') ?? '');
      const u = g ? users.get(g.email) : undefined;
      if (!g || !u?.active) {
        emit('refresh', 'Idira Identity refused to renew the grant: the user is gone or the grant was ended', undefined, 'sai');
        return sendJson(res, 400, { error: 'invalid_grant', error_description: 'the user is not active or the grant has ended' });
      }
      return sendJson(res, 200, { access_token: signInToken(u, saiApp.clientId), token_type: 'Bearer', expires_in: config.signInTokenTtlSeconds, refresh_token: form.get('refresh_token') });
    }

    // RFC 8693: the composite. Subject = the user's sign-in token. Actor = the agent statement Idira SAI signed. The agent in
    // `act` is exactly what Idira SAI verified; Identity checks no SVID. Errors use the real tenant's wording.
    if (grant === TOKEN_EXCHANGE) {
      const subject = verifyJwt(key, form.get('subject_token'))?.claims;
      const u = subject && String(subject.iss) === signInIssuer(saiApp.appId) && Number(subject.exp) > now() ? bySub(String(subject.sub)) : undefined;
      if (!u) return refuse(res, "Token exchange could not validate the 'subject_token'.", 'invalid_request');
      if (!u.active) return refuse(res, 'the user is no longer active');
      if (form.get('actor_token_type') !== JWT_TYPE) return refuse(res, "Token exchange could not validate the 'actor_token'.", 'invalid_request');
      const actor = (await saiVerify(form.get('actor_token')))?.claims;
      if (!actor || actor.iss !== config.sai.issuer || !(Number(actor.exp) > now())) return refuse(res, "Token exchange could not validate the 'actor_token'.", 'invalid_request');
      // The policy's NHI identification script: claimStartsWith('sub', 'spiffe://').
      if (!String(actor.sub ?? '').startsWith('spiffe://')) return refuse(res, 'Token exchange could not resolve the identity of the actor token.', 'invalid_request');
      const t = now();
      const claims = { iss: signInIssuer(saiApp.appId), sub: u.sub, unique_name: u.email, aud: saiApp.clientId, app_id: saiApp.appId, auth_time: Number(subject!.auth_time ?? t), scope: '', act: { sub: String(actor.sub) }, iat: t, exp: t + config.compositeTtlSeconds };
      const composite = signJwt(key, claims);
      issued.push({ at: new Date().toISOString(), sub: u.sub, act: String(actor.sub), sha256: fp(composite), exp: new Date(claims.exp * 1000).toISOString() });
      if (issued.length > 200) issued.shift();
      emit('composite', `Idira Identity issued the composite: ${u.email} acting through ${String(actor.sub)}`, { 'sub (the user)': u.sub, 'act (from Idira SAI)': String(actor.sub), 'life seconds': String(config.compositeTtlSeconds), 'composite sha256': fp(composite) }, 'sai');
      return sendJson(res, 200, { access_token: composite, issued_token_type: 'urn:ietf:params:oauth:token-type:access_token', token_type: 'Bearer', expires_in: config.compositeTtlSeconds, scope: '' });
    }
    return sendJson(res, 400, { error: 'unsupported_grant_type' });
  };

  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', config.base);
      const parts = url.pathname.split('/').filter(Boolean);
      const body = req.method === 'POST' ? await readBody(req) : '';
      if (req.method === 'GET' && url.pathname === '/health') return sendJson(res, 200, { ok: true, simulated: true, service: 'idira-identity' });
      if (req.method === 'GET' && (url.pathname === '/keys' || (parts[0] === 'OAuth2' && parts[1] === 'Keys'))) return sendJson(res, 200, { keys: [key.jwk] });
      if (req.method === 'GET' && parts[1] === '.well-known' && parts[2] === 'openid-configuration') {
        const appId = decodeURIComponent(parts[0]);
        return sendJson(res, 200, { issuer: signInIssuer(appId), authorization_endpoint: `${config.base}/OAuth2/Authorize/${appId}`, token_endpoint: `${config.base}/OAuth2/Token/${appId}`, jwks_uri: `${config.base}/OAuth2/Keys/${appId}`, response_types_supported: ['code'], grant_types_supported: ['authorization_code', 'refresh_token', TOKEN_EXCHANGE], code_challenge_methods_supported: ['S256'] });
      }
      if (parts[0] === 'OAuth2' && parts[1] === 'Authorize' && parts[2]) {
        const appId = decodeURIComponent(parts[2]);
        const p = authorizeParams(req.method === 'GET' ? url.searchParams : new URLSearchParams(body));
        if (!validAuthorize(appId, p)) return sendJson(res, 400, { error: 'invalid_request' });
        if (req.method === 'GET') {
          const u = sessionUser(req);
          if (u) return issueCode(res, u, p);
          return sendHtml(res, 200, signInPage(appId, p));
        }
        const u = users.get(new URLSearchParams(body).get('email') ?? '');
        if (!u?.active) return sendHtml(res, 403, '<p>Sign-in refused: this user is unknown or disabled.</p>');
        await federate(u);
        const sid = random();
        sessions.set(sid, { email: u.email, until: Date.now() + 8 * 3600_000 });
        emit('signin', `${u.email} signed in at Idira Identity`, { sub: u.sub, federated: config.okta ? 'yes (simulated Okta)' : 'no (Idira-only user)' }, 'maya');
        return issueCode(res, u, p, { 'set-cookie': `idira_sid=${sid}; Path=/; HttpOnly; SameSite=Lax` });
      }
      if (req.method === 'POST' && parts[0] === 'OAuth2' && parts[1] === 'Token' && parts[2]) return await token(req, res, decodeURIComponent(parts[2]), new URLSearchParams(body));

      // The directory, for Idira SAI Policy: is the user active, and which groups are they in.
      if (req.method === 'GET' && parts[0] === 'directory' && parts[1] === 'users' && parts[2]) {
        if (!isSai(req, new URLSearchParams())) return sendJson(res, 401, { error: 'invalid_client' });
        const u = users.get(decodeURIComponent(parts[2])) ?? bySub(decodeURIComponent(parts[2]));
        return u ? sendJson(res, 200, { email: u.email, sub: u.sub, active: u.active, groups: u.groups }) : sendJson(res, 404, { error: 'unknown_user' });
      }

      // ---- admin and evidence: what the checks read (records, never a token) ----
      if (req.method === 'GET' && url.pathname === '/admin/users') return sendJson(res, 200, [...users.values()].map(({ email, active, groups }) => ({ email, active, groups })));
      if (req.method === 'POST' && parts[0] === 'admin' && parts[1] === 'users' && parts[2] && ['disable', 'enable'].includes(parts[3] ?? '')) {
        const u = await setActive(decodeURIComponent(parts[2]), parts[3] === 'enable');
        return u ? sendJson(res, 200, { email: u.email, active: u.active }) : sendJson(res, 404, { error: 'unknown_user' });
      }
      if (req.method === 'GET' && parts[0] === 'admin' && parts[1] === 'last-sign-in' && parts[2]) {
        const c = lastSignIn.get(decodeURIComponent(parts[2]));
        return c ? sendJson(res, 200, c) : sendJson(res, 404, { error: 'no sign-in yet' });
      }
      if (req.method === 'GET' && url.pathname === '/admin/composites') return sendJson(res, 200, { issued, refused });
      // A REAL tenant signed the user in, and real Idira Identity does not file the IdP token yet. This files one under the identity
      // Albus recorded. Authorised with the Token Module's ingest token.
      if (req.method === 'POST' && url.pathname === '/admin/hand-off') {
        if (!config.vault || !config.okta || req.headers.authorization !== `Bearer ${config.vault.ingestToken}`) return sendJson(res, 401, { error: 'unauthorized' });
        const { issuer: iss, sub, email } = JSON.parse(body || '{}') as { issuer?: string; sub?: string; email?: string };
        if (!iss || !sub || !email) return sendJson(res, 400, { error: 'issuer, sub and email are required' });
        const r = await fetch(`${config.okta.url}/federation/sign-in`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${config.okta.federationSecret}` }, body: JSON.stringify({ email, sub }) });
        const { refresh_token: refreshToken } = (await r.json()) as { refresh_token?: string };
        const v = await fetch(`${config.vault.url}/v1/refresh-tokens`, { method: 'PUT', headers: { 'content-type': 'application/json', authorization: `Bearer ${config.vault.ingestToken}` }, body: JSON.stringify({ issuer: iss, sub, refreshToken }) });
        return sendJson(res, v.ok ? 200 : 502, { filed: v.ok, under: { issuer: iss, sub } });
      }
      return sendJson(res, 404, { error: 'not_found' });
    } catch (error) {
      if (!res.headersSent) sendJson(res, 500, { error: 'server_error', error_description: String(error) });
    }
  });
  return Object.assign(server, { users });
}

if (isMain(import.meta.url)) {
  const env = process.env;
  const port = Number(env.IDENTITY_PORT ?? '8795');
  const groups = Object.fromEntries((env.IDENTITY_USER_GROUPS ?? '').split(',').filter(Boolean).map((e) => e.split(':')).map(([u, g]) => [u.trim(), (g ?? '').split('|').map((x) => x.trim()).filter(Boolean)]));
  createIdentity({
    port,
    base: env.IDENTITY_URL ?? `http://localhost:${port}`,
    saiApp: { appId: env.IDENTITY_SAI_APP_ID ?? 'AisSai', clientId: required(env, 'IDENTITY_SAI_CLIENT_ID'), clientSecret: required(env, 'IDENTITY_SAI_CLIENT_SECRET'), redirectUris: required(env, 'IDENTITY_SAI_REDIRECT_URIS').split(',') },
    users: (env.IDENTITY_USERS ?? 'maya@acme.test').split(',').map((e) => e.trim()).filter(Boolean).map((email) => ({ email, groups: groups[email] ?? [] })),
    signInTokenTtlSeconds: Number(env.IDENTITY_SIGNIN_TTL_SECONDS ?? '300'),
    compositeTtlSeconds: Number(env.AIS_COMPOSITE_TTL_SECONDS ?? '600'),
    sai: { issuer: required(env, 'SAI_ISSUER'), jwksUrl: required(env, 'SAI_JWKS_URL'), eventsUrl: env.SAI_IDENTITY_EVENTS_URL || undefined },
    okta: env.OKTA_URL ? { url: env.OKTA_URL, federationSecret: required(env, 'OKTA_FEDERATION_SECRET') } : undefined,
    vault: env.VAULT_URL ? { url: env.VAULT_URL, ingestToken: required(env, 'VAULT_INGEST_TOKEN') } : undefined,
    eventsUrl: env.SAI_CONSOLE_EVENTS_URL || undefined,
  }).listen(port, '127.0.0.1', () => console.log(JSON.stringify({ event: 'listening', service: 'idira-identity', simulated: true, port })));
}
