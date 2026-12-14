import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';

// SIMULATED Okta, the company identity provider behind Idira.
// What the vault needs from an IdP, and nothing else:
//   - a refresh token issued at sign-in (the sign-in service hands it to the vault),
//   - a refresh grant that ROTATES the refresh token and refuses one that was already used,
//   - an access token for one API (the "resource"), signed, so a resource server can check it by key (the Okta-token route).
// Nothing here is a real IdP. It exists so the vault's behaviour can be shown and tested.

export interface OktaConfig {
  issuer: string;
  vaultClientId: string;
  vaultClientSecret: string;
  accessTokenTtlSeconds: number;
  /** Resources (MCP servers) the IdP will issue tokens for. Anything else is refused. */
  resources: string[];
}

interface Grant {
  email: string;
  sub: string;
  generation: number;
}

export interface OktaEvent {
  step: string;
  /** Who Okta is answering, for the presenter page. Defaults to Idira (the sign-in side). */
  to?: 'idira' | 'identity' | 'vault';
  label: string;
  detail?: Record<string, string>;
}

export function createOkta(config: OktaConfig, emit: (e: OktaEvent) => void = () => undefined) {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const kid = createHash('sha256')
    .update(publicKey.export({ format: 'der', type: 'spki' }))
    .digest('base64url')
    .slice(0, 16);
  // Current refresh token per user. A token that is not the current one has been used or revoked.
  const current = new Map<string, string>();
  const grants = new Map<string, Grant>();
  const disabled = new Set<string>();
  // Facts the POC's checks read, so they do not have to infer them from log text.
  const stats = { appTokensIssued: 0, rotations: 0, refusedReuse: 0, generations: new Map<string, number>() };
  // One line per app token this IdP signed: a hash of the token, never the token. A resource server that records the hash
  // of each token it is shown can be matched against this, which is how a skeptic checks "the token Fake Jira accepted
  // is the one Okta issued".
  const issued: Array<{ at: string; tokenSha256: string; user: string; sub: string; resource: string; expiresAt: string; }> = [];

  const issueRefresh = (email: string, sub: string, generation: number): string => {
    const previous = current.get(email);
    if (previous) grants.delete(previous);
    const token = `okta-rt-${randomBytes(24).toString('base64url')}`;
    current.set(email, token);
    grants.set(token, { email, sub, generation });
    return token;
  };

  return {
    /** Called at sign-in: Okta "issues" the user a refresh token (offline access). */
    issueRefreshToken(email: string, sub: string): string {
      const refreshToken = issueRefresh(email, sub, 1);
      emit({ step: 'okta', label: `Okta issued ${email} a refresh token (offline access)`, detail: { user: email, 'user id at Okta': sub, 'kind': 'refresh token (long-lived, offline access)', 'fingerprint': createHash('sha256').update(refreshToken).digest('hex').slice(0, 16) + '...', 'goes to': 'the vault, via Idira. Idira keeps none.' } });
      return refreshToken;
    },

    setActive(email: string, active: boolean) {
      if (active) disabled.delete(email);
      else {
        disabled.add(email);
        const token = current.get(email);
        if (token) grants.delete(token);
        current.delete(email);
      }
      emit({ step: 'okta', label: `${email} ${active ? 'enabled' : 'disabled'} at Okta` });
    },

    /** The refresh grant the vault calls. */
    refresh(form: URLSearchParams, clientId: string | undefined, clientSecret: string | undefined) {
      if (clientId !== config.vaultClientId || clientSecret !== config.vaultClientSecret) {
        return { status: 401, body: { error: 'invalid_client' } };
      }
      if (form.get('grant_type') !== 'refresh_token') return { status: 400, body: { error: 'unsupported_grant_type' } };

      const presented = form.get('refresh_token') ?? '';
      const grant = grants.get(presented);
      if (!grant || disabled.has(grant.email) || current.get(grant.email) !== presented) {
        // Already rotated (reuse), unknown, or the user is gone: real IdPs refuse all three the same way.
        stats.refusedReuse++;
        emit({ step: 'okta', to: 'vault', label: 'Refresh refused: token already used, unknown, or the user is disabled', detail: { 'answered': 'HTTP 400 invalid_grant', 'why': 'only the newest refresh token for a user is honoured' } });
        return { status: 400, body: { error: 'invalid_grant' } };
      }

      const resource = form.get('resource') ?? '';
      if (!config.resources.includes(resource)) {
        emit({ step: 'okta', to: 'vault', label: `Refresh refused: no API called ${resource}` });
        return { status: 400, body: { error: 'invalid_target' } };
      }

      const rotated = issueRefresh(grant.email, grant.sub, grant.generation + 1);
      stats.appTokensIssued++;
      stats.rotations++;
      stats.generations.set(grant.email, grant.generation + 1);
      const now = Math.floor(Date.now() / 1000);
      const accessToken = signJwt(privateKey, kid, {
        iss: config.issuer,
        aud: resource,
        sub: grant.sub,
        email: grant.email,
        iat: now,
        exp: now + config.accessTokenTtlSeconds,
        jti: randomBytes(12).toString('base64url'),
        scp: 'read',
      });
      issued.push({ at: new Date().toISOString(), tokenSha256: createHash('sha256').update(accessToken).digest('hex'), user: grant.email, sub: grant.sub, resource, expiresAt: new Date((now + config.accessTokenTtlSeconds) * 1000).toISOString() });
      emit({
        step: 'okta',
        to: 'vault',
        label: `Okta issued an app token for ${grant.email} (API: ${resource}) and rotated the refresh token`,
        detail: {
          'answered': 'HTTP 200',
          'issued to': `${grant.email} (user id ${grant.sub})`,
          'for (audience)': resource,
          'signed by': `${config.issuer} with key ${kid}`,
          'app token claims': JSON.stringify({ iss: config.issuer, aud: resource, sub: grant.sub, email: grant.email, scp: 'read', expires: new Date((now + config.accessTokenTtlSeconds) * 1000).toISOString() }),
          'app token sha256': createHash('sha256').update(accessToken).digest('hex').slice(0, 24) + '...',
          'refresh token before': createHash('sha256').update(presented).digest('hex').slice(0, 16) + '... (now refused)',
          'refresh token after': createHash('sha256').update(rotated).digest('hex').slice(0, 16) + '... (the only one honoured)',
          'rotation number': String(grant.generation + 1),
        },
      });
      return {
        status: 200,
        body: { access_token: accessToken, token_type: 'Bearer', expires_in: config.accessTokenTtlSeconds, refresh_token: rotated },
      };
    },

    issuedTokens() {
      return issued;
    },

    stats() {
      return { appTokensIssued: stats.appTokensIssued, rotations: stats.rotations, refusedReuse: stats.refusedReuse, generations: Object.fromEntries(stats.generations) };
    },

    jwks() {
      const jwk = publicKey.export({ format: 'jwk' });
      return { keys: [{ ...jwk, kid, alg: 'RS256', use: 'sig' }] };
    },
  };
}

function signJwt(privateKey: KeyObject, kid: string, claims: Record<string, unknown>, typ = 'JWT'): string {
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ, kid })).toString('base64url');
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const signature = sign('RSA-SHA256', Buffer.from(`${header}.${payload}`), privateKey).toString('base64url');
  return `${header}.${payload}.${signature}`;
}

// ---- Okta as its own simulated service ---------------------------------------------------------------------------------------
// The federation step is simplified: Idira Identity tells Okta, over a back channel with a shared secret, that the user signed in,
// and receives the user's refresh token (what a real OIDC sign-in with offline_access would return to Idira Identity).
import { createServer as createHttpServer } from 'node:http';
import { bearerMatches, eventPoster, isMain, readBody, readClient, required, sendJson } from './lib.js';

export function createOktaServer(config: OktaConfig & { federationSecret: string; eventsUrl?: string }) {
  const post = eventPoster(config.eventsUrl, 'okta');
  const okta = createOkta(config, (e) => post(e.step, e.label, e.detail, e.to ?? 'identity'));
  return createHttpServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', 'http://okta');
      const parts = url.pathname.split('/').filter(Boolean);
      if (req.method === 'GET' && url.pathname === '/health') return sendJson(res, 200, { ok: true, simulated: true, service: 'okta' });
      if (req.method === 'GET' && url.pathname === '/keys') return sendJson(res, 200, okta.jwks());
      if (req.method === 'GET' && url.pathname === '/stats') return sendJson(res, 200, okta.stats());
      if (req.method === 'GET' && url.pathname === '/issued') return sendJson(res, 200, okta.issuedTokens());
      if (req.method === 'POST' && url.pathname === '/token') {
        const form = new URLSearchParams(await readBody(req));
        const [clientId, clientSecret] = readClient(req, form);
        const r = okta.refresh(form, clientId, clientSecret);
        return sendJson(res, r.status, r.body);
      }
      // Back channel from Idira Identity only.
      if (req.method === 'POST' && (url.pathname === '/federation/sign-in' || parts[0] === 'federation')) {
        if (!bearerMatches(req, config.federationSecret)) return sendJson(res, 401, { error: 'invalid_client' });
        const body = JSON.parse((await readBody(req)) || '{}') as { email?: string; sub?: string; active?: boolean };
        if (!body.email) return sendJson(res, 400, { error: 'invalid_request' });
        if (url.pathname === '/federation/sign-in') return sendJson(res, 200, { refresh_token: okta.issueRefreshToken(body.email, body.sub ?? body.email) });
        if (url.pathname === '/federation/active') { okta.setActive(body.email, body.active !== false); return sendJson(res, 200, { email: body.email, active: body.active !== false }); }
      }
      return sendJson(res, 404, { error: 'not_found' });
    } catch (error) {
      if (!res.headersSent) sendJson(res, 500, { error: 'server_error', error_description: String(error) });
    }
  });
}

if (isMain(import.meta.url)) {
  const env = process.env;
  const port = Number(env.OKTA_PORT ?? '8796');
  createOktaServer({
    issuer: env.OKTA_ISSUER ?? `http://localhost:${port}`,
    vaultClientId: required(env, 'OKTA_VAULT_CLIENT_ID'),
    vaultClientSecret: required(env, 'OKTA_VAULT_CLIENT_SECRET'),
    accessTokenTtlSeconds: Number(env.OKTA_ACCESS_TOKEN_TTL_SECONDS ?? '300'),
    resources: (env.OKTA_RESOURCES ?? 'fake-jira').split(',').map((r) => r.trim()).filter(Boolean),
    federationSecret: required(env, 'OKTA_FEDERATION_SECRET'),
    eventsUrl: env.SAI_CONSOLE_EVENTS_URL || undefined,
  }).listen(port, '127.0.0.1', () => console.log(JSON.stringify({ event: 'listening', service: 'okta', simulated: true, port })));
}
