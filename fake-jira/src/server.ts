import { createHash, createPublicKey, randomBytes, timingSafeEqual, verify } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import type { AuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js';
import { z } from 'zod';

// Stand-in SaaS for the AIS SAI POC. It runs its own OAuth server, so the grant
// the Idira SAI service holds for a user is a real refresh token, and an MCP
// server that only accepts its own access tokens.

export interface FakeJiraConfig {
  port: number;
  issuer: string;
  /** Display and audience name of this service (fake-jira, fake-wiki). */
  audienceName?: string;
  clientId: string;
  clientSecret: string;
  accessTokenTtlSeconds: number;
  devToken?: string;
  consoleEventsUrl?: string;
  /** Optional: accept tokens signed by an IdP, checked against its published keys (the company-login route). */
  idp?: {
    issuer: string;
    jwksUrl: string;
    /** This service's own name. A token for any other audience is refused. */
    audience: string;
  };
  /**
   * Idira-trusted: this service's authorization server trusts Idira's Token Module as an assertion
   * issuer. The assertion names the user (sub) and the agent (act); this service issues its own token carrying both, so its
   * audit log records which agent acted. Set this for a customer-owned server (Fake Wiki).
   */
  idiraTrusted?: {
    issuer: string;
    jwksUrl: string;
  };
}

interface IssuedCode {
  clientId: string;
  redirectUri: string;
  account: string;
  scope: string;
  codeChallenge?: string;
  expiresAt: number;
}

interface IssuedAccessToken {
  account: string;
  /** The agent that acted (Idira-trusted route only: the assertion named it). */
  agent?: string;
  scope: string;
  clientId: string;
  expiresAt: number;
}

interface IssuedRefreshToken {
  account: string;
  scope: string;
  clientId: string;
  family: string;
  used: boolean;
}

interface Issue {
  key: string;
  summary: string;
  reporter: string;
}

const CODE_TTL_MS = 5 * 60_000;
const SUPPORTED_SCOPES = ['read', 'write'];

export function loadConfig(env: NodeJS.ProcessEnv): FakeJiraConfig {
  const required = (name: string): string => {
    const value = env[name];
    if (!value) throw new Error(`${name} is required`);
    return value;
  };
  const port = Number(env.FAKE_JIRA_PORT ?? '8790');
  return {
    port,
    issuer: env.FAKE_JIRA_ISSUER ?? `http://localhost:${port}`,
    audienceName: env.FAKE_JIRA_AUDIENCE ?? 'fake-jira',
    clientId: required('FAKE_JIRA_CLIENT_ID'),
    clientSecret: required('FAKE_JIRA_CLIENT_SECRET'),
    accessTokenTtlSeconds: Number(env.FAKE_JIRA_ACCESS_TOKEN_TTL_SECONDS ?? '300'),
    devToken: env.FAKE_JIRA_DEV_TOKEN || undefined,
    consoleEventsUrl: env.SAI_CONSOLE_EVENTS_URL || undefined,
    idp: env.FAKE_JIRA_IDP_ISSUER
      ? {
          issuer: env.FAKE_JIRA_IDP_ISSUER,
          jwksUrl: required('FAKE_JIRA_IDP_JWKS_URL'),
          // An Idira tenant as the IdP puts its own app's id in aud, not this service's name.
          audience: env.FAKE_JIRA_IDP_AUDIENCE ?? env.FAKE_JIRA_AUDIENCE ?? 'fake-jira',
        }
      : undefined,
    idiraTrusted: env.FAKE_JIRA_IDIRA_TRUSTED_ISSUER
      ? { issuer: env.FAKE_JIRA_IDIRA_TRUSTED_ISSUER, jwksUrl: required('FAKE_JIRA_IDIRA_TRUSTED_JWKS_URL') }
      : undefined,
  };
}

export function createFakeJira(config: FakeJiraConfig) {
  const codes = new Map<string, IssuedCode>();
  const accessTokens = new Map<string, IssuedAccessToken>();
  const refreshTokens = new Map<string, IssuedRefreshToken>();
  const issues = new Map<string, Issue>([
    ['POC-402', { key: 'POC-402', summary: 'Login page times out after 30s', reporter: 'maya' }],
    ['POC-403', { key: 'POC-403', summary: 'Export to CSV drops the header row', reporter: 'sam' }],
    ['ARCH-7', { key: 'ARCH-7', summary: 'Architecture: login service design', reporter: 'maya' }],
  ]);

  const newToken = () => randomBytes(32).toString('base64url');

  const log = (event: string, fields: Record<string, unknown> = {}) => {
    console.log(JSON.stringify({ at: new Date().toISOString(), event, ...fields }));
    if (config.consoleEventsUrl && event.startsWith('tool.')) {
      void fetch(config.consoleEventsUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          source: 'fake-jira',
          step: event,
          from: 'jira',
          to: 'jira',
          label: `${event.replace('tool.', '')} ran as Fake Jira account "${String(fields.account)}"`,
        }),
        signal: AbortSignal.timeout(2000),
      }).catch(() => undefined);
    }
  };

  const checkClient = (clientId: string | undefined, clientSecret: string | undefined) =>
    clientId === config.clientId && clientSecret !== undefined && safeEqual(clientSecret, config.clientSecret);

  const issueTokens = (account: string, scope: string, clientId: string, family = newToken()) => {
    const accessToken = newToken();
    const refreshToken = newToken();
    accessTokens.set(accessToken, {
      account,
      scope,
      clientId,
      expiresAt: Date.now() + config.accessTokenTtlSeconds * 1000,
    });
    refreshTokens.set(refreshToken, { account, scope, clientId, family, used: false });
    return {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: config.accessTokenTtlSeconds,
      refresh_token: refreshToken,
      scope,
    };
  };

  const revokeFamily = (family: string) => {
    for (const [token, entry] of refreshTokens) if (entry.family === family) refreshTokens.delete(token);
  };

  // A source of an IdP's published signing keys. Like any real SaaS, a key id it has not seen triggers ONE refetch, at most once a
  // minute, so a flood of forged tokens cannot make this service hammer the IdP.
  const makeKeySource = (jwksUrl: string | undefined) => {
    let keys: Array<Record<string, string>> = [];
    let fetchedAt = 0;
    return async (kid: string): Promise<Record<string, string> | undefined> => {
      const known = keys.find((k) => k.kid === kid);
      if (known || !jwksUrl) return known;
      if (Date.now() - fetchedAt < 60_000 && keys.length > 0) return undefined;
      fetchedAt = Date.now();
      try {
        const response = await fetch(jwksUrl, { signal: AbortSignal.timeout(5000) });
        if (!response.ok) return undefined;
        keys = ((await response.json()) as { keys: Array<Record<string, string>> }).keys ?? [];
      } catch {
        return undefined;
      }
      return keys.find((k) => k.kid === kid);
    };
  };
  const idpKeySource = makeKeySource(config.idp?.jwksUrl);
  const idiraKeySource = makeKeySource(config.idiraTrusted?.jwksUrl);

  /** Reads a JWT and checks only its signature (RS256 against the published key). The caller checks the claims. */
  const checkSignature = async (
    token: string,
    source: (kid: string) => Promise<Record<string, string> | undefined>
  ): Promise<{ header: Record<string, unknown>; claims: Record<string, unknown> } | { why: string }> => {
    const parts = token.split('.');
    if (parts.length !== 3) return { why: 'not a JWT' };
    let header: { alg?: string; kid?: string; typ?: string };
    let claims: Record<string, unknown>;
    try {
      header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
      claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    } catch {
      return { why: 'unreadable' };
    }
    if (header.alg !== 'RS256' || !header.kid) return { why: 'wrong algorithm' };
    const jwk = await source(header.kid);
    if (!jwk) return { why: 'unknown signing key' };
    const valid = verify(
      'RSA-SHA256',
      Buffer.from(`${parts[0]}.${parts[1]}`),
      createPublicKey({ key: jwk as never, format: 'jwk' }),
      Buffer.from(parts[2], 'base64url')
    );
    return valid ? { header, claims } : { why: 'bad signature' };
  };

  // What this service decided about each bearer it was shown, for the POC's checks. A hash of the token, never the
  // token. Kept in memory only and capped.
  const authLog: Array<{ at: string; tokenSha256: string; decision: 'accepted' | 'refused'; why?: string; iss?: string; aud?: string; account?: string }> = [];
  const recordAuth = (token: string, decision: 'accepted' | 'refused', extra: Record<string, string | undefined> = {}) => {
    authLog.push({ at: new Date().toISOString(), tokenSha256: createHash('sha256').update(token).digest('hex'), decision, ...extra });
    if (authLog.length > 200) authLog.shift();
  };

  const verifyIdpToken = async (token: string): Promise<AuthInfo | undefined> => {
    const idp = config.idp;
    if (!idp) {
      // Not one of this service's own tokens, and this service does not take the IdP's tokens at its door.
      recordAuth(token, 'refused', { why: 'not a token this service issued' });
      return undefined;
    }
    const checked = await checkSignature(token, idpKeySource);
    if ('why' in checked) {
      recordAuth(token, 'refused', { why: checked.why });
      return undefined;
    }
    const { claims } = checked;
    const exp = Number(claims.exp);
    if (claims.iss !== idp.issuer || claims.aud !== idp.audience || !(exp > Date.now() / 1000)) {
      recordAuth(token, 'refused', { why: claims.iss !== idp.issuer ? 'wrong issuer' : claims.aud !== idp.audience ? 'wrong audience' : 'expired', iss: String(claims.iss), aud: String(claims.aud) });
      return undefined;
    }
    // Okta puts email in the access token; an Idira tenant puts unique_name there.
    const account = [claims.email, claims.unique_name, claims.preferred_username].find((v) => typeof v === 'string' && v) as string | undefined ?? String(claims.sub);
    recordAuth(token, 'accepted', { iss: String(claims.iss), aud: String(claims.aud), account });
    return { token, clientId: 'idp', scopes: String(claims.scp ?? 'read').split(' ').filter(Boolean), expiresAt: exp, extra: { account } };
  };

  // The Idira-trusted route (this service's own authorization server): Idira's Token Module presents a signed assertion; this service
  // checks it and answers with a token of ITS OWN. Every check below is one a real server makes, and each has a test that breaks exactly it.
  const seenAssertions = new Map<string, number>(); // jti -> expiry (seconds). An assertion is good once.
  const exchanged: Array<{ at: string; assertionSha256: string; tokenSha256: string; account: string; sub: string; expiresAt: string }> = [];
  const refusedAssertions: Array<{ at: string; assertionSha256: string; why: string }> = [];
  const handleIdiraAssertion = async (form: URLSearchParams, res: ServerResponse) => {
    const trusted = config.idiraTrusted!;
    const assertion = form.get('assertion') ?? '';
    const refuse = (why: string) => {
      refusedAssertions.push({ at: new Date().toISOString(), assertionSha256: createHash('sha256').update(assertion).digest('hex'), why });
      log('oauth.jwt_bearer.refused', { why });
      return sendJson(res, 400, { error: 'invalid_grant', error_description: why });
    };
    const checked = await checkSignature(assertion, idiraKeySource);
    if ('why' in checked) return refuse(checked.why);
    const { claims } = checked;
    if (claims.iss !== trusted.issuer) return refuse('wrong issuer');
    if (claims.aud !== config.issuer) return refuse('assertion is for another authorization server');
    if (!(Number(claims.exp) > Date.now() / 1000)) return refuse('expired');
    const act = claims.act as { sub?: unknown; assurance?: unknown } | undefined;
    if (!act || typeof act.sub !== 'string') return refuse('no acting agent (act) in the assertion');
    const jti = String(claims.jti ?? '');
    if (!jti || seenAssertions.has(jti)) return refuse('assertion already used');
    seenAssertions.set(jti, Number(claims.exp));
    const account = typeof claims.email === 'string' && claims.email ? claims.email : String(claims.sub);
    const scope = String(claims.scope ?? 'read').split(' ').filter((x) => SUPPORTED_SCOPES.includes(x)).join(' ') || 'read';
    const accessToken = newToken();
    accessTokens.set(accessToken, { account, agent: act.sub, scope, clientId: 'idira-token-module', expiresAt: Date.now() + config.accessTokenTtlSeconds * 1000 });
    exchanged.push({ at: new Date().toISOString(), assertionSha256: createHash('sha256').update(assertion).digest('hex'), tokenSha256: createHash('sha256').update(accessToken).digest('hex'), account, sub: String(claims.sub), expiresAt: new Date(Date.now() + config.accessTokenTtlSeconds * 1000).toISOString(), agent: act.sub, assurance: String(act.assurance ?? '') } as never);
    log('oauth.jwt_bearer.idira', { account, agent: act.sub });
    return sendJson(res, 200, { access_token: accessToken, token_type: 'Bearer', expires_in: config.accessTokenTtlSeconds, scope });
  };

  const resolveBearerSync = (header: string | undefined): AuthInfo | undefined => {
    const token = header?.startsWith('Bearer ') ? header.slice('Bearer '.length) : undefined;
    if (!token) return undefined;
    if (config.devToken && safeEqual(token, config.devToken)) {
      return { token, clientId: 'dev', scopes: SUPPORTED_SCOPES, extra: { account: 'dev' } };
    }
    const entry = accessTokens.get(token);
    if (!entry || entry.expiresAt < Date.now()) return undefined;
    return {
      token,
      clientId: entry.clientId,
      scopes: entry.scope.split(' ').filter(Boolean),
      expiresAt: Math.floor(entry.expiresAt / 1000),
      extra: { account: entry.account, ...(entry.agent ? { agent: entry.agent } : {}) },
    };
  };

  // Own opaque tokens and the dev token first; otherwise an IdP-signed token, when that mode is on.
  const resolveBearer = async (header: string | undefined): Promise<AuthInfo | undefined> => {
    const own = resolveBearerSync(header);
    if (own) {
      if (config.idiraTrusted && own.clientId !== 'dev') {
        recordAuth(own.token, 'accepted', { iss: config.issuer, aud: config.audienceName, account: String(own.extra?.account), ...(own.extra?.agent ? { agent: String(own.extra.agent) } : {}) });
      }
      return own;
    }
    const token = header?.startsWith('Bearer ') ? header.slice('Bearer '.length) : undefined;
    return token ? verifyIdpToken(token) : undefined;
  };

  const buildMcpServer = () => {
    const server = new McpServer({ name: 'fake-jira', version: '0.1.0' });
    const accountOf = (authInfo?: AuthInfo) => String(authInfo?.extra?.account ?? 'unknown');

    server.registerTool(
      'whoami',
      { description: 'Return the account the access token belongs to, and the agent when the token names one.' },
      async (extra) => text({ account: accountOf(extra.authInfo), ...(extra.authInfo?.extra?.agent ? { agent: String(extra.authInfo.extra.agent) } : {}) })
    );

    server.registerTool(
      'get_issue',
      {
        description: 'Read a Fake Jira issue.',
        inputSchema: { key: z.string().describe('Issue key, for example POC-402') },
      },
      async ({ key }, extra) => {
        const issue = issues.get(key);
        log('tool.get_issue', { account: accountOf(extra.authInfo), agent: extra.authInfo?.extra?.agent, key, found: Boolean(issue) });
        return issue
          ? text({ ...issue, viewer: accountOf(extra.authInfo) })
          : { isError: true, content: [{ type: 'text' as const, text: `No issue ${key}` }] };
      }
    );

    server.registerTool(
      'update_issue',
      {
        description: 'Change the summary of a Fake Jira issue. Needs the write scope.',
        inputSchema: { key: z.string(), summary: z.string().min(1) },
      },
      async ({ key, summary }, extra) => {
        const account = accountOf(extra.authInfo);
        if (!extra.authInfo?.scopes.includes('write')) {
          log('tool.update_issue.denied', { account, key });
          return { isError: true, content: [{ type: 'text' as const, text: 'The write scope is required' }] };
        }
        const issue = issues.get(key);
        if (!issue) return { isError: true, content: [{ type: 'text' as const, text: `No issue ${key}` }] };
        issue.summary = summary;
        log('tool.update_issue', { account, agent: extra.authInfo?.extra?.agent, key });
        return text({ ...issue, updatedBy: account });
      }
    );
    return server;
  };

  const handleAuthorizeGet = (url: URL, res: ServerResponse) => {
    const params = Object.fromEntries(url.searchParams);
    if (params.client_id !== config.clientId || params.response_type !== 'code' || !params.redirect_uri) {
      return sendJson(res, 400, { error: 'invalid_request' });
    }
    const hidden = ['client_id', 'redirect_uri', 'state', 'scope', 'code_challenge', 'code_challenge_method']
      .map((name) => `<input type="hidden" name="${name}" value="${escapeHtml(params[name] ?? '')}">`)
      .join('');
    sendHtml(
      res,
      `<!doctype html><title>Fake Jira</title><body style="font-family:sans-serif;max-width:28rem;margin:4rem auto">
<h1>Fake Jira</h1><p>An app wants to act for you with the scopes <b>${escapeHtml(params.scope ?? 'read')}</b>.</p>
<form method="post" action="/authorize">${hidden}
<label>Fake Jira account <input name="account" value="maya" required></label>
<p><button type="submit">Allow</button></p></form></body>`
    );
  };

  const handleAuthorizePost = (form: URLSearchParams, res: ServerResponse) => {
    const clientId = form.get('client_id') ?? '';
    const redirectUri = form.get('redirect_uri') ?? '';
    const account = (form.get('account') ?? '').trim();
    if (clientId !== config.clientId || !redirectUri || !account) {
      return sendJson(res, 400, { error: 'invalid_request' });
    }
    const requested = (form.get('scope') || 'read').split(' ');
    const scope = requested.filter((s) => SUPPORTED_SCOPES.includes(s)).join(' ') || 'read';
    const code = newToken();
    codes.set(code, {
      clientId,
      redirectUri,
      account,
      scope,
      codeChallenge: form.get('code_challenge') || undefined,
      expiresAt: Date.now() + CODE_TTL_MS,
    });
    log('oauth.consent', { account, scope });
    const target = new URL(redirectUri);
    target.searchParams.set('code', code);
    const state = form.get('state');
    if (state) target.searchParams.set('state', state);
    res.writeHead(302, { location: target.toString() }).end();
  };

  const handleToken = (req: IncomingMessage, form: URLSearchParams, res: ServerResponse) => {
    const [clientId, clientSecret] = readClientCredentials(req, form);
    const assertionOnly = Boolean(config.idiraTrusted) && form.get('grant_type') === 'urn:ietf:params:oauth:grant-type:jwt-bearer';
    if (!checkClient(clientId, clientSecret) && !assertionOnly) return sendJson(res, 401, { error: 'invalid_client' });

    const grantType = form.get('grant_type');
    if (grantType === 'urn:ietf:params:oauth:grant-type:jwt-bearer') {
      if (!config.idiraTrusted) return sendJson(res, 400, { error: 'unsupported_grant_type' });
      return handleIdiraAssertion(form, res).catch((error) => {
        log('error', { message: error instanceof Error ? error.message : String(error) });
        if (!res.headersSent) sendJson(res, 500, { error: 'server_error' });
      });
    }
    if (grantType === 'authorization_code') {
      const code = form.get('code') ?? '';
      const entry = codes.get(code);
      codes.delete(code);
      if (!entry || entry.expiresAt < Date.now() || entry.redirectUri !== form.get('redirect_uri')) {
        return sendJson(res, 400, { error: 'invalid_grant' });
      }
      if (entry.codeChallenge && s256(form.get('code_verifier') ?? '') !== entry.codeChallenge) {
        return sendJson(res, 400, { error: 'invalid_grant', error_description: 'PKCE verification failed' });
      }
      log('oauth.token.code', { account: entry.account });
      return sendJson(res, 200, issueTokens(entry.account, entry.scope, entry.clientId));
    }

    if (grantType === 'refresh_token') {
      const presented = form.get('refresh_token') ?? '';
      const entry = refreshTokens.get(presented);
      if (!entry) return sendJson(res, 400, { error: 'invalid_grant' });
      if (entry.used) {
        // A rotated refresh token came back: treat the whole family as stolen.
        revokeFamily(entry.family);
        log('oauth.token.refresh.reuse_detected', { account: entry.account });
        return sendJson(res, 400, { error: 'invalid_grant', error_description: 'Refresh token reuse detected' });
      }
      entry.used = true;
      log('oauth.token.refresh', { account: entry.account });
      return sendJson(res, 200, issueTokens(entry.account, entry.scope, entry.clientId, entry.family));
    }

    return sendJson(res, 400, { error: 'unsupported_grant_type' });
  };

  const handleRevoke = (req: IncomingMessage, form: URLSearchParams, res: ServerResponse) => {
    const [clientId, clientSecret] = readClientCredentials(req, form);
    if (!checkClient(clientId, clientSecret)) return sendJson(res, 401, { error: 'invalid_client' });
    const token = form.get('token') ?? '';
    const refresh = refreshTokens.get(token);
    if (refresh) revokeFamily(refresh.family);
    accessTokens.delete(token);
    res.writeHead(200).end();
  };

  const handleMcp = async (req: IncomingMessage, res: ServerResponse, body: string) => {
    const auth = await resolveBearer(req.headers.authorization);
    if (!auth) {
      res
        .writeHead(401, {
          'www-authenticate': `Bearer realm="fake-jira", resource_metadata="${config.issuer}/.well-known/oauth-protected-resource"`,
          'content-type': 'application/json',
        })
        .end(JSON.stringify({ error: 'invalid_token' }));
      return;
    }
    (req as IncomingMessage & { auth?: AuthInfo }).auth = auth;
    const server = buildMcpServer();
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    res.on('close', () => {
      void transport.close();
      void server.close();
    });
    await server.connect(transport);
    await transport.handleRequest(req, res, body ? JSON.parse(body) : undefined);
  };

  const metadata = () => ({
    issuer: config.issuer,
    authorization_endpoint: `${config.issuer}/authorize`,
    token_endpoint: `${config.issuer}/token`,
    revocation_endpoint: `${config.issuer}/revoke`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
    scopes_supported: SUPPORTED_SCOPES,
  });

  return createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', config.issuer);
      const body = await readBody(req);
      const route = `${req.method} ${url.pathname}`;
      switch (route) {
        case 'GET /health':
          return sendJson(res, 200, { ok: true });
        case 'GET /debug/auth-log':
          return sendJson(res, 200, authLog);
        case 'GET /debug/exchanged':
          return sendJson(res, 200, { exchanged, refused: refusedAssertions });
        case 'GET /.well-known/oauth-authorization-server':
          return sendJson(res, 200, metadata());
        case 'GET /.well-known/oauth-protected-resource':
          return sendJson(res, 200, { resource: `${config.issuer}/mcp`, authorization_servers: [config.issuer] });
        case 'GET /authorize':
          return handleAuthorizeGet(url, res);
        case 'POST /authorize':
          return handleAuthorizePost(new URLSearchParams(body), res);
        case 'POST /token':
          return handleToken(req, new URLSearchParams(body), res);
        case 'POST /revoke':
          return handleRevoke(req, new URLSearchParams(body), res);
        case 'POST /mcp':
        case 'GET /mcp':
        case 'DELETE /mcp':
          return await handleMcp(req, res, body);
        default:
          return sendJson(res, 404, { error: 'not_found' });
      }
    } catch (error) {
      log('error', { message: error instanceof Error ? error.message : String(error) });
      if (!res.headersSent) sendJson(res, 500, { error: 'server_error' });
    }
  });
}

function readClientCredentials(req: IncomingMessage, form: URLSearchParams): [string | undefined, string | undefined] {
  const header = req.headers.authorization;
  if (header?.startsWith('Basic ')) {
    const decoded = Buffer.from(header.slice('Basic '.length), 'base64').toString('utf8');
    const separator = decoded.indexOf(':');
    if (separator > 0) {
      return [decodeURIComponent(decoded.slice(0, separator)), decodeURIComponent(decoded.slice(separator + 1))];
    }
  }
  return [form.get('client_id') ?? undefined, form.get('client_secret') ?? undefined];
}

function s256(verifier: string): string {
  return createHash('sha256').update(verifier).digest('base64url');
}

function safeEqual(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function sendJson(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' }).end(JSON.stringify(body));
}

function sendHtml(res: ServerResponse, html: string) {
  res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end(html);
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

function text(value: unknown) {
  return { content: [{ type: 'text' as const, text: JSON.stringify(value) }] };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const config = loadConfig(process.env);
  createFakeJira(config).listen(config.port, () =>
    console.log(JSON.stringify({ event: 'listening', issuer: config.issuer }))
  );
}
