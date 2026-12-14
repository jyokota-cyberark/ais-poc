import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import {
  bearerMatches,
  type Claims,
  escapeHtml,
  clearEvents,
  eventPoster,
  recentEvents,
  fp,
  isMain,
  newKey,
  now,
  persistentKey,
  postForm,
  random,
  readBody,
  redirect,
  remoteKeys,
  required,
  s256,
  sendHtml,
  sendJson,
  sha256,
  signJwt,
} from './lib.js';

// SIMULATED Idira SAI: everything about AGENTS.
//   - The sign-in front: the agent's OAuth authorization server. It sends the person to Idira Identity to sign in, asks them once
//     per server to approve the agent, checks the agent's SVID against Idira SWA's trust bundle, and asks Idira Identity for the
//     composite (RFC 8693, with an agent statement it signs as the actor token). The agent gets an OPAQUE token; the composite stays
//     here as a record.
//   - The Registry: agents, servers, routes, tool catalogs, gateways.
//   - Policy: the per-call decision, using the user's groups from Idira Identity.
// The Broker asks it one question per call (POST /broker/decide). Nothing here is product code.
//
// Idira Identity is the REAL dev tenant by default (the launchers point IDENTITY_URL at it), or the simulated one for the scripted
// checks. Both speak the protocol measured on the tenant 2026-12-02 (airs-ais-design/handoff/idira-exchange-probe-result.md):
//   - the person signs in at Idira SAI's confidential app there (code + PKCE + client secret), which also gives Idira SAI the person's
//     refresh token: the composite is renewed by refreshing the person's token, then exchanging again (the exchange gives no refresh);
//   - the composite is RFC 8693 at the same app: subject = the person's access token, actor = a statement signed with Idira SAI's
//     key (registered at the tenant as a Custom JWT trusted issuer), sub = the agent's SPIFFE ID. Only `sub` reaches `act`, so the
//     assurance and the agent's name stay in Idira SAI's own record.

type Route = 'okta_token' | 'idira_trusted' | 'vendor';
export interface ServerEntry { route: Route; scopes: string[]; name: string; tools?: Record<string, string> }
export interface Agent { clientId: string; name: string; spiffeIds: string[]; maxScope: string[]; servers: Record<string, ServerEntry> }

export interface SaiConfig {
  port: number;
  /** Public base URL: the issuer of the AIS authorization server. */
  base: string;
  agents: Agent[];
  /** An agent's redirect URIs (loopback, as MCP clients use). */
  agentRedirectUris: string[];
  /** Connect a vendor app during the AI tool's sign-in when this tool has no connection yet (one trip, nothing for the gateway to show). */
  connectAtSignIn?: boolean;
  /** RFC 8707: a server's resource URI is `${resourceBase}/${slug}`. */
  resourceBase: string;
  /**
   * Gateways by the SHA-256 thumbprint of their certificate.
   */
  gateways: Record<string, { name: string; servers: string[]; resourceBase?: string; bindings?: Array<{ tenant: string; resourceBase: string }> }>;
  /** SAI Policy: scopes per group ('*' = everyone). */
  policy: Record<string, string[]>;
  /**
   * Idira Identity, and SAI's confidential app there. `directory`: Identity's users-and-groups API (the simulation has one). Unset for
   * the real tenant, which has none Idira SAI can call yet (design task 2): `groups` below stands in, and a user stays active until
   * the person's refresh fails.
   */
  identity: IdentityConfig;
  /**
   * More Idira Identity tenants, by tenant id (the first, `identity`, is the tenant named `defaultTenant`). Each has its own app,
   * client, statement key and issuer. A gateway reaches a tenant through a binding (its `bindings`): the ADDRESS the client used then
   * says which tenant, so nothing about the tenant travels in the request. Sign-ins, approvals, tokens and connections carry the tenant.
   */
  tenants?: Record<string, IdentityConfig & { statementIssuer?: string; statementKeyFile?: string }>;
  /** The id of `identity` (default `default`). */
  defaultTenant?: string;
  /** The issuer Idira SAI writes in its agent statements: must equal the tenant's trusted issuer URI exactly. Default: `base`. */
  statementIssuer?: string;
  /** Where Idira SAI's statement-signing key lives (PKCS#8 PEM, created on first start). Unset: a new key per start (tests). */
  statementKeyFile?: string;
  /** Groups per user (email or unique_name), when Idira Identity has no directory API for Idira SAI. */
  groups?: Record<string, string[]>;
  /**
   * Vendor apps for the vendor route (design 7.3), by server slug: the vendor's authorize URL and Idira SAI's client there. The person
   * connects once through Idira SAI; the code goes to the Credential Store (the Token Module), never to a gateway or the agent.
   */
  vendors?: Record<string, { authorizeUrl: string; clientId: string; scope?: string }>;
  /** The Credential Store's connect endpoint and the credential Idira SAI uses there (the Token Module's ingest token). */
  credentialStore?: { url: string; token: string };
  /** Idira SWA's trust bundle. */
  swa: { bundleUrl: string; trustDomain: string };
  /** The Broker's credential here (a stand-in for mTLS between the two). */
  brokerToken: string;
  accessTtlSeconds?: number;
  refreshTtlSeconds?: number;
  eventsUrl?: string;
}

/** One Idira Identity tenant, and Idira SAI's confidential app there. */
export interface IdentityConfig { url: string; publicUrl: string; appId: string; clientId: string; clientSecret: string; directory?: boolean; scope?: string }

interface Pending {
  tenant: string;
  clientId: string;
  redirectUri: string;
  challenge: string;
  state: string;
  resource: string;
  server: string;
  verifier: string; // SAI's own PKCE verifier at Idira Identity
  until: number;
  user?: { email: string; sub: string; signInToken: string; grant: string };
}
interface Record_ {
  id: string;
  /** The Idira Identity tenant the person signed in at. A token is good only at an address bound to this tenant. */
  tenant: string;
  accessHash: string;
  refreshHash: string;
  /** LOCAL DEV: the ticket values themselves, kept in memory for the admin portal's Reveal button (the stores keep only hashes). */
  accessPlain?: string;
  refreshPlain?: string;
  sub: string;
  email: string;
  clientId: string;
  agentName: string;
  /** The issuer of the person's sign-in token: with `sub`, the key for the person's stored IdP token. */
  issuer: string;
  actor: string;
  assurance: 'svid' | 'client';
  server: string;
  resource: string;
  scope: string[];
  composite: string;
  compositeExp: number;
  identityGrant: string; // the user's grant at Idira Identity (renews the composite)
  accessExp: number;
  refreshExp: number;
}

const spiffeMatches = (allowed: string[], id: string) => allowed.some((a) => (a.endsWith('*') ? id.startsWith(a.slice(0, -1)) : id === a));

export function createSai(config: SaiConfig) {
  const key = newKey(); // signs SAI's own tokens (its published keys)
  const lastStatement: { value?: string; tenant?: string } = {}; // the newest agent statement, for the evidence page (a 2-minute token)
  // One context per Idira Identity tenant. Everything that talks to a tenant goes through its context, so one tenant's app, secret,
  // keys and issuer can never be used for another's people.
  const defaultTenant = config.defaultTenant ?? 'default';
  const tenantConfigs: Record<string, IdentityConfig & { statementIssuer?: string; statementKeyFile?: string }> = {
    [defaultTenant]: { ...config.identity, statementIssuer: config.statementIssuer, statementKeyFile: config.statementKeyFile },
    ...(config.tenants ?? {}),
  };
  const tenants = Object.fromEntries(Object.entries(tenantConfigs).map(([id, t]) => {
    const statementKey = t.statementKeyFile ? persistentKey(t.statementKeyFile) : key;
    return [id, {
      id,
      identity: t as IdentityConfig,
      statementKey,
      statementKeyPersistent: Boolean(t.statementKeyFile),
      statementIssuer: t.statementIssuer ?? config.base,
      tokenUrl: `${t.url}/OAuth2/Token/${t.appId}`,
      issuer: `${t.publicUrl}/${t.appId}/`,
      signInCheck: remoteKeys(`${t.url}/OAuth2/Keys/${t.appId}`),
    }];
  }));
  type Tenant = (typeof tenants)[string];
  const tenantOf = (id: string): Tenant => tenants[id] ?? tenants[defaultTenant];
  const emit = eventPoster(config.eventsUrl, 'sai');
  const accessTtl = config.accessTtlSeconds ?? 600;
  const refreshTtl = config.refreshTtlSeconds ?? 8 * 3600;
  const tokenEndpoint = `${config.base}/oauth2/token`;
  const resourceFor = (slug: string) => `${config.resourceBase}/${slug}`;
  // A gateway has its own address for each server (its resource base, RFC 8707): a token is bound to the exact address the client
  // connected to, so it works at that gateway and at no other. A gateway with no base of its own uses the stack's.
  type Gw = SaiConfig['gateways'][string];
  const joinBase = (base: string, slug: string) => `${base.replace(/\/+$/, '')}/${slug}`;
  /** A gateway's bindings: each ties one tenant to the gateway's own address base for that tenant. Default: one, for the default tenant. */
  const bindingsOf = (g: Gw) => g.bindings?.length ? g.bindings : [{ tenant: defaultTenant, resourceBase: g.resourceBase ?? config.resourceBase }];
  const resourcesOf = (g: Gw) => bindingsOf(g).flatMap((b) => g.servers.map((slug) => joinBase(b.resourceBase, slug)));
  /** Address -> tenant, for every address any registered gateway serves, and the stack's own (default tenant). */
  const addressTenants = (slug: string) => {
    const m = new Map<string, string>([[resourceFor(slug), defaultTenant]]);
    for (const g of Object.values(config.gateways)) if (g.servers.includes(slug)) for (const b of bindingsOf(g)) m.set(joinBase(b.resourceBase, slug), b.tenant);
    return m;
  };
  const agentByClient = (id: string) => config.agents.find((a) => a.clientId === id);
  const serverOf = (a: Agent, resource: string) => Object.keys(a.servers).find((s) => addressTenants(s).has(resource));
  /** The tenant an address belongs to, or undefined when no gateway registered it. */
  const tenantAt = (slug: string, resource: string) => addressTenants(slug).get(resource);
  const svidCheck = remoteKeys(config.swa.bundleUrl);
  const seenSvids = new Map<string, number>();

  const pending = new Map<string, Pending>(); // by SAI's state at Idira Identity
  const codes = new Map<string, Pending & { email: string; sub: string; issuer: string; signInToken: string; grant: string }>();
  const approvals = new Map<string, { at: string; scopes: string[] }>(); // `${tenant}|${sub}|${client}|${server}`: an approval at one tenant is nothing at another
  const pagesShown = { approval: 0, silent: 0, approvalsRecorded: 0 };
  const byAccess = new Map<string, Record_>();
  const byRefresh = new Map<string, Record_>();
  const refused: Array<{ at: string; why: string }> = [];
  const stats = { decisions: 0, allowed: 0, denied: 0, compositesObtained: 0, compositeRenewals: 0 };

  // The connect link (vendor route): single use, 10 minutes, bound to the person's record. Its state at the vendor is separate.
  // A connection belongs to the person, the AI tool (its client id) and the server (design 7.3), never to the person alone.
  const connectLinks = new Map<string, { recordId: string; issuer: string; sub: string; email: string; clientId: string; server: string; until: number }>();
  type VendorState = { issuer: string; sub: string; email: string; clientId: string; server: string; verifier: string; until: number; resume?: Pending & { email: string; sub: string; issuer: string; signInToken: string; grant: string }; approval?: 'new' | 'existing' };
  const vendorStates = new Map<string, VendorState>();
  const connectUrlFor = (rec: { id: string; issuer: string; sub: string; email: string; clientId: string }, server: string) => {
    const id = random(18);
    connectLinks.set(id, { recordId: rec.id, issuer: rec.issuer, sub: rec.sub, email: rec.email, clientId: rec.clientId, server, until: Date.now() + 600_000 });
    return `${config.base}/vendor/connect/${id}`;
  };

  const vendorConnected = async (issuer: string, sub: string, clientId: string, server: string) => {
    if (!config.credentialStore) return true;
    const e = await fetch(`${config.credentialStore.url}/v1/vendor/exists?${new URLSearchParams({ vendor: server, issuer, sub, agent: clientId })}`, { headers: { authorization: `Bearer ${config.credentialStore.token}` }, signal: AbortSignal.timeout(5000) }).then((x) => x.json()).catch(() => ({}));
    return Boolean((e as { exists?: boolean }).exists);
  };
  const toVendor = (res: ServerResponse, st: Omit<VendorState, 'verifier' | 'until'>) => {
    const v = config.vendors![st.server];
    const state = random(18);
    const verifier = random(32);
    vendorStates.set(state, { ...st, verifier, until: Date.now() + 600_000 });
    const at = new URL(v.authorizeUrl);
    at.search = new URLSearchParams({ client_id: v.clientId, redirect_uri: `${config.base}/vendor/callback/${st.server}`, state, code_challenge: s256(verifier), code_challenge_method: 'S256', ...(v.scope ? { scope: v.scope } : {}) }).toString();
    return redirect(res, at.toString());
  };

  const approvalFor = (tenant: string, sub: string, client: string, server: string) => approvals.get(`${tenant}|${sub}|${client}|${server}`);
  const fail = (res: ServerResponse, error: string, why: string, status = 400) => {
    refused.push({ at: new Date().toISOString(), why });
    if (refused.length > 200) refused.shift();
    emit('composite', `Idira SAI refused: ${why}`, { answered: `HTTP ${status} ${error}` }, 'agent');
    return sendJson(res, status, { error, error_description: why });
  };
  const identityToken = (t: Tenant, fields: Record<string, string | undefined>) =>
    postForm(t.tokenUrl, { client_id: t.identity.clientId, client_secret: t.identity.clientSecret, ...fields });
  /** The agent's name in `act` when it brought no SVID: proven by its registered client only, and the path says so. */
  const clientOnlyId = (clientId: string) => `spiffe://${config.swa.trustDomain}/ais-client/${encodeURIComponent(clientId)}`;
  /** An agent by its client id, or by the SPIFFE ID the composite's act.sub carries (the real tenant's composite has no client id). */
  const agentByActor = (id: string) => agentByClient(id) ?? config.agents.find((x) => id === clientOnlyId(x.clientId) || spiffeMatches(x.spiffeIds, id));

  /** The SVID check: Idira SWA's signature, audience = this token endpoint, unexpired, unreplayed, a SPIFFE ID registered for this agent. */
  const checkSvid = async (svid: string | undefined, agent: Agent): Promise<{ spiffeId: string } | { why: string }> => {
    const checked = await svidCheck(svid);
    if (!checked) return { why: 'the SVID is not signed by Idira SWA' };
    const c = checked.claims;
    if (c.iss !== `spiffe://${config.swa.trustDomain}`) return { why: 'the SVID is from another trust domain' };
    // The SVID is addressed to SAI's own token endpoint.
    if (c.aud !== tokenEndpoint) return { why: 'the SVID is for another audience' };
    if (!(Number(c.exp) > now())) return { why: 'the SVID has expired' };
    for (const [id, exp] of seenSvids) if (exp < now()) seenSvids.delete(id);
    const jti = String(c.jti ?? '');
    if (!jti || seenSvids.has(jti)) return { why: 'the SVID was already used' };
    const spiffeId = String(c.sub ?? '');
    if (!spiffeMatches(agent.spiffeIds, spiffeId)) return { why: `the SVID names ${spiffeId}, which is not registered for ${agent.name}` };
    seenSvids.set(jti, Number(c.exp));
    return { spiffeId };
  };

  /**
   * Ask Idira Identity for the composite: subject = the user's sign-in token, actor = the agent statement SAI signs. The statement has
   * the shape the tenant accepted in the probe: iss = the trusted issuer URI, sub = the agent's SPIFFE ID, aud = the token endpoint,
   * a short life, a jti. No `audience` is asked for: the tenant's policy allows none, so the composite comes back addressed to this app.
   */
  const obtainComposite = async (t: Tenant, signInToken: string, actor: string): Promise<{ composite: string; exp: number } | { why: string }> => {
    // Byte for byte the probe's shape, which the tenant accepted: header { alg, typ } with NO kid (the trusted issuer holds one static
    // key), aud = the lowercase token URL the probe used. Only the key and the agent differ.
    const now_ = now();
    const statement = lastStatement.value = signJwt(t.statementKey, { iss: t.statementIssuer, sub: actor, aud: `${t.identity.url}/oauth2/token/${t.identity.appId}`, iat: now_, exp: now_ + 120, jti: random(12) }, 'JWT', !t.statementKeyPersistent);
    lastStatement.tenant = t.id;
    const r = await identityToken(t, { grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange', subject_token: signInToken, subject_token_type: 'urn:ietf:params:oauth:token-type:access_token', actor_token: statement, actor_token_type: 'urn:ietf:params:oauth:token-type:jwt' });
    if (r.status !== 200 || typeof r.json.access_token !== 'string') return { why: String(r.json.error_description ?? r.json.error ?? `Idira Identity answered ${r.status}`) };
    stats.compositesObtained++;
    return { composite: r.json.access_token, exp: now_ + Number(r.json.expires_in ?? 600) };
  };

  /** The composite behind a record, renewed through the user's grant at Idira Identity when close to expiry. */
  const liveComposite = async (rec: Record_): Promise<string | undefined> => {
    if (rec.compositeExp - now() > 60) return rec.composite;
    const t = tenantOf(rec.tenant);
    const g = await identityToken(t, { grant_type: 'refresh_token', refresh_token: rec.identityGrant });
    if (g.status !== 200 || typeof g.json.access_token !== 'string') return undefined;
    if (typeof g.json.refresh_token === 'string') rec.identityGrant = g.json.refresh_token; // the tenant may rotate it
    const c = await obtainComposite(t, g.json.access_token, rec.actor);
    if (!('composite' in c)) return undefined;
    stats.compositeRenewals++;
    rec.composite = c.composite;
    rec.compositeExp = c.exp;
    return rec.composite;
  };

  const newTokens = (rec: Record_) => {
    const access = `ais-at-${random()}`;
    const refresh = `ais-rt-${random()}`;
    byAccess.delete(rec.accessHash);
    byRefresh.delete(rec.refreshHash);
    rec.accessHash = sha256(access);
    rec.refreshHash = sha256(refresh);
    rec.accessPlain = access;
    rec.refreshPlain = refresh;
    rec.accessExp = now() + accessTtl;
    rec.refreshExp = now() + refreshTtl;
    byAccess.set(rec.accessHash, rec);
    byRefresh.set(rec.refreshHash, rec);
    return { access_token: access, refresh_token: refresh, token_type: 'Bearer', expires_in: accessTtl, scope: rec.scope.join(' '), resource: rec.resource };
  };
  const dropRecord = (rec: Record_) => {
    byAccess.delete(rec.accessHash);
    byRefresh.delete(rec.refreshHash);
  };
  const endUser = (sub: string, tenant?: string) => {
    let n = 0;
    for (const rec of [...byAccess.values()]) if (rec.sub === sub && (tenant === undefined || rec.tenant === tenant)) { dropRecord(rec); n++; }
    return n;
  };

  // ---- the sign-in front ---------------------------------------------------------------------------------------------------
  const authorize = (url: URL, res: ServerResponse) => {
    const q = url.searchParams;
    const clientId = q.get('client_id') ?? '';
    const agent = agentByClient(clientId);
    const redirectUri = q.get('redirect_uri') ?? '';
    const allowedRedirects = config.agentRedirectUris;
    if (!agent || q.get('response_type') !== 'code' || !allowedRedirects.includes(redirectUri) || q.get('code_challenge_method') !== 'S256' || !q.get('code_challenge')) return sendJson(res, 400, { error: 'invalid_request' });
    // The server is named by its resource URI (RFC 8707).
    const server = serverOf(agent, q.get('resource') ?? '');
    // Bound to the address the client asked for (already checked above to belong to this server), not to a canonical one.
    const resource = server ? (q.get('resource') ?? '') : '';
    // The ADDRESS says which tenant the person signs in at (the gateway's binding): nothing about the tenant is asked of the client.
    const tenant = server ? tenantOf(tenantAt(server, resource) ?? defaultTenant) : tenantOf(defaultTenant);
    if (!server) return sendJson(res, 400, { error: 'invalid_target', error_description: `${agent.name} is not registered for ${q.get('resource') || q.get('ais_server') || '(no server named)'}` });
    const state = random(18);
    const verifier = random(32);
    pending.set(state, { tenant: tenant.id, clientId, redirectUri, challenge: q.get('code_challenge') ?? '', state: q.get('state') ?? '', resource, server, verifier, until: Date.now() + 600_000 });
    // The person signs in at Idira Identity (this tenant's), which knows nothing about the agent.
    const at = new URL(`${tenant.identity.publicUrl}/OAuth2/Authorize/${tenant.identity.appId}`);
    at.search = new URLSearchParams({ response_type: 'code', client_id: tenant.identity.clientId, redirect_uri: `${config.base}/oauth2/callback`, code_challenge: s256(verifier), code_challenge_method: 'S256', state, scope: tenant.identity.scope ?? 'openid' }).toString();
    return redirect(res, at.toString());
  };

  const finish = async (res: ServerResponse, p: Pending & { email: string; sub: string; issuer: string; signInToken: string; grant: string }, approval?: 'new' | 'existing', connected = false) => {
    // Adding the MCP server is one trip: if this server is a vendor app the person has not connected FOR THIS AI TOOL, Idira SAI
    // sends the browser on to the vendor now, and returns to the AI tool after. The gateway is never asked to show a link.
    const entry = agentByClient(p.clientId)?.servers[p.server];
    if (!connected && config.connectAtSignIn && entry?.route === 'vendor' && config.vendors?.[p.server] && !(await vendorConnected(p.issuer, p.sub, p.clientId, p.server))) {
      emit('vendor', `Idira SAI sends ${p.email} on to ${p.server} to connect it for ${agentByClient(p.clientId)?.name ?? p.clientId}, in the same sign-in`, { server: p.server }, 'maya');
      return toVendor(res, { issuer: p.issuer, sub: p.sub, email: p.email, clientId: p.clientId, server: p.server, resume: p, approval });
    }
    const code = random();
    codes.set(code, { ...p, until: Date.now() + 300_000 });
    const target = new URL(p.redirectUri);
    target.searchParams.set('code', code);
    if (p.state) target.searchParams.set('state', p.state);
    return redirect(res, target.toString());
  };

  const callback = async (url: URL, res: ServerResponse) => {
    const p = pending.get(url.searchParams.get('state') ?? '');
    pending.delete(url.searchParams.get('state') ?? '');
    if (!p || p.until < Date.now()) return sendHtml(res, 400, '<p>This sign-in has expired. Start again from the AI tool.</p>');
    const t = tenantOf(p.tenant);
    const r = await identityToken(t, { grant_type: 'authorization_code', code: url.searchParams.get('code') ?? '', redirect_uri: `${config.base}/oauth2/callback`, code_verifier: p.verifier });
    const signInToken = typeof r.json.access_token === 'string' ? r.json.access_token : '';
    if (!signInToken) return sendHtml(res, 502, `<p>Idira Identity did not complete the sign-in: ${escapeHtml(String(r.json.error_description ?? r.json.error ?? r.status))}</p>`);
    if (typeof r.json.refresh_token !== 'string') return sendHtml(res, 502, '<p>Idira Identity gave no refresh token: turn on refresh tokens for Idira SAI\'s app there.</p>');
    // The person's sign-in token, checked against Identity's published keys and issuer (the real tenant's, or the simulation's).
    const claims: Claims | undefined = (await t.signInCheck(signInToken))?.claims;
    if (!claims || claims.iss !== t.issuer || !(Number(claims.exp) > now())) return sendHtml(res, 502, '<p>The sign-in token is not from Idira Identity.</p>');
    const full = { ...p, email: String(claims.email ?? claims.unique_name ?? claims.sub), sub: String(claims.sub), issuer: String(claims.iss), signInToken, grant: r.json.refresh_token };
    const agent = agentByClient(p.clientId)!;
    if (approvalFor(p.tenant, full.sub, p.clientId, p.server)) {
      pagesShown.silent++;
      emit('signin', `Silent: ${full.email} already approved ${agent.servers[p.server].name} for ${agent.name}`, { pages: 'none from Idira SAI' }, 'agent');
      return finish(res, full, 'existing');
    }
    const id = random(18);
    pending.set(`approve:${id}`, { ...full, user: { email: full.email, sub: full.sub, signInToken, grant: full.grant } } as Pending);
    pagesShown.approval++;
    const entry = agent.servers[p.server];
    emit('approve', `Idira SAI asks ${full.email} once to approve ${entry.name} for ${agent.name}`, { server: p.server, scopes: entry.scopes.join(' ') }, 'maya');
    return sendHtml(res, 200, `<!doctype html><title>Idira SAI (simulated)</title>
<body style="font-family:system-ui;background:#0b1220;color:#e6edf7;display:grid;place-items:center;min-height:100vh;margin:0">
<form method="post" action="/oauth2/approve" style="background:#121a2b;padding:2rem 2.5rem;border-radius:14px;width:24rem;box-shadow:0 10px 40px #0008">
<div style="font-size:.75rem;letter-spacing:.12em;color:#f5a524">SIMULATED IDIRA SAI</div>
<h2 style="margin:.4rem 0 1.2rem">Approve</h2><input type="hidden" name="pending" value="${escapeHtml(id)}">
<p style="font-size:.85rem">Signed in at Idira Identity as <b>${escapeHtml(full.email)}</b>.</p>
<div style="border:1px solid #2a3a5a;border-radius:10px;padding:.8rem;margin:0 0 1rem;font-size:.85rem">
<b>${escapeHtml(agent.name)}</b> may use <b>${escapeHtml(entry.name)}</b> as you, with <b>${escapeHtml(entry.scopes.join(', '))}</b>.<br>
<span style="color:#9fb0c8">You will not be asked again for this server.</span></div>
<button style="width:100%;padding:.7rem;border:0;border-radius:8px;background:#f59e0b;color:#111;font-weight:600">Approve</button>
</form></body>`);
  };

  const approve = (form: URLSearchParams, res: ServerResponse) => {
    const key_ = `approve:${form.get('pending') ?? ''}`;
    const p = pending.get(key_) as (Pending & { email: string; sub: string; issuer: string; signInToken: string; grant: string }) | undefined;
    pending.delete(key_);
    if (!p) return sendHtml(res, 400, '<p>This approval has expired. Start again from the AI tool.</p>');
    const entry = agentByClient(p.clientId)!.servers[p.server];
    approvals.set(`${p.tenant}|${p.sub}|${p.clientId}|${p.server}`, { at: new Date().toISOString(), scopes: entry.scopes });
    pagesShown.approvalsRecorded++;
    emit('approve', `Approval recorded in the SAI Registry: ${entry.name} for this agent and user (asked once, never again)`, { server: p.server }, 'maya');
    return finish(res, p, 'new');
  };

  const token = async (form: URLSearchParams, res: ServerResponse) => {
    const grant = form.get('grant_type');
    const clientId = form.get('client_id') ?? '';
    const agent = agentByClient(clientId);
    if (!agent) return fail(res, 'invalid_client', 'this client is not a registered agent', 401);
    const svid = form.get('client_assertion_type') === 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer' ? (form.get('client_assertion') ?? undefined) : undefined;

    if (grant === 'authorization_code') {
      const c = codes.get(form.get('code') ?? '');
      codes.delete(form.get('code') ?? '');
      if (!c || c.until < Date.now() || c.clientId !== clientId || c.redirectUri !== form.get('redirect_uri') || s256(form.get('code_verifier') ?? '') !== c.challenge) return fail(res, 'invalid_grant', 'the code is unknown, used, expired, or does not match');
      if ((form.get('resource') ?? c.resource) !== c.resource) return fail(res, 'invalid_target', 'the resource differs from the one the code was issued for');
      let actor = clientOnlyId(agent.clientId);
      let assurance: 'svid' | 'client' = 'client';
      if (svid) {
        const checked = await checkSvid(svid, agent);
        if ('why' in checked) return fail(res, 'invalid_grant', checked.why);
        actor = checked.spiffeId;
        assurance = 'svid';
      }
      const scope = agent.servers[c.server].scopes.filter((s) => agent.maxScope.includes(s));
      const got = await obtainComposite(tenantOf(c.tenant), c.signInToken, actor);
      if (!('composite' in got)) return fail(res, 'invalid_grant', `Idira Identity refused the composite: ${got.why}`);
      const rec: Record_ = { id: `cmp-${random(9)}`, tenant: c.tenant, accessHash: '', refreshHash: '', sub: c.sub, email: c.email, clientId, agentName: agent.name, issuer: c.issuer, actor, assurance, server: c.server, resource: c.resource, scope, composite: got.composite, compositeExp: got.exp, identityGrant: c.grant, accessExp: 0, refreshExp: 0 };
      const tokens = newTokens(rec);
      emit('composite', `Idira SAI gave ${agent.name} an opaque token for ${c.server}; the composite from Idira Identity stays here as a record`, { 'sub (the user)': c.sub, 'act (the agent)': actor, assurance, 'composite record': rec.id, 'token sha256': fp(tokens.access_token) }, 'agent');
      return sendJson(res, 200, tokens);
    }
    if (grant === 'refresh_token') {
      const rec = byRefresh.get(sha256(form.get('refresh_token') ?? ''));
      if (!rec || rec.clientId !== clientId || rec.refreshExp <= now()) return fail(res, 'invalid_grant', 'the refresh token is unknown, used, expired, or for another client');
      byRefresh.delete(rec.refreshHash);
      if (rec.assurance === 'svid') {
        const checked = await checkSvid(svid, agent);
        if ('why' in checked) return fail(res, 'invalid_grant', `renewal needs a fresh SVID: ${checked.why}`);
        if (checked.spiffeId !== rec.actor) return fail(res, 'invalid_grant', 'the SVID names a different agent than the one bound at sign-in');
      }
      rec.compositeExp = 0; // renew through the user's grant now
      if (!(await liveComposite(rec))) { dropRecord(rec); return fail(res, 'invalid_grant', 'the user\'s grant at Idira Identity has ended'); }
      return sendJson(res, 200, newTokens(rec));
    }
    return sendJson(res, 400, { error: 'unsupported_grant_type' });
  };


  // ---- SAI Policy, for the Broker ------------------------------------------------------------------------------------------
  /** The user's state and groups. `who` is a sub or an email. Without a directory API: SAI's own list, active until renewal fails. */
  const directory = async (t: Tenant, who: string): Promise<{ sub: string; active: boolean; groups: string[] } | undefined> => {
    if (!t.identity.directory) {
      const rec = [...byAccess.values()].filter((r) => r.tenant === t.id).find((r) => r.sub === who || r.email === who);
      const email = rec?.email ?? who;
      return { sub: rec?.sub ?? who, active: true, groups: config.groups?.[email] ?? [] };
    }
    const r = await fetch(`${t.identity.url}/directory/users/${encodeURIComponent(who)}`, { headers: { authorization: `Basic ${Buffer.from(`${t.identity.clientId}:${t.identity.clientSecret}`).toString('base64')}` }, signal: AbortSignal.timeout(5000) });
    return r.ok ? ((await r.json()) as { sub: string; active: boolean; groups: string[] }) : undefined;
  };

  const decide = async (form: URLSearchParams, res: ServerResponse) => {
    stats.decisions++;
    // The tenant is named in every answer once the token is known (a refusal too), so the Broker's log can say which tenant a call was for.
    let tenantName: string | undefined;
    const deny = (status: number, error: string, why: string) => { stats.denied++; emit('policy', `Idira SAI Policy refused: ${why}`, { answered: `HTTP ${status}`, ...(tenantName ? { tenant: tenantName } : {}) }, 'broker'); return sendJson(res, status, { allow: false, error, why, ...(tenantName ? { tenant: tenantName } : {}) }); };
    const rec = byAccess.get(sha256(form.get('access_token') ?? ''));
    if (!rec) return deny(401, 'invalid_token', 'the AIS access token is unknown or revoked');
    tenantName = rec.tenant;
    if (rec.accessExp <= now()) return deny(401, 'invalid_token', 'the AIS access token has expired');
    const resource = form.get('resource') ?? '';
    if (resource !== rec.resource) return deny(403, 'access_denied', 'the AIS access token is bound to a different server');
    // Tenant isolation: the address must belong to the tenant the person signed in at. (Belt and braces: the token is already bound to
    // one exact address, and an address is bound to one tenant, so this can only fail if the registry changed after the sign-in.)
    if (tenantAt(rec.server, resource) !== undefined && tenantAt(rec.server, resource) !== rec.tenant) return deny(403, 'access_denied', 'the AIS access token was issued for another tenant');
    const user = await directory(tenantOf(rec.tenant), rec.sub);
    if (!user?.active) { endUser(rec.sub, rec.tenant); return deny(401, 'invalid_token', 'the user is no longer active at Idira Identity'); }
    const agent = agentByClient(rec.clientId)!;
    const entry = agent.servers[rec.server];
    const tool = form.get('tool') || undefined;
    let wanted: string[] = [];
    if (tool !== undefined) {
      const needs = entry.tools?.[tool];
      if (!needs) return deny(403, 'access_denied', `${tool} is not a tool SAI knows for ${rec.server}`);
      wanted = [needs];
    }
    const allowedByPolicy = new Set([...(config.policy['*'] ?? []), ...user.groups.flatMap((g) => config.policy[g] ?? [])]);
    const scopes = rec.scope.filter((s) => allowedByPolicy.has(s) && (wanted.length === 0 || wanted.includes(s)));
    if (scopes.length === 0) return deny(403, 'access_denied', tool ? `policy gives this user no ${wanted[0]} access` : 'no scope left after policy');
    const composite = await liveComposite(rec);
    if (!composite) { dropRecord(rec); return deny(401, 'invalid_token', 'the user\'s grant at Idira Identity has ended'); }
    stats.allowed++;
    emit('policy', `Idira SAI Policy allowed ${scopes.join(' ')} for ${rec.server}${tool ? ` / ${tool}` : ''}`, { user: rec.email, groups: user.groups.join(', ') || '(none)', agent: rec.actor }, 'broker');
    const connect = entry.route === 'vendor' && config.vendors?.[rec.server] ? { connect_url: connectUrlFor(rec, rec.server) } : {};
    return sendJson(res, 200, { ...connect, allow: true, tenant: rec.tenant, scopes, server: rec.server, route: entry.route, sub: rec.sub, act: { sub: rec.actor, assurance: rec.assurance }, client_id: rec.clientId, composite_id: rec.id, composite });
  };

  const listGateways = () =>
    Object.entries(config.gateways).map(([thumb, g]) => ({
      name: g.name,
      thumbprint_prefix: thumb.slice(0, 12),
      // One row per server per binding: a gateway that serves two tenants lists each server twice, once at each tenant's address.
      tenants: bindingsOf(g).map((b) => b.tenant),
      servers: bindingsOf(g).flatMap((b) => g.servers.map((slug) => { const e = config.agents[0]?.servers[slug]; return { slug, tenant: b.tenant, name: e?.name ?? slug, route: e?.route ?? 'unknown', resource: joinBase(b.resourceBase, slug), scopes: e?.scopes ?? [], tools: e?.tools ?? {} }; })),
    }));

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const url = new URL(req.url ?? '/', config.base);
      const parts = url.pathname.split('/').filter(Boolean);
      const body = req.method === 'POST' ? await readBody(req) : '';
      // Also says which stack this is (which Idira Identity, which servers, where each vendor signs in), so a client such as the
      // demo can refuse to run against the wrong one. No secrets: addresses and names only.
      if (req.method === 'GET' && url.pathname === '/health') return sendJson(res, 200, { ok: true, simulated: true, service: 'idira-sai',
        identity: { url: config.identity.publicUrl, app: config.identity.appId }, tenants: Object.values(tenants).map((t) => ({ tenant: t.id, url: t.identity.publicUrl, app: t.identity.appId })), servers: Object.keys(config.agents[0]?.servers ?? {}),
        vendors: Object.fromEntries(Object.entries(config.vendors ?? {}).map(([k, v]) => [k, { authorize: v.authorizeUrl.replace(/\/login\/oauth\/authorize$/, ''), app: v.clientId.startsWith('Iv') ? 'GitHub App' : v.clientId.startsWith('Ov') ? 'OAuth App' : 'other' }])) });
      if (req.method === 'GET' && (url.pathname === '/.well-known/oauth-authorization-server' || url.pathname === '/.well-known/openid-configuration'))
        return sendJson(res, 200, { issuer: config.base, authorization_endpoint: `${config.base}/oauth2/authorize`, token_endpoint: tokenEndpoint, revocation_endpoint: `${config.base}/oauth2/revoke`, jwks_uri: `${config.base}/keys`, response_types_supported: ['code'], grant_types_supported: ['authorization_code', 'refresh_token'], code_challenge_methods_supported: ['S256'], token_endpoint_auth_methods_supported: ['none', 'private_key_jwt'], resource_indicators_supported: true });
      if (req.method === 'GET' && url.pathname === '/keys') return sendJson(res, 200, { keys: [key.jwk] });
      // The key Idira SAI signs agent statements with: register this public key at the tenant's trusted issuer.
      if (req.method === 'GET' && url.pathname === '/statement-keys') {
        const t = tenantOf(url.searchParams.get('tenant') ?? defaultTenant);
        return sendJson(res, 200, { tenant: t.id, issuer: t.statementIssuer, keys: [t.statementKey.jwk] });
      }
      if (req.method === 'GET' && url.pathname === '/oauth2/authorize') return authorize(url, res);
      if (req.method === 'GET' && url.pathname === '/oauth2/callback') return await callback(url, res);
      if (req.method === 'POST' && url.pathname === '/oauth2/approve') return approve(new URLSearchParams(body), res);
      if (req.method === 'POST' && url.pathname === '/oauth2/token') return await token(new URLSearchParams(body), res);
      if (req.method === 'POST' && url.pathname === '/oauth2/revoke') {
        const h = sha256(new URLSearchParams(body).get('token') ?? '');
        const rec = byAccess.get(h) ?? byRefresh.get(h);
        if (rec) { dropRecord(rec); emit('composite', `Idira SAI ended the record ${rec.id}: every token pointing at it is now useless`, undefined, 'agent'); }
        return sendJson(res, 200, {}); // RFC 7009: the same answer either way
      }
      // The vendor route, connect once: Idira SAI's page, then the vendor's own sign-in, then back here with the code.
      if (req.method === 'GET' && parts[0] === 'vendor' && parts[1] === 'connect' && parts[2]) {
        const link = connectLinks.get(parts[2]);
        connectLinks.delete(parts[2]);
        const v = link ? config.vendors?.[link.server] : undefined;
        if (!link || !v || link.until < Date.now()) return sendHtml(res, 400, '<p style="font-family:system-ui">This connect link has expired or was already used. Ask the AI tool again: it gets a new one.</p>');
        emit('vendor', `Idira SAI sends ${link.email} to ${link.server} to connect it once`, { server: link.server }, 'maya');
        return toVendor(res, { issuer: link.issuer, sub: link.sub, email: link.email, clientId: link.clientId, server: link.server });
      }
      if (req.method === 'GET' && parts[0] === 'vendor' && parts[1] === 'callback' && parts[2]) {
        const st = vendorStates.get(url.searchParams.get('state') ?? '');
        vendorStates.delete(url.searchParams.get('state') ?? '');
        if (!st || st.until < Date.now() || st.server !== parts[2]) return sendHtml(res, 400, '<p style="font-family:system-ui">This connection has expired. Ask the AI tool again.</p>');
        if (url.searchParams.get('error')) return sendHtml(res, 400, `<p style="font-family:system-ui">${escapeHtml(st.server)} said: ${escapeHtml(url.searchParams.get('error_description') ?? url.searchParams.get('error') ?? '')}</p>`);
        if (!config.credentialStore) return sendHtml(res, 500, '<p>No Credential Store is configured.</p>');
        const r = await fetch(`${config.credentialStore.url}/v1/vendor/connect`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${config.credentialStore.token}` }, body: JSON.stringify({ vendor: st.server, issuer: st.issuer, sub: st.sub, agent: st.clientId, code: url.searchParams.get('code') ?? '', codeVerifier: st.verifier, redirectUri: `${config.base}/vendor/callback/${st.server}` }), signal: AbortSignal.timeout(15000) });
        const out = (await r.json().catch(() => ({}))) as { connected?: boolean; error_description?: string };
        if (r.ok && st.resume) {
          emit('vendor', `${st.email} connected ${st.server} for ${agentByClient(st.clientId)?.name ?? st.clientId}: the Credential Store holds the tokens; back to the AI tool`, { server: st.server }, 'vault');
          return finish(res, st.resume, st.approval, true);
        }
        emit('vendor', r.ok ? `${st.email} connected ${st.server}: the Credential Store holds the tokens, nobody else` : `Connecting ${st.server} failed: ${out.error_description ?? r.status}`, { server: st.server }, 'vault');
        return sendHtml(res, r.ok ? 200 : 502, r.ok
          ? `<!doctype html><title>Connected</title><body style="font-family:system-ui;display:grid;place-items:center;min-height:90vh"><div style="text-align:center"><h2>${escapeHtml(st.server)} is connected</h2><p>Idira SAI keeps the connection. Your AI tool never sees it.<br>Go back to the AI tool and try again.</p></div></body>`
          : `<p style="font-family:system-ui">Connecting ${escapeHtml(st.server)} failed: ${escapeHtml(out.error_description ?? String(r.status))}</p>`);
      }
      // Is this person connected to the vendor? For the evidence panel (yes or no, never a token).
      if (req.method === 'GET' && url.pathname === '/admin/vendor-connections' && config.credentialStore) {
        // Per person AND AI tool: a connection made for one tool is not one for another.
        const pairs = new Map<string, { issuer: string; sub: string; email: string; clientId: string; tenant: string }>();
        for (const r of byAccess.values()) pairs.set(`${r.issuer}|${r.sub}|${r.clientId}`, { issuer: r.issuer, sub: r.sub, email: r.email, clientId: r.clientId, tenant: r.tenant });
        const out = [];
        for (const p of pairs.values()) for (const vendor of Object.keys(config.vendors ?? {})) {
          out.push({ tenant: p.tenant, person: p.email, tool: agentByClient(p.clientId)?.name ?? p.clientId, vendor, connected: await vendorConnected(p.issuer, p.sub, p.clientId, vendor) });
        }
        return sendJson(res, 200, { connections: out });
      }
      // The Broker's one question per call.
      if (req.method === 'POST' && url.pathname === '/broker/decide') {
        if (!bearerMatches(req, config.brokerToken)) return sendJson(res, 401, { error: 'invalid_client' });
        return await decide(new URLSearchParams(body), res);
      }
      // Idira Identity says a user's session ended (CAEP-style). Authenticated with SAI's own client secret at Identity.
      if (req.method === 'POST' && url.pathname === '/events/identity') {
        const who = Object.values(tenants).find((t) => bearerMatches(req, t.identity.clientSecret));
        if (!who) return sendJson(res, 401, { error: 'invalid_client' });
        const e = JSON.parse(body || '{}') as { event?: string; sub?: string };
        // Only the tenant that sent it can end ITS people's sessions: a secret from one tenant never drops another's records.
        const n = e.event === 'session-revoked' && e.sub ? endUser(e.sub, who.id) : 0;
        emit('directory', `Idira SAI dropped ${n} composite record(s): Idira Identity ended the user's session`, undefined, 'identity');
        return sendJson(res, 200, { dropped: n });
      }
      // The Registry.
      if (req.method === 'GET' && url.pathname === '/sai/gateways') return sendJson(res, 200, { gateways: listGateways() });
      if (req.method === 'GET' && parts[0] === 'sai' && parts[1] === 'gateways' && parts[2]) {
        if (!bearerMatches(req, config.brokerToken)) return sendJson(res, 401, { error: 'invalid_client' });
        const g = config.gateways[decodeURIComponent(parts[2]).toLowerCase()];
        return g ? sendJson(res, 200, { name: g.name, resources: resourcesOf(g) }) : sendJson(res, 404, { error: 'unknown_gateway' });
      }
      if (req.method === 'GET' && parts[0] === 'sai' && parts[1] === 'registry' && parts[2]) {
        // By client id, or by the agent as the composite names it (act.sub): the real tenant's composite carries no client id.
        const a = agentByActor(decodeURIComponent(parts.slice(2).join('/')));
        return a ? sendJson(res, 200, { client_id: a.clientId, name: a.name, max_scope: a.maxScope, servers: a.servers }) : sendJson(res, 404, { error: 'unknown_agent' });
      }
      // Evidence for the checks: records and counts, never a token.
      if (req.method === 'GET' && url.pathname === '/admin/ais-records')
        return sendJson(res, 200, { records: [...byAccess.values()].map((r) => ({ composite: r.id, tenant: r.tenant, issuer: r.issuer, sub: r.sub, email: r.email, agent: r.agentName, act: r.actor, assurance: r.assurance, server: r.server, resource: r.resource, access_expires: new Date(r.accessExp * 1000).toISOString() })) });
      if (req.method === 'GET' && url.pathname === '/admin/approvals') return sendJson(res, 200, { approvals: [...approvals.entries()].map(([k, v]) => ({ tenant: k.split('|')[0], user: k.split('|')[1], client: k.split('|')[2], server: k.split('|')[3], ...v })), pagesShown });
      // What happened, in order: the sign-in, the approval, the connection, each decision. For the admin portal's Activity tab.
      if (req.method === 'GET' && url.pathname === '/admin/events') return sendJson(res, 200, recentEvents(Number(url.searchParams.get('since') ?? 0)));
      // LOCAL DEV (the admin portal's Reveal button): the AI tool's actual ticket for one sign-in, with what Idira SAI knows behind it.
      if (req.method === 'GET' && url.pathname === '/admin/reveal') {
        const rec = [...byAccess.values()].find((r) => r.id === url.searchParams.get('composite'));
        if (!rec) return sendJson(res, 404, { error: 'not_found' });
        return sendJson(res, 200, { access_token: rec.accessPlain, refresh_token: rec.refreshPlain, access_expires: new Date(rec.accessExp * 1000).toISOString(), refresh_expires: new Date(rec.refreshExp * 1000).toISOString(), is_jwt: false, composite: (() => { try { const [h, c] = rec.composite.split('.'); return { jwt: rec.composite, header: JSON.parse(Buffer.from(h, 'base64url').toString()), claims: JSON.parse(Buffer.from(c, 'base64url').toString()) }; } catch { return undefined; } })(), record: { id: rec.id, person: rec.email, sub: rec.sub, issuer: rec.issuer, agent: rec.actor, assurance: rec.assurance, server: rec.server, resource: rec.resource, scope: rec.scope } });
      }
      // Revoke ONE sign-in (by its record id): the AI tool's ticket stops working at once, at every gateway that has not cached it.
      if (req.method === 'POST' && url.pathname === '/admin/records/revoke') {
        const id = (JSON.parse(body || '{}') as { composite?: string }).composite ?? '';
        const rec = [...byAccess.values()].find((r) => r.id === id);
        if (!rec) return sendJson(res, 404, { error: 'not_found' });
        dropRecord(rec);
        emit('revoke', `Admin revoked the sign-in of ${rec.email} for ${rec.server} (${rec.agentName})`, { record: rec.id }, 'agent');
        return sendJson(res, 200, { revoked: rec.id });
      }
      if (req.method === 'POST' && url.pathname === '/admin/approvals/clear') {
        const f = JSON.parse(body || '{}') as { sub?: string; user?: string; client_id?: string; server?: string };
        const sub = f.sub ?? (f.user ? (await directory(tenantOf((f as { tenant?: string }).tenant ?? defaultTenant), f.user))?.sub : undefined);
        let n = 0;
        for (const k of [...approvals.keys()]) {
          const [tn, s, c, v] = k.split('|');
          if ((!(f as { tenant?: string }).tenant || tn === (f as { tenant?: string }).tenant) && (!sub || s === sub) && (!f.client_id || c === f.client_id) && (!f.server || v === f.server)) { approvals.delete(k); n++; }
        }
        return sendJson(res, 200, { cleared: n });
      }
      // Who has signed in, as Idira Identity named them (issuer + subject): what the IdP-token hand-off files under. Identifiers only.
      if (req.method === 'GET' && url.pathname === '/admin/people') {
        const seen = new Map<string, { issuer: string; sub: string; email: string; tools: string[] }>();
        for (const r of byAccess.values()) {
          const p = seen.get(`${r.issuer}|${r.sub}`) ?? { issuer: r.issuer, sub: r.sub, email: r.email, tools: [] };
          if (!p.tools.includes(r.clientId)) p.tools.push(r.clientId);
          seen.set(`${r.issuer}|${r.sub}`, p);
        }
        // Every registered AI tool too: a connection can outlive the sign-in record that made it (a restart forgets records).
        for (const p of seen.values()) for (const a of config.agents) if (!p.tools.includes(a.clientId)) p.tools.push(a.clientId);
        return sendJson(res, 200, { people: [...seen.values()] });
      }
      // EVIDENCE for the demo page: the newest record's composite exactly as Idira Identity issued it, decoded, with its signature
      // checked right now against the issuer's published keys; and the statement Idira SAI signed for it. ?full=1 includes the raw
      // tokens (short-lived, dev tenant) so the audience can paste them into a JWT viewer; otherwise only header and claims.
      if (req.method === 'GET' && url.pathname === '/admin/evidence') {
        const rec = [...byAccess.values()].filter((r) => !url.searchParams.get('server') || r.server === url.searchParams.get('server')).at(-1);
        if (!rec) return sendJson(res, 404, { error: 'no sign-in yet' });
        const decode = (t?: string) => { if (!t) return undefined; const [h, p, sg] = t.split('.'); return { header: JSON.parse(Buffer.from(h, 'base64url').toString()), claims: JSON.parse(Buffer.from(p, 'base64url').toString()), signature: `${(sg ?? '').slice(0, 16)}…` }; };
        const t = tenantOf(rec.tenant);
        const checked = await t.signInCheck(rec.composite);
        const full = url.searchParams.get('full') === '1';
        return sendJson(res, 200, {
          record: { id: rec.id, tenant: rec.tenant, person: rec.email, issuer: rec.issuer, sub: rec.sub, agent: rec.actor, assurance: rec.assurance, server: rec.server, scopes: rec.scope },
          composite: { ...decode(rec.composite), verified: { against: `${t.identity.url}/OAuth2/Keys/${t.identity.appId}`, signature_ok: Boolean(checked), issuer_ok: checked?.claims.iss === t.issuer, unexpired: Number(checked?.claims.exp) > now() }, ...(full ? { raw: rec.composite } : {}) },
          statement: lastStatement.value ? { ...decode(lastStatement.value), signed_with: `Idira SAI's key ${t.statementKey.kid}, registered at the tenant as the trusted issuer ${t.statementIssuer}`, ...(full ? { raw: lastStatement.value } : {}) } : undefined,
          agent_holds: { kind: 'opaque AIS access token', looks_like: 'ais-at-…', is_jwt: false },
        });
      }
      // What Idira SAI holds right now: who is signed in, what each record is, what was approved, what is waiting. No token values.
      if (req.method === 'GET' && url.pathname === '/admin/inspect') {
        const at = (s: number) => (s ? new Date(s * 1000).toISOString() : null);
        return sendJson(res, 200, {
          sign_ins: [...byAccess.values()].map((r) => ({ record: r.id, tenant: r.tenant, person: r.email, agent: r.actor, assurance: r.assurance, server: r.server, ticket_expires: at(r.accessExp), renewable_until: at(r.refreshExp), composite_expires: at(r.compositeExp), grant_at_identity: r.identityGrant ? 'held (the person\'s refresh grant at Idira Identity)' : 'none' })),
          approvals: [...approvals.entries()].map(([k, v]) => ({ tenant: k.split('|')[0], person: k.split('|')[1], client: k.split('|')[2], server: k.split('|')[3], approved_at: v.at })),
          waiting: { connect_links: connectLinks.size, sign_ins_in_progress: pending.size, codes_unused: codes.size },
          svids_seen_recently: seenSvids.size,
          counters: { ...stats, ...pagesShown },
          refused_recently: refused.length,
        });
      }
      // A CLEAN START for the demo: forget every sign-in, approval, code, connect link and refusal, as if Idira SAI had just started.
      // (Its keys stay: the statement key is registered at the tenant.) The vendor tokens are NOT here: they live in the Credential Store.
      if (req.method === 'POST' && url.pathname === '/admin/reset') {
        const n = { signIns: byAccess.size, approvals: approvals.size, connectLinks: connectLinks.size };
        byAccess.clear(); byRefresh.clear(); approvals.clear(); codes.clear(); pending.clear(); connectLinks.clear(); vendorStates.clear();
        seenSvids.clear(); refused.length = 0;
        pagesShown.approval = 0; pagesShown.silent = 0; pagesShown.approvalsRecorded = 0;
        for (const k of Object.keys(stats) as Array<keyof typeof stats>) stats[k] = 0;
        lastStatement.value = undefined;
        clearEvents();
        emit('composite', 'Idira SAI forgot every sign-in and approval (clean start)', undefined, 'agent');
        return sendJson(res, 200, { forgot: n });
      }
      if (req.method === 'GET' && url.pathname === '/admin/refused') return sendJson(res, 200, { refused });
      if (req.method === 'GET' && url.pathname === '/admin/stats') return sendJson(res, 200, stats);
      return sendJson(res, 404, { error: 'not_found' });
    } catch (error) {
      if (!res.headersSent) sendJson(res, 500, { error: 'server_error', error_description: String(error) });
    }
  });
  return Object.assign(server, { stats });
}

// ---- configuration from the environment ----------------------------------------------------------------------------------------
function toolCatalog(env: NodeJS.ProcessEnv): Record<string, Record<string, string>> {
  const jira = 'whoami=read|get_issue=read|update_issue=write';
  const spec = env.AIS_TOOLS ?? `fake-jira:${jira},fake-wiki:${jira}`;
  return Object.fromEntries(spec.split(',').filter(Boolean).map((e) => { const [slug, ...rest] = e.split(':'); return [slug.trim(), Object.fromEntries(rest.join(':').split('|').map((t) => t.split('=')).filter((t) => t[1]).map(([n, sc]) => [n.trim(), sc.trim()]))]; }));
}

/**
 * AIS_GATEWAYS entries: `thumbprint:name:servers[:email[:bindings]]`, comma separated. `bindings` is either one resource base (the
 * gateway's address for the default tenant) or several `tenant=base` pairs separated by `;`, one per tenant the gateway serves.
 */
export function gatewaysFromEnv(spec: string): SaiConfig['gateways'] {
  return Object.fromEntries(spec.split(',').filter(Boolean).map((e) => e.split(/:(?![0-9]|\/\/)/)).map(([t, n, sv, em, rb]) => {
    const bindings = (rb ?? '').split(';').map((x) => x.trim()).filter(Boolean);
    const named = bindings.filter((b) => /^[A-Za-z0-9_-]+=/.test(b)).map((b) => ({ tenant: b.slice(0, b.indexOf('=')).toLowerCase(), resourceBase: b.slice(b.indexOf('=') + 1) }));
    return [t.trim().toLowerCase(), {
      name: n.trim(),
      servers: (sv ?? '').split('|').map((x) => x.trim()).filter(Boolean),
      ...(em?.trim() ? { email: em.trim().toLowerCase() } : {}),
      ...(named.length ? { bindings: named } : bindings[0] ? { resourceBase: bindings[0] } : {}),
    }];
  }));
}

/** Extra tenants: AIS_TENANTS=id,id and, for each, SAI_TENANT_<ID>_URL, _APP_ID, _CLIENT_ID, _CLIENT_SECRET (+ optional _PUBLIC_URL, _DIRECTORY, _STATEMENT_ISSUER, _STATEMENT_KEY_FILE). */
export function tenantsFromEnv(env: NodeJS.ProcessEnv): Record<string, IdentityConfig & { statementIssuer?: string; statementKeyFile?: string }> {
  return Object.fromEntries((env.AIS_TENANTS ?? '').split(',').map((x) => x.trim().toLowerCase()).filter(Boolean).map((id) => {
    const k = (name: string) => env[`SAI_TENANT_${id.toUpperCase().replace(/-/g, '_')}_${name}`];
    const url = required(env, `SAI_TENANT_${id.toUpperCase().replace(/-/g, '_')}_URL`);
    return [id, {
      url, publicUrl: k('PUBLIC_URL') || url, appId: k('APP_ID') || 'AisSaiTokenExchange',
      clientId: required(env, `SAI_TENANT_${id.toUpperCase().replace(/-/g, '_')}_CLIENT_ID`), clientSecret: required(env, `SAI_TENANT_${id.toUpperCase().replace(/-/g, '_')}_CLIENT_SECRET`),
      directory: k('DIRECTORY') === '1', scope: k('SCOPE') || undefined,
      statementIssuer: k('STATEMENT_ISSUER') || undefined, statementKeyFile: k('STATEMENT_KEY_FILE') || undefined,
    }];
  }));
}

export function agentsFromEnv(env: NodeJS.ProcessEnv): Agent[] {
  const tools = toolCatalog(env);
  // AIS_SERVERS = slug:route:scopes:Name, comma separated.
  const servers = Object.fromEntries(
    (env.AIS_SERVERS ?? 'fake-jira:okta_token:read write:Fake Jira,fake-wiki:idira_trusted:read write:Fake Wiki')
      .split(',').map((e) => e.split(':'))
      .map(([slug, route, scopes, name]) => [slug.trim(), { route: route.trim() as Route, scopes: (scopes ?? '').trim().split(/\s+/).filter(Boolean), name: (name ?? slug).trim(), tools: tools[slug.trim()] }])
  );
  return required(env, 'AIS_AGENT_CLIENT_IDS').split(',').map((c) => c.trim()).filter(Boolean).map((clientId) => ({
    clientId,
    name: env.AIS_AGENT_NAME ?? 'Claude Code',
    spiffeIds: (env.AIS_AGENT_SPIFFE_IDS ?? 'spiffe://acme.test/workstation/*').split(',').map((x) => x.trim()),
    maxScope: (env.AIS_AGENT_MAX_SCOPE ?? 'read write').split(/\s+/).filter(Boolean),
    servers,
  }));
}

if (isMain(import.meta.url)) {
  const env = process.env;
  const port = Number(env.SAI_PORT ?? '8792');
  const base = env.SAI_URL ?? `http://localhost:${port}`;
  createSai({
    port,
    base,
    agents: agentsFromEnv(env),
    connectAtSignIn: env.AIS_CONNECT_AT_SIGNIN !== '0',
    agentRedirectUris: (env.AIS_AGENT_REDIRECT_URIS ?? 'http://localhost:8810/callback,http://127.0.0.1:8810/callback').split(',').map((u) => u.trim()),
    resourceBase: required(env, 'AIS_RESOURCE_BASE'),
    gateways: gatewaysFromEnv(env.AIS_GATEWAYS ?? ''),
    tenants: tenantsFromEnv(env),
    defaultTenant: (env.AIS_DEFAULT_TENANT ?? 'default').toLowerCase(),
    policy: Object.fromEntries((env.AIS_POLICY ?? '*:read,jira-writers:read write').split(',').map((e) => e.split(':')).map(([g, sc]) => [g.trim(), (sc ?? '').trim().split(/\s+/).filter(Boolean)])),
    identity: { url: required(env, 'IDENTITY_URL'), publicUrl: env.IDENTITY_PUBLIC_URL ?? required(env, 'IDENTITY_URL'), appId: env.IDENTITY_SAI_APP_ID ?? 'AisSai', clientId: required(env, 'IDENTITY_SAI_CLIENT_ID'), clientSecret: required(env, 'IDENTITY_SAI_CLIENT_SECRET'), directory: env.IDENTITY_DIRECTORY === '1', scope: env.IDENTITY_SCOPE || undefined },
    statementIssuer: env.SAI_STATEMENT_ISSUER || undefined,
    statementKeyFile: env.SAI_STATEMENT_KEY_FILE || undefined,
    groups: Object.fromEntries((env.AIS_USER_GROUPS ?? '').split(',').filter(Boolean).map((e) => e.split(':')).map(([u, g]) => [u.trim(), (g ?? '').split('|').map((x) => x.trim()).filter(Boolean)])),
    // SAI_VENDORS = slug|authorizeUrl|clientId|scope, comma separated.
    vendors: Object.fromEntries((env.SAI_VENDORS ?? '').split(',').filter(Boolean).map((e) => e.split('|')).map(([slug, authorizeUrl, clientId, scope]) => [slug.trim(), { authorizeUrl, clientId, scope: scope || undefined }])),
    credentialStore: env.CREDENTIAL_STORE_URL ? { url: env.CREDENTIAL_STORE_URL, token: required(env, 'CREDENTIAL_STORE_TOKEN') } : undefined,
    swa: { bundleUrl: required(env, 'SWA_BUNDLE_URL'), trustDomain: env.SWA_TRUST_DOMAIN ?? 'acme.test' },
    brokerToken: required(env, 'AIS_BROKER_TOKEN'),
    eventsUrl: env.SAI_CONSOLE_EVENTS_URL || undefined,
  }).listen(port, '127.0.0.1', () => console.log(JSON.stringify({ event: 'listening', service: 'idira-sai', simulated: true, port, issuer: base })));
}
