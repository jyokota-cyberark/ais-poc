import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, beforeEach, describe, it } from 'node:test';
import { createIdentity } from './identity.js';
import { createOktaServer } from './okta.js';
import { createSai } from './sai.js';
import { createSwa } from './swa.js';

// The four simulated Idira products wired together on loopback, exactly as the launcher wires them, plus a stand-in for the Token
// Module's ingest endpoint. The tests pin who owns what: Idira SAI checks the SVID and approvals; Idira Identity signs the person in
// and signs the composite only for Idira SAI, naming the agent only as SAI's statement does; Idira SWA issues SVIDs.

const ATTEST = randomBytes(8).toString('hex');
const SAI_SECRET = randomBytes(12).toString('hex');
const FED_SECRET = randomBytes(12).toString('hex');
const BROKER = randomBytes(12).toString('hex');
const INGEST = randomBytes(12).toString('hex');
const AGENT = 'claude-code-client';
const REDIRECT = 'http://localhost:8810/callback';
const RES = (slug: string) => `https://gw.local/mcp/${slug}`;
/** A second gateway, registered with its own base: the same servers answer at a different address. */
const RES_AIRS = (slug: string) => `https://airs.local/ais/${slug}`;

const listen = (s: Server) => new Promise<number>((r) => s.listen(0, '127.0.0.1', () => r((s.address() as AddressInfo).port)));
const ports = { swa: 0, okta: 0, identity: 0, sai: 0, vault: 0 };
const servers: Server[] = [];
const filed: Array<{ issuer: string; sub: string }> = [];
let identity: ReturnType<typeof createIdentity>;

before(async () => {
  // Every service needs the others' addresses, so pick free ports first.
  const free = async () => { const s = createServer(); const p = await listen(s); s.close(); return p; };
  for (const k of Object.keys(ports) as Array<keyof typeof ports>) ports[k] = await free();
  const url = (k: keyof typeof ports) => `http://127.0.0.1:${ports[k]}`;
  const vault = createServer((req, res) => {
    let b = '';
    req.on('data', (c) => (b += c));
    req.on('end', () => {
      if (req.headers.authorization !== `Bearer ${INGEST}`) return res.writeHead(401).end();
      filed.push(JSON.parse(b));
      res.writeHead(200, { 'content-type': 'application/json' }).end('{}');
    });
  });
  const swa = createSwa({ port: 0, trustDomain: 'acme.test', attestationSecret: ATTEST, defaultAudience: `${url('sai')}/oauth2/token` });
  const okta = createOktaServer({ issuer: url('okta'), vaultClientId: 'v', vaultClientSecret: 'vs', accessTokenTtlSeconds: 300, resources: ['fake-jira'], federationSecret: FED_SECRET });
  identity = createIdentity({
    port: 0,
    base: url('identity'),
    saiApp: { appId: 'AisSai', clientId: 'idira-sai', clientSecret: SAI_SECRET, redirectUris: [`${url('sai')}/oauth2/callback`] },
    users: [{ email: 'maya@acme.test', groups: [] }, { email: 'wes@acme.test', groups: ['jira-writers'] }],
    signInTokenTtlSeconds: 300,
    compositeTtlSeconds: 600,
    sai: { issuer: url('sai'), jwksUrl: `${url('sai')}/keys`, eventsUrl: `${url('sai')}/events/identity` },
    okta: { url: url('okta'), federationSecret: FED_SECRET },
    vault: { url: url('vault'), ingestToken: INGEST },
  });
  const sai = createSai({
    port: 0,
    base: url('sai'),
    agents: [{ clientId: AGENT, name: 'Claude Code', spiffeIds: ['spiffe://acme.test/workstation/*'], maxScope: ['read', 'write'], servers: { 'fake-jira': { route: 'okta_token', scopes: ['read', 'write'], name: 'Fake Jira', tools: { whoami: 'read', update_issue: 'write' } }, 'fake-wiki': { route: 'idira_trusted', scopes: ['read'], name: 'Fake Wiki', tools: { whoami: 'read' } } } }],
    agentRedirectUris: [REDIRECT],
    resourceBase: 'https://gw.local/mcp',
    gateways: { ['b'.repeat(64)]: { name: 'kong', servers: ['fake-jira'] }, ['c'.repeat(64)]: { name: 'prisma-airs', servers: ['fake-jira', 'fake-wiki'], resourceBase: 'https://airs.local/ais/' } },
    policy: { '*': ['read'], 'jira-writers': ['read', 'write'] },
    identity: { url: url('identity'), publicUrl: url('identity'), appId: 'AisSai', clientId: 'idira-sai', clientSecret: SAI_SECRET, directory: true },
    swa: { bundleUrl: `${url('swa')}/bundle`, trustDomain: 'acme.test' },
    brokerToken: BROKER,
  });
  const pairs: Array<[Server, keyof typeof ports]> = [[vault, 'vault'], [swa, 'swa'], [okta, 'okta'], [identity, 'identity'], [sai, 'sai']];
  for (const [s, k] of pairs) { await new Promise<void>((r) => s.listen(ports[k], '127.0.0.1', r)); servers.push(s); }
});
after(() => servers.forEach((s) => s.close()));

const SAI = () => `http://127.0.0.1:${ports.sai}`;
const IDENTITY = () => `http://127.0.0.1:${ports.identity}`;
const SWA = () => `http://127.0.0.1:${ports.swa}`;
const b64u = (b: Buffer) => b.toString('base64url');
const claims = (jwt: string) => JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString('utf8'));

async function svid(spiffeId = 'spiffe://acme.test/workstation/laptop/claude-code', audience?: string) {
  const r = await fetch(`${SWA()}/svid`, { method: 'POST', body: new URLSearchParams({ spiffe_id: spiffeId, attestation: ATTEST, ...(audience ? { audience } : {}) }) });
  return ((await r.json()) as { svid: string }).svid;
}

/** The person at a browser plus the agent: follows redirects, fills the Identity sign-in page and the SAI approval page. */
function person(email = 'maya@acme.test') {
  const jar = new Map<string, string>();
  const pages: string[] = [];
  const go = async (url: string, init: RequestInit = {}) => {
    const host = new URL(url).host;
    const r = await fetch(url, { redirect: 'manual', ...init, headers: { ...(init.headers as Record<string, string>), ...(jar.get(host) ? { cookie: jar.get(host)! } : {}) } });
    const set = r.headers.get('set-cookie');
    if (set) jar.set(host, set.split(';')[0]);
    return r;
  };
  return {
    pages,
    async code(slug: string, resource = RES(slug)) {
      const verifier = b64u(randomBytes(32));
      const q = new URLSearchParams({ client_id: AGENT, response_type: 'code', redirect_uri: REDIRECT, code_challenge: b64u(createHash('sha256').update(verifier).digest()), code_challenge_method: 'S256', resource, state: 'st' });
      let url = `${SAI()}/oauth2/authorize?${q}`;
      const seen: string[] = [];
      for (let i = 0; i < 10; i++) {
        if (url.startsWith(REDIRECT)) break;
        let r = await go(url);
        if (!r.headers.get('location')) {
          const html = await r.text();
          const title = /<h2[^>]*>([^<]+)</.exec(html)?.[1] ?? '?';
          seen.push(title);
          const action = new URL(/action="([^"]+)"/.exec(html)![1], url).toString();
          const fields = Object.fromEntries([...html.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)"/g)].map((m) => [m[1], m[2]]));
          r = await go(action, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ ...fields, ...(title === 'Sign in' ? { email } : {}) }) });
          url = action;
        }
        url = new URL(r.headers.get('location')!, url).toString();
      }
      pages.push(seen.join(' + ') || '(silent)');
      return { code: new URL(url).searchParams.get('code')!, verifier };
    },
  };
}

const tokenAt = (fields: Record<string, string>) => fetch(`${SAI()}/oauth2/token`, { method: 'POST', body: new URLSearchParams({ client_id: AGENT, redirect_uri: REDIRECT, ...fields }) }).then(async (r) => ({ status: r.status, body: (await r.json()) as Record<string, string> }));
async function signIn(p: ReturnType<typeof person>, slug: string, withSvid: string | null | undefined = undefined, resource = RES(slug)) {
  const { code, verifier } = await p.code(slug, resource);
  const proof: Record<string, string> = withSvid === null ? {} : { client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer', client_assertion: withSvid ?? (await svid(undefined)) };
  return tokenAt({ grant_type: 'authorization_code', code, code_verifier: verifier, resource, ...proof });
}
const decide = (token: string, slug: string, tool?: string, auth = BROKER, resource = RES(slug)) => fetch(`${SAI()}/broker/decide`, { method: 'POST', headers: { authorization: `Bearer ${auth}` }, body: new URLSearchParams({ access_token: token, resource, ...(tool ? { tool } : {}) }) }).then(async (r) => ({ status: r.status, body: (await r.json()) as Record<string, any> }));

describe('Idira SAI: the agent sign-in', () => {
  beforeEach(() => fetch(`${SAI()}/admin/approvals/clear`, { method: 'POST', body: '{}' }));

  it('uses standard oauth2/authorize and oauth2/token, and requires PKCE', async () => {
    const m = (await (await fetch(`${SAI()}/.well-known/oauth-authorization-server`)).json()) as Record<string, any>;
    assert.equal(m.authorization_endpoint, `${SAI()}/oauth2/authorize`);
    assert.equal(m.token_endpoint, `${SAI()}/oauth2/token`);
    assert.deepEqual(m.code_challenge_methods_supported, ['S256']);
  });

  it('sends the person to Idira Identity to sign in, then asks once to approve; the agent gets an opaque token', async () => {
    const p = person();
    const r = await signIn(p, 'fake-jira');
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.match(r.body.access_token, /^ais-at-/);
    assert.equal(r.body.access_token.split('.').length, 1, 'not a JWT');
    assert.equal(p.pages[0], 'Sign in + Approve');
  });

  it('a second server asks only for approval; the same server again shows nothing', async () => {
    const p = person();
    await signIn(p, 'fake-jira');
    await signIn(p, 'fake-wiki');
    await signIn(p, 'fake-jira');
    assert.deepEqual(p.pages, ['Sign in + Approve', 'Approve', '(silent)']);
  });

  it('files the Okta refresh token in Token Storage at sign-in, under Identity\'s issuer and the user\'s subject', async () => {
    const before = filed.length;
    await signIn(person(), 'fake-jira');
    assert.equal(filed.length, before + 1);
    assert.match(filed.at(-1)!.issuer, /\/AisSai\/$/);
  });

  it('checks the SVID itself: a replayed, foreign-domain, wrong-audience or unregistered SVID gets no token', async () => {
    const good = await svid();
    assert.equal((await signIn(person(), 'fake-jira', good)).status, 200);
    assert.equal((await signIn(person(), 'fake-jira', good)).body.error_description, 'the SVID was already used');
    assert.equal((await signIn(person(), 'fake-jira', await svid(undefined, 'https://elsewhere/token'))).body.error_description, 'the SVID is for another audience');
    assert.match((await signIn(person(), 'fake-jira', await svid('spiffe://acme.test/server/backup'))).body.error_description, /not registered for Claude Code/);
    assert.equal((await signIn(person(), 'fake-jira', 'h.e.y')).body.error_description, 'the SVID is not signed by Idira SWA');
  });

  it('without an SVID still signs in, marked as proven by the registered client only', async () => {
    const r = await signIn(person(), 'fake-jira', null);
    assert.equal(r.status, 200);
    const rec = ((await (await fetch(`${SAI()}/admin/ais-records`)).json()) as { records: Array<Record<string, string>> }).records.at(-1)!;
    assert.equal(rec.assurance, 'client');
    // The tenant lets only spiffe:// actors through, so the client-only agent gets a SPIFFE ID that says how it was proven.
    assert.equal(rec.act, `spiffe://acme.test/ais-client/${AGENT}`);
  });

  it('refuses a server the agent is not registered for', async () => {
    const r = await fetch(`${SAI()}/oauth2/authorize?${new URLSearchParams({ client_id: AGENT, response_type: 'code', redirect_uri: REDIRECT, code_challenge: 'x', code_challenge_method: 'S256', resource: RES('payroll') })}`, { redirect: 'manual' });
    assert.equal(r.status, 400);
  });

  it('renewal rotates the refresh token and needs a fresh SVID for the same agent', async () => {
    const r = await signIn(person(), 'fake-jira');
    const ok = await tokenAt({ grant_type: 'refresh_token', refresh_token: r.body.refresh_token, client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer', client_assertion: await svid() });
    assert.equal(ok.status, 200);
    assert.equal((await tokenAt({ grant_type: 'refresh_token', refresh_token: r.body.refresh_token })).status, 400, 'the old refresh token is spent');
    assert.match((await tokenAt({ grant_type: 'refresh_token', refresh_token: ok.body.refresh_token })).body.error_description, /fresh SVID/);
  });
});

describe('Idira SAI: one resource address per gateway', () => {
  const gatewayOf = async (thumb: string) => (await (await fetch(`${SAI()}/sai/gateways/${thumb}`, { headers: { authorization: `Bearer ${BROKER}` } })).json()) as { resources: string[] };

  it('tells the Broker each gateway\'s own addresses: its base, or the stack\'s when it has none', async () => {
    assert.deepEqual((await gatewayOf('b'.repeat(64))).resources, [RES('fake-jira')]);
    assert.deepEqual((await gatewayOf('c'.repeat(64))).resources, [RES_AIRS('fake-jira'), RES_AIRS('fake-wiki')]);
  });

  it('signs a person in at either gateway\'s address and binds the token to exactly that address', async () => {
    const atKong = (await signIn(person(), 'fake-jira')).body.access_token;
    const atAirs = (await signIn(person(), 'fake-jira', undefined, RES_AIRS('fake-jira'))).body.access_token;
    assert.equal((await decide(atKong, 'fake-jira', 'whoami')).status, 200);
    assert.equal((await decide(atAirs, 'fake-jira', 'whoami', BROKER, RES_AIRS('fake-jira'))).status, 200);
  });

  it('refuses a token at the other gateway, even for the same server', async () => {
    const atKong = (await signIn(person(), 'fake-jira')).body.access_token;
    const atAirs = (await signIn(person(), 'fake-jira', undefined, RES_AIRS('fake-jira'))).body.access_token;
    assert.equal((await decide(atKong, 'fake-jira', 'whoami', BROKER, RES_AIRS('fake-jira'))).status, 403);
    assert.equal((await decide(atAirs, 'fake-jira', 'whoami', BROKER, RES('fake-jira'))).status, 403);
  });

  it('refuses an address no gateway registered, and a server that gateway does not serve', async () => {
    const bad = await fetch(`${SAI()}/oauth2/authorize?${new URLSearchParams({ client_id: AGENT, response_type: 'code', redirect_uri: REDIRECT, code_challenge: 'x'.repeat(43), code_challenge_method: 'S256', resource: 'https://evil.local/ais/fake-jira' })}`, { redirect: 'manual' });
    assert.equal(bad.status, 400);
    const atAirs = (await signIn(person(), 'fake-wiki', undefined, RES_AIRS('fake-wiki'))).body.access_token;
    assert.equal((await decide(atAirs, 'fake-wiki', 'whoami', BROKER, RES_AIRS('fake-wiki'))).status, 200);
    assert.equal((await decide(atAirs, 'fake-jira', 'whoami', BROKER, RES_AIRS('fake-jira'))).status, 403);
  });

  it('never lets two gateways share an address: every registered address belongs to exactly one gateway', async () => {
    const all = (await (await fetch(`${SAI()}/sai/gateways`)).json()) as { gateways: Array<{ name: string; servers: Array<{ resource: string }> }> };
    const owners = new Map<string, string[]>();
    for (const g of all.gateways) for (const s of g.servers) owners.set(s.resource, [...(owners.get(s.resource) ?? []), g.name]);
    assert.ok(owners.size > 0);
    for (const [resource, who] of owners) assert.equal(who.length, 1, `${resource} is registered by ${who.join(' and ')}`);
  });

  it('refuses a code redeemed for a different address than the one it was issued for', async () => {
    const p = person();
    const { code, verifier } = await p.code('fake-jira', RES_AIRS('fake-jira'));
    const r = await tokenAt({ grant_type: 'authorization_code', code, code_verifier: verifier, resource: RES('fake-jira'), client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer', client_assertion: await svid() });
    assert.notEqual(r.status, 200);
  });
});

describe('Idira Identity: the composite, in the real tenant\'s shape', () => {
  it('names the agent exactly as Idira SAI verified it, and the user as sub', async () => {
    await signIn(person(), 'fake-jira');
    const { issued } = (await (await fetch(`${IDENTITY()}/admin/composites`)).json()) as { issued: Array<Record<string, string>> };
    assert.equal(issued.at(-1)!.act, 'spiffe://acme.test/workstation/laptop/claude-code');
  });

  it('copies only act.sub, is issued by the app and addressed to its client, carries no scope and no refresh token', async () => {
    const t = (await signIn(person(), 'fake-jira')).body.access_token;
    const c = claims((await decide(t, 'fake-jira', 'whoami')).body.composite);
    assert.deepEqual(c.act, { sub: 'spiffe://acme.test/workstation/laptop/claude-code' });
    assert.equal(c.iss, `${IDENTITY()}/AisSai/`);
    assert.equal(c.aud, 'idira-sai');
    assert.equal(c.scope, '');
    assert.equal(c.client_id, undefined);
  });

  it('refuses an actor whose sub is not a SPIFFE ID, with the tenant\'s wording', async () => {
    const r = await fetch(`${IDENTITY()}/OAuth2/Token/AisSai`, { method: 'POST', body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange', client_id: 'idira-sai', client_secret: SAI_SECRET, subject_token: 'x.y.z', actor_token: 'a.b.c', actor_token_type: 'urn:ietf:params:oauth:token-type:jwt' }) });
    assert.equal(r.status, 400);
    assert.match(String(((await r.json()) as Record<string, string>).error_description), /could not validate/);
  });

  it('refuses to issue one for anybody but Idira SAI', async () => {
    const r = await fetch(`${IDENTITY()}/OAuth2/Token/AisSai`, { method: 'POST', body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange', client_id: 'idira-sai', client_secret: 'wrong' }) });
    assert.equal(r.status, 401);
  });

  it('refuses an actor token that Idira SAI did not sign, even from Idira SAI\'s own client', async () => {
    const r = await fetch(`${IDENTITY()}/OAuth2/Token/AisSai`, { method: 'POST', body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange', client_id: 'idira-sai', client_secret: SAI_SECRET, subject_token: 'x.y.z', actor_token: await svid(), actor_token_type: 'urn:ietf:params:oauth:token-type:jwt' }) });
    assert.equal(r.status, 400);
  });

  it('has no SVID endpoint and no agent token endpoint: it never handles agents directly', async () => {
    assert.equal((await fetch(`${IDENTITY()}/oauth2/token`, { method: 'POST' })).status, 404);
    assert.equal((await fetch(`${IDENTITY()}/svid`, { method: 'POST' })).status, 404);
  });
});

describe('Idira SAI Policy, for the Broker', () => {
  it('allows read for everyone and returns the composite Idira Identity signed, with the scopes', async () => {
    const t = (await signIn(person(), 'fake-jira')).body.access_token;
    const r = await decide(t, 'fake-jira', 'whoami');
    assert.equal(r.status, 200);
    assert.deepEqual(r.body.scopes, ['read']);
    assert.equal(claims(r.body.composite).iss, `${IDENTITY()}/AisSai/`);
    assert.equal(claims(r.body.composite).act.sub, 'spiffe://acme.test/workstation/laptop/claude-code');
  });

  it('uses the user\'s groups from Idira Identity: a writer may write, others may not', async () => {
    const maya = (await signIn(person('maya@acme.test'), 'fake-jira')).body.access_token;
    const wes = (await signIn(person('wes@acme.test'), 'fake-jira')).body.access_token;
    assert.equal((await decide(maya, 'fake-jira', 'update_issue')).status, 403);
    assert.deepEqual((await decide(wes, 'fake-jira', 'update_issue')).body.scopes, ['write']);
  });

  it('refuses an unknown tool, a token for another server, a revoked token, and a caller that is not the Broker', async () => {
    const t = (await signIn(person(), 'fake-jira')).body.access_token;
    assert.equal((await decide(t, 'fake-jira', 'drop_database')).status, 403);
    assert.equal((await decide(t, 'fake-wiki', 'whoami')).status, 403);
    assert.equal((await decide(t, 'fake-jira', 'whoami', 'not-the-broker')).status, 401);
    await fetch(`${SAI()}/oauth2/revoke`, { method: 'POST', body: new URLSearchParams({ token: t }) });
    assert.equal((await decide(t, 'fake-jira', 'whoami')).status, 401);
  });

  it('when Idira Identity disables the user, Idira SAI drops their records at once', async () => {
    const t = (await signIn(person('wes@acme.test'), 'fake-jira')).body.access_token;
    assert.equal((await decide(t, 'fake-jira', 'whoami')).status, 200);
    await fetch(`${IDENTITY()}/admin/users/wes%40acme.test/disable`, { method: 'POST' });
    try {
      assert.equal((await decide(t, 'fake-jira', 'whoami')).status, 401);
    } finally {
      await fetch(`${IDENTITY()}/admin/users/wes%40acme.test/enable`, { method: 'POST' });
    }
  });
});

describe('Idira Identity: filing the IdP token for a real tenant\'s sign-in', () => {
  const body = JSON.stringify({ issuer: 'https://real-idp.test/App/', sub: 'real-user-1', email: 'real@acme.test' });
  it('files a refresh token under the identity a REAL provider recorded, only when the Token Module\'s ingest token is presented', async () => {
    assert.equal((await fetch(`${IDENTITY()}/admin/hand-off`, { method: 'POST', body })).status, 401, 'no credential: refused');
    assert.equal((await fetch(`${IDENTITY()}/admin/hand-off`, { method: 'POST', headers: { authorization: 'Bearer nope' }, body })).status, 401, 'wrong credential: refused');
    const before = filed.length;
    const ok = await fetch(`${IDENTITY()}/admin/hand-off`, { method: 'POST', headers: { authorization: `Bearer ${INGEST}` }, body });
    assert.equal(ok.status, 200);
    assert.equal(filed.length, before + 1);
    assert.equal(filed.at(-1)!.issuer, 'https://real-idp.test/App/', 'filed under the issuer it was given, not the simulation\'s');
    assert.equal(filed.at(-1)!.sub, 'real-user-1');
  });
  it('rejects a hand-off with a missing field', async () => {
    const r = await fetch(`${IDENTITY()}/admin/hand-off`, { method: 'POST', headers: { authorization: `Bearer ${INGEST}` }, body: JSON.stringify({ issuer: 'x' }) });
    assert.equal(r.status, 400);
  });
});
