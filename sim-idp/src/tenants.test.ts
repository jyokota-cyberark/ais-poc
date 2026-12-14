import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, beforeEach, describe, it } from 'node:test';
import { createIdentity } from './identity.js';
import { createSai, gatewaysFromEnv, tenantsFromEnv } from './sai.js';
import { createSwa } from './swa.js';

// Two Idira Identity tenants (tenant-a, tenant-b) in front of ONE Idira SAI, and three gateways:
//   gw-a  serves tenant tenant-a only        gw-b  serves tenant tenant-b only        gw-both  serves BOTH, an address for each
// The rule under test: a person who signed in through one gateway and tenant has NO access through another gateway or tenant
// without signing in there. Isolation is by ADDRESS: an address belongs to one gateway and one tenant, a token is bound to the exact
// address it was issued for, and an approval, a sign-in record and a person's identity belong to their tenant.

const ATTEST = randomBytes(8).toString('hex');
const BROKER = randomBytes(12).toString('hex');
const AGENT = 'claude-code-client';
const REDIRECT = 'http://localhost:8810/callback';
const SECRET = { 'tenant-a': randomBytes(12).toString('hex'), 'tenant-b': randomBytes(12).toString('hex') };
const ADDR = {
  'gw-a': (s: string) => `https://gw-a.local/mcp/${s}`,
  'gw-b': (s: string) => `https://gw-b.local/mcp/${s}`,
  'gw-both-tenant-a': (s: string) => `https://gw-both.local/t/tenant-a/${s}`,
  'gw-both-tenant-b': (s: string) => `https://gw-both.local/t/tenant-b/${s}`,
};

const listen = (s: Server) => new Promise<number>((r) => s.listen(0, '127.0.0.1', () => r((s.address() as AddressInfo).port)));
const ports = { swa: 0, idA: 0, idB: 0, sai: 0 };
const servers: Server[] = [];
const b64u = (b: Buffer) => b.toString('base64url');

before(async () => {
  const free = async () => { const s = createServer(); const p = await listen(s); s.close(); return p; };
  for (const k of Object.keys(ports) as Array<keyof typeof ports>) ports[k] = await free();
  const u = (k: keyof typeof ports) => `http://127.0.0.1:${ports[k]}`;
  const swa = createSwa({ port: 0, trustDomain: 'acme.test', attestationSecret: ATTEST, defaultAudience: `${u('sai')}/oauth2/token` });
  // One simulated Idira Identity per tenant, each with its OWN app secret and its OWN people. Both trust Idira SAI's statements,
  // issued per tenant under that tenant's own issuer name.
  const identityFor = (tenant: 'tenant-a' | 'tenant-b', port: keyof typeof ports, users: string[]) => createIdentity({
    port: 0, base: u(port),
    saiApp: { appId: 'AisSai', clientId: `idira-sai-${tenant}`, clientSecret: SECRET[tenant], redirectUris: [`${u('sai')}/oauth2/callback`] },
    users: users.map((email) => ({ email, groups: [] })),
    signInTokenTtlSeconds: 300, compositeTtlSeconds: 600,
    sai: { issuer: `${u('sai')}/${tenant}`, jwksUrl: `${u('sai')}/keys`, eventsUrl: `${u('sai')}/events/identity` },
  });
  const idA = identityFor('tenant-a', 'idA', ['maya@tenant-a.test']);
  const idB = identityFor('tenant-b', 'idB', ['sam@tenant-b.test']);
  const server = (resource: string) => ({ route: 'idira_trusted' as const, scopes: ['read', 'write'], name: resource, tools: { whoami: 'read', update_issue: 'write' } });
  const sai = createSai({
    port: 0, base: u('sai'),
    agents: [{ clientId: AGENT, name: 'Claude Code', spiffeIds: ['spiffe://acme.test/workstation/*'], maxScope: ['read', 'write'], servers: { 'fake-jira': server('Fake Jira'), github: server('GitHub') } }],
    agentRedirectUris: [REDIRECT],
    resourceBase: 'https://stack.local/mcp',
    defaultTenant: 'tenant-a',
    gateways: {
      ['a'.repeat(64)]: { name: 'gw-a', servers: ['fake-jira', 'github'], bindings: [{ tenant: 'tenant-a', resourceBase: 'https://gw-a.local/mcp' }] },
      ['b'.repeat(64)]: { name: 'gw-b', servers: ['fake-jira', 'github'], bindings: [{ tenant: 'tenant-b', resourceBase: 'https://gw-b.local/mcp' }] },
      ['c'.repeat(64)]: { name: 'gw-both', servers: ['fake-jira', 'github'], bindings: [{ tenant: 'tenant-a', resourceBase: 'https://gw-both.local/t/tenant-a' }, { tenant: 'tenant-b', resourceBase: 'https://gw-both.local/t/tenant-b' }] },
    },
    policy: { '*': ['read'] },
    identity: { url: u('idA'), publicUrl: u('idA'), appId: 'AisSai', clientId: 'idira-sai-tenant-a', clientSecret: SECRET['tenant-a'], directory: true },
    statementIssuer: `${u('sai')}/tenant-a`,
    tenants: { 'tenant-b': { url: u('idB'), publicUrl: u('idB'), appId: 'AisSai', clientId: 'idira-sai-tenant-b', clientSecret: SECRET['tenant-b'], directory: true, statementIssuer: `${u('sai')}/tenant-b` } },
    swa: { bundleUrl: `${u('swa')}/bundle`, trustDomain: 'acme.test' },
    brokerToken: BROKER,
  });
  const pairs: Array<[Server, keyof typeof ports]> = [[swa, 'swa'], [idA, 'idA'], [idB, 'idB'], [sai, 'sai']];
  for (const [s, k] of pairs) { await new Promise<void>((r) => s.listen(ports[k], '127.0.0.1', r)); servers.push(s); }
});
after(() => servers.forEach((s) => s.close()));

const SAI = () => `http://127.0.0.1:${ports.sai}`;
const SWA = () => `http://127.0.0.1:${ports.swa}`;
async function svid() {
  const r = await fetch(`${SWA()}/svid`, { method: 'POST', body: new URLSearchParams({ spiffe_id: 'spiffe://acme.test/workstation/laptop/claude-code', attestation: ATTEST }) });
  return ((await r.json()) as { svid: string }).svid;
}

/** A person at a browser: follows redirects, fills the tenant's sign-in page and Idira SAI's approval page. */
function person(email: string) {
  const jar = new Map<string, string>();
  const go = async (url: string, init: RequestInit = {}) => {
    const host = new URL(url).host;
    const r = await fetch(url, { redirect: 'manual', ...init, headers: { ...(init.headers as Record<string, string>), ...(jar.get(host) ? { cookie: jar.get(host)! } : {}) } });
    const set = r.headers.get('set-cookie');
    if (set) jar.set(host, set.split(';')[0]);
    return r;
  };
  const pages: string[] = [];
  return {
    pages,
    /** Sign in for `resource`. Returns the code, or the HTTP answer if Idira SAI refused at the start. */
    async code(resource: string) {
      const verifier = b64u(randomBytes(32));
      const q = new URLSearchParams({ client_id: AGENT, response_type: 'code', redirect_uri: REDIRECT, code_challenge: b64u(createHash('sha256').update(verifier).digest()), code_challenge_method: 'S256', resource, state: 'st' });
      let url = `${SAI()}/oauth2/authorize?${q}`;
      const seen: string[] = [];
      for (let i = 0; i < 10; i++) {
        if (url.startsWith(REDIRECT)) break;
        let r = await go(url);
        if (r.status === 400) return { refused: await r.json() as Record<string, string> };
        if (!r.headers.get('location')) {
          const html = await r.text();
          const title = /<h2[^>]*>([^<]+)</.exec(html)?.[1] ?? '?';
          seen.push(title);
          const action = new URL(/action="([^"]+)"/.exec(html)![1], url).toString();
          const fields = Object.fromEntries([...html.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)"/g)].map((m) => [m[1], m[2]]));
          r = await go(action, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ ...fields, ...(title === 'Sign in' ? { email } : {}) }) });
          url = action;
        }
        if (r.status >= 400) return { refused: { error: `HTTP ${r.status}`, error_description: (await r.text()).replace(/<[^>]+>/g, ' ').trim().slice(0, 160) } };
        url = new URL(r.headers.get('location')!, url).toString();
      }
      pages.push(seen.join(' + ') || '(silent)');
      return { code: new URL(url).searchParams.get('code')!, verifier };
    },
  };
}
const tokenAt = (fields: Record<string, string>): Promise<{ status: number; body: Record<string, string> }> => fetch(`${SAI()}/oauth2/token`, { method: 'POST', body: new URLSearchParams({ client_id: AGENT, redirect_uri: REDIRECT, ...fields }) }).then(async (r) => ({ status: r.status, body: (await r.json()) as Record<string, string> }));
async function signIn(email: string, resource: string): Promise<{ status: number; body: Record<string, string>; pages: string[] }> {
  const p = person(email);
  const got = await p.code(resource);
  if ('refused' in got) return { status: 400, body: got.refused as Record<string, string>, pages: p.pages };
  const r = await tokenAt({ grant_type: 'authorization_code', code: got.code, code_verifier: got.verifier, resource, client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer', client_assertion: await svid() });
  return { ...r, pages: p.pages };
}
const decide = (token: string, resource: string, tool = 'whoami') => fetch(`${SAI()}/broker/decide`, { method: 'POST', headers: { authorization: `Bearer ${BROKER}` }, body: new URLSearchParams({ access_token: token, resource, tool }) }).then(async (r) => ({ status: r.status, body: (await r.json()) as Record<string, any> }));
const claims = (jwt: string) => JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString('utf8'));

describe('two tenants: the address says which tenant', () => {
  beforeEach(() => fetch(`${SAI()}/admin/approvals/clear`, { method: 'POST', body: '{}' }));

  it('a person signs in at the tenant their gateway is bound to, and the composite comes from THAT tenant', async () => {
    const a = await signIn('maya@tenant-a.test', ADDR['gw-a']('fake-jira'));
    assert.equal(a.status, 200, JSON.stringify(a.body));
    const ra = await decide(a.body.access_token, ADDR['gw-a']('fake-jira'));
    assert.equal(ra.status, 200);
    assert.equal(claims(ra.body.composite).iss, `http://127.0.0.1:${ports.idA}/AisSai/`);

    const b = await signIn('sam@tenant-b.test', ADDR['gw-b']('fake-jira'));
    assert.equal(b.status, 200, JSON.stringify(b.body));
    const rb = await decide(b.body.access_token, ADDR['gw-b']('fake-jira'));
    assert.equal(rb.status, 200);
    assert.equal(claims(rb.body.composite).iss, `http://127.0.0.1:${ports.idB}/AisSai/`);
  });

  it('the decision names the tenant, in an allow and in a refusal (the Broker logs it)', async () => {
    const a = await signIn('maya@tenant-a.test', ADDR['gw-a']('fake-jira'));
    const b = await signIn('sam@tenant-b.test', ADDR['gw-b']('fake-jira'));
    assert.equal((await decide(a.body.access_token, ADDR['gw-a']('fake-jira'))).body.tenant, 'tenant-a');
    assert.equal((await decide(b.body.access_token, ADDR['gw-b']('fake-jira'))).body.tenant, 'tenant-b');
    // refused for using the token at the other tenant's address: the answer still says whose token it is
    const refused = await decide(a.body.access_token, ADDR['gw-b']('fake-jira'));
    assert.equal(refused.status, 403);
    assert.equal(refused.body.tenant, 'tenant-a');
    // an unknown token has no tenant to name
    assert.equal((await decide('ais-at-unknown', ADDR['gw-a']('fake-jira'))).body.tenant, undefined);
  });

  it('a tenant\'s people cannot sign in through the other tenant\'s gateway: the other Identity does not know them', async () => {
    const r = await signIn('maya@tenant-a.test', ADDR['gw-b']('fake-jira'));
    assert.notEqual(r.status, 200);
  });

  it('ONE gateway serving both tenants: each address signs in at its own tenant', async () => {
    const a = await signIn('maya@tenant-a.test', ADDR['gw-both-tenant-a']('fake-jira'));
    const b = await signIn('sam@tenant-b.test', ADDR['gw-both-tenant-b']('fake-jira'));
    assert.equal(a.status, 200, JSON.stringify(a.body));
    assert.equal(b.status, 200, JSON.stringify(b.body));
    assert.equal(claims((await decide(a.body.access_token, ADDR['gw-both-tenant-a']('fake-jira'))).body.composite).iss, `http://127.0.0.1:${ports.idA}/AisSai/`);
    assert.equal(claims((await decide(b.body.access_token, ADDR['gw-both-tenant-b']('fake-jira'))).body.composite).iss, `http://127.0.0.1:${ports.idB}/AisSai/`);
  });
});

describe('two tenants: isolation (a token works at one address and nowhere else)', () => {
  beforeEach(() => fetch(`${SAI()}/admin/approvals/clear`, { method: 'POST', body: '{}' }));

  it('scenario (a): a token from the tenant-1 gateway is refused at the tenant-2 gateway, same server', async () => {
    const t = (await signIn('maya@tenant-a.test', ADDR['gw-a']('fake-jira'))).body.access_token;
    assert.equal((await decide(t, ADDR['gw-a']('fake-jira'))).status, 200);
    assert.equal((await decide(t, ADDR['gw-b']('fake-jira'))).status, 403);
  });

  it('scenario (b): on ONE gateway serving both tenants, a tenant-1 token is refused at tenant 2\'s address', async () => {
    const t = (await signIn('maya@tenant-a.test', ADDR['gw-both-tenant-a']('fake-jira'))).body.access_token;
    assert.equal((await decide(t, ADDR['gw-both-tenant-a']('fake-jira'))).status, 200);
    assert.equal((await decide(t, ADDR['gw-both-tenant-b']('fake-jira'))).status, 403);
  });

  it('a token for one gateway of the SAME tenant is refused at another gateway of that tenant (gateway isolation holds inside a tenant)', async () => {
    const t = (await signIn('maya@tenant-a.test', ADDR['gw-a']('fake-jira'))).body.access_token;
    assert.equal((await decide(t, ADDR['gw-both-tenant-a']('fake-jira'))).status, 403);
  });

  it('an approval at one tenant is not an approval at another: the same server asks again', async () => {
    const first = await signIn('maya@tenant-a.test', ADDR['gw-a']('fake-jira'));
    assert.deepEqual(first.pages, ['Sign in + Approve']);
    const other = await signIn('sam@tenant-b.test', ADDR['gw-b']('fake-jira'));
    assert.deepEqual(other.pages, ['Sign in + Approve']);
    const approvals = ((await (await fetch(`${SAI()}/admin/approvals`)).json()) as { approvals: Array<{ tenant: string }> }).approvals;
    assert.deepEqual(approvals.map((a) => a.tenant).sort(), ['tenant-a', 'tenant-b']);
  });

  it('every sign-in record names its tenant', async () => {
    await signIn('maya@tenant-a.test', ADDR['gw-a']('github'));
    await signIn('sam@tenant-b.test', ADDR['gw-b']('github'));
    const recs = ((await (await fetch(`${SAI()}/admin/ais-records`)).json()) as { records: Array<{ tenant: string; email: string; resource: string }> }).records;
    assert.equal(recs.find((r) => r.email === 'maya@tenant-a.test')?.tenant, 'tenant-a');
    assert.equal(recs.find((r) => r.email === 'sam@tenant-b.test')?.tenant, 'tenant-b');
  });

  it('a tenant\'s Identity cannot end the OTHER tenant\'s sessions, even for the same sub', async () => {
    await fetch(`${SAI()}/admin/reset`, { method: 'POST', body: '{}' });
    const t = (await signIn('maya@tenant-a.test', ADDR['gw-a']('fake-jira'))).body.access_token;
    const sub = claims((await decide(t, ADDR['gw-a']('fake-jira'))).body.composite).sub as string;
    // Tenant tenant-b's secret names the same sub: it must drop nothing of tenant tenant-a's.
    const r = await fetch(`${SAI()}/events/identity`, { method: 'POST', headers: { authorization: `Bearer ${SECRET['tenant-b']}` }, body: JSON.stringify({ event: 'session-revoked', sub }) });
    assert.equal(((await r.json()) as { dropped: number }).dropped, 0);
    assert.equal((await decide(t, ADDR['gw-a']('fake-jira'))).status, 200);
    // Its own tenant's secret does.
    const own = await fetch(`${SAI()}/events/identity`, { method: 'POST', headers: { authorization: `Bearer ${SECRET['tenant-a']}` }, body: JSON.stringify({ event: 'session-revoked', sub }) });
    assert.equal(((await own.json()) as { dropped: number }).dropped, 1);
    assert.equal((await decide(t, ADDR['gw-a']('fake-jira'))).status, 401);
  });
});

describe('two tenants: the registry and the configuration', () => {
  it('lists each gateway\'s own addresses, one per tenant it serves, and no address twice', async () => {
    const reg = (id: string) => fetch(`${SAI()}/sai/gateways/${id.repeat(64)}`, { headers: { authorization: `Bearer ${BROKER}` } }).then((r) => r.json() as Promise<{ resources: string[] }>);
    assert.deepEqual((await reg('a')).resources, [ADDR['gw-a']('fake-jira'), ADDR['gw-a']('github')]);
    assert.deepEqual((await reg('b')).resources, [ADDR['gw-b']('fake-jira'), ADDR['gw-b']('github')]);
    const both = (await reg('c')).resources;
    assert.equal(both.length, 4);
    const all = [...(await reg('a')).resources, ...(await reg('b')).resources, ...both];
    assert.equal(new Set(all).size, all.length);
  });

  it('publishes each tenant\'s own statement key and issuer name (a statement for one tenant is not valid at the other)', async () => {
    const a = (await (await fetch(`${SAI()}/statement-keys?tenant=tenant-a`)).json()) as { issuer: string };
    const b = (await (await fetch(`${SAI()}/statement-keys?tenant=tenant-b`)).json()) as { issuer: string };
    assert.notEqual(a.issuer, b.issuer);
  });

  it('reads tenants and per-tenant gateway bindings from the environment', () => {
    const gws = gatewaysFromEnv(`${'a'.repeat(64)}:one:fake-jira|github::tenant-a=https://h:1/t/tenant-a;tenant-b=https://h:1/t/tenant-b,${'b'.repeat(64)}:two:fake-jira::https://h:2/ais`);
    assert.deepEqual(gws['a'.repeat(64)].bindings, [{ tenant: 'tenant-a', resourceBase: 'https://h:1/t/tenant-a' }, { tenant: 'tenant-b', resourceBase: 'https://h:1/t/tenant-b' }]);
    assert.equal(gws['b'.repeat(64)].resourceBase, 'https://h:2/ais');
    const t = tenantsFromEnv({ AIS_TENANTS: 'tenant-b', SAI_TENANT_TENANT_B_URL: 'https://x', SAI_TENANT_TENANT_B_CLIENT_ID: 'id', SAI_TENANT_TENANT_B_CLIENT_SECRET: 's' });
    assert.equal(t['tenant-b'].appId, 'AisSaiTokenExchange');
    assert.throws(() => tenantsFromEnv({ AIS_TENANTS: 'tenant-b', SAI_TENANT_TENANT_B_URL: 'https://x' }));
  });
});
