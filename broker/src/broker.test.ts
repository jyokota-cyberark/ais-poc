import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, beforeEach, describe, it } from 'node:test';
import { createBroker } from './server.js';

// The Broker against stand-ins for Idira SAI and the Token Module, so every branch can be forced. The real services are exercised by
// scripts/ais2-e2e.mjs; these tests pin the Broker's own rules: who may call, in what order, and that a deny never gets a token.

const SAI_TOKEN = 'broker-' + randomBytes(6).toString('hex');
const GOOD_GATEWAY = 'a'.repeat(64);
const RES = 'https://gateway.local/mcp/fake-jira';
const COMPOSITE = 'eyJ.composite-from-idira-identity.sig';

interface Stub {
  token: string; // the AIS access token Idira SAI recognises
  boundTo: string; // the resource it is bound to
  decision: { allow: boolean; scopes: string[]; why: string };
  gatewayResources: string[] | null; // null = unregistered gateway
  saiDown: boolean;
  tenant?: string; // the tenant Idira SAI names in its answer (leave unset for an answer that names none)
  tokenModuleStatus: number;
  tokenModuleBody: Record<string, unknown>;
}
const stub: Stub = {} as Stub;
const order: string[] = [];
let tokenModuleForm: URLSearchParams | undefined;

function reset() {
  stub.token = 'ais-at-good';
  stub.boundTo = RES;
  stub.decision = { allow: true, scopes: ['read'], why: 'allowed' };
  stub.gatewayResources = [RES];
  stub.saiDown = false;
  stub.tokenModuleStatus = 200;
  stub.tokenModuleBody = { access_token: 'app-token-1', expires_in: 3600, scope: 'read' };
  order.length = 0;
  tokenModuleForm = undefined;
}

const read = (req: IncomingMessage) => new Promise<string>((r) => { const c: Buffer[] = []; req.on('data', (x: Buffer) => c.push(x)); req.on('end', () => r(Buffer.concat(c).toString())); });
const json = (res: ServerResponse, status: number, body: unknown) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));

const sai = createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', 'http://x');
  const body = new URLSearchParams(await read(req));
  if (req.headers.authorization !== `Bearer ${SAI_TOKEN}`) return json(res, 401, { error: 'invalid_client' });
  if (url.pathname.startsWith('/sai/gateways/')) {
    order.push('registry');
    return stub.gatewayResources ? json(res, 200, { name: 'test-gw', resources: stub.gatewayResources }) : json(res, 404, { error: 'unknown_gateway' });
  }
  if (url.pathname === '/broker/decide') {
    order.push('decide');
    if (stub.saiDown) return json(res, 503, {});
    if (body.get('access_token') !== stub.token) return json(res, 401, { allow: false, error: 'invalid_token', why: 'unknown' });
    if (body.get('resource') !== stub.boundTo) return json(res, 403, { allow: false, error: 'access_denied', why: 'bound to a different server' });
    if (!stub.decision.allow) return json(res, 403, { allow: false, error: 'access_denied', why: stub.decision.why, ...(stub.tenant ? { tenant: stub.tenant } : {}) });
    return json(res, 200, { ...stub.decision, ...(stub.tenant ? { tenant: stub.tenant } : {}), server: 'fake-jira', route: 'okta_token', sub: 'user-1', act: { sub: 'spiffe://acme.test/w/claude', assurance: 'svid' }, composite_id: 'cmp-1', composite: COMPOSITE });
  }
  return json(res, 404, {});
});
const tokenModule = createServer(async (req, res) => {
  order.push('token-module');
  tokenModuleForm = new URLSearchParams(await read(req));
  json(res, stub.tokenModuleStatus, stub.tokenModuleBody);
});

let broker: ReturnType<typeof createBroker>;
let brokerUrl = '';
before(async () => {
  await Promise.all([new Promise<void>((r) => sai.listen(0, '127.0.0.1', r)), new Promise<void>((r) => tokenModule.listen(0, '127.0.0.1', r))]);
  broker = createBroker({
    port: 0,
    idiraUrl: `http://127.0.0.1:${(sai.address() as AddressInfo).port}`,
    idiraBrokerToken: SAI_TOKEN,
    tokenModuleUrl: `http://127.0.0.1:${(tokenModule.address() as AddressInfo).port}`,
    maxCacheSeconds: 300,
    recordCalls: true,
    // The tests choose the gateway out of band (a header only the test sends, honoured only because this test config asks for it).
    testGatewayThumbprint: (req) => req.headers['x-test-gateway-thumbprint'] as string | undefined,
  });
  await new Promise<void>((r) => broker.listen(0, '127.0.0.1', r));
  brokerUrl = `http://127.0.0.1:${(broker.address() as AddressInfo).port}`;
});
after(() => { broker.close(); sai.close(); tokenModule.close(); });
beforeEach(reset);

const call = (fields: Record<string, string>, gateway: string | null = GOOD_GATEWAY) =>
  fetch(`${brokerUrl}/v1/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', ...(gateway ? { 'x-test-gateway-thumbprint': gateway } : {}) },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange', subject_token: stub.token, resource: RES, tool: 'whoami', ...fields }),
  }).then(async (r) => ({ status: r.status, body: (await r.json()) as Record<string, any> }));

describe('an allowed call', () => {
  it('returns the app token, capped to the cache limit, with who is acting and no AIS access token or assertion', async () => {
    const r = await call({});
    assert.equal(r.status, 200);
    assert.equal(r.body.access_token, 'app-token-1');
    assert.equal(r.body.expires_in, 300, 'the Token Module said 3600; the revocation bound caps it at 300');
    assert.equal(r.body.ais.sub, 'user-1');
    assert.equal(r.body.ais.act.sub, 'spiffe://acme.test/w/claude');
    assert.match(r.body.ais.decision_id, /^dec-/);
    assert.equal(JSON.stringify(r.body).includes('ais-at-good'), false, 'the AIS access token is never echoed');
    assert.equal(JSON.stringify(r.body).includes('.s"'), false, 'no assertion in the answer');
  });

  it('asks in the right order: the registry, then Idira SAI once, and only then the Token Module', async () => {
    await call({});
    assert.deepEqual(order, ['registry', 'decide', 'token-module']);
    assert.equal(order.at(-1), 'token-module', 'the app token is the last thing that happens');
    assert.equal(order.filter((x) => x === 'token-module').length, 1);
  });

  it('gives the Token Module the composite Idira Identity signed and only the scopes policy allowed', async () => {
    stub.decision = { allow: true, scopes: ['read'], why: 'allowed' };
    await call({});
    assert.equal(tokenModuleForm?.get('scope'), 'read');
    assert.equal(tokenModuleForm?.get('resource'), 'fake-jira');
    assert.equal(tokenModuleForm?.get('subject_token'), COMPOSITE);
  });
  it('never returns the composite to the gateway', async () => {
    const r = await call({});
    assert.equal(JSON.stringify(r.body).includes(COMPOSITE), false);
  });

  it('works with no tool (initialize, tools/list): the question is whether the agent may use the server at all', async () => {
    const r = await call({ tool: '' });
    assert.equal(r.status, 200);
  });
});

describe('a refused call never reaches the Token Module', () => {
  const refused = async (label: string, status: number, error: string, fn?: () => void, fields: Record<string, string> = {}, gateway: string | null = GOOD_GATEWAY) => {
    it(label, async () => {
      fn?.();
      const r = await call(fields, gateway);
      assert.equal(r.status, status, JSON.stringify(r.body));
      assert.equal(r.body.error, error);
      assert.equal(r.body.access_token, undefined);
      assert.equal(order.includes('token-module'), false, 'the Token Module was never asked');
    });
  };
  refused('no gateway credential', 401, 'invalid_client', undefined, {}, null);
  refused('a gateway SAI does not know', 401, 'invalid_client', () => { stub.gatewayResources = null; });
  refused('a gateway registered for other servers only', 403, 'access_denied', () => { stub.gatewayResources = ['https://gateway.local/mcp/other']; });
  refused('an AIS access token Idira SAI does not recognise (unknown, expired or revoked)', 401, 'invalid_token', undefined, { subject_token: 'ais-at-other' });
  refused('an AIS access token bound to a different server', 403, 'access_denied', () => { stub.boundTo = 'https://gateway.local/mcp/fake-wiki'; });
  refused('SAI Policy says no', 403, 'access_denied', () => { stub.decision = { allow: false, scopes: [], why: 'policy gives this user no write access' }; }, { tool: 'update_issue' });
  refused('a missing resource', 400, 'invalid_target', undefined, { resource: '' });
  refused('a missing subject token', 400, 'invalid_request', undefined, { subject_token: '' });
  refused('the wrong grant type', 400, 'unsupported_grant_type', undefined, { grant_type: 'client_credentials' });
});

describe('failing closed', () => {
  it('answers 503 and issues nothing when Idira SAI is down', async () => {
    stub.saiDown = true;
    const r = await call({});
    assert.equal(r.status, 503);
    assert.equal(order.includes('token-module'), false);
  });
  it('answers 503 when the Token Module is down, and never hands back a partial answer', async () => {
    stub.tokenModuleStatus = 503;
    stub.tokenModuleBody = { error: 'server_error' };
    const r = await call({});
    assert.equal(r.status, 503);
    assert.equal(r.body.access_token, undefined);
  });
  it('passes on the Token Module\'s refusal as a deny, not as a token', async () => {
    stub.tokenModuleStatus = 400;
    stub.tokenModuleBody = { error: 'invalid_target', error_description: 'vendor route has no Token Module token' };
    const r = await call({});
    assert.equal(r.status, 400);
    assert.equal(r.body.error, 'invalid_target');
    assert.equal(r.body.access_token, undefined);
  });
});

describe('the gateway is known only by its credential', () => {
  it('ignores a thumbprint header and a body field when no test seam is configured', async () => {
    const plain = createBroker({ port: 0, idiraUrl: 'http://127.0.0.1:1', idiraBrokerToken: 'x', tokenModuleUrl: 'http://127.0.0.1:1', maxCacheSeconds: 300 });
    await new Promise<void>((r) => plain.listen(0, '127.0.0.1', r));
    try {
      const url = `http://127.0.0.1:${(plain.address() as AddressInfo).port}/v1/token`;
      const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', 'x-test-gateway-thumbprint': GOOD_GATEWAY }, body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange', subject_token: 'ais-at-good', resource: RES, gateway: 'kong', thumbprint: GOOD_GATEWAY }) });
      assert.equal(r.status, 401);
      assert.equal(((await r.json()) as { error: string }).error, 'invalid_client');
    } finally {
      plain.close();
    }
  });
});

describe('the audit trail', () => {
  it('records which tenant Idira SAI says the call was for, on an allow and on a refusal, and none when SAI named none', async () => {
    stub.tenant = 'tenant-b';
    await call({});
    stub.decision = { allow: false, scopes: [], why: 'no' };
    await call({ tool: 'update_issue' });
    stub.tenant = undefined;
    await call({ tool: 'whoami' });
    const { calls } = (await (await fetch(`${brokerUrl}/admin/calls`)).json()) as { calls: Array<Record<string, string>> };
    const [allowed, refused, unnamed] = calls.slice(-3);
    assert.equal(allowed.tenant, 'tenant-b');
    assert.equal(refused.tenant, 'tenant-b');
    assert.equal('tenant' in unnamed, false);
  });

  it('records each call, allowed or refused, with the gateway, resource, tool and reason, and never a token', async () => {
    await call({});
    stub.decision = { allow: false, scopes: [], why: 'no' };
    await call({ tool: 'update_issue' });
    const { calls } = (await (await fetch(`${brokerUrl}/admin/calls`)).json()) as { calls: Array<Record<string, string>> };
    const mine = calls.slice(-2);
    assert.deepEqual(mine.map((c) => c.outcome), ['allow', 'deny']);
    assert.equal(mine[0].gateway, 'test-gw');
    assert.equal(mine[1].tool, 'update_issue');
    assert.equal(JSON.stringify(calls).includes('app-token-1'), false);
    assert.equal(JSON.stringify(calls).includes('ais-at-good'), false);
  });
});
