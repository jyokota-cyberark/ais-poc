import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, describe, it } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { createFakeJira } from './server.js';

// The Idira-trusted route: a customer-owned server (Fake Wiki) whose AS trusts Idira's Token Module. Its token names the agent.

const TM_ISSUER = 'http://idira.test/token-module';
const KID = 'tm-1';
const tmKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
const attacker = generateKeyPairSync('rsa', { modulusLength: 2048 });
let wiki: Server;
let keys: Server;
let base = '';

const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (key: KeyObject, claims: Record<string, unknown>) => {
  const h = b64({ alg: 'RS256', typ: 'JWT', kid: KID });
  const p = b64(claims);
  return `${h}.${p}.${sign('RSA-SHA256', Buffer.from(`${h}.${p}`), key).toString('base64url')}`;
};
const good = (over: Record<string, unknown> = {}) => ({
  iss: TM_ISSUER,
  aud: base,
  sub: 'idira-sub-maya',
  email: 'maya@acme.test',
  act: { sub: 'spiffe://acme.test/workstation/laptop/claude-code', assurance: 'svid' },
  scope: 'read',
  jti: randomBytes(8).toString('hex'),
  exp: Math.floor(Date.now() / 1000) + 120,
  ...over,
});

before(async () => {
  keys = createServer((_q, r) => r.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ keys: [{ ...tmKey.publicKey.export({ format: 'jwk' }), kid: KID, alg: 'RS256' }] })));
  await new Promise<void>((r) => keys.listen(0, '127.0.0.1', r));
  // The issuer must equal the address the assertion is addressed to; listen first, then build with it.
  const probe = createServer();
  await new Promise<void>((r) => probe.listen(0, '127.0.0.1', r));
  const port = (probe.address() as AddressInfo).port;
  await new Promise<void>((r) => probe.close(() => r()));
  base = `http://127.0.0.1:${port}`;
  wiki = createFakeJira({
    port,
    issuer: base,
    audienceName: 'fake-wiki',
    clientId: 'own',
    clientSecret: 'own',
    accessTokenTtlSeconds: 300,
    idiraTrusted: { issuer: TM_ISSUER, jwksUrl: `http://127.0.0.1:${(keys.address() as AddressInfo).port}/` },
  });
  await new Promise<void>((r) => wiki.listen(port, '127.0.0.1', r));
});
after(() => {
  wiki.close();
  keys.close();
});

const redeem = (assertion: string) =>
  fetch(`${base}/token`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }) });

describe('Fake Wiki on the Idira-trusted route', () => {
  it('trades a Token Module assertion for its own token, and whoami names the user AND the agent', async () => {
    const r = await redeem(jwt(tmKey.privateKey, good()));
    assert.equal(r.status, 200);
    const { access_token } = (await r.json()) as { access_token: string };
    const client = new Client({ name: 't', version: '0' });
    await client.connect(new StreamableHTTPClientTransport(new URL(`${base}/mcp`), { requestInit: { headers: { authorization: `Bearer ${access_token}` } } }));
    const who = (await client.callTool({ name: 'whoami', arguments: {} })) as { content: Array<{ text: string }> };
    await client.close();
    const parsed = JSON.parse(who.content[0].text);
    assert.equal(parsed.account, 'maya@acme.test');
    assert.equal(parsed.agent, 'spiffe://acme.test/workstation/laptop/claude-code');
  });

  const refusal = async (assertion: string) => {
    const r = await redeem(assertion);
    return { status: r.status, why: ((await r.json()) as { error_description?: string }).error_description ?? '' };
  };

  it('refuses an assertion not signed by the trusted Token Module key', async () => {
    assert.match((await refusal(jwt(attacker.privateKey, good()))).why, /bad signature|unknown signing key/);
  });
  it('refuses an assertion for another authorization server', async () => {
    assert.match((await refusal(jwt(tmKey.privateKey, good({ aud: 'https://other.test' })))).why, /another authorization server/);
  });
  it('refuses an assertion from another issuer', async () => {
    assert.match((await refusal(jwt(tmKey.privateKey, good({ iss: 'http://evil.test' })))).why, /wrong issuer/);
  });
  it('refuses an expired assertion', async () => {
    assert.match((await refusal(jwt(tmKey.privateKey, good({ exp: Math.floor(Date.now() / 1000) - 5 })))).why, /expired/);
  });
  it('refuses an assertion that names no acting agent', async () => {
    assert.match((await refusal(jwt(tmKey.privateKey, good({ act: undefined })))).why, /no acting agent/);
  });
  it('refuses a replayed assertion', async () => {
    const a = jwt(tmKey.privateKey, good());
    assert.equal((await redeem(a)).status, 200);
    assert.match((await refusal(a)).why, /already used/);
  });
  it('its door refuses the assertion itself and anything not issued by it', async () => {
    const call = (t: string) => fetch(`${base}/mcp`, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: `Bearer ${t}` }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '0' } } }) });
    assert.equal((await call(jwt(tmKey.privateKey, good()))).status, 401);
    assert.equal((await call('pat_' + randomBytes(20).toString('hex'))).status, 401);
  });
});
