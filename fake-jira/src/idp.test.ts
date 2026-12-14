import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, describe, it } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { createFakeJira } from './server.js';

// The company-login route: Fake Jira accepts a token signed by the company IdP, and nothing else a caller might hold.

const IDP_ISSUER = 'http://idp.test/okta';
const AUDIENCE = 'fake-jira';

const idpKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
const attackerKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
const KID = 'okta-1';

let jira: Server;
let keysServer: Server;
let base = '';
let keyFetches = 0;

const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
function jwt(key: KeyObject, claims: Record<string, unknown>, header: Record<string, unknown> = {}) {
  const head = b64({ alg: 'RS256', typ: 'JWT', kid: KID, ...header });
  const body = b64(claims);
  return `${head}.${body}.${sign('RSA-SHA256', Buffer.from(`${head}.${body}`), key).toString('base64url')}`;
}
const good = (over: Record<string, unknown> = {}) => ({
  iss: IDP_ISSUER,
  aud: AUDIENCE,
  sub: 'user-maya-1',
  email: 'maya@acme.test',
  scp: 'read',
  exp: Math.floor(Date.now() / 1000) + 300,
  ...over,
});

before(async () => {
  keysServer = createServer((_req, res) => {
    keyFetches++;
    const jwk = idpKey.publicKey.export({ format: 'jwk' });
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ keys: [{ ...jwk, kid: KID, alg: 'RS256', use: 'sig' }] }));
  });
  await new Promise<void>((r) => keysServer.listen(0, '127.0.0.1', r));
  const jwksUrl = `http://127.0.0.1:${(keysServer.address() as AddressInfo).port}/keys`;

  jira = createFakeJira({
    port: 0,
    issuer: 'http://127.0.0.1',
    clientId: 'c',
    clientSecret: randomBytes(8).toString('hex'),
    accessTokenTtlSeconds: 60,
    idp: { issuer: IDP_ISSUER, jwksUrl, audience: AUDIENCE },
  });
  await new Promise<void>((r) => jira.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(jira.address() as AddressInfo).port}`;
});
after(() => {
  jira.close();
  keysServer.close();
});

const call = (token?: string) =>
  fetch(`${base}/mcp`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '0' } } }),
  });

describe('Fake Jira on the company-login route', () => {
  it('refuses a request with no token', async () => {
    assert.equal((await call()).status, 401);
  });

  it('accepts a token signed by the IdP, for this service, and runs tools as that user', async () => {
    const token = jwt(idpKey.privateKey, good());
    const client = new Client({ name: 't', version: '0' });
    await client.connect(new StreamableHTTPClientTransport(new URL(`${base}/mcp`), { requestInit: { headers: { authorization: `Bearer ${token}` } } }));
    const tools = await client.listTools();
    assert.ok(tools.tools.length > 0);
    await client.close();
  });

  it('refuses an opaque token such as the one the agent holds (an Albus token)', async () => {
    assert.equal((await call('pat_' + randomBytes(24).toString('hex'))).status, 401);
  });

  it('refuses a token signed with a key the IdP did not publish', async () => {
    assert.equal((await call(jwt(attackerKey.privateKey, good()))).status, 401);
  });

  it('refuses a token for another audience', async () => {
    assert.equal((await call(jwt(idpKey.privateKey, good({ aud: 'some-other-app' })))).status, 401);
  });

  it('refuses a token from another issuer', async () => {
    assert.equal((await call(jwt(idpKey.privateKey, good({ iss: 'http://evil.test' })))).status, 401);
  });

  it('refuses an expired token', async () => {
    assert.equal((await call(jwt(idpKey.privateKey, good({ exp: Math.floor(Date.now() / 1000) - 60 })))).status, 401);
  });

  it('refuses the none algorithm', async () => {
    const head = b64({ alg: 'none', typ: 'JWT', kid: KID });
    assert.equal((await call(`${head}.${b64(good())}.`)).status, 401);
  });

  it('does not refetch keys for every forged token (at most once a minute)', async () => {
    const before = keyFetches;
    for (let i = 0; i < 5; i++) await call(jwt(attackerKey.privateKey, good(), { kid: `unknown-${i}` }));
    assert.ok(keyFetches - before <= 1, `refetched ${keyFetches - before} times`);
  });
});
