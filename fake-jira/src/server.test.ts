import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { after, before, describe, it } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { createFakeJira } from './server.js';

const CLIENT_ID = 'test-connector';
const CLIENT_SECRET = randomBytes(16).toString('hex');
const REDIRECT_URI = 'http://localhost:9999/callback';

let base = '';
const server = createFakeJira({
  port: 0,
  issuer: 'http://127.0.0.1',
  clientId: CLIENT_ID,
  clientSecret: CLIENT_SECRET,
  accessTokenTtlSeconds: 60,
});

before(async () => {
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
after(() => server.close());

async function obtainTokens(scope: string, account = 'maya') {
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  const consent = await fetch(`${base}/authorize`, {
    method: 'POST',
    redirect: 'manual',
    body: new URLSearchParams({
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      state: 's1',
      scope,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      account,
    }),
  });
  assert.equal(consent.status, 302);
  const location = new URL(consent.headers.get('location') ?? '');
  assert.equal(location.searchParams.get('state'), 's1');
  const response = await fetch(`${base}/token`, {
    method: 'POST',
    headers: { authorization: `Basic ${Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString('base64')}` },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code: location.searchParams.get('code') ?? '',
      redirect_uri: REDIRECT_URI,
      code_verifier: verifier,
    }),
  });
  assert.equal(response.status, 200);
  return (await response.json()) as { access_token: string; refresh_token: string; scope: string };
}

async function refresh(refreshToken: string) {
  return fetch(`${base}/token`, {
    method: 'POST',
    body: new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
      client_id: CLIENT_ID,
      client_secret: CLIENT_SECRET,
    }),
  });
}

async function callTool(accessToken: string, name: string, args: Record<string, unknown> = {}) {
  const client = new Client({ name: 'test', version: '0.0.0' });
  await client.connect(
    new StreamableHTTPClientTransport(new URL(`${base}/mcp`), {
      requestInit: { headers: { authorization: `Bearer ${accessToken}` } },
    })
  );
  try {
    return await client.callTool({ name, arguments: args });
  } finally {
    await client.close();
  }
}

const firstText = (result: Awaited<ReturnType<typeof callTool>>) =>
  (result.content as Array<{ type: string; text: string }>)[0].text;

describe('Fake Jira', () => {
  it('rejects MCP calls without a token', async () => {
    const response = await fetch(`${base}/mcp`, { method: 'POST', body: '{}' });
    assert.equal(response.status, 401);
    assert.match(response.headers.get('www-authenticate') ?? '', /resource_metadata=/);
  });

  it('rejects the token endpoint with a wrong client secret', async () => {
    const response = await fetch(`${base}/token`, {
      method: 'POST',
      body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: 'x', client_id: CLIENT_ID, client_secret: 'wrong' }),
    });
    assert.equal(response.status, 401);
  });

  it('serves tools as the consenting account', async () => {
    const tokens = await obtainTokens('read');
    assert.deepEqual(JSON.parse(firstText(await callTool(tokens.access_token, 'whoami'))), { account: 'maya' });
    const issue = JSON.parse(firstText(await callTool(tokens.access_token, 'get_issue', { key: 'POC-402' })));
    assert.equal(issue.viewer, 'maya');
  });

  it('refuses writes without the write scope and allows them with it', async () => {
    const readOnly = await obtainTokens('read');
    const denied = await callTool(readOnly.access_token, 'update_issue', { key: 'POC-403', summary: 'x' });
    assert.equal(denied.isError, true);
    const writer = await obtainTokens('read write');
    const updated = JSON.parse(firstText(await callTool(writer.access_token, 'update_issue', { key: 'POC-403', summary: 'Fixed' })));
    assert.equal(updated.updatedBy, 'maya');
  });

  it('rotates refresh tokens and revokes the family on reuse', async () => {
    const tokens = await obtainTokens('read');
    const first = await refresh(tokens.refresh_token);
    assert.equal(first.status, 200);
    const rotated = (await first.json()) as { refresh_token: string };
    assert.notEqual(rotated.refresh_token, tokens.refresh_token);

    const reuse = await refresh(tokens.refresh_token);
    assert.equal(reuse.status, 400);
    const afterReuse = await refresh(rotated.refresh_token);
    assert.equal(afterReuse.status, 400, 'the whole family is revoked after reuse');
  });
});
