import assert from 'node:assert/strict';
import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, describe, it } from 'node:test';
import { createOktaServer } from './okta.js';

// The simulated Okta as its own service: what the Token Module needs from a company IdP (a refresh token issued at sign-in, a refresh
// that rotates and refuses reuse, a signed app token per API), plus the back channel Idira
// Identity uses to federate. Idira Identity's own behaviour is tested in services.test.ts.

const FED = 'fed-' + randomBytes(6).toString('hex');
const OKTA_CLIENT = 'vault-client';
const OKTA_SECRET = randomBytes(8).toString('hex');

let base = '';
let okta: Server;
// The refresh tokens Okta handed Idira Identity at sign-in, newest last (what Identity then files in Token Storage).
const stored: Array<{ body: { refreshToken: string } }> = [];

before(async () => {
  okta = createOktaServer({ issuer: 'http://127.0.0.1/okta', vaultClientId: OKTA_CLIENT, vaultClientSecret: OKTA_SECRET, accessTokenTtlSeconds: 300, resources: ['fake-jira'], federationSecret: FED });
  await new Promise<void>((r) => okta.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(okta.address() as AddressInfo).port}`;
});
after(() => okta.close());

const post = (path: string, form: Record<string, string>, headers: Record<string, string> = {}) =>
  fetch(`${base}${path}`, { method: 'POST', headers, body: new URLSearchParams(form), redirect: 'manual' });
const federate = (path: string, body: object, auth = `Bearer ${FED}`) => fetch(`${base}/federation/${path}`, { method: 'POST', headers: { authorization: auth, 'content-type': 'application/json' }, body: JSON.stringify(body) });

/** What a sign-in at Idira Identity does at Okta: the user signs in, Okta issues a refresh token (offline access). */
async function signIn(email = 'maya@acme.test') {
  const r = await federate('sign-in', { email, sub: `sub-${email}` });
  assert.equal(r.status, 200);
  const { refresh_token } = (await r.json()) as { refresh_token: string };
  stored.push({ body: { refreshToken: refresh_token } });
  return { refresh_token };
}

const claimsOf = (jwt: string) => JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString('utf8'));
const refresh = (token: string, resource = 'fake-jira', secret = OKTA_SECRET) =>
  post('/token', { grant_type: 'refresh_token', refresh_token: token, resource, client_id: OKTA_CLIENT, client_secret: secret });

describe('simulated Okta (the company IdP)', () => {
  it('issues a refresh token at sign-in, only to Idira Identity\'s back channel', async () => {
    assert.equal((await federate('sign-in', { email: 'maya@acme.test' }, 'Bearer wrong')).status, 401, 'wrong secret: refused');
    assert.equal((await federate('sign-in', {})).status, 400, 'no user: refused');
    const { refresh_token } = await signIn();
    assert.match(refresh_token, /^okta-rt-/);
  });

  it('issues a signed app token for one API and rotates the refresh token', async () => {
    await signIn();
    const first = stored.at(-1)!.body.refreshToken;
    const response = await refresh(first);
    assert.equal(response.status, 200);
    const body = (await response.json()) as { access_token: string; refresh_token: string };
    assert.notEqual(body.refresh_token, first);

    const claims = claimsOf(body.access_token);
    assert.equal(claims.aud, 'fake-jira');
    assert.equal(claims.email, 'maya@acme.test');
    assert.equal(claims.iss, 'http://127.0.0.1/okta');
  });

  it('publishes keys that verify the app token', async () => {
    await signIn();
    const response = await refresh(stored.at(-1)!.body.refreshToken);
    const { access_token } = (await response.json()) as { access_token: string };
    const keys = (await (await fetch(`${base}/keys`)).json()) as { keys: Array<Record<string, string>> };
    const [header, payload, signature] = access_token.split('.');
    const kid = JSON.parse(Buffer.from(header, 'base64url').toString('utf8')).kid;
    const jwk = keys.keys.find((k) => k.kid === kid);
    assert.ok(jwk, 'a published key matches the token kid');
    assert.equal(verify('RSA-SHA256', Buffer.from(`${header}.${payload}`), createPublicKey({ key: jwk as never, format: 'jwk' }), Buffer.from(signature, 'base64url')), true);
  });

  it('records a hash of every app token it signs, so a resource server can be matched against it', async () => {
    await signIn();
    const response = await refresh(stored.at(-1)!.body.refreshToken);
    const { access_token } = (await response.json()) as { access_token: string };

    const issued = (await (await fetch(`${base}/issued`)).json()) as Array<{ tokenSha256: string; user: string; resource: string }>;
    const mine = issued.at(-1)!;
    assert.equal(mine.tokenSha256, createHash('sha256').update(access_token).digest('hex'), 'the recorded hash is the hash of the token it returned');
    assert.equal(mine.user, 'maya@acme.test');
    assert.equal(mine.resource, 'fake-jira');
    assert.ok(!JSON.stringify(issued).includes(access_token), 'the record never holds the token itself');
  });

  it('refuses a refresh token that was already used (rotation)', async () => {
    await signIn();
    const first = stored.at(-1)!.body.refreshToken;
    assert.equal((await refresh(first)).status, 200);
    const reuse = await refresh(first);
    assert.equal(reuse.status, 400);
    assert.equal(((await reuse.json()) as { error: string }).error, 'invalid_grant');
  });

  it('refuses the wrong client secret and an API it does not know', async () => {
    await signIn();
    const token = stored.at(-1)!.body.refreshToken;
    assert.equal((await refresh(token, 'fake-jira', 'wrong')).status, 401);
    assert.equal((await refresh(token, 'no-such-api')).status, 400);
  });

  it('stops honouring the user once they are disabled', async () => {
    await signIn();
    const token = stored.at(-1)!.body.refreshToken;
    await federate('active', { email: 'maya@acme.test', active: false });
    assert.equal((await refresh(token)).status, 400);
    await federate('active', { email: 'maya@acme.test', active: true });
  });
});
