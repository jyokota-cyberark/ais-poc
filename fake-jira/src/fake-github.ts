// A STAND-IN for github.com and api.github.com, for the automated demo check only (scripts/demo-check.mjs). The live demo uses the
// real GitHub. This one behaves like GitHub at every point the POC touches, and refuses what GitHub refuses:
//
//   GET  /login/oauth/authorize       a GitHub App sign-in that approves at once (the person's click), redirects with a code
//   POST /login/oauth/access_token    code -> ghu_ access token + ghr_ refresh token (8 h / 6 months, as a GitHub App);
//                                     checks client id, client secret, redirect_uri and PKCE. Failures are HTTP 200 + "error",
//                                     as GitHub does. refresh_token grant: rotates the refresh token, the old one stops working.
//   DELETE /applications/:id/grant    revokes the grant (Basic auth with the app's credentials), 204
//   GET  /user, /user/repos, /repos/:o/:r/issues/:n    the API, Bearer ghu_ token only
//   GET  /debug/state                 what it issued and revoked (counts and hashes, for the check's evidence)
//
//   FAKE_GITHUB_PORT=8802 FAKE_GITHUB_CLIENT_ID=... FAKE_GITHUB_CLIENT_SECRET=... FAKE_GITHUB_LOGIN=maya-acme tsx src/fake-github.ts
import { createHash, randomBytes } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';

const PORT = Number(process.env.FAKE_GITHUB_PORT ?? 8802);
const CLIENT_ID = process.env.FAKE_GITHUB_CLIENT_ID ?? 'Iv-fake-github-app';
const CLIENT_SECRET = process.env.FAKE_GITHUB_CLIENT_SECRET ?? '';
const LOGIN = process.env.FAKE_GITHUB_LOGIN ?? 'maya-acme';
if (!CLIENT_SECRET) throw new Error('FAKE_GITHUB_CLIENT_SECRET is required');

const sha = (v: string) => createHash('sha256').update(v).digest('hex');
const b64u = (b: Buffer) => b.toString('base64url');
const codes = new Map<string, { redirectUri: string; challenge: string; until: number }>();
const access = new Map<string, { until: number; grant: string }>();
const refresh = new Map<string, { grant: string }>();
const revokedGrants = new Set<string>();
const stats = { authorized: 0, redeemed: 0, refreshed: 0, revoked: 0, apiCalls: 0, refusedApiCalls: 0 };

const read = (req: IncomingMessage) => new Promise<string>((res) => { let b = ''; req.on('data', (c) => (b += c)); req.on('end', () => res(b)); });
const json = (res: ServerResponse, status: number, body: unknown) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));

function issue(grant: string) {
  const at = `ghu_${b64u(randomBytes(27))}`;
  const rt = `ghr_${b64u(randomBytes(54))}`;
  access.set(at, { until: Date.now() + 8 * 3600_000, grant });
  refresh.set(rt, { grant });
  return { access_token: at, expires_in: 28800, refresh_token: rt, refresh_token_expires_in: 15897600, token_type: 'bearer', scope: '' };
}

createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', `http://localhost:${PORT}`);
  const p = url.pathname;
  if (req.method === 'GET' && p === '/health') return json(res, 200, { ok: true, simulated: true, service: 'fake-github' });
  if (req.method === 'GET' && p === '/debug/state') return json(res, 200, { ...stats, liveAccessTokens: [...access.values()].filter((a) => a.until > Date.now() && !revokedGrants.has(a.grant)).length, revokedGrants: revokedGrants.size });

  if (req.method === 'GET' && p === '/login/oauth/authorize') {
    const q = url.searchParams;
    if (q.get('client_id') !== CLIENT_ID) return res.writeHead(404, { 'content-type': 'text/html' }).end('<p>No such application</p>');
    const redirectUri = q.get('redirect_uri') ?? '';
    if (!/^http:\/\/localhost:\d+\/vendor\/callback\/github$/.test(redirectUri)) return res.writeHead(400, { 'content-type': 'text/html' }).end('<p>The redirect_uri is not associated with this application.</p>');
    if (q.get('code_challenge_method') !== 'S256' || !q.get('code_challenge')) return res.writeHead(400).end('PKCE required');
    const code = b64u(randomBytes(15));
    codes.set(code, { redirectUri, challenge: q.get('code_challenge') ?? '', until: Date.now() + 600_000 });
    stats.authorized++;
    const back = new URL(redirectUri);
    back.search = new URLSearchParams({ code, state: q.get('state') ?? '' }).toString();
    return res.writeHead(302, { location: back.toString() }).end();
  }

  if (req.method === 'POST' && p === '/login/oauth/access_token') {
    const f = new URLSearchParams(await read(req));
    if (f.get('client_id') !== CLIENT_ID || f.get('client_secret') !== CLIENT_SECRET) return json(res, 200, { error: 'incorrect_client_credentials' });
    if (f.get('grant_type') === 'refresh_token') {
      const r = refresh.get(f.get('refresh_token') ?? '');
      if (!r || revokedGrants.has(r.grant)) return json(res, 200, { error: 'bad_refresh_token' });
      refresh.delete(f.get('refresh_token') ?? ''); // rotated: the old one stops working
      stats.refreshed++;
      return json(res, 200, issue(r.grant));
    }
    const c = codes.get(f.get('code') ?? '');
    codes.delete(f.get('code') ?? '');
    if (!c || c.until < Date.now()) return json(res, 200, { error: 'bad_verification_code' });
    if (f.get('redirect_uri') !== c.redirectUri) return json(res, 200, { error: 'redirect_uri_mismatch' });
    if (b64u(createHash('sha256').update(f.get('code_verifier') ?? '').digest()) !== c.challenge) return json(res, 200, { error: 'bad_verification_code', error_description: 'PKCE verifier does not match' });
    stats.redeemed++;
    return json(res, 200, issue(b64u(randomBytes(9))));
  }

  const grantPath = /^\/applications\/([^/]+)\/grant$/.exec(p);
  if (req.method === 'DELETE' && grantPath) {
    const basic = Buffer.from((req.headers.authorization ?? '').replace(/^Basic\s+/i, ''), 'base64').toString();
    if (grantPath[1] !== CLIENT_ID || basic !== `${CLIENT_ID}:${CLIENT_SECRET}`) return json(res, 401, { message: 'Requires authentication' });
    const at = (JSON.parse((await read(req)) || '{}') as { access_token?: string }).access_token ?? '';
    const a = access.get(at);
    if (!a) return json(res, 404, { message: 'Not Found' });
    revokedGrants.add(a.grant);
    stats.revoked++;
    return res.writeHead(204).end();
  }

  // The API. Only a live, unrevoked GitHub App user token works, as at api.github.com.
  const token = (req.headers.authorization ?? '').replace(/^(Bearer|token)\s+/i, '');
  const a = access.get(token);
  if (req.method === 'GET' && (p === '/user' || p === '/user/repos' || /^\/repos\/[^/]+\/[^/]+\/issues\/\d+$/.test(p))) {
    if (!a || a.until < Date.now() || revokedGrants.has(a.grant)) { stats.refusedApiCalls++; return json(res, 401, { message: 'Bad credentials', token_sha256: token ? sha(token).slice(0, 12) : null }); }
    stats.apiCalls++;
    if (p === '/user') return json(res, 200, { login: LOGIN, name: 'Maya (stand-in GitHub)', id: 4242 });
    if (p === '/user/repos') return json(res, 200, [{ full_name: `${LOGIN}/ais-demo`, private: true }, { full_name: `${LOGIN}/notes`, private: false }]);
    return json(res, 200, { title: 'A stand-in issue', state: 'open', html_url: `https://github.com${p.replace('/repos', '')}` });
  }
  return json(res, 404, { message: 'Not Found' });
}).listen(PORT, '127.0.0.1', () => console.log(JSON.stringify({ event: 'listening', service: 'fake-github (stand-in, checks only)', port: PORT })));
