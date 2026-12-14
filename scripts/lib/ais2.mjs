// Shared pieces for the ais-002 checks: a scripted AI agent (OAuth + PKCE + RFC 8707 against Idira, with an SVID), and a stand-in
// for a gateway adapter that makes the one SAI Broker call. The checks run the same code against every gateway; only the way a
// request reaches the gateway differs.
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// These scripts, the two web pages and the checks need Node 24 (what the gateway runs on too). Under Node 26 some MCP calls through the
// Prisma AIRS gateway come back as an empty HTTP 200 (measured: 8 of 20 under 26, 0 of 40 under 24; the cause is not yet known), so
// refuse instead of giving results that look like a product fault. Override with AIS_ALLOW_ANY_NODE=1 to investigate.
if (process.versions.node.split('.')[0] !== '24' && !process.env.AIS_ALLOW_ANY_NODE) {
  console.error(`These scripts need Node 24; this is Node ${process.versions.node}.\n  Use:  export PATH="/opt/homebrew/opt/node@24/bin:$PATH"   (or: nvm use; see .nvmrc)`);
  process.exit(2);
}

const POC = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
export const env = Object.fromEntries(
  fs.readFileSync(path.join(POC, '.env.local'), 'utf8').split('\n').filter((l) => l.includes('=') && !l.startsWith('#')).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)])
);
export const cfg = {
  sai: `http://localhost:${env.SAI_PORT}`,
  identity: `http://localhost:${env.IDENTITY_PORT}`,
  swa: `http://localhost:${env.SWA_PORT}`,
  broker: `https://localhost:${env.BROKER_PORT}`,
  vault: `https://localhost:${env.VAULT_PORT}`,
  jira: `http://localhost:${env.FAKE_JIRA_PORT}`,
  wiki: `http://localhost:${env.FAKE_WIKI_PORT}`,
  mcpBase: env.MCP_BASE_URL,
  clientId: env.IDIRA_SIGNIN_CLIENT_ID,
  redirect: 'http://localhost:8810/callback',
  certs: path.join(POC, 'certs'),
};
// Each gateway has its own address for a server (RFC 8707 resource): a token is bound to the address the client connected to, so it
// works at that gateway and at no other. Idira SAI is told the same bases (scripts/ais2-up.sh, AIS_GATEWAYS). Kong uses the
// stack's base (MCP_BASE_URL is Kong's address); Prisma AIRS serves from its own.
export const resourceBase = (gateway) => (gateway === 'prisma-airs' ? `https://localhost:${env.AIRS_GATEWAY_PORT}/ais` : cfg.mcpBase);
// With more than one tenant (scripts/ais2-up.sh TENANTS=2) a gateway has an address PER TENANT: the address says which tenant. Kong serves
// both (its second tenant under /mcp-b); Prisma AIRS serves the first tenant only, at its usual address.
export const resourceFor = (slug, gateway, tenant) => `${resourceBase(gateway)}${tenant === 'tenant-b' && gateway !== 'prisma-airs' ? '-b' : ''}/${slug}`;
const b64u = (b) => Buffer.from(b).toString('base64url');
export const claimsOf = (jwt) => JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString('utf8'));

/** fetch-like call over HTTPS with a client certificate (the gateway's, or none). */
export function mtlsPost(url, body, { cert, key } = {}) {
  const u = new URL(url);
  return new Promise((resolve, reject) => {
    const req = https.request(
      { host: u.hostname, port: u.port, path: u.pathname, method: 'POST', ca: fs.readFileSync(path.join(cfg.certs, 'ca.pem')), headers: { 'content-type': 'application/x-www-form-urlencoded' }, ...(cert ? { cert: fs.readFileSync(path.join(cfg.certs, cert)), key: fs.readFileSync(path.join(cfg.certs, key)) } : {}), timeout: 15000 },
      (res) => { const c = []; res.on('data', (x) => c.push(x)); res.on('end', () => { const text = Buffer.concat(c).toString('utf8'); let json = null; try { json = JSON.parse(text); } catch {} resolve({ status: res.statusCode, json, text }); }); }
    );
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.end(new URLSearchParams(body).toString());
  });
}

/** The call a gateway adapter makes. The Broker identifies the gateway only by this certificate. */
export const brokerCall = (fields, { cert = 'gateway.pem', key = 'gateway-key.pem' } = {}) =>
  mtlsPost(`${cfg.broker}/v1/token`, { grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange', subject_token_type: 'urn:ietf:params:oauth:token-type:access_token', ...fields }, cert ? { cert, key } : {});

export async function svid(audience = `${cfg.sai}/oauth2/token`, spiffeId = 'spiffe://acme.test/workstation/laptop-maya/claude-code') {
  const r = await fetch(`${cfg.swa}/svid`, { method: 'POST', body: new URLSearchParams({ spiffe_id: spiffeId, attestation: env.SWA_ATTESTATION_SECRET, audience }) });
  return (await r.json()).svid;
}

/**
 * A scripted AI agent: what Claude Code does. It signs in at Idira SAI (the agent's authorization server); the browser is played by
 * following redirects: Idira SAI sends it to Idira Identity's sign-in page, then back to Idira SAI's approval page (first time per
 * server), then to the agent's redirect. Everything else is the real protocol. The agent only ever holds the AIS access token and
 * its refresh token. Cookies are kept per host, like a browser.
 */
export function createAgent({ slug, email = 'maya@acme.test', withSvid = true, gateway, tenant } = {}) {
  const jar = new Map();
  const held = {};
  const shown = [];
  const cookieFor = (u) => jar.get(new URL(u).host);
  const keep = (u, r) => { const set = r.headers.get('set-cookie'); if (set) jar.set(new URL(u).host, set.split(';')[0]); };
  const go = async (url, init = {}) => {
    const r = await fetch(url, { redirect: 'manual', ...init, headers: { ...(init.headers ?? {}), ...(cookieFor(url) ? { cookie: cookieFor(url) } : {}) } });
    keep(url, r);
    return r;
  };
  const submit = async (pageUrl, html, extra = {}) => {
    const action = new URL(/<form[^>]*action="([^"]+)"/.exec(html)[1], pageUrl).toString();
    const fields = Object.fromEntries([...html.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)"/g)].map((m) => [m[1], m[2].replace(/&#(\d+);/g, (_, c) => String.fromCharCode(Number(c)))]));
    return { url: action, r: await go(action, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ ...fields, ...extra }) }) };
  };
  return {
    held,
    shown,
    async signIn(server = slug) {
      const verifier = b64u(crypto.randomBytes(32));
      const q = new URLSearchParams({ client_id: cfg.clientId, response_type: 'code', redirect_uri: cfg.redirect, code_challenge: b64u(crypto.createHash('sha256').update(verifier).digest()), code_challenge_method: 'S256', state: 's', resource: resourceFor(server, gateway, tenant) });
      let url = `${cfg.sai}/oauth2/authorize?${q}`;
      const pages = [];
      let code;
      for (let hop = 0; hop < 12 && !code; hop++) {
        if (url.startsWith(cfg.redirect)) { code = new URL(url).searchParams.get('code'); break; }
        let r = await go(url);
        if (!r.headers.get('location')) {
          const html = await r.text();
          const title = /<h2[^>]*>([^<]+)</.exec(html)?.[1] ?? '?';
          if (!/<form/.test(html)) throw new Error(`sign-in stopped at a page with no form (${r.status}): ${html.slice(0, 160)}`);
          pages.push(title);
          ({ url, r } = await submit(url, html, title === 'Sign in' ? { email } : {}));
        }
        url = new URL(r.headers.get('location'), url).toString();
      }
      shown.push(pages.length ? pages.join(' + ') : '(silent)');
      const r = await fetch(`${cfg.sai}/oauth2/token`, {
        method: 'POST',
        body: new URLSearchParams({ grant_type: 'authorization_code', code, client_id: cfg.clientId, redirect_uri: cfg.redirect, code_verifier: verifier, resource: resourceFor(server, gateway, tenant), ...(withSvid ? { client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer', client_assertion: await svid() } : {}) }),
      });
      const body = await r.json();
      if (r.ok) held[server] = { access: body.access_token, refresh: body.refresh_token };
      return { status: r.status, body };
    },
  };
}
