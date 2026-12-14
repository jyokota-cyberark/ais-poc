#!/usr/bin/env node
// Two Idira Identity tenants against the RUNNING stack: the isolation rule, with real certificates and the real SAI Broker.
//   Start the stack first:   IDIRA=sim GITHUB=fake TENANTS=2 scripts/ais2-up.sh > /tmp/ais2-up.txt 2>&1
//                            GITHUB_MCP_PORT=8798 scripts/airs-gateway-up.sh      (Prisma AIRS, serves tenant A only)
//   Run:                     node scripts/ais2-tenants-e2e.mjs
//
// Who serves whom (scripts/ais2-up.sh):  kong: BOTH tenants (/mcp = tenant A, /mcp-b = tenant B)   prisma-airs: A only.
// The rule: signing in through one gateway and tenant gives NO access through another gateway or tenant without signing in there.
// The tenant is never sent in a request: the address says it, and every check below goes through a real gateway with a real token.
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import { brokerCall, cfg, createAgent, env, resourceFor } from './lib/ais2.mjs';

const ca = fs.readFileSync(path.join(cfg.certs, 'ca.pem'));
let passed = 0, failed = 0;
const ok = (cond, label, detail = '') => { if (cond) { passed++; console.log(`  ok   ${label}`); } else { failed++; console.log(`  FAIL ${label}${detail ? `  (${detail})` : ''}`); } };
const section = (t) => console.log(`\n${t}`);

const CERT = { kong: ['gateway.pem', 'gateway-key.pem'], 'prisma-airs': ['airs-gateway.pem', 'airs-gateway-key.pem'] };
const BASE = { kong: `https://localhost:${env.KONG_PORT}`, 'prisma-airs': `https://localhost:${env.AIRS_GATEWAY_PORT}` };
// The URL a client uses for a server at a gateway, for a tenant.
const urlFor = (gw, tenant, slug) => gw === 'kong' ? `${BASE.kong}/${tenant === 'tenant-b' ? 'mcp-b' : 'mcp'}/${slug}` : `${BASE['prisma-airs']}/ais/${slug}/mcp`;
// Which people exist at which tenant (scripts/ais2-up.sh).
const PEOPLE = { 'tenant-a': 'checks@acme.test', 'tenant-b': 'checks-b@tenantb.test' };

const health = await fetch(`${cfg.sai}/health`).then((r) => r.json()).catch(() => null);
if (!health?.tenants || health.tenants.length < 2) {
  console.error('Idira SAI is not running with two tenants. Start it with:  IDIRA=sim GITHUB=fake TENANTS=2 scripts/ais2-up.sh > /tmp/ais2-up.txt 2>&1');
  process.exit(2);
}
const up = async (gw) => { try { return (await fetch(`${BASE[gw]}/health`, { signal: AbortSignal.timeout(3000), dispatcher: undefined })).ok; } catch { return false; } };

// A raw MCP call through a gateway: initialize, then tools/call whoami.
function post(url, token, body, headers = {}) {
  return new Promise((resolve) => {
    const u = new URL(url);
    const data = JSON.stringify(body);
    const req = https.request({ host: u.hostname, port: u.port, path: u.pathname, method: 'POST', ca, headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'content-length': Buffer.byteLength(data), authorization: `Bearer ${token}`, ...headers } }, (r) => {
      let d = ''; r.on('data', (c) => (d += c)); r.on('end', () => resolve({ status: r.statusCode, headers: r.headers, text: d }));
    });
    req.on('error', (e) => resolve({ status: 0, headers: {}, text: String(e) }));
    req.end(data);
  });
}
async function whoami(url, token) {
  const init = await post(url, token, { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'tenants-e2e', version: '0' } } });
  if (init.status !== 200) return { status: init.status, text: init.text };
  const sid = init.headers['mcp-session-id'];
  const h = sid ? { 'mcp-session-id': sid } : {};
  await post(url, token, { jsonrpc: '2.0', method: 'notifications/initialized' }, h);
  const c = await post(url, token, { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'whoami', arguments: {} } }, h);
  return { status: c.status, text: c.text };
}

// ---------------------------------------------------------------------------------------------------------------------------
section('0. Which gateways are up');
const gws = {};
for (const g of ['kong', 'prisma-airs']) { gws[g] = await up(g); console.log(`  ${gws[g] ? 'up  ' : 'DOWN'} ${g}`); }
ok(gws.kong, 'Kong is up (it serves both tenants)');

section('1. Each tenant signs its own people in, through a gateway that serves it');
const signedIn = {};
const signIn = async (gw, tenant, slug = 'fake-jira') => {
  const a = createAgent({ email: PEOPLE[tenant], gateway: gw, tenant });
  await a.signIn(slug);
  return a.held[slug].access;
};
signedIn.kongA = await signIn('kong', 'tenant-a');
signedIn.kongB = await signIn('kong', 'tenant-b');
ok(signedIn.kongA?.startsWith('ais-at-') && signedIn.kongB?.startsWith('ais-at-'), 'a person at tenant A and a person at tenant B each sign in through Kong, at their own tenant');
const records = (await fetch(`${cfg.sai}/admin/ais-records`).then((r) => r.json())).records;
ok(records.some((r) => r.tenant === 'tenant-a' && r.email === PEOPLE['tenant-a']) && records.some((r) => r.tenant === 'tenant-b' && r.email === PEOPLE['tenant-b']), "Idira SAI's records name the tenant of each sign-in");
const compA = (await fetch(`${cfg.sai}/admin/evidence?server=fake-jira`).then((r) => r.json()));
ok(Boolean(compA?.record?.tenant), 'the evidence names the tenant the composite came from');

section('2. Through Kong, each tenant reaches the server at its own address');
const rA = await whoami(urlFor('kong', 'tenant-a', 'fake-jira'), signedIn.kongA);
const rB = await whoami(urlFor('kong', 'tenant-b', 'fake-jira'), signedIn.kongB);
ok(rA.status === 200 && rA.text.includes(PEOPLE['tenant-a']), 'tenant A person: whoami through Kong /mcp answers for them', `HTTP ${rA.status} ${rA.text.slice(0, 120)}`);
ok(rB.status === 200 && rB.text.includes(PEOPLE['tenant-b']), 'tenant B person: whoami through Kong /mcp-b answers for them', `HTTP ${rB.status} ${rB.text.slice(0, 120)}`);

section('3. Scenario (b): ONE gateway, two tenants. A tenant A token does not work at tenant B\'s address on the same Kong');
const cross1 = await whoami(urlFor('kong', 'tenant-b', 'fake-jira'), signedIn.kongA);
const cross2 = await whoami(urlFor('kong', 'tenant-a', 'fake-jira'), signedIn.kongB);
ok(cross1.status === 403 || cross1.status === 401, `tenant A's token at Kong's tenant B address is refused (HTTP ${cross1.status})`);
ok(cross2.status === 403 || cross2.status === 401, `tenant B's token at Kong's tenant A address is refused (HTTP ${cross2.status})`);

section('4. At the SAI Broker, with each gateway\'s real certificate');
{
  const a = createAgent({ email: PEOPLE['tenant-a'], gateway: 'kong', tenant: 'tenant-a' });
  await a.signIn('fake-jira');
  const tokenA = a.held['fake-jira'].access;
  const asKongA = await brokerCall({ subject_token: tokenA, resource: resourceFor('fake-jira', 'kong', 'tenant-a'), tool: 'whoami' }, { cert: CERT.kong[0], key: CERT.kong[1] });
  ok(asKongA.status === 200, 'Kong, redeeming tenant A\'s token at tenant A\'s address: allowed');
  const asKongB = await brokerCall({ subject_token: tokenA, resource: resourceFor('fake-jira', 'kong', 'tenant-b'), tool: 'whoami' }, { cert: CERT.kong[0], key: CERT.kong[1] });
  ok(asKongB.status === 403, `Kong, redeeming tenant A's token at tenant B's address: refused (HTTP ${asKongB.status}: ${asKongB.json?.error_description ?? ''})`);
  // The Broker's log names the tenant? (A gateway that serves two tenants is told apart by the address, so the log shows the address.)
  const calls = await new Promise((resolve) => https.get({ host: 'localhost', port: env.BROKER_PORT, path: '/admin/calls', ca, cert: fs.readFileSync(path.join(cfg.certs, 'gateway.pem')), key: fs.readFileSync(path.join(cfg.certs, 'gateway-key.pem')) }, (r) => { let d = ''; r.on('data', (c) => (d += c)); r.on('end', () => resolve(JSON.parse(d).calls)); }));
  ok(calls.some((c) => c.resource.endsWith('/mcp-b/fake-jira') && c.outcome === 'deny') && calls.some((c) => c.resource.endsWith('/mcp/fake-jira') && c.outcome === 'allow'), 'the Broker\'s log records both the allow and the cross-tenant deny, by address');
  // ... and, where Idira SAI was asked, it names the TENANT too: tenant A for an allow at A's address, tenant B for B's person.
  // Matched by the exact address, not a path suffix.
  const allowsA = calls.filter((c) => c.outcome === 'allow' && c.resource === resourceFor('fake-jira', 'kong', 'tenant-a'));
  const allowsB = calls.filter((c) => c.outcome === 'allow' && c.resource === resourceFor('fake-jira', 'kong', 'tenant-b'));
  ok(allowsA.length > 0 && allowsA.every((c) => c.tenant === 'tenant-a'), `the Broker's log names tenant A on every allow at tenant A's address (${allowsA.length} calls)`);
  ok(allowsB.length > 0 && allowsB.every((c) => c.tenant === 'tenant-b'), `the Broker's log names tenant B on every allow at tenant B's address (${allowsB.length} calls)`);
  const crossDeny = calls.filter((c) => c.outcome === 'deny' && c.resource.endsWith('/mcp-b/fake-jira') && c.tenant);
  ok(crossDeny.length === 0 || crossDeny.every((c) => c.tenant === 'tenant-a'), 'a refusal that Idira SAI made names the tenant the token belongs to (tenant A\'s token, refused at B)');
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
