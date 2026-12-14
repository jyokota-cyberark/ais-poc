#!/usr/bin/env node
// The ais-002 checks: the SAME script runs against every gateway. Only the gateway's address differs.
//   scripts/ais2-up.sh                     (start the stack and Kong)
//   node scripts/ais2-e2e.mjs              (--gateway kong is the default)
//   node scripts/ais2-e2e.mjs --short-ttl  (also proves a cached allow expires; needs the gateway started with AIS_CACHE_TTL=4)
//
// Every claim is asserted from the owning component's own record, not from what the script was told:
// the MCP servers say who they served, Idira SAI says what it recorded, the Broker says what it decided.
import fs from 'node:fs';
import https from 'node:https';
import crypto from 'node:crypto';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { brokerCall, cfg, claimsOf, createAgent, env, resourceFor, svid } from './lib/ais2.mjs';

const args = process.argv.slice(2);
const gatewayName = args.includes('--gateway') ? args[args.indexOf('--gateway') + 1] : 'kong';
const SHORT_TTL = args.includes('--short-ttl');
// Where each gateway serves MCP. This map is the ONLY gateway-specific part of the checks.
// Each gateway has its own URL shape for a server: Kong maps /mcp/<slug>, the Prisma AIRS gateway serves /ais/<slug>/mcp.
const GATEWAYS = { kong: `https://localhost:${env.KONG_PORT}/mcp`, 'prisma-airs': `https://localhost:${env.AIRS_GATEWAY_PORT}/ais` };
const SERVER_PATH = { kong: (slug) => slug, 'prisma-airs': (slug) => `${slug}/mcp` };
// The certificate each gateway presents to the Broker (the checks that talk to the Broker directly must use the gateway's own).
const GATEWAY_CERT = { kong: ['gateway.pem', 'gateway-key.pem'], 'prisma-airs': ['airs-gateway.pem', 'airs-gateway-key.pem'] }[gatewayName];
const base = GATEWAYS[gatewayName];
if (!base) { console.error(`unknown gateway "${gatewayName}"; known: ${Object.keys(GATEWAYS).join(', ')}`); process.exit(2); }

let passed = 0, failed = 0;
const ok = (cond, label, detail = '') => { if (cond) { passed++; console.log(`  ok   ${label}`); } else { failed++; console.log(`  FAIL ${label}${detail ? `  (${detail})` : ''}`); } };
const section = (t) => console.log(`\n${t}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const ca = fs.readFileSync(path.join(cfg.certs, 'ca.pem'));
const getJson = (host, port, p, withCert) => new Promise((res, rej) => https.get({ host, port, path: p, ca, ...(withCert ? { cert: fs.readFileSync(path.join(cfg.certs, 'gateway.pem')), key: fs.readFileSync(path.join(cfg.certs, 'gateway-key.pem')) } : {}) }, (r) => { let d = ''; r.on('data', (c) => (d += c)); r.on('end', () => { try { res(JSON.parse(d)); } catch { res(null); } }); }).on('error', rej));
const brokerStats = () => getJson('localhost', env.BROKER_PORT, '/admin/stats', true);
const brokerCalls = () => getJson('localhost', env.BROKER_PORT, '/admin/calls', true).then((x) => x.calls);
const jiraLog = () => fetch(`${cfg.jira}/debug/auth-log`).then((r) => r.json());

/** An MCP request through the gateway. `rpc` is one JSON-RPC message. */
async function mcp(slug, token, rpc, headers = {}) {
  const h = { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...(token ? { authorization: `Bearer ${token}` } : {}), ...headers };
  const r = await fetch(`${base}/${SERVER_PATH[gatewayName](slug)}`, { method: 'POST', headers: h, body: typeof rpc === 'string' ? rpc : JSON.stringify(rpc) });
  const text = await r.text();
  const data = text.split('\n').filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trim()).at(-1) ?? text;
  let json = null; try { json = JSON.parse(data); } catch {}
  return { status: r.status, headers: r.headers, text, json };
}
const session = async (slug, token) => {
  const init = await mcp(slug, token, { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'ais2-e2e', version: '0' } } });
  if (init.status !== 200) return { init };
  const sid = init.headers.get('mcp-session-id');
  const h = sid ? { 'mcp-session-id': sid } : {};
  await mcp(slug, token, { jsonrpc: '2.0', method: 'notifications/initialized' }, h);
  return { init, call: (tool, a = {}) => mcp(slug, token, { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: tool, arguments: a } }, h), list: () => mcp(slug, token, { jsonrpc: '2.0', id: 3, method: 'tools/list' }, h) };
};
const who = (r) => { try { return JSON.parse(r.json.result.content[0].text); } catch { return null; } };

console.log(`ais-002 checks against gateway "${gatewayName}" (${base})`);
const stats0 = await brokerStats();

// ---------------------------------------------------------------------------------------------------------------------------
section('1. The gateway sends the AI agent to Idira SAI (P1)');
const noTok = await mcp('fake-jira', null, { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
ok(noTok.status === 401, 'no token: 401');
const wwwAuth = noTok.headers.get('www-authenticate') ?? '';
const prmUrl = /resource_metadata="([^"]+)"/.exec(wwwAuth)?.[1];
ok(Boolean(prmUrl), '401 carries WWW-Authenticate with resource_metadata', wwwAuth);
const prm = prmUrl ? await (await fetch(prmUrl)).json().catch(() => null) : null;
ok(prm?.resource === resourceFor('fake-jira', gatewayName), 'the metadata names this server as the resource (RFC 9728, RFC 8707)', JSON.stringify(prm));
ok(prm?.authorization_servers?.[0] === cfg.sai, 'the metadata names IDIRA SAI as the authorization server, not the gateway', JSON.stringify(prm?.authorization_servers));
const asMeta = prm ? await (await fetch(`${prm.authorization_servers[0]}/.well-known/oauth-authorization-server`)).json() : null;
ok(asMeta?.issuer === prm?.authorization_servers?.[0] && asMeta?.code_challenge_methods_supported?.includes('S256') && /\/oauth2\/authorize$/.test(asMeta?.authorization_endpoint ?? ''), "Idira SAI's own metadata is reachable, uses standard oauth2/authorize and oauth2/token, and requires PKCE");

// ---------------------------------------------------------------------------------------------------------------------------
section('2. The person signs in at Idira Identity, approves at Idira SAI; the agent holds only an opaque token');
// The checks have their own user, and clear only that user's approvals first, so "approve once" does not depend on earlier runs and
// nobody else's approvals are touched.
const agent = createAgent({ email: 'checks@acme.test', gateway: gatewayName });
await fetch(`${cfg.sai}/admin/approvals/clear`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ user: 'checks@acme.test' }) });
const s1 = await agent.signIn('fake-jira');
ok(s1.status === 200 && /^ais-at-/.test(agent.held['fake-jira']?.access ?? ''), 'Idira SAI issued an opaque AIS access token (ais-at-...)');
ok(agent.held['fake-jira'].access.split('.').length === 1, 'it is not a JWT: nothing in it for the agent or gateway to read');
const recordsAfter = (await (await fetch(`${cfg.sai}/admin/ais-records`)).json()).records;
const rec = recordsAfter.find((x) => x.server === 'fake-jira');
ok(rec?.assurance === 'svid' && rec?.act === 'spiffe://acme.test/workstation/laptop-maya/claude-code', "Idira SAI checked the SVID; its RECORD of the composite names the user and the agent", JSON.stringify(rec));
ok(JSON.stringify(recordsAfter).includes('ais-at-') === false, 'the record listing shows no token');
await agent.signIn('fake-wiki');
const agent2shown = agent.shown;
ok(agent2shown.length === 2 && agent2shown[0] === 'Sign in + Approve' && agent2shown[1] === 'Approve', 'first: sign in at Idira Identity and approve at Idira SAI; a second server: only the approval (the Identity session is reused)', JSON.stringify(agent2shown));
await agent.signIn('fake-jira');
ok(agent.shown.at(-1) === '(silent)', 'a repeat sign-in to the same server shows no page');

// ---------------------------------------------------------------------------------------------------------------------------
section('3. A real MCP session through the gateway (P2, P4)');
const jira = await session('fake-jira', agent.held['fake-jira'].access);
ok(jira.init?.status === 200, 'initialize through the gateway succeeds');
const w1 = jira.call && (await jira.call('whoami'));
ok(w1?.status === 200 && who(w1)?.account === 'checks@acme.test', 'tools/call whoami: Fake Jira answers for the signed-in user', `HTTP ${w1?.status}: ${(w1?.text ?? '').slice(0, 200)}`);
ok(who(w1) && !('agent' in who(w1)), 'Okta-token route: Fake Jira sees the user only (weaker attribution, as designed)');
const lst = jira.list && (await jira.list());
ok(lst?.status === 200 && Array.isArray(lst?.json?.result?.tools) && lst.json.result.tools.length >= 3, 'tools/list passes through unbroken', `HTTP ${lst?.status}: ${(lst?.text ?? '').slice(0, 200)}`);
const wiki = await session('fake-wiki', agent.held['fake-wiki'].access);
const w2 = wiki.call && (await wiki.call('whoami'));
ok(who(w2)?.account === 'checks@acme.test' && who(w2)?.agent === 'spiffe://acme.test/workstation/laptop-maya/claude-code', 'Idira-trusted route: Fake Wiki names the user AND the agent', JSON.stringify(who(w2)));

// ---------------------------------------------------------------------------------------------------------------------------
section('4. What the MCP servers received');
const log = await jiraLog();
const entries = Array.isArray(log) ? log : (log?.entries ?? []);
const text = JSON.stringify(entries);
ok(!text.includes(agent.held['fake-jira'].access) && !text.includes(agent.held['fake-wiki'].access), "the AIS access token never reached an MCP server (Fake Jira's record)");
const direct = await fetch(`${cfg.jira}/mcp`, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: `Bearer ${agent.held['fake-jira'].access}` }, body: '{}' });
ok(direct.status === 401, 'the AIS access token is useless at the MCP server itself');

// ---------------------------------------------------------------------------------------------------------------------------
section('5. Refusals: each happens before any app token exists');
const sBefore = await brokerStats();
const wr = jira.call && (await jira.call('update_issue', { key: 'AIS-1', summary: 'x' }));
ok(wr?.status === 403 && /write/.test(wr?.json?.error_description ?? ''), 'a write the agent has no scope for: 403 from SAI Policy', JSON.stringify(wr?.json));
const unk = jira.call && (await jira.call('drop_database'));
ok(unk?.status === 403, 'a tool SAI does not know: 403 (fail closed)');
const sAfter = await brokerStats();
ok(sAfter.tokenModuleCalls === sBefore.tokenModuleCalls, `the Token Module was never asked for those two (calls ${sBefore.tokenModuleCalls} -> ${sAfter.tokenModuleCalls})`);
const bogus = await mcp('fake-jira', 'ais-at-not-real', { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
ok(bogus.status === 401 && /resource_metadata/.test(bogus.headers.get('www-authenticate') ?? ''), 'an unknown token: 401 that sends the agent back to sign in');
const wrongServer = await mcp('fake-wiki', agent.held['fake-jira'].access, { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
ok(wrongServer.status === 403, "a token for Fake Jira used on Fake Wiki: refused (the token is bound to one server)", String(wrongServer.status));
const batch = await mcp('fake-jira', agent.held['fake-jira'].access, [{ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'update_issue', arguments: {} } }]);
ok(batch.status === 400, 'a JSON-RPC batch (could hide a write behind a read) is refused, not guessed at');
const mismatch = await mcp('fake-jira', agent.held['fake-jira'].access, { jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name: 'update_issue', arguments: {} } }, { 'mcp-name': 'whoami' });
ok(mismatch.status === 400, 'Mcp-Name says "whoami" but the body says "update_issue": refused; the body is authoritative');

// ---------------------------------------------------------------------------------------------------------------------------
section('6. Only the registered gateway can ask the Broker');
const tok = agent.held['fake-jira'].access;
const asGateway = await brokerCall({ subject_token: tok, resource: resourceFor('fake-jira', gatewayName), tool: 'whoami' }, { cert: GATEWAY_CERT[0], key: GATEWAY_CERT[1] });
ok(asGateway.status === 200, "the registered gateway's certificate gets an answer");
const noCert = await brokerCall({ subject_token: tok, resource: resourceFor('fake-jira', gatewayName), tool: 'whoami' }, { cert: null });
ok(noCert.status === 401, 'no certificate: refused');
const otherCert = await brokerCall({ subject_token: tok, resource: resourceFor('fake-jira', gatewayName), tool: 'whoami', gateway: gatewayName }, { cert: 'broker.pem', key: 'broker-key.pem' });
ok(otherCert.status === 401, "another certificate that claims to be the gateway in the request body: refused");
const answer = JSON.stringify(asGateway.json);
ok(!answer.includes('ais-at-') && !/"assertion"/.test(answer) && asGateway.json?.ais?.act?.sub, 'the Broker returns the app token and who is acting; no assertion, no AIS token');
ok(asGateway.json?.expires_in <= 300, `the answer is capped at the revocation bound (${asGateway.json?.expires_in}s)`);

// Isolation between gateways: a token that was signed in for THIS gateway's address must not work at any other gateway, even though
// that gateway serves the same server. Each other gateway is asked with its OWN certificate and its OWN address for the server, and
// is refused; and this gateway's token is refused when the request names another gateway's address.
const otherGateways = { kong: ['gateway.pem', 'gateway-key.pem'], 'prisma-airs': ['airs-gateway.pem', 'airs-gateway-key.pem'] };
for (const [other, [oc, ok2]] of Object.entries(otherGateways)) {
  if (other === gatewayName) continue;
  const atOther = await brokerCall({ subject_token: tok, resource: resourceFor('fake-jira', other), tool: 'whoami' }, { cert: oc, key: ok2 });
  ok(atOther.status === 403 || atOther.status === 401, `a token signed in at ${gatewayName} is refused at ${other}, which serves the same server (HTTP ${atOther.status})`);
  const claimsOther = await brokerCall({ subject_token: tok, resource: resourceFor('fake-jira', other), tool: 'whoami' }, { cert: GATEWAY_CERT[0], key: GATEWAY_CERT[1] });
  ok(claimsOther.status === 403 || claimsOther.status === 401, `${gatewayName} cannot use its own certificate to redeem another gateway's address (${other}) (HTTP ${claimsOther.status})`);
}

// ---------------------------------------------------------------------------------------------------------------------------
section('7. The cache: allows are kept, denies are not');
const a3 = createAgent({ email: 'checks@acme.test', gateway: gatewayName }); await a3.signIn('fake-jira');
const t3 = a3.held['fake-jira'].access;
const s3 = await session('fake-jira', t3);
const c0 = (await brokerStats()).calls;
await s3.call('whoami'); await s3.call('whoami'); await s3.call('whoami');
const c1 = (await brokerStats()).calls;
ok(c1 - c0 === 1, `three identical allowed calls reached the Broker once (${c1 - c0})`);
await s3.call('update_issue'); await s3.call('update_issue');
const c2 = (await brokerStats()).calls;
ok(c2 - c1 === 2, `two identical denied calls reached the Broker twice: a deny is never cached (${c2 - c1})`);

// ---------------------------------------------------------------------------------------------------------------------------
section('8. Revocation');
const a4 = createAgent({ email: 'checks@acme.test', gateway: gatewayName }); await a4.signIn('fake-jira');
const t4 = a4.held['fake-jira'].access;
const s4 = await session('fake-jira', t4);
await s4.call('whoami');
await fetch(`${cfg.sai}/oauth2/revoke`, { method: 'POST', body: new URLSearchParams({ token: t4 }) });
const fresh = await mcp('fake-jira', t4, { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'get_issue', arguments: {} } });
ok(fresh.status === 401, 'after Idira SAI revokes, a request the gateway has not cached is refused at once');
if (SHORT_TTL) {
  await sleep(5500);
  const gone = await mcp('fake-jira', t4, { jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'whoami', arguments: {} } });
  ok(gone.status === 401, 'a cached allow stops working when its short TTL ends (the revocation bound)');
} else console.log('  (skipped: --short-ttl proves the cached allow expires; start the gateway with AIS_CACHE_TTL=4)');

// ---------------------------------------------------------------------------------------------------------------------------
section('9. The Broker\'s own record');
const calls = await brokerCalls();
ok(calls.some((c) => c.outcome === 'allow') && calls.some((c) => c.outcome === 'deny'), 'it recorded both allows and denies');
ok(!JSON.stringify(calls).match(/ais-at-|eyJ/), 'its record holds no token');
const mine = calls.filter((c) => c.outcome === 'allow' && c.gateway === gatewayName);
ok(mine.length > 0 && calls.filter((c) => c.outcome === 'allow').every((c) => ['kong', 'prisma-airs'].includes(c.gateway)), `the Broker recorded allows for "${gatewayName}" by name, and only for registered gateways`);
const stats1 = await brokerStats();
console.log(`  (this run: ${stats1.calls - stats0.calls} Broker calls, ${stats1.allowed - stats0.allowed} allowed, ${stats1.denied - stats0.denied} denied)`);

// ---------------------------------------------------------------------------------------------------------------------------
section('10. Fail closed: the SAI Broker stops answering');
// The Broker process is PAUSED (SIGSTOP), not killed, so it is resumed exactly as it was. A request the gateway cannot serve from its
// cache must be refused. A gateway that let it through would be failing open, and nothing else in these checks would notice.
const brokerPid = Number(execFileSync('lsof', ['-ti', `tcp:${env.BROKER_PORT}`, '-sTCP:LISTEN']).toString().trim().split('\n')[0]);
const resume = () => { try { process.kill(brokerPid, 'SIGCONT'); } catch {} };
process.on('exit', resume); process.on('SIGINT', () => { resume(); process.exit(130); });
const a5 = createAgent({ email: 'checks@acme.test', gateway: gatewayName }); await a5.signIn('fake-jira');
process.kill(brokerPid, 'SIGSTOP');
let down;
try { down = await mcp('fake-jira', a5.held['fake-jira'].access, { jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name: 'whoami', arguments: {} } }); } finally { resume(); }
ok(down.status === 503, `with the Broker not answering, an uncached request is refused (HTTP ${down.status}), not passed through`);
// Fake Jira's log is capped at 200 entries, so a COUNT can fall as old entries drop out. Ask instead whether Fake Jira recorded this
// run's own request at all: an app token or the AIS token would both be logged under a hash we can compute.
const t5 = a5.held['fake-jira'].access, h5 = crypto.createHash('sha256').update(t5).digest('hex');
const sawIt = (await jiraLog()).filter((e) => e.tokenSha256 === h5).length;
ok(sawIt === 0, `while the Broker was down, the AI agent's token never reached Fake Jira (${sawIt} entries under its hash)`);
const back = await mcp('fake-jira', a5.held['fake-jira'].access, { jsonrpc: '2.0', id: 10, method: 'tools/call', params: { name: 'whoami', arguments: {} } });
ok(back.status === 200, 'and the same request works again once the Broker answers (nothing stuck)');

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
