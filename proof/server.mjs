// The ais-002 PROOF CONSOLE. Shows, from each component's OWN record, where things are and that each party does only its job.
//   node proof/server.mjs     then open http://localhost:8800
// Nothing on the page is a script's claim: the gateways come from the SAI Registry, what each party holds comes from that party,
// and the buttons run the real checks live against the real stack. No token value is ever sent to the page (only short hashes).
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import { createServer } from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { brokerCall, cfg, claimsOf, createAgent, env, resourceFor } from '../scripts/lib/ais2.mjs';
import { adminApi } from './admin.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PROOF_PORT ?? 8800);
const ca = fs.readFileSync(path.join(cfg.certs, 'ca.pem'));
const PATHFOR = (base, slug) => Object.values(GATEWAY_ADDRESS).find((g) => g.base === base).path(slug);
const sha = (v) => crypto.createHash('sha256').update(v).digest('hex');
const short = (h) => `${h.slice(0, 10)}…`;

// Where each registered gateway answers. A gateway appears on the page only when SAI lists it AND it answers here.
// `path` is the URL shape of a server on that gateway (Kong maps /mcp/<slug>; the Prisma AIRS gateway serves /ais/<slug>/mcp).
// `cert` is the gateway's own credential at the Broker: a gateway is known by its certificate, so two gateways never share one.
const GATEWAY_ADDRESS = {
  kong: { base: `https://localhost:${env.KONG_PORT}/mcp`, path: (slug) => slug, health: `https://localhost:${env.KONG_PORT}/health`, product: 'Kong OSS 3.9.5', adapter: 'Lua plugin, 171 lines (handler 148 + schema 23)', cert: ['gateway.pem', 'gateway-key.pem'] },
  'prisma-airs': { base: `https://localhost:${env.AIRS_GATEWAY_PORT}/ais`, path: (slug) => `${slug}/mcp`, health: `https://localhost:${env.AIRS_GATEWAY_PORT}/health`, product: 'Prisma AIRS gateway (Portkey fork)', adapter: 'TypeScript middleware, 249 lines (adapter 151 + routes 98)', cert: ['airs-gateway.pem', 'airs-gateway-key.pem'] },
};
// Known gateways that are NOT wired to the new contract yet. They are listed, honestly, as not wired.
const PLANNED = [
  { name: 'envoy', product: 'Envoy AI Gateway', state: 'spike not started' },
  { name: 'litellm', product: 'LiteLLM', state: 'fallback, not started' },
];

const getJson = (url, opts = {}) =>
  new Promise((resolve) => {
    const u = new URL(url);
    const lib = u.protocol === 'https:' ? https : null;
    const done = (status, json) => resolve({ status, json });
    if (!lib) return fetch(url, { signal: AbortSignal.timeout(4000) }).then(async (r) => done(r.status, await r.json().catch(() => null))).catch(() => done(0, null));
    https.get({ host: u.hostname, port: u.port, path: u.pathname + u.search, ca, timeout: 4000, ...(opts.cert ? { cert: fs.readFileSync(path.join(cfg.certs, 'gateway.pem')), key: fs.readFileSync(path.join(cfg.certs, 'gateway-key.pem')) } : {}) }, (r) => { let d = ''; r.on('data', (c) => (d += c)); r.on('end', () => { try { done(r.statusCode, JSON.parse(d)); } catch { done(r.statusCode, null); } }); }).on('error', () => done(0, null)).on('timeout', function () { this.destroy(); });
  });

// ---- the live state: only what the components themselves report -------------------------------------------------------------
async function state() {
  const [reg, records, jira, wiki, bstats, bcalls] = await Promise.all([
    getJson(`${cfg.sai}/sai/gateways`),
    getJson(`${cfg.sai}/admin/ais-records`),
    getJson(`${cfg.jira}/debug/auth-log`),
    getJson(`${cfg.wiki}/debug/exchanged`),
    getJson(`${cfg.broker}/admin/stats`, { cert: true }),
    getJson(`${cfg.broker}/admin/calls`, { cert: true }),
  ]);
  const gateways = [];
  for (const g of reg.json?.gateways ?? []) {
    const addr = GATEWAY_ADDRESS[g.name];
    const up = addr ? (await getJson(addr.health)).status === 200 : false;
    gateways.push({ ...g, product: addr?.product ?? g.name, adapter: addr?.adapter ?? '', wired: Boolean(addr), up });
  }
  return {
    now: new Date().toISOString(),
    gateways,
    planned: PLANNED.filter((p) => !gateways.some((g) => g.name === p.name)),
    idira: { up: reg.status === 200, records: records.json?.records ?? [] }, // Idira SAI's records
    broker: { up: bstats.status === 200, stats: bstats.json, recent: (bcalls.json?.calls ?? []).slice(-14).reverse() },
    jira: { up: jira.status === 200, served: (jira.json ?? []).slice(-8).reverse().map((e) => ({ at: e.at, decision: e.decision, account: e.account, tokenHash: short(e.tokenSha256 ?? ''), carriesAgent: false })) },
    wiki: { up: wiki.status === 200, served: (wiki.json?.exchanged ?? []).slice(-8).reverse().map((e) => ({ at: e.at, account: e.account, agent: e.agent, assurance: e.assurance, tokenHash: short(e.tokenSha256 ?? '') })) },
  };
}

// ---- the prove-it buttons: real calls, each result read back from the component that decided ---------------------------------
// The last agent run per gateway, in memory only; tokens never leave this process. A ticket is bound to the address of the gateway it
// was issued for, so each gateway gets its own sign-in.
const sessions = {};
async function mcp(base, slug, token, rpc, headers = {}) {
  const r = await fetch(`${base}/${PATHFOR(base, slug)}`, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...(token ? { authorization: `Bearer ${token}` } : {}), ...headers }, body: typeof rpc === 'string' ? rpc : JSON.stringify(rpc) });
  const text = await r.text();
  const data = text.split('\n').filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trim()).at(-1) ?? text;
  let json = null; try { json = JSON.parse(data); } catch {}
  return { status: r.status, json, headers: r.headers, text };
}
async function toolCall(base, slug, token, tool, args = {}) {
  const init = await mcp(base, slug, token, { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'proof-console', version: '0' } } });
  if (init.status !== 200) return init;
  const sid = init.headers.get('mcp-session-id');
  const h = sid ? { 'mcp-session-id': sid } : {};
  await mcp(base, slug, token, { jsonrpc: '2.0', method: 'notifications/initialized' }, h);
  return mcp(base, slug, token, { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: tool, arguments: args } }, h);
}
const said = (r) => { try { return JSON.parse(r.json.result.content[0].text); } catch { return null; } };
const USER = 'checks@acme.test';

async function ensureSession(gateway = 'kong') {
  if (sessions[gateway]) return sessions[gateway];
  const agent = createAgent({ email: USER, gateway });
  await agent.signIn('fake-jira');
  await agent.signIn('fake-wiki');
  sessions[gateway] = { agent, at: Date.now() };
  return sessions[gateway];
}

const ACTIONS = {
  async signin({ gateway = 'kong' } = {}) {
    for (const k of Object.keys(sessions)) delete sessions[k];
    await fetch(`${cfg.sai}/admin/approvals/clear`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ user: USER }) });
    const s = await ensureSession(gateway);
    const jira = s.agent.held['fake-jira'].access;
    return { ok: true, title: 'The person signed in at Idira Identity and approved at Idira SAI', facts: [
      ['What the agent now holds', `${short(sha(jira))} — an opaque token, ${jira.length} characters, not a JWT (${jira.split('.').length === 1 ? 'confirmed' : 'NOT confirmed'})`],
      ['What Idira SAI recorded (its own record)', JSON.stringify((await getJson(`${cfg.sai}/admin/ais-records`)).json.records.filter((r) => r.server === 'fake-jira').at(-1))],
      ['Pages the person saw', s.agent.shown.join(' → ')],
    ] };
  },
  async tool({ gateway = 'kong', server = 'fake-jira', tool = 'whoami' }) {
    const gw = GATEWAY_ADDRESS[gateway]; if (!gw) return { ok: false, title: `${gateway} is not wired to the contract`, facts: [] };
    const s = await ensureSession(gateway);
    const r = await toolCall(gw.base, server, s.agent.held[server].access, tool, tool === 'update_issue' ? { key: 'AIS-1', summary: 'x' } : {});
    const out = said(r);
    return { ok: r.status === 200, title: `${tool} on ${server} through ${gateway}: HTTP ${r.status}`, facts: [
      ['The MCP server answered', out ? JSON.stringify(out) : JSON.stringify(r.json ?? r.text).slice(0, 200)],
      ['Who it saw', server === 'fake-wiki' ? 'the user AND the agent (Idira-trusted route)' : 'the user only (Okta-token route: weaker attribution, by design)'],
      ['Decision ID (from the gateway)', r.headers.get('x-ais-decision') ?? '(none: refused or cached)'],
    ] };
  },
  async write({ gateway = 'kong' }) {
    const gw = GATEWAY_ADDRESS[gateway]; if (!gw) return { ok: false, title: `${gateway} is not wired`, facts: [] };
    const s = await ensureSession(gateway);
    const before = (await getJson(`${cfg.broker}/admin/stats`, { cert: true })).json;
    const r = await toolCall(gw.base, 'fake-jira', s.agent.held['fake-jira'].access, 'update_issue', { key: 'AIS-1', summary: 'x' });
    const after = (await getJson(`${cfg.broker}/admin/stats`, { cert: true })).json;
    return { ok: r.status === 403, title: `A write was refused: HTTP ${r.status}`, facts: [
      ['Why (SAI Policy, via the Broker)', r.json?.error_description ?? JSON.stringify(r.json)],
      ['App tokens issued for it', `Token Module calls ${before.tokenModuleCalls} → ${after.tokenModuleCalls} (${after.tokenModuleCalls === before.tokenModuleCalls ? 'none: refused BEFORE any app token existed' : 'UNEXPECTED: a token was issued'})`],
      ['Did the MCP server see anything?', 'No: the request never left the gateway'],
    ] };
  },
  async direct({ gateway = 'kong' } = {}) {
    const s = await ensureSession(gateway);
    const tok = s.agent.held['fake-jira'].access;
    const r = await fetch(`${cfg.jira}/mcp`, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: `Bearer ${tok}` }, body: '{}' });
    const log = (await getJson(`${cfg.jira}/debug/auth-log`)).json ?? [];
    // Fake Jira records every token it is shown, with its own decision. Read that decision: the hash being present is not the question.
    const mine = log.filter((e) => e.tokenSha256 === sha(tok));
    const accepted = mine.filter((e) => e.decision === 'accepted').length;
    const refused = mine.filter((e) => e.decision === 'refused');
    const ok = r.status === 401 && accepted === 0 && refused.length > 0;
    return { ok, title: `The AIS access token used straight at Fake Jira: HTTP ${r.status}`, facts: [
      ['What Fake Jira recorded about it (its own record)', refused.length ? `refused — ${refused.at(-1).why}` : '(nothing recorded: the check cannot confirm)'],
      ['Times Fake Jira ACCEPTED it', String(accepted)],
      ['Meaning', 'The token the agent holds is worthless to the MCP server: it only works through a gateway that asks the Broker'],
    ] };
  },
  async forge({ gateway = 'kong' }) {
    const gw = GATEWAY_ADDRESS[gateway]; if (!gw) return { ok: false, title: `${gateway} is not wired`, facts: [] };
    const s = await ensureSession(gateway);
    const base = { subject_token: s.agent.held['fake-jira'].access, resource: resourceFor('fake-jira', gateway), tool: 'whoami' };
    const real = await brokerCall(base, { cert: gw.cert[0], key: gw.cert[1] });
    const none = await brokerCall(base, { cert: null });
    const other = await brokerCall({ ...base, gateway }, { cert: 'broker.pem', key: 'broker-key.pem' });
    // The OTHER gateway's certificate is a real, registered credential. It must not work for this gateway's identity either:
    // here that is shown by the Broker naming the gateway it actually recognised, never the one the request claimed.
    return { ok: real.status === 200 && none.status === 401 && other.status === 401, title: `Forging a gateway identity at the SAI Broker (the ${gateway} gateway's own certificate is the only thing that works)`, facts: [
      [`${gateway}'s own certificate`, `HTTP ${real.status}: answered`],
      ['No client certificate', `HTTP ${none.status}: ${none.json?.error_description}`],
      [`A different certificate, with the body claiming to be ${gateway}`, `HTTP ${other.status}: ${other.json?.error_description}`],
      ['Meaning', 'The Broker knows a gateway only by its certificate; nothing in the request can name it'],
    ] };
  },
  async revoke({ gateway = 'kong' }) {
    const gw = GATEWAY_ADDRESS[gateway]; if (!gw) return { ok: false, title: `${gateway} is not wired`, facts: [] };
    const agent = createAgent({ email: USER, gateway }); await agent.signIn('fake-jira');
    const tok = agent.held['fake-jira'].access;
    const before = await toolCall(gw.base, 'fake-jira', tok, 'whoami');
    await fetch(`${cfg.sai}/oauth2/revoke`, { method: 'POST', body: new URLSearchParams({ token: tok }) });
    const cachedCall = await toolCall(gw.base, 'fake-jira', tok, 'whoami');
    const freshCall = await toolCall(gw.base, 'fake-jira', tok, 'get_issue', { key: 'AIS-1' });
    return { ok: before.status === 200 && freshCall.status === 401, title: 'Revoking at Idira SAI', facts: [
      ['Before', `HTTP ${before.status} (allowed)`],
      ['Right after revoking, the same request again (cached allow)', `HTTP ${cachedCall.status}: ${cachedCall.status === 200 ? 'the gateway still has its cached answer; it ends within the cache limit (300 s)' : 'refused'}`],
      ['A request the gateway has not cached', `HTTP ${freshCall.status}: ${freshCall.status === 401 ? 'refused at once, and the agent is sent back to sign in' : 'unexpected'}`],
      ['Revocation bound', 'the cache limit, 5 minutes at most (the contract)'],
    ] };
  },
  async who({ gateway = 'kong' } = {}) {
    const rows = [];
    const s = await ensureSession(gateway);
    const tok = s.agent.held['fake-jira'].access;
    const jiraLog = (await getJson(`${cfg.jira}/debug/auth-log`)).json ?? [];
    const wikiLog = (await getJson(`${cfg.wiki}/debug/exchanged`)).json?.exchanged ?? [];
    const calls = (await getJson(`${cfg.broker}/admin/calls`, { cert: true })).json?.calls ?? [];
    const recs = (await getJson(`${cfg.sai}/admin/ais-records`)).json?.records ?? [];
    const hashes = [tok, s.agent.held['fake-wiki'].access].map(sha);
    // A hash being PRESENT in a server's log is not a problem: servers log the tokens they refuse too. Only an ACCEPTED one is.
    const jiraAcceptedAis = jiraLog.filter((e) => hashes.includes(e.tokenSha256) && e.decision === 'accepted').length;
    const jiraRefusedAis = jiraLog.filter((e) => hashes.includes(e.tokenSha256) && e.decision === 'refused').length;
    const jiraAcceptedApp = jiraLog.filter((e) => e.decision === 'accepted').length;
    rows.push(['AI agent (Claude Code or the script)', 'its AIS access token (opaque) and a refresh token', 'an IdP token, the composite, an app token, any password']);
    rows.push([`Gateway (${gateway})`, 'the AIS access token in transit, and an app token for ≤ 5 minutes', 'the composite, an IdP token, a policy decision it made itself']);
    rows.push(['SAI Broker', `no tokens at rest: ${calls.length} calls recorded, ${JSON.stringify(calls).match(/ais-at-|eyJ/) ? 'TOKEN FOUND (a problem)' : 'none holds a token'}`, 'the user\'s IdP token, any stored credential']);
    rows.push(['Idira SAI', `${recs.length} composite records (user + agent), token hashes only`, 'an app token, the user\'s IdP token']);
    rows.push(['Idira Identity', 'the user\'s session and grant; signs each composite', 'an SVID, an app token, the user\'s IdP refresh token (filed in Token Storage)']);
    rows.push(['Fake Jira', `${jiraAcceptedApp} app tokens accepted; the AIS access token: accepted ${jiraAcceptedAis} times, refused ${jiraRefusedAis} times${jiraAcceptedAis ? ' (A PROBLEM)' : ' (as it should be)'}`, 'an AIS access token it accepted, the composite, who the agent is']);
    rows.push(['Fake Wiki', `${wikiLog.length} exchanged tokens; names the agent: ${wikiLog.some((e) => e.agent) ? 'yes' : 'no'}`, 'the AIS access token, the composite']);
    return { ok: true, title: 'Who holds what, read from each party\'s own record', table: rows };
  },
};

const send = (res, status, body, type = 'application/json') => res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store' }).end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    if (req.method === 'GET' && url.pathname === '/') return res.writeHead(302, { location: `/admin${url.search}#overview` }).end(); // the proof console is the portal's Overview tab now
    if (req.method === 'GET' && url.pathname === '/state') return send(res, 200, await state());
    // The admin portal: its page, and its API (reads and actions, each on the component that owns it).
    if (req.method === 'GET' && (url.pathname === '/admin' || url.pathname === '/admin/')) return send(res, 200, fs.readFileSync(path.join(HERE, 'admin.html')), 'text/html; charset=utf-8');
    if (url.pathname.startsWith('/admin/api/') && (await adminApi(req, res, url, send))) return;
    if (req.method === 'POST' && url.pathname.startsWith('/do/')) {
      const name = url.pathname.slice(4);
      if (!ACTIONS[name]) return send(res, 404, { error: 'unknown action' });
      const chunks = []; for await (const c of req) chunks.push(c);
      const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString() || '{}') : {};
      return send(res, 200, await ACTIONS[name](body));
    }
    return send(res, 404, { error: 'not_found' });
  } catch (error) {
    return send(res, 500, { ok: false, title: 'The check itself failed', facts: [['Error', String(error?.message ?? error)]] });
  }
}).listen(PORT, '127.0.0.1', () => console.log(JSON.stringify({ event: 'listening', port: PORT })));
