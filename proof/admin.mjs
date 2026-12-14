// The AIS ADMIN PORTAL's server side (http://localhost:8800/admin). Each read and each action goes to the component that owns it,
// with that component's own credential, from here: the SAI Broker with a gateway's client certificate, the Token Module with its
// ingest token, Idira SAI on its admin routes. Those credentials never reach the browser.
//
// What the portal shows about a stored token: its kind, who it is for, a SHA-256 prefix, its length and its expiry. Never its value:
// the design's claim is that nobody but the Token Module holds a vendor or IdP token, and an admin page must not change that.
// Short-lived SIGNED statements (the composite, Idira SAI's statement about the agent) are shown decoded, as the demo page does.
import fs from 'node:fs';
import { execFile } from 'node:child_process';
import https from 'node:https';
import path from 'node:path';
import { cfg, env } from '../scripts/lib/ais2.mjs';

const ca = fs.readFileSync(path.join(cfg.certs, 'ca.pem'));
const gatewayCert = { cert: fs.readFileSync(path.join(cfg.certs, 'gateway.pem')), key: fs.readFileSync(path.join(cfg.certs, 'gateway-key.pem')) };

function call(url, { method = 'GET', body, cert, bearer } = {}) {
  return new Promise((resolve) => {
    const u = new URL(url);
    const headers = { ...(body !== undefined ? { 'content-type': 'application/json' } : {}), ...(bearer ? { authorization: `Bearer ${bearer}` } : {}) };
    const done = (status, text) => { let json = null; try { json = JSON.parse(text); } catch {} resolve({ status, json }); };
    if (u.protocol === 'http:') {
      return fetch(url, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(8000) })
        .then(async (r) => done(r.status, await r.text())).catch((e) => resolve({ status: 0, json: null, error: e.cause?.code ?? e.message }));
    }
    const req = https.request({ host: u.hostname, port: u.port, path: u.pathname + u.search, method, headers, ca, timeout: 8000, ...(cert ? gatewayCert : {}) }, (r) => {
      let d = ''; r.on('data', (c) => (d += c)); r.on('end', () => done(r.statusCode, d));
    });
    req.on('error', (e) => resolve({ status: 0, json: null, error: e.code ?? e.message }));
    req.on('timeout', () => req.destroy(new Error('timeout')));
    if (body !== undefined) req.write(JSON.stringify(body));
    req.end();
  });
}

// ---- logs: a tail of each service's own log, with anything token-shaped hidden ----------------------------------------------------
const LOGS = {
  broker: { file: '/tmp/ais2-broker.log', name: 'SAI Broker' },
  sai: { file: '/tmp/ais2-sai.log', name: 'Idira SAI' },
  vault: { file: '/tmp/ais2-vault.log', name: 'Token Module' },
  'prisma-airs': { file: '/tmp/ais2-airs-gateway.log', name: 'Prisma AIRS gateway' },
  'github-mcp': { file: '/tmp/ais2-github-mcp.log', name: 'GitHub MCP server' },
  wiki: { file: '/tmp/ais2-fake-wiki.log', name: 'Fake Wiki' },
  'fake-jira': { file: '/tmp/ais2-fake-jira.log', name: 'Fake Jira' },
  identity: { file: '/tmp/ais2-identity.log', name: 'Idira Identity (simulated)' },
  swa: { file: '/tmp/ais2-swa.log', name: 'Idira SWA' },
};
const REDACT = [
  [/\b(gh[uoprs]_)[A-Za-z0-9_]{8,}/g, '$1…'],
  [/\b(ais-(?:at|rt)-)[A-Za-z0-9_-]{6,}/g, '$1…'],
  [/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, '<a JWT>'],
  [/(bearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi, '$1…'],
  [/((?:access|refresh|id|subject|actor)_token["'=:\s]+)[A-Za-z0-9._~+/=-]{12,}/gi, '$1…'],
  [/((?:client_secret|code_verifier|code|password|secret)["'=:\s]+)[A-Za-z0-9._~+/=-]{8,}/gi, '$1…'],
  // eslint-disable-next-line no-control-regex
  [/\x1b\[[0-9;]*m/g, ''],
];
const redact = (line) => REDACT.reduce((l, [re, to]) => l.replace(re, to), line);
function tail(file, lines) {
  if (!fs.existsSync(file)) return { exists: false, lines: [] };
  const size = fs.statSync(file).size;
  const fd = fs.openSync(file, 'r');
  const want = Math.min(size, 400_000);
  const buf = Buffer.alloc(want);
  fs.readSync(fd, buf, 0, want, size - want);
  fs.closeSync(fd);
  const all = buf.toString('utf8').split('\n').filter(Boolean);
  return { exists: true, size, changed: fs.statSync(file).mtime.toISOString(), lines: all.slice(-lines).map(redact) };
}

// ---- reads ---------------------------------------------------------------------------------------------------------------------
async function broker(since) {
  const [stats, calls] = await Promise.all([call(`${cfg.broker}/admin/stats`, { cert: true }), call(`${cfg.broker}/admin/calls?since=${since || 0}`, { cert: true })]);
  return { up: stats.status === 200, stats: stats.json, seq: calls.json?.seq ?? 0, max: calls.json?.max, calls: calls.json?.calls ?? [] };
}

async function sai() {
  const [records, approvals, connections, refused, stats, gateways, inspect] = await Promise.all([
    call(`${cfg.sai}/admin/ais-records`), call(`${cfg.sai}/admin/approvals`), call(`${cfg.sai}/admin/vendor-connections`),
    call(`${cfg.sai}/admin/refused`), call(`${cfg.sai}/admin/stats`), call(`${cfg.sai}/sai/gateways`), call(`${cfg.sai}/admin/inspect`),
  ]);
  return {
    up: records.status === 200,
    records: records.json?.records ?? [],
    signIns: inspect.json?.sign_ins ?? [],
    waiting: inspect.json?.waiting,
    approvals: approvals.json?.approvals ?? [],
    pagesShown: approvals.json?.pagesShown,
    connections: connections.json?.connections ?? [],
    refused: (refused.json?.refused ?? []).slice(-50).reverse(),
    stats: stats.json,
    gateways: gateways.json?.gateways ?? [],
  };
}

async function stores() {
  const [records, inspect] = await Promise.all([call(`${cfg.vault}/v1/records`, { bearer: env.VAULT_INGEST_TOKEN }), call(`${cfg.vault}/v1/inspect`, { bearer: env.VAULT_INGEST_TOKEN })]);
  return { up: records.status === 200, error: records.status === 200 ? undefined : records.status === 404 ? 'the Token Module predates the admin listing: restart the stack' : `HTTP ${records.status || records.error}`, records: records.json, summary: inspect.json };
}

async function tokens() {
  const [github, wiki] = await Promise.all([call(`${cfg.sai}/admin/evidence?server=github`), call(`${cfg.sai}/admin/evidence?server=fake-wiki`)]);
  const pick = (e) => (e.status === 200 ? { record: e.json?.record, composite: e.json?.composite, statement: e.json?.statement, verified: e.json?.verified } : { none: e.json?.error ?? `HTTP ${e.status}` });
  return { github: pick(github), 'fake-wiki': pick(wiki) };
}

// LOCAL DEV: the actual values, on request (the Reveal buttons). Each comes from the component that holds it.
async function reveal(q) {
  if (q.get('what') === 'ticket') return call(`${cfg.sai}/admin/reveal?composite=${encodeURIComponent(q.get('composite') ?? '')}`);
  const qs = new URLSearchParams({ issuer: q.get('issuer') ?? '', person: q.get('person') ?? '', ...(q.get('server') ? { server: q.get('server'), agent: q.get('agent') ?? '' } : {}) });
  return call(`${cfg.vault}/v1/reveal?${qs}`, { bearer: env.VAULT_INGEST_TOKEN });
}

// What each gateway is, what it is configured with, and what it has been doing. Kong has no admin API here (and its Manager is
// Enterprise-only), so its own generated config and its access log stand in: both are the gateway's, not this page's.
const sh = (cmd, args) => new Promise((resolve) => execFile(cmd, args, { timeout: 8000, maxBuffer: 2_000_000 }, (e, out, err) => resolve(`${out}${err}`)));
async function gateways() {
  const kongYml = path.join(cfg.certs, '..', 'gateways/kong/.generated/kong.yml');
  const luaDir = path.join(cfg.certs, '..', 'gateways/kong/plugin/kong/plugins/ais-broker');
  const [kh, ah, kongLog] = await Promise.all([
    call(`https://localhost:${env.KONG_PORT}/health`), call(`https://localhost:${env.AIRS_GATEWAY_PORT}/health`),
    sh('docker', ['logs', '--tail', '80', 'ais2-kong']),
  ]);
  const config = fs.existsSync(kongYml) ? fs.readFileSync(kongYml, 'utf8').replace(/^(\s*client_key:).*$/gm, '$1 <hidden>') : null;
  // The adapter is the plugin's two files (handler and schema): the same count the demo page and the docs give.
  const luaLines = fs.existsSync(luaDir) ? fs.readdirSync(luaDir).filter((f) => f.endsWith('.lua')).reduce((n, f) => n + fs.readFileSync(path.join(luaDir, f), 'utf8').split('\n').length - 1, 0) : null;
  return {
    kong: { up: kh.status === 200, product: 'Kong OSS 3.9.5', adapter: `ais-broker, a Lua plugin${luaLines ? ` (${luaLines} lines)` : ''}`, url: `https://localhost:${env.KONG_PORT}/mcp/<server>`, config, log: kongLog.split('\n').filter(Boolean).slice(-60).map(redact), note: 'Kong Manager is Enterprise-only and the admin API is off in this POC: this is the gateway\'s own generated config and its access log.' },
    'prisma-airs': { up: ah.status === 200, product: 'Prisma AIRS gateway', adapter: 'a TypeScript middleware (gateway-enterprise-node)', url: `https://localhost:${env.AIRS_GATEWAY_PORT}/ais/<server>/mcp`, config: null, log: tail(LOGS['prisma-airs'].file, 60).lines, note: 'The Prisma AIRS gateway has no console in this POC: this is its own log.' },
  };
}

// ---- Activity: one timeline of what happened, from the components that did it --------------------------------------------------------
// Idira SAI's own events (sign-in, approval, connection, composite, policy), the SAI Broker's decisions, Kong's access log, and the
// Token Module's records. Each row says which component it came from. Nothing here is a token value.
// Stateless on purpose: Idira SAI and the Broker are read from a cursor; Kong's log tail and the Token Module's records are returned
// whole, each with a stable id, and the CALLER drops what it has seen. (Two readers, the Activity tab and the captions, then never
// take rows from each other.)
const parseKong = (line) => {
  const m = /\[(\d+)\/(\w+)\/(\d+):(\d+):(\d+):(\d+) [+-]\d+\] "(\w+) (\S+) [^"]*" (\d+)/.exec(line);
  if (!m) return null;
  const mon = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 }[m[2]];
  return { at: new Date(Date.UTC(+m[3], mon, +m[1], +m[4], +m[5], +m[6])).toISOString(), method: m[7], path: m[8], status: Number(m[9]), rid: /kong_request_id: "([0-9a-f]+)"/.exec(line)?.[1] };
};
let kongMemo = { at: 0, text: '' };   // `docker logs` is slow-ish: one read serves every reader within a second
async function kongTail() {
  if (Date.now() - kongMemo.at < 1000) return kongMemo.text;
  kongMemo = { at: Date.now(), text: await sh('docker', ['logs', '--tail', '120', 'ais2-kong']) };
  return kongMemo.text;
}
// What "Clear" hides. Idira SAI's and the Broker's rows are cut by sequence number; Kong's access log and the Token Module's records
// cannot be wiped from outside, so the ids showing at that moment are remembered and hidden. Rows from later are never hidden.
let cleared = { sai: 0, broker: 0, ids: new Set() };
async function clearActivity() {
  cleared = { sai: 0, broker: 0, ids: new Set() };
  const all = await activity({ sai: 0, broker: 0 }, true);
  cleared = { sai: all.seq.sai, broker: all.seq.broker, ids: new Set(all.rows.filter((r) => /^(kong|vault)-/.test(r.id)).map((r) => r.id)) };
  return { status: 200, json: { ok: true, hidden: all.rows.length } };
}
async function activity(since, raw = false) {
  const [ev, calls, kongLog, rec] = await Promise.all([
    call(`${cfg.sai}/admin/events?since=${since.sai || 0}`),
    call(`${cfg.broker}/admin/calls?since=${since.broker || 0}`, { cert: true }),
    kongTail(),
    call(`${cfg.vault}/v1/records`, { bearer: env.VAULT_INGEST_TOKEN }),
  ]);
  const rows = [];
  for (const e of ev.json?.events ?? []) rows.push({ id: `sai-${e.seq}`, at: e.at, source: 'Idira SAI', kind: e.step, text: e.label, detail: e.detail });
  for (const c of calls.json?.calls ?? []) rows.push({ id: `broker-${c.seq}`, at: c.at, source: 'SAI Broker', kind: c.outcome, text: `${c.outcome === 'allow' ? 'Allowed' : 'Refused'}: ${c.gateway}${c.tenant ? ` (${c.tenant})` : ''} → ${(c.resource ?? '').replace(/^https?:\/\/[^/]+/, '')}${c.tool ? ` / ${c.tool}` : ''}${c.reason && c.outcome === 'deny' ? ` — ${c.reason}` : ''}`, detail: c });
  for (const line of kongLog.split('\n')) {
    const k = parseKong(line); if (!k || !/^\/mcp\//.test(k.path) || /well-known/.test(k.path)) continue;
    rows.push({ id: `kong-${k.rid ?? `${k.at}-${k.method}-${k.path}-${k.status}`}`, at: k.at, source: 'Kong', kind: k.status >= 400 ? 'deny' : 'allow', text: `${k.method} ${k.path} → HTTP ${k.status}`, detail: k });
  }
  for (const r of [...(rec.json?.credential_store?.records ?? []), ...(rec.json?.token_storage?.records ?? [])]) {
    rows.push({ id: `vault-${r.issuer}|${r.person}|${r.agent ?? ''}|${r.server ?? ''}|${r.stored_sha256}`, at: r.stored_at, source: 'Token Module', kind: 'store', text: r.server ? `Stored the ${r.server} token for ${r.person} and ${r.agent}` : `Stored the IdP grant for ${r.person}`, detail: { kind: r.kind, stored_sha256: r.stored_sha256, length: r.stored_length } });
  }
  rows.sort((a, b) => (a.at < b.at ? -1 : 1));
  const seq = { sai: ev.json?.seq ?? 0, broker: calls.json?.seq ?? 0 };
  if (raw) return { seq, rows };
  // A source whose counter went backwards was reset after the Clear: its old cut no longer means anything.
  if (seq.sai < cleared.sai) cleared.sai = 0;
  if (seq.broker < cleared.broker) cleared.broker = 0;
  const seqOf = (id) => Number(id.slice(id.lastIndexOf('-') + 1));
  const keep = rows.filter((r) => (r.id.startsWith('sai-') ? seqOf(r.id) > cleared.sai : r.id.startsWith('broker-') ? seqOf(r.id) > cleared.broker : !cleared.ids.has(r.id)));
  return { seq, now: new Date().toISOString(), rows: keep };
}

// ---- actions -------------------------------------------------------------------------------------------------------------------
const ACTIONS = {
  'activity/clear': clearActivity,
  'broker/clear': () => call(`${cfg.broker}/admin/calls/clear`, { method: 'POST', body: {}, cert: true }),
  'sai/revoke': (b) => call(`${cfg.sai}/admin/records/revoke`, { method: 'POST', body: { composite: String(b.composite ?? '') } }),
  'sai/approvals/clear': (b) => call(`${cfg.sai}/admin/approvals/clear`, { method: 'POST', body: { ...(b.sub ? { sub: String(b.sub) } : {}), ...(b.client_id ? { client_id: String(b.client_id) } : {}), ...(b.server ? { server: String(b.server) } : {}) } }),
  'sai/reset': () => call(`${cfg.sai}/admin/reset`, { method: 'POST', body: {} }),
  // Disconnect one person's connection for one AI tool and server: revoked at the vendor, then forgotten.
  'vendor/disconnect': (b) => call(`${cfg.vault}/v1/vendor/disconnect`, { method: 'POST', body: { vendor: String(b.server ?? 'github'), issuer: String(b.issuer ?? ''), sub: String(b.person ?? ''), agent: String(b.agent ?? '') }, bearer: env.VAULT_INGEST_TOKEN }),
  'vendor/wipe': () => call(`${cfg.vault}/v1/vendor/wipe`, { method: 'POST', body: {}, bearer: env.VAULT_INGEST_TOKEN }),
  'token-storage/wipe': () => call(`${cfg.vault}/v1/token-storage/wipe`, { method: 'POST', body: {}, bearer: env.VAULT_INGEST_TOKEN }),
  // Everything, the same as the demo page's Start over (which also revokes each GitHub grant at GitHub, per person and tool).
  'start-over': async () => {
    const r = await call('http://localhost:8801/reset', { method: 'POST', body: {} });
    if (r.status === 200) { await clearActivity(); return r; }
    // No demo page running: do it here, in the same order.
    const people = (await call(`${cfg.sai}/admin/people`)).json?.people ?? [];
    for (const p of people) for (const agent of p.tools ?? []) await ACTIONS['vendor/disconnect']({ server: 'github', issuer: p.issuer, person: p.sub, agent });
    await ACTIONS['vendor/wipe'](); await ACTIONS['token-storage/wipe'](); await ACTIONS['sai/reset'](); await ACTIONS['broker/clear'](); await clearActivity();
    return { status: 200, json: { ok: true, did: 'Credential Store, Token Storage, Idira SAI and the Broker log cleared (the demo page was not running)' } };
  },
};

/** Routes under /admin/api/. Returns true when it answered. */
export async function adminApi(req, res, url, send) {
  const route = url.pathname.slice('/admin/api/'.length);
  if (req.method === 'GET') {
    if (route === 'broker') return send(res, 200, await broker(Number(url.searchParams.get('since') ?? 0))), true;
    if (route === 'sai') return send(res, 200, await sai()), true;
    if (route === 'stores') return send(res, 200, await stores()), true;
    if (route === 'tokens') return send(res, 200, await tokens()), true;
    if (route === 'gateways') return send(res, 200, await gateways()), true;
    if (route === 'activity') return send(res, 200, await activity({ sai: Number(url.searchParams.get('sai') ?? 0), broker: Number(url.searchParams.get('broker') ?? 0) })), true;
    if (route === 'reveal') { const r = await reveal(url.searchParams); return send(res, r.status || 502, r.json ?? { error: r.error ?? 'no answer' }), true; }
    if (route === 'logs') {
      const which = url.searchParams.get('service') ?? 'broker';
      const log = LOGS[which];
      if (!log) return send(res, 404, { error: 'unknown log' }), true;
      return send(res, 200, { service: which, name: log.name, file: log.file, services: Object.fromEntries(Object.entries(LOGS).map(([k, v]) => [k, v.name])), ...tail(log.file, Math.min(Number(url.searchParams.get('lines') ?? 300), 2000)) }), true;
    }
  }
  if (req.method === 'POST' && ACTIONS[route]) {
    const chunks = []; for await (const c of req) chunks.push(c);
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString() || '{}') : {};
    const r = await ACTIONS[route](body);
    return send(res, r.status >= 200 && r.status < 300 ? 200 : 502, { ok: r.status >= 200 && r.status < 300, status: r.status, answer: r.json, error: r.error }), true;
  }
  return false;
}
