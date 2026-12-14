// The AIS LIVE DEMO: a walk-through for a non-technical audience, in the style of the v11 deck. Each step runs the REAL stack (the
// real Idira tenant for the sign-in and the composite, real Kong or the real Prisma AIRS gateway, the real GitHub API) and then shows
// the evidence, read from the component that holds it. Nothing on the page is the script's own claim.
//
//   scripts/ais2-up.sh && scripts/airs-gateway-up.sh      the generic stack, both gateways (real tenant by default)
//   node demo/server.mjs                                  then open http://localhost:8801
//
// The script plays the AI tool (as Claude Code would) and opens the person's REAL browser for the sign-in. Tokens appear on the
// page decoded; the raw value only on "show the full token" (short-lived, dev tenant). The agent's own token is never shown in full.
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import https from 'node:https';
import { createServer } from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { brokerCall, cfg, env, resourceFor } from '../scripts/lib/ais2.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const STARTED = Date.now();
// The newest change to this server's own code (the page is read fresh each time, so it does not count).
const codeChangedAt = () => Math.max(...[path.join(HERE, 'server.mjs'), path.join(HERE, '../scripts/lib/ais2.mjs')].map((f) => fs.statSync(f).mtimeMs));
const PORT = Number(process.env.DEMO_PORT ?? 8801);
const CALLBACK_PORT = 8810; // the AI tool's own redirect listener, as Claude Code's --callback-port
const REDIRECT = `http://localhost:${CALLBACK_PORT}/callback`;
const ca = fs.readFileSync(path.join(cfg.certs, 'ca.pem'));
const sha = (v) => crypto.createHash('sha256').update(v).digest('hex');
const b64u = (b) => Buffer.from(b).toString('base64url');

const GATEWAYS = {
  kong: { label: 'Kong', product: 'Kong OSS 3.9.5', adapter: 'a 171-line Lua plugin', health: `https://localhost:${env.KONG_PORT}/health`, url: (slug) => `https://localhost:${env.KONG_PORT}/mcp/${slug}`, cert: ['gateway.pem', 'gateway-key.pem'] },
  'prisma-airs': { label: 'Prisma AIRS', product: 'Prisma AIRS gateway', adapter: 'a 249-line TypeScript middleware', health: `https://localhost:${env.AIRS_GATEWAY_PORT}/health`, url: (slug) => `https://localhost:${env.AIRS_GATEWAY_PORT}/ais/${slug}/mcp`, cert: ['airs-gateway.pem', 'airs-gateway-key.pem'] },
};
const GITHUB = 'http://localhost:8798';

// ---- small helpers ---------------------------------------------------------------------------------------------------------
const getJson = (url, { cert } = {}) => new Promise((resolve) => {
  const u = new URL(url);
  if (u.protocol !== 'https:') return fetch(url, { signal: AbortSignal.timeout(8000) }).then(async (r) => resolve({ status: r.status, json: await r.json().catch(() => null) })).catch(() => resolve({ status: 0, json: null }));
  https.get({ host: u.hostname, port: u.port, path: u.pathname + u.search, ca, timeout: 8000, ...(cert ? { cert: fs.readFileSync(path.join(cfg.certs, 'gateway.pem')), key: fs.readFileSync(path.join(cfg.certs, 'gateway-key.pem')) } : {}) }, (r) => {
    let d = ''; r.on('data', (c) => (d += c)); r.on('end', () => { let j = null; try { j = JSON.parse(d); } catch {} resolve({ status: r.statusCode, json: j }); });
  }).on('error', () => resolve({ status: 0, json: null }));
});
const tokenTail = (t) => `${t.slice(0, 10)}… (${t.length} characters, sha256 ${sha(t).slice(0, 12)}…)`;
// DEMO_BROWSER=scripted (the automated check only): no real browser. A scripted one follows the redirects and submits each page's
// form, as a person clicking through would: the simulated Idira Identity's sign-in, Idira SAI's approval, the stand-in GitHub.
const SCRIPTED = process.env.DEMO_BROWSER === 'scripted';
const jar = new Map();
async function scriptedBrowser(start) {
  let url = start;
  for (let hop = 0; hop < 15; hop++) {
    const host = new URL(url).host;
    const r = await fetch(url, { redirect: 'manual', headers: jar.get(host) ? { cookie: jar.get(host) } : {}, signal: AbortSignal.timeout(15000) });
    const set = r.headers.get('set-cookie'); if (set) jar.set(host, set.split(';')[0]);
    const loc = r.headers.get('location');
    if (loc) { url = new URL(loc, url).toString(); continue; }
    const html = await r.text();
    const form = /<form[^>]*method="post"[^>]*action="([^"]+)"/i.exec(html);
    if (!form) { if (r.status >= 400) console.error(`scripted browser stopped at ${url.split('?')[0]}: HTTP ${r.status} ${html.slice(0, 160)}`); return; }
    const fields = Object.fromEntries([...html.matchAll(/<input[^>]*name="([^"]+)"[^>]*value="([^"]*)"/g)].map((m) => [m[1], m[2].replace(/&#(\d+);/g, (_, c) => String.fromCharCode(Number(c))).replace(/&amp;/g, '&')]));
    const action = new URL(form[1], url).toString();
    const p = await fetch(action, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded', ...(jar.get(new URL(action).host) ? { cookie: jar.get(new URL(action).host) } : {}) }, body: new URLSearchParams(fields), signal: AbortSignal.timeout(15000) });
    const set2 = p.headers.get('set-cookie'); if (set2) jar.set(new URL(action).host, set2.split(';')[0]);
    const loc2 = p.headers.get('location');
    if (!loc2) return;
    url = new URL(loc2, action).toString();
  }
}
const openBrowser = (u) => (SCRIPTED ? scriptedBrowser(u).catch((e) => console.error('scripted browser:', e.message)) : execFile('open', [u], () => undefined));

// Which stack is this? The demo needs the REAL tenant and GitHub; the automated check runs it on stand-ins on purpose.
async function stackInfo() {
  const h = (await getJson(`${cfg.sai}/health`)).json;
  if (!h) return { ok: false, problems: ['Idira SAI is not answering. Start the stack: scripts/ais2-up.sh'] };
  const real = !/localhost|127\.0\.0\.1/.test(h.identity?.url ?? '');
  const gh = h.vendors?.github;
  const problems = [];
  if (!h.identity) problems.push('Idira SAI is older than this demo (its /health says nothing about the stack). Restart the stack: scripts/ais2-up.sh');
  for (const s of ['github', 'fake-wiki']) if (h.servers && !h.servers.includes(s)) problems.push(`Idira SAI has no ${s} server: the stack was started without it. Restart: scripts/ais2-up.sh`);
  if (!SCRIPTED && h.identity && !real) problems.push(`Idira Identity is the SIMULATED one (${h.identity.url}). The demo signs in at the real tenant. Another run probably restarted the stack with IDIRA=sim: restart it with scripts/ais2-up.sh`);
  if (!SCRIPTED && gh && /localhost/.test(gh.authorize)) problems.push('GitHub is the STAND-IN used by the automated check. Restart the stack: scripts/ais2-up.sh');
  return { ok: problems.length === 0, problems, identity: h.identity?.url, identityKind: real ? 'the real tenant' : 'simulated', github: gh ? `${/localhost/.test(gh.authorize) ? 'stand-in' : 'real'} (${gh.app})` : 'off', servers: h.servers, browser: SCRIPTED ? 'scripted (automated check)' : 'yours' };
}

async function mcp(url, token, rpc, headers = {}) {
  const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...(token ? { authorization: `Bearer ${token}` } : {}), ...headers }, body: JSON.stringify(rpc), signal: AbortSignal.timeout(20000) });
  const text = await r.text();
  const data = text.split('\n').filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trim()).at(-1) ?? text;
  let json = null; try { json = JSON.parse(data); } catch {}
  return { status: r.status, json, headers: r.headers, www: r.headers.get('www-authenticate') };
}
async function callTool(gw, slug, token, tool, args = {}) {
  const url = GATEWAYS[gw].url(slug);
  const init = await mcp(url, token, { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'ais-demo (plays Claude Code)', version: '0' } } });
  if (init.status !== 200) return { ...init, text: init.json?.error_description ?? JSON.stringify(init.json) };
  const h = init.headers.get('mcp-session-id') ? { 'mcp-session-id': init.headers.get('mcp-session-id') } : {};
  await mcp(url, token, { jsonrpc: '2.0', method: 'notifications/initialized' }, h);
  const r = await mcp(url, token, { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: tool, arguments: args } }, h);
  return { ...r, text: r.json?.result?.content?.[0]?.text ?? r.json?.error_description ?? JSON.stringify(r.json) };
}

// ---- the AI tool: a real OAuth sign-in (PKCE, RFC 8707), the person's real browser, an SVID from Idira SWA ----------------------
// The tickets the AI tool holds, one per gateway and server: a ticket is bound to the address of the gateway it was issued for
// (RFC 8707), so the tool signs in again when it goes to another gateway. Key: `<gateway>:<server>`. Memory only.
const held = {};
const key = (gw, slug) => `${gw}:${slug}`;
let waiting; // the sign-in in progress: { state, resolve }
async function svid() {
  const r = await fetch(`${cfg.swa}/svid`, { method: 'POST', body: new URLSearchParams({ spiffe_id: 'spiffe://acme.test/workstation/laptop-maya/claude-code', attestation: env.SWA_ATTESTATION_SECRET, audience: `${cfg.sai}/oauth2/token` }) });
  return (await r.json()).svid;
}
async function signIn(gw, slug) {
  const verifier = b64u(crypto.randomBytes(32));
  const state = b64u(crypto.randomBytes(12));
  const q = new URLSearchParams({ client_id: cfg.clientId, response_type: 'code', redirect_uri: REDIRECT, code_challenge: b64u(crypto.createHash('sha256').update(verifier).digest()), code_challenge_method: 'S256', state, resource: resourceFor(slug, gw) });
  const back = new Promise((resolve, reject) => { waiting = { state, resolve }; setTimeout(() => reject(new Error('no sign-in within 10 minutes')), 600_000); });
  openBrowser(`${cfg.sai}/oauth2/authorize?${q}`);
  const code = await back;
  const card = await svid();
  const r = await fetch(`${cfg.sai}/oauth2/token`, { method: 'POST', body: new URLSearchParams({ grant_type: 'authorization_code', code, client_id: cfg.clientId, redirect_uri: REDIRECT, code_verifier: verifier, resource: resourceFor(slug, gw), client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer', client_assertion: card }) });
  const body = await r.json();
  if (!r.ok) throw new Error(`Idira SAI refused the sign-in: ${body.error_description ?? body.error}`);
  held[key(gw, slug)] = body.access_token;
  return { card, token: body.access_token };
}
// The AI tool's redirect listener: Idira SAI sends the browser back here with the one-time code.
createServer((req, res) => {
  const u = new URL(req.url, `http://localhost:${CALLBACK_PORT}`);
  if (u.pathname !== '/callback') return res.writeHead(404).end();
  if (!waiting || u.searchParams.get('state') !== waiting.state) return res.writeHead(200, { 'content-type': 'text/html' }).end('<p style="font-family:system-ui">That sign-in was from an older link. Use the demo page.</p>');
  waiting.resolve(u.searchParams.get('code'));
  waiting = undefined;
  res.writeHead(200, { 'content-type': 'text/html' }).end('<body style="font-family:system-ui;display:grid;place-items:center;min-height:90vh"><div style="text-align:center"><h2>Signed in</h2><p>You can close this tab and go back to the demo.</p></div><script>setTimeout(()=>window.close(),1200)</script></body>');
}).listen(CALLBACK_PORT, '127.0.0.1');

// ---- the steps. Each returns { ok, said: [plain sentences], evidence: [{ title, from, link?, body, check? }] } ---------------
const decodeJwt = (t) => { try { const [h, p] = t.split('.'); return { header: JSON.parse(Buffer.from(h, 'base64url')), claims: JSON.parse(Buffer.from(p, 'base64url')) }; } catch { return null; } };
const when = (s) => (s ? new Date(s * 1000).toLocaleTimeString() : '?');

const STEPS = {
  async health({ gw }) {
    const list = [['Idira SAI', `${cfg.sai}/health`], ['Idira SWA', `${cfg.swa}/health`], ['SAI Broker', `${cfg.broker}/health`], ['Token Module / Credential Store', `${cfg.vault}/health`], [`Gateway: ${GATEWAYS[gw].label}`, GATEWAYS[gw].health], ['GitHub MCP (thin)', `${GITHUB}/health`], ['Fake Wiki', `${cfg.wiki}/health`]];
    const rows = [];
    for (const [name, url] of list) rows.push([name, (await getJson(url)).status === 200 ? 'up' : 'DOWN']);
    return { ok: rows.every((r) => r[1] === 'up'), said: [`Everything the story needs is running, with ${GATEWAYS[gw].label} as the gateway.`], evidence: [{ title: 'Each service, asked directly', from: 'each service', table: [['Service', 'State'], ...rows] }] };
  },

  async challenge({ gw }) {
    const r = await mcp(GATEWAYS[gw].url('github'), null, { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    const meta = /resource_metadata="([^"]+)"/.exec(r.www ?? '')?.[1];
    const prm = meta ? (await getJson(meta)).json : null;
    return { ok: r.status === 401 && Boolean(prm?.authorization_servers?.length), said: [
      'Maya asks her AI tool to look at her GitHub work. The tool tries the gateway with no credentials at all.',
      `${GATEWAYS[gw].label} says "not yet" and points the tool at Idira SAI, the place where AI agents sign in.`,
    ], evidence: [
      { title: `${GATEWAYS[gw].label} answered`, from: GATEWAYS[gw].label, body: `HTTP ${r.status}\nWWW-Authenticate: ${r.www}` },
      { title: 'Where it points the tool (its published metadata)', from: GATEWAYS[gw].label, link: meta, body: JSON.stringify(prm, null, 2) },
    ] };
  },

  async signin({ gw }) {
    const before = (await getJson(`${cfg.sai}/admin/approvals`)).json?.pagesShown ?? {};
    const { card, token } = await signIn(gw, 'github');
    const after = (await getJson(`${cfg.sai}/admin/approvals`)).json?.pagesShown ?? {};
    const conns = (await getJson(`${cfg.sai}/admin/vendor-connections`)).json?.connections ?? [];
    const gh = conns.find((c) => c.vendor === 'github');
    const ev = (await getJson(`${cfg.sai}/admin/evidence?server=github`)).json;
    return { ok: token.startsWith('ais-at-'), said: [
      'The tool opens Maya\'s browser. She signs in at Idira Identity, her company\'s real sign-in, and approves the tool for GitHub once, at Idira SAI.',
      'The tool proves which program it is with an ID card from Idira SWA. Idira SAI checks that card itself.',
      'What the tool gets back is an opaque ticket: useless anywhere except through a gateway that asks Idira SAI.',
      ...(gh?.connected ? ['In the same trip, Idira SAI sent her on to GitHub to approve the GitHub App for this tool, then back to the tool. Nothing is left for later.'] : []),
    ], evidence: [
      { title: 'The tool\'s ID card (from Idira SWA), decoded', from: 'Idira SWA', body: JSON.stringify(decodeJwt(card)?.claims, null, 2) },
      { title: 'The only thing the tool now holds', from: 'the AI tool', body: `${tokenTail(token)}\nA JWT someone could read or replay? ${token.split('.').length === 3 ? 'yes' : 'no: an opaque handle'}` },
      { title: 'What Idira SAI recorded (its own record)', from: 'Idira SAI', link: `${cfg.sai}/admin/ais-records`, body: JSON.stringify(ev?.record, null, 2) },
      { title: 'Pages Maya saw', from: 'Idira SAI', body: `approval pages ${before.approval ?? 0} → ${after.approval ?? 0}, silent sign-ins ${before.silent ?? 0} → ${after.silent ?? 0}` },
      { title: 'GitHub, for this person and this AI tool', from: 'Idira SAI Credential Store', link: `${cfg.sai}/admin/vendor-connections`, body: JSON.stringify(conns, null, 2) },
    ] };
  },

  async composite({ full }) {
    const got = await getJson(`${cfg.sai}/admin/evidence?server=github${full ? '&full=1' : ''}`);
    const ev = got.json;
    const c = ev?.composite;
    if (!c) {
      // Say what is wrong instead of showing blanks: no sign-in yet (404 with a message), or an Idira SAI that predates this page.
      const why = got.status === 404 && ev?.error === 'no sign-in yet' ? 'Idira SAI has no sign-in on record for GitHub. Run step 3 first (this also happens after Idira SAI restarts: it keeps its records in memory).' : `Idira SAI answered HTTP ${got.status} for its evidence page. If it was started before the demo page was added, restart the stack (scripts/ais2-up.sh).`;
      return { ok: false, said: ['The combined token could not be shown.'], evidence: [{ title: 'Why', from: 'Idira SAI', body: why }] };
    }
    const v = c?.verified ?? {};
    return { ok: Boolean(v.signature_ok && v.issuer_ok && c?.claims?.act?.sub), said: [
      'Behind the scenes, Idira SAI asks Idira Identity for one token that names BOTH Maya and her AI tool.',
      'Idira SAI vouches for the tool with a short statement it signs. Idira Identity checks that signature, then signs the combined token itself.',
      `The combined token says: this is ${ev?.record?.person} (sub), acting through ${c?.claims?.act?.sub} (act). It lives ${c?.claims?.exp && c?.claims?.iat ? Math.round((c.claims.exp - c.claims.iat) / 60) : '?'} minutes and is never given to the tool.`,
    ], evidence: [
      { title: 'Idira SAI\'s statement about the agent, decoded', from: 'Idira SAI', body: JSON.stringify({ header: ev?.statement?.header, claims: ev?.statement?.claims, signed_with: ev?.statement?.signed_with }, null, 2), raw: ev?.statement?.raw },
      { title: 'The combined token, signed by the REAL Idira tenant, decoded', from: 'Idira Identity', link: `${cfg.sai}/admin/evidence?server=github`, body: JSON.stringify({ header: c?.header, claims: c?.claims }, null, 2), raw: c?.raw, check: `Signature checked just now against ${v.against}: ${v.signature_ok ? '✔ valid' : '✘ NOT valid'} · issuer ${v.issuer_ok ? '✔' : '✘'} · unexpired ${v.unexpired ? '✔' : '✘'}` },
    ] };
  },

  async connect({ gw }) {
    const first = await callTool(gw, 'github', held[key(gw, 'github')], 'whoami');
    const link = /https?:\/\/\S+\/vendor\/connect\/\S+/.exec(first.text ?? '')?.[0];
    if (!link) {
      const conns = (await getJson(`${cfg.sai}/admin/vendor-connections`)).json?.connections ?? [];
      return { ok: first.status === 200, said: [
        'Nothing to connect: GitHub was connected for Maya and this AI tool during the sign-in (step 3), in the same browser trip. The tool\'s very first call to GitHub just works.',
        'The connection belongs to Maya AND this AI tool. Another AI tool of hers would be asked to connect for itself.',
      ], evidence: [{ title: `${GATEWAYS[gw].label} passed the call on`, from: GATEWAYS[gw].label, body: `HTTP ${first.status}\n${first.text}` }, { title: 'Connections (person + AI tool + server)', from: 'Idira SAI Credential Store', link: `${cfg.sai}/admin/vendor-connections`, body: JSON.stringify(conns, null, 2) }] };
    }
    const done = new Promise((resolve) => { const t = setInterval(async () => { const c = (await getJson(`${cfg.sai}/admin/vendor-connections`)).json?.connections ?? []; if (c.some((x) => x.vendor === 'github' && x.connected)) { clearInterval(t); resolve(true); } }, 1500); setTimeout(() => { clearInterval(t); resolve(false); }, 600_000); });
    openBrowser(link);
    const ok = await done;
    return { ok, said: [
      'The first time, GitHub has never heard of this. The answer comes back through the gateway: "connect GitHub once", with a link.',
      'Maya follows the link: Idira SAI sends her to GitHub, she approves the GitHub App, and GitHub hands its tokens to Idira SAI\'s Credential Store. Not to the gateway, not to the tool.',
    ], evidence: [
      { title: `What ${GATEWAYS[gw].label} passed back to the tool (unchanged)`, from: GATEWAYS[gw].label, body: `HTTP ${first.status}\n${first.text}` },
      { title: 'Is Maya connected to GitHub now?', from: 'Idira SAI Credential Store', link: `${cfg.sai}/admin/vendor-connections`, body: JSON.stringify((await getJson(`${cfg.sai}/admin/vendor-connections`)).json, null, 2) },
    ] };
  },

  async github({ gw }) {
    const who = await callTool(gw, 'github', held[key(gw, 'github')], 'whoami');
    const repos = await callTool(gw, 'github', held[key(gw, 'github')], 'list_repos');
    const seen = (await getJson(`${GITHUB}/debug/seen`)).json?.seen ?? [];
    const last = seen.at(-1);
    const store = fs.existsSync(path.join(path.dirname(HERE), 'data/vault-ais2.json')) ? fs.readFileSync(path.join(path.dirname(HERE), 'data/vault-ais2.json'), 'utf8') : '';
    return { ok: who.status === 200 && /login/.test(who.text ?? ''), said: [
      `Now the tool asks again, through the same gateway. This time it works, and the answer comes from ${SCRIPTED ? 'GitHub (the stand-in, in this automated rehearsal)' : 'the real GitHub'}.`,
      `The gateway asked the SAI Broker; the Broker asked Idira SAI's policy, then got Maya's GitHub token from the Credential Store. The gateway used it for this one call.`,
      'The tool still holds only its opaque ticket. It has never seen a GitHub token.',
    ], evidence: [
      { title: 'whoami: what GitHub itself said', from: 'api.github.com (through the thin MCP server)', body: who.text },
      { title: 'list_repos', from: 'api.github.com', body: repos.text },
      { title: 'What token GitHub was shown (the MCP server\'s record: kind and hash only)', from: 'GitHub MCP', link: `${GITHUB}/debug/seen`, body: JSON.stringify(last, null, 2) },
      { title: 'Was that the tool\'s own ticket?', from: 'comparison by hash', body: last?.tokenSha256 === sha(held[key(gw, 'github')]) ? 'YES (this would be a problem)' : 'No: GitHub never saw the tool\'s ticket' },
      { title: 'The Credential Store on disk', from: 'the Token Module\'s file', body: `${store.slice(0, 150)}…\n\nReadable GitHub token in it? ${/gh[uor]_/.test(store) ? 'YES (a problem)' : 'no: every record is encrypted'}` },
    ] };
  },

  async wiki({ gw }) {
    if (!held[key(gw, 'fake-wiki')]) await signIn(gw, 'fake-wiki');
    const r = await callTool(gw, 'fake-wiki', held[key(gw, 'fake-wiki')], 'whoami');
    const rec = (await getJson(`${cfg.wiki}/debug/exchanged`)).json?.exchanged?.at(-1);
    return { ok: r.status === 200 && /agent/.test(r.text ?? ''), said: [
      'A different kind of app: the company\'s own wiki, whose sign-in server trusts Idira. One more approval, once.',
      'Here the app learns not only WHO (Maya) but also WHICH AI tool acted for her. GitHub cannot be told that; this app can.',
    ], evidence: [
      { title: 'What the wiki answered', from: 'Fake Wiki', body: r.text },
      { title: 'What the wiki\'s sign-in server accepted (its own record)', from: 'Fake Wiki', link: `${cfg.wiki}/debug/exchanged`, body: JSON.stringify(rec ? { account: rec.account, agent: rec.agent, assurance: rec.assurance } : null, null, 2) },
    ] };
  },

  async policy({ gw }) {
    const before = (await getJson(`${cfg.broker}/admin/stats`, { cert: true })).json ?? {};
    const r = await callTool(gw, 'fake-wiki', held[key(gw, 'fake-wiki')], 'update_issue', { key: 'AIS-1', summary: 'changed by the agent' });
    const after = (await getJson(`${cfg.broker}/admin/stats`, { cert: true })).json ?? {};
    return { ok: r.status === 403 && after.tokenModuleCalls === before.tokenModuleCalls, said: [
      'The tool now tries to CHANGE something. Maya\'s policy at Idira SAI allows reading, not writing.',
      'The gateway is told no before any token is fetched. The app is never even called.',
    ], evidence: [
      { title: `What ${GATEWAYS[gw].label} answered`, from: GATEWAYS[gw].label, body: `HTTP ${r.status}\n${r.text}` },
      { title: 'Tokens fetched for this attempt', from: 'SAI Broker counters', link: `${cfg.broker}/admin/stats`, body: `Token Module calls ${before.tokenModuleCalls} → ${after.tokenModuleCalls}: ${after.tokenModuleCalls === before.tokenModuleCalls ? 'none' : 'UNEXPECTED'}` },
    ] };
  },

  async attacks({ gw }) {
    const tok = held[key(gw, 'github')];
    const direct = await fetch(`${GITHUB}/mcp`, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: `Bearer ${tok}` }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'whoami', arguments: {} } }) }).then(async (r) => ({ status: r.status, text: await r.text() }));
    const ghSaid = /GitHub answered (\d+)/.exec(direct.text)?.[1];
    const made = await callTool(gw, 'github', 'ais-at-made-up-0000000000000000', 'whoami');
    const base = { subject_token: tok, resource: resourceFor('github', gw), tool: 'whoami' };
    const none = await brokerCall(base, { cert: null });
    const other = await brokerCall({ ...base, gateway: gw }, { cert: 'broker.pem', key: 'broker-key.pem' });
    const rows = [
      ['The tool\'s own ticket, straight at GitHub', ghSaid ? `GitHub said ${ghSaid}` : `HTTP ${direct.status}`, ghSaid === '401' ? '✔ refused' : '?'],
      [`A made-up ticket at ${GATEWAYS[gw].label}`, `HTTP ${made.status}`, made.status === 401 ? '✔ refused' : '✘'],
      ['Asking the Broker without a gateway certificate', `HTTP ${none.status}`, none.status === 401 ? '✔ refused' : '✘'],
      [`Pretending to be ${GATEWAYS[gw].label} with another certificate`, `HTTP ${other.status}`, other.status === 401 ? '✔ refused' : '✘'],
    ];
    return { ok: rows.every((r) => r[2].startsWith('✔')), said: ['Now the attacker\'s view. Steal the tool\'s ticket, invent one, or pretend to be a gateway. Each is refused by the party that decides.'], evidence: [{ title: 'Real attempts, real answers', from: 'GitHub, the gateway, the SAI Broker', table: [['Attempt', 'Answer', 'Result'], ...rows] }] };
  },

  async revoke({ gw }) {
    const tok = held[key(gw, 'github')];
    await fetch(`${cfg.sai}/oauth2/revoke`, { method: 'POST', body: new URLSearchParams({ token: tok }) });
    const r = await callTool(gw, 'github', tok, 'list_repos');
    delete held[key(gw, 'github')];
    return { ok: r.status === 401 || r.status === 200, said: [
      'Maya (or her admin) removes the tool\'s access at Idira SAI.',
      r.status === 401 ? 'The very next call is refused, and the tool is sent back to sign in.' : 'The gateway still had this exact answer cached; it ends within its cache limit (at most 5 minutes). A call it has not cached is refused at once.',
    ], evidence: [{ title: `The next call through ${GATEWAYS[gw].label}`, from: GATEWAYS[gw].label, body: `HTTP ${r.status}\n${r.text ?? ''}` }] };
  },
};

// ---- "what is held where": one read-only snapshot of every place the POC keeps something ------------------------------------------
// Each row is read from the place itself, at the moment of the call. Nothing is a secret: a token shows as its kind, length and a
// short fingerprint; a stored record shows only that it exists (count, size, age).
async function inspect({ gw }) {
  const vaultGet = (p) => new Promise((resolve) => {
    https.get({ host: 'localhost', port: new URL(cfg.vault).port, path: p, ca, timeout: 8000, headers: { authorization: `Bearer ${env.VAULT_INGEST_TOKEN}` } }, (r) => { let d = ''; r.on('data', (c) => (d += c)); r.on('end', () => { let j = null; try { j = JSON.parse(d); } catch {} resolve({ status: r.statusCode, json: j }); }); }).on('error', () => resolve({ status: 0, json: null }));
  });
  const [sai, vault, broker, github, conn] = await Promise.all([
    getJson(`${cfg.sai}/admin/inspect`), vaultGet('/v1/inspect'), getJson(`${cfg.broker}/admin/stats`, { cert: true }), getJson(`${GITHUB}/debug/seen`), getJson(`${cfg.sai}/admin/vendor-connections`),
  ]);
  const ago = (iso) => (iso ? `${Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000))} s ago` : 'never');
  const left = (iso) => (iso ? (new Date(iso).getTime() > Date.now() ? `${Math.round((new Date(iso).getTime() - Date.now()) / 1000)} s left` : 'expired') : '-');
  const si = sai.json?.sign_ins ?? [];
  const rows = [];
  rows.push({ place: 'The AI tool', holds: 'Its ticket (an opaque handle). Never a GitHub token, never the combined token.', items: Object.entries(held).map(([slug, t]) => `${slug}: ${t.slice(0, 11)}… (${t.length} chars, sha256 ${sha(t).slice(0, 10)}…)`) });
  rows.push({ place: 'Idira SAI', holds: 'A record per sign-in (who, which agent, which server), the approvals, and the combined token behind each ticket.', up: sai.status === 200, items: [
    ...si.map((r) => `sign-in ${r.record}: ${r.person} via ${r.agent.split('/').slice(-2).join('/')} for ${r.server}; ticket ${left(r.ticket_expires)}; combined token ${left(r.composite_expires)}; renewable ${left(r.renewable_until)}`),
    ...(sai.json?.approvals ?? []).map((a) => `approval: ${a.server} approved ${ago(a.approved_at)}`),
    ...(sai.json?.waiting && (sai.json.waiting.connect_links || sai.json.waiting.sign_ins_in_progress) ? [`waiting: ${sai.json.waiting.connect_links} connect link(s), ${sai.json.waiting.sign_ins_in_progress} sign-in(s) in progress`] : []),
  ] });
  rows.push({ place: 'Idira Identity (the real tenant)', holds: 'The person\'s session (in the browser) and their refresh grant (held by Idira SAI, used to renew).', items: si.map((r) => `${r.person}: ${r.grant_at_identity}`) });
  const cs = vault.json?.credential_store?.summary, ts = vault.json?.token_storage?.summary;
  const connected = (conn.json?.connections ?? []).filter((c) => c.connected).map((c) => `${c.person} is connected to ${c.vendor}`);
  rows.push({ place: 'Credential Store (GitHub tokens)', holds: 'The vendor token per person, encrypted on disk. Shown here only as: it exists.', up: vault.status === 200, items: vault.status !== 200 ? ['(Token Module not answering)'] : [cs.encryptedRecords ? `${cs.encryptedRecords} encrypted record(s), ${cs.fileBytes} bytes, changed ${ago(cs.fileChangedAt)}` : 'EMPTY: no vendor connection held', ...connected, cs.liveAppTokensInMemory ? `${cs.liveAppTokensInMemory} vendor access token(s) cached in memory` : ''].filter(Boolean) });
  rows.push({ place: 'Token Storage (Okta refresh token)', holds: 'The person\'s company-IdP refresh token, encrypted on disk. Used for the Okta-token route (Fake Jira).', up: vault.status === 200, items: vault.status !== 200 ? ['(Token Module not answering)'] : [ts.encryptedRecords ? `${ts.encryptedRecords} encrypted record(s), ${ts.fileBytes} bytes, changed ${ago(ts.fileChangedAt)}` : 'EMPTY: no IdP refresh token held', ts.liveAppTokensInMemory ? `${ts.liveAppTokensInMemory} app token(s) cached in memory` : ''].filter(Boolean) });
  rows.push({ place: 'SAI Broker', holds: 'Nothing at rest. Only counters.', up: broker.status === 200, items: broker.json ? [`asked ${broker.json.calls ?? 0} time(s); allowed ${broker.json.allowed ?? 0}; Token Module calls ${broker.json.tokenModuleCalls ?? 0}`] : [] });
  rows.push({ place: `${GATEWAYS[gw].label} (the gateway)`, holds: 'A cached "allowed" for up to 5 minutes, in its own memory. It cannot be listed from outside; a clean start waits it out.', items: ['(not listable)'] });
  rows.push({ place: 'GitHub MCP / GitHub', holds: 'GitHub saw these tokens, by kind and hash only.', up: github.status === 200, items: (github.json?.seen ?? []).slice(-3).map((e) => `${ago(e.at)}: ${e.tool} with a ${e.tokenKind}; GitHub said ${e.githubSaid}${e.login ? ` (${e.login})` : ''}`) });
  return { at: new Date().toISOString(), rows };
}

// ---- clean start ("sign out of everything") ----------------------------------------------------------------------------------
// Forgets the person in every place the POC keeps them, in an order that leaves nothing half-connected, and reports each one. What
// lives in someone else's browser or account cannot be cleared from here: those are listed for the presenter, with links.
async function cleanStart() {
  const did = [];
  const note = (what, ok, detail) => did.push({ what, ok, detail });
  const post = (url, body, token) => fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) }, body: JSON.stringify(body ?? {}), signal: AbortSignal.timeout(20000) }).then(async (r) => ({ status: r.status, json: await r.json().catch(() => null) })).catch((e) => ({ status: 0, json: { error: String(e.message ?? e) } }));

  // 1. Revoke the AI tool's access at Idira SAI, then forget the person at the vendor (GitHub: the grant is revoked at GitHub itself).
  const people = (await getJson(`${cfg.sai}/admin/people`)).json?.people ?? [];
  for (const slug of Object.keys(held)) await fetch(`${cfg.sai}/oauth2/revoke`, { method: 'POST', body: new URLSearchParams({ token: held[slug] }) }).catch(() => undefined);
  for (const p of people) for (const agent of p.tools ?? []) {
    const r = await post(`${cfg.vault}/v1/vendor/disconnect`, { vendor: 'github', issuer: p.issuer, sub: p.sub, agent }, env.VAULT_INGEST_TOKEN);
    if (r.status === 200 && !r.json?.disconnected) continue; // this AI tool had no connection: nothing to report
    note(`GitHub connection for ${p.email}`, r.status === 200, r.status !== 200 ? `HTTP ${r.status}` : r.json?.disconnected ? (r.json.revoked_at_vendor ? 'forgotten, and the authorization revoked at GitHub' : 'forgotten here (GitHub did not confirm the revoke: remove it by hand, link below)') : 'there was none');
  }
  if (!people.length) note('GitHub connection', true, 'nobody had signed in; wiping the store to be sure');
  const wipe = await post(`${cfg.vault}/v1/vendor/wipe`, {}, env.VAULT_INGEST_TOKEN);
  note('Credential Store (vendor tokens on disk)', wipe.status === 200, wipe.status === 200 ? 'empty' : `HTTP ${wipe.status}`);
  const ts = await post(`${cfg.vault}/v1/token-storage/wipe`, {}, env.VAULT_INGEST_TOKEN);
  note('Token Storage (Okta refresh tokens on disk)', ts.status === 200, ts.status === 200 ? 'empty' : `HTTP ${ts.status}: restart the stack if the Token Module predates this`);

  // 2. Idira SAI's memory: sign-ins, approvals, codes, connect links.
  const sai = await post(`${cfg.sai}/admin/reset`, {});
  note('Idira SAI (sign-ins, approvals, links)', sai.status === 200, sai.status === 200 ? `forgot ${JSON.stringify(sai.json?.forgot)}` : `HTTP ${sai.status}: restart the stack if Idira SAI predates this page`);

  // 3. The demo's own memory: the AI tool's tickets and any sign-in it was waiting for.
  const tickets = Object.keys(held).length;
  for (const k of Object.keys(held)) delete held[k];
  waiting = undefined;
  note('The AI tool\'s tickets (this page)', true, `${tickets} forgotten`);

  // The default tenant: the first in IDIRA_TENANTS, from its own IDIRA_<ID>_URL (the older REAL_IDIRA_URL still works).
  const firstTenant = String(env.IDIRA_TENANTS ?? '').split(',')[0].trim().toUpperCase().replace(/-/g, '_');
  const tenant = String(process.env.REAL_IDIRA_URL || (firstTenant && env[`IDIRA_${firstTenant}_URL`]) || env.REAL_IDIRA_URL || '').replace(/\/+$/, '');
  // The tenant's OLD end-session endpoint (marked obsolete, but it takes no parameters): it ends the browser session and goes to the
  // tenant's default page. The new one, EndSessionV2, is the one the tenant publishes, and it refuses a request without an ID token
  // ("Id token hint is mandatory"): a browser link cannot supply that.
  const tenantLogout = `${tenant}/OAuth2/EndSession`;
  return {
    ok: did.every((d) => d.ok),
    did,
    byHand: [
      { what: 'Your session at the Idira tenant', why: 'Held by your browser. Without signing out, the next sign-in is silent: it will not ask for your password.', link: tenantLogout, button: 'Sign out of the tenant' },
      { what: 'Your session at GitHub', why: 'Optional. Without it, GitHub shows the Authorize button without asking you to log in again.', link: 'https://github.com/logout', button: 'Sign out of GitHub' },
      { what: 'The app\'s authorization at GitHub', why: 'Revoked for you above when GitHub confirmed. If not, remove it so GitHub asks for approval again.', link: 'https://github.com/settings/applications', button: 'Open GitHub\'s authorized apps' },
    ],
  };
}

// ---- HTTP -------------------------------------------------------------------------------------------------------------------
const send = (res, status, body, type = 'application/json') => res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store' }).end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  try {
    if (req.method === 'GET' && url.pathname === '/') return send(res, 200, fs.readFileSync(path.join(HERE, 'index.html')), 'text/html; charset=utf-8');
    // started: lets a client see this server is older than its code (it does not reload by itself).
    if (req.method === 'GET' && url.pathname === '/health') return send(res, 200, { ok: true, started: STARTED, codeChanged: codeChangedAt(), stale: codeChangedAt() > STARTED });
    if (req.method === 'GET' && url.pathname === '/stack') return send(res, 200, { ...(await stackInfo()), demoServer: { started: STARTED, stale: codeChangedAt() > STARTED } });
    if (req.method === 'POST' && url.pathname.startsWith('/step/')) {
      const id = url.pathname.slice(6);
      const step = STEPS[id];
      if (!step) return send(res, 404, { error: 'unknown step' });
      const gw = GATEWAYS[url.searchParams.get('gateway')] ? url.searchParams.get('gateway') : 'kong';
      // First: is this the right stack? A wrong one fails later in confusing ways ("fetch failed"); say so up front instead.
      const stack = await stackInfo();
      if (!stack.ok) return send(res, 200, { ok: false, said: ['The demo cannot run this step on the stack that is running now.'], evidence: [{ title: 'What is wrong with the stack', from: 'the demo\'s preflight', body: stack.problems.join('\n\n') }] });
      if (codeChangedAt() > STARTED) return send(res, 200, { ok: false, said: ['The demo server is older than its own code. Restart it: node demo/server.mjs'], evidence: [] });
      const out = await step({ gw, full: url.searchParams.get('full') === '1' });
      return send(res, 200, out ?? { ok: false, said: ['This step returned no result.'], evidence: [] });
    }
    if (req.method === 'GET' && url.pathname === '/inspect') return send(res, 200, await inspect({ gw: GATEWAYS[url.searchParams.get('gateway')] ? url.searchParams.get('gateway') : 'kong' }));
    if (req.method === 'POST' && url.pathname === '/reset') return send(res, 200, await cleanStart());
    return send(res, 404, { error: 'not_found' });
  } catch (error) {
    // "fetch failed" alone says nothing: name the address and the reason (refused, timed out, certificate).
    const cause = error?.cause;
    const where = cause?.address ? `${cause.address}:${cause.port}` : '';
    const detail = cause ? `${error.message}: ${cause.code ?? ''} ${cause.message ?? ''} ${where}`.trim() : String(error?.message ?? error);
    const hint = /ECONNREFUSED/.test(detail) ? `\n\nNothing is listening at ${where || 'that address'}. A part of the stack is down or restarting: scripts/ais2-up.sh --status`
      : /CERT|certificate|self.signed/i.test(detail) ? '\n\nA certificate was refused. Start the demo server with NODE_EXTRA_CA_CERTS=certs/ca.pem.'
      : /timeout|aborted/i.test(detail) ? '\n\nA part of the stack did not answer in time.' : '';
    console.error(`[${req.method} ${url.pathname}]`, detail);
    return send(res, 200, { ok: false, said: ['This step stopped.'], evidence: [{ title: 'What went wrong', from: 'the demo', body: detail + hint }] });
  }
}).listen(PORT, '127.0.0.1', () => console.log(`AIS live demo: http://localhost:${PORT}`));
