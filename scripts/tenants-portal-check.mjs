#!/usr/bin/env node
// The portal with TWO tenants: the Broker, Idira SAI and Stored tokens tabs name the tenant, and only when there is more than one.
//   Needs the two-tenant stand-in stack, and the portal:
//     IDIRA=sim GITHUB=fake TENANTS=2 scripts/ais2-up.sh > /tmp/ais2-up.txt 2>&1
//     IDIRA=sim GITHUB=fake scripts/portals-up.sh > /tmp/portals-up.txt 2>&1
//   Run:   node scripts/tenants-portal-check.mjs
// It signs a person in at each tenant through Kong, calls a tool, connects the stand-in GitHub for each, then opens the tabs in a
// headless browser (chrome-headless-shell, as scripts/admin-check.mjs does) and reads what they show. It wipes Idira SAI's memory first.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { cfg, createAgent, mtlsPost, resourceFor } from './lib/ais2.mjs';

const PORTAL = 'http://localhost:8800';
const results = [];
const check = (name, ok, detail = '') => { results.push(ok); console.log(`  ${ok ? '✔' : '✘'} ${name}${detail ? `  (${detail})` : ''}`); return ok; };
const PEOPLE = { 'tenant-a': 'checks@acme.test', 'tenant-b': 'checks-b@tenantb.test' };

const health = await fetch(`${cfg.sai}/health`).then((r) => r.json()).catch(() => null);
if (!health?.tenants || health.tenants.length < 2) { console.error('Idira SAI is not running with two tenants. Start it: IDIRA=sim GITHUB=fake TENANTS=2 scripts/ais2-up.sh > /tmp/ais2-up.txt 2>&1'); process.exit(2); }
if (!(await fetch(`${PORTAL}/admin`).then((r) => r.ok).catch(() => false))) { console.error('The portal is not up. Start it: IDIRA=sim GITHUB=fake scripts/portals-up.sh > /tmp/portals-up.txt 2>&1'); process.exit(2); }

const api = (p) => fetch(`${PORTAL}/admin/api/${p}`).then((r) => r.json());               // what a tab reads
const act = async (name) => {                                                                   // what a button does (and it must work: a silent 404 left stale data once)
  const r = await fetch(`${PORTAL}/admin/api/${name}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.ok === false) { console.error(`The portal action "${name}" did not work: HTTP ${r.status} ${JSON.stringify(j).slice(0, 200)}`); process.exit(2); }
  return j;
};

// ---- 0. Start from nothing, so the tabs show only what this check makes --------------------------------------------------------
console.log('== Start from an empty stack');
await act('start-over');
await act('broker/clear');      // Start over leaves the Broker's own call log, and the Broker tab reads it

// ---- 1. ONE tenant first: the tabs must not grow a tenant column for a stack with a single tenant in use -------------------------
console.log('== One tenant in use: no tenant column');
const a = createAgent({ email: PEOPLE['tenant-a'], gateway: 'kong', tenant: 'tenant-a' });
await a.signIn('fake-jira');
const callTool = async (agent, slug, tenant) => {
  const url = resourceFor(slug, 'kong', tenant);
  const r = await mtlsPost(`${cfg.broker}/v1/token`, { grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange', subject_token_type: 'urn:ietf:params:oauth:token-type:access_token', subject_token: agent.held[slug].access, resource: url, tool: 'whoami' }, { cert: 'gateway.pem', key: 'gateway-key.pem' });
  return r.status;
};
check('tenant A: the Broker allows its call', (await callTool(a, 'fake-jira', 'tenant-a')) === 200);

// ---- the browser ----------------------------------------------------------------------------------------------------------------
const root = path.join(os.homedir(), '.cache/puppeteer/chrome-headless-shell');
const shell = fs.existsSync(root) ? fs.readdirSync(root).sort().reverse().map((v) => path.join(root, v, fs.readdirSync(path.join(root, v))[0] ?? '', 'chrome-headless-shell')).find((p) => fs.existsSync(p)) : undefined;
if (!shell) { console.error('chrome-headless-shell is not installed: npx @puppeteer/browsers install chrome-headless-shell'); process.exit(2); }
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tenants-portal-'));
const chrome = spawn(shell, ['--disable-gpu', '--no-first-run', `--user-data-dir=${dir}`, '--remote-debugging-port=0', '--window-size=1500,1000', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
const wsUrl = await new Promise((r) => { let o = ''; chrome.stderr.on('data', (d) => { o += d; const m = /DevTools listening on (ws:\S+)/.exec(o); if (m) r(m[1]); }); setTimeout(() => r(null), 15000); });
const ws = new WebSocket(wsUrl); await new Promise((r) => (ws.onopen = r));
let id = 0; const pend = new Map(); const errors = [];
ws.onmessage = (m) => { const x = JSON.parse(m.data); if (x.id && pend.has(x.id)) { pend.get(x.id)(x); pend.delete(x.id); } else if (x.method === 'Runtime.exceptionThrown') errors.push(x.params.exceptionDetails.exception?.description ?? x.params.exceptionDetails.text); };
const send = (method, params = {}, s, ms = 15000) => new Promise((r, j) => { const n = ++id; const t = setTimeout(() => j(new Error(`no answer to ${method}`)), ms); pend.set(n, (v) => { clearTimeout(t); r(v); }); ws.send(JSON.stringify({ id: n, method, params, ...(s ? { sessionId: s } : {}) })); });
const { result: { targetId } } = await send('Target.createTarget', { url: 'about:blank' });
const sid = (await send('Target.attachToTarget', { targetId, flatten: true })).result.sessionId;
for (const d of ['Runtime.enable', 'Page.enable']) await send(d, {}, sid);
const ev = async (e) => (await send('Runtime.evaluate', { expression: e, awaitPromise: true, returnByValue: true }, sid)).result?.result?.value;
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const headers = async () => (await ev('[...document.querySelectorAll("#main th")].map((t) => t.innerText.trim()).join("|")')) ?? '';
async function tab(t, ready) {
  await ev(`(() => { document.querySelector('#tabs button[data-t="${t}"]').click(); return 1; })()`);
  for (let i = 0; i < 40; i++) { await wait(200); const text = await ev('document.getElementById("main").innerText'); if (ready.test(text ?? '')) return text; }
  return (await ev('document.getElementById("main").innerText')) ?? '';
}
const shot = async (name) => { const r = await send('Page.captureScreenshot', { format: 'png' }, sid); const f = path.join(os.tmpdir(), `tenants-portal-${name}.png`); fs.writeFileSync(f, Buffer.from(r.result.data, 'base64')); return f; };

try {
  await send('Page.navigate', { url: `${PORTAL}/admin` }, sid);
  for (let i = 0; i < 50 && !(await ev('typeof VIEWS === "object"')); i++) await wait(100);

  await tab('broker', /Decisions/); await wait(1800);
  check('Broker tab, one tenant: no Tenant column', !(await headers()).includes('Tenant'), await headers());
  await tab('sai', /Sign-ins/);
  check('Idira SAI tab, one tenant: no Tenant column', !(await headers()).includes('Tenant'), await headers());

  // ---- 2. a SECOND tenant, and a GitHub connection at each ------------------------------------------------------------------------
  console.log('== Two tenants in use: a Tenant column and filter appear');
  const b = createAgent({ email: PEOPLE['tenant-b'], gateway: 'kong', tenant: 'tenant-b' });
  await b.signIn('fake-jira');
  check('tenant B: the Broker allows its call', (await callTool(b, 'fake-jira', 'tenant-b')) === 200);

  await tab('broker', /Decisions/); await wait(1800);
  await tab('broker', /Decisions/);
  const bh = await headers();
  check('Broker tab: a Tenant column', bh.split('|').includes('Tenant'), bh);
  const opts = (await ev('[...document.querySelectorAll("#filter option")].map((o) => o.innerText).join("|")')) ?? '';
  check('Broker tab: the filter has Tenant: tenant-a and Tenant: tenant-b', opts.includes('Tenant: tenant-a') && opts.includes('Tenant: tenant-b'), opts);
  const cells = (await ev('[...document.querySelectorAll("#main tr.click")].map((r) => r.innerText.replace(/\\s+/g, " ")).join("\\n")')) ?? '';
  // The Broker's Person column is the person's Idira subject (what Idira SAI decided), not an email: so compare the two tenants' people.
  const personIn = (tenant) => (cells.split('\n').find((l) => l.includes(` ${tenant} `)) ?? '').match(/allow\s+(\S+)/)?.[1];
  check('Broker tab: a row for each tenant, each with a different person', Boolean(personIn('tenant-a')) && Boolean(personIn('tenant-b')) && personIn('tenant-a') !== personIn('tenant-b'), `tenant-a: ${personIn('tenant-a')}  tenant-b: ${personIn('tenant-b')}`);
  await ev('(() => { const s = document.getElementById("filter"); s.value = "tenant:tenant-b"; s.dispatchEvent(new Event("change", { bubbles: true })); return 1; })()'); await wait(400);
  const filtered = (await ev('[...document.querySelectorAll("#main tr.click")].map((r) => r.innerText).join("\\n")')) ?? '';
  check('Broker tab: filtering by Tenant: tenant-b shows only tenant B\'s calls', filtered.includes('tenant-b') && !filtered.includes('tenant-a'), filtered.replace(/\s+/g, ' ').slice(0, 120));
  console.log(`      screenshot: ${await shot('broker')}`);

  await tab('sai', /Sign-ins/);
  const sh = await headers();
  check('Idira SAI tab: a Tenant column on sign-ins', sh.split('|').includes('Tenant'), sh.slice(0, 160));
  const sai = (await ev('document.getElementById("main").innerText')) ?? '';
  const kongRow = (sai.split('\n').find((l) => l.startsWith('kong')) ?? '');
  check('Idira SAI tab: Kong, which serves both tenants, lists each server once per tenant, with the tenant named', /okta_token, tenant-a\).*okta_token, tenant-b\)/.test(kongRow), kongRow.replace(/\s+/g, ' ').slice(0, 200));
  const airsRow = (sai.split('\n').find((l) => l.startsWith('prisma-airs')) ?? '');
  check('Idira SAI tab: a gateway that serves one tenant lists no tenant beside its servers', airsRow.length > 0 && !/tenant-/.test(airsRow), airsRow.replace(/\s+/g, ' ').slice(0, 160));
  check('Idira SAI tab: each tenant\'s person is listed under their tenant', /tenant-a\s+checks@acme\.test/.test(sai) && /tenant-b\s+checks-b@tenantb\.test/.test(sai));
  console.log(`      screenshot: ${await shot('sai')}`);

  // The Stored tokens tab: the Credential Store table names the tenant (the record's issuer) only when records come from more than one.
  // Drawn from made-up records, so it needs no GitHub connection at either tenant.
  const rec = (issuer) => `{ person: 'p', issuer: '${issuer}', agent: 'ais-agent-client', server: 'github', kind: 'vendor', stored_sha256: '0123456789abcdef', stored_length: 40, stored_at: new Date().toISOString() }`;
  const storesWith = (...issuers) => ev(`(() => { storeData = { up: true, records: { token_storage: { records: [], unnamed: 0 }, credential_store: { records: [${issuers.map(rec).join(',')}], unnamed: 0 } }, summary: {} }; return storesView(); })()`);
  const two = (await storesWith('https://tenant-a.test/AisSai/', 'https://tenant-b.test/AisSai/')) ?? '';
  const one = (await storesWith('https://tenant-a.test/AisSai/', 'https://tenant-a.test/AisSai/')) ?? '';
  check('Stored tokens tab: records from two issuers get a "Tenant (issuer)" column', two.includes('Tenant (issuer)') && two.includes('tenant-a.test') && two.includes('tenant-b.test'));
  check('Stored tokens tab: records from one issuer get none', !one.includes('Tenant (issuer)'));

  check('no JavaScript error on the page', errors.length === 0, errors[0]?.slice(0, 160) ?? '');
} finally {
  ws.close(); chrome.kill(); await wait(500); try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 }); } catch {}
}

// ---- 3. the portal's own data, without the browser: Idira SAI's listings carry the tenant --------------------------------------
console.log('== The listings that feed the tabs name the tenant');
const sai = await api('sai');
check('sign-ins name the tenant', (sai.signIns ?? []).some((r) => r.tenant === 'tenant-a') && (sai.signIns ?? []).some((r) => r.tenant === 'tenant-b'), JSON.stringify((sai.signIns ?? []).map((r) => r.tenant)));
const conns = sai.connections ?? [];
check('vendor connections name the tenant', conns.length > 0 && conns.every((c) => c.tenant), JSON.stringify(conns.map((c) => c.tenant)));
const calls = (await api('broker')).calls ?? [];
check('Broker calls name the tenant', calls.some((c) => c.tenant === 'tenant-a') && calls.some((c) => c.tenant === 'tenant-b'), JSON.stringify([...new Set(calls.map((c) => c.tenant))]));

await act('start-over');
const failed = results.filter((x) => !x).length;
console.log(failed ? `\n✘ ${failed} of ${results.length} checks failed` : `\n✔ all ${results.length} checks passed`);
process.exit(failed ? 1 : 0);
