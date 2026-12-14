#!/usr/bin/env node
// Checks the AIS admin portal (http://localhost:8800/admin) against the running stack:
//   1. every API route answers, with data from the component that owns it;
//   2. NO token value is in any list answer (GitHub tokens, AIS tickets, JWTs): lists show hash prefix and length only. A value is
//      returned only by the Reveal routes (local dev), and only for one record at a time;
//   3. the page itself loads in a headless browser, every tab draws (Overview with the map, Gateways), the gateway switch works,
//      a row opens a drawer, Reveal shows the value, with no JavaScript error;
//   4. the actions work: Disconnect forgets a GitHub connection, Revoke ends a sign-in, Clear log empties the Broker log.
// With --fill it first runs the demo's sign-in and GitHub steps (needs the stand-in stack: IDIRA=sim GITHUB=fake, and the demo
// server with DEMO_BROWSER=scripted) so there is something to show. Exit code 1 if any check fails. Prints no secrets.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const BASE = 'http://localhost:8800';
const LEAK = /gh[uoprs]_[A-Za-z0-9]{8,}|ais-(?:at|rt)-[A-Za-z0-9_-]{8,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/;
const results = [];
const check = (name, ok, detail = '') => { results.push(ok); console.log(`  ${ok ? '✔' : '✘'} ${name}${detail ? `  (${detail})` : ''}`); return ok; };
const get = async (p) => { const r = await fetch(`${BASE}/admin/api/${p}`, { signal: AbortSignal.timeout(15000) }); const text = await r.text(); return { status: r.status, text, json: JSON.parse(text) }; };
const post = async (p, body) => (await fetch(`${BASE}/admin/api/${p}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body ?? {}), signal: AbortSignal.timeout(30000) })).json();

if (process.argv.includes('--fill')) {
  console.log('== Filling: the demo\'s sign-in and GitHub steps through Kong (stand-in stack)');
  for (const s of ['signin', 'connect', 'github', 'wiki']) {
    const r = await fetch(`http://localhost:8801/step/${s}?gateway=kong`, { method: 'POST', signal: AbortSignal.timeout(120000) }).then((x) => x.json()).catch((e) => ({ ok: false, said: [e.message] }));
    check(`demo step ${s}`, r.ok === true, r.ok ? '' : String(r.said?.[0] ?? '').slice(0, 200));
  }
}

console.log('== The portal\'s API: data from each owner, and no token value anywhere');
const routes = ['broker', 'sai', 'stores', 'tokens', 'gateways', 'activity?all=1', 'logs?service=broker', 'logs?service=sai', 'logs?service=vault', 'logs?service=prisma-airs', 'logs?service=github-mcp'];
const got = {};
for (const p of routes) {
  const r = await get(p);
  got[p] = r.json;
  const leak = LEAK.exec(r.text);
  check(`${p}: answers, with no token value in it`, r.status === 200 && !leak, leak ? `LEAK: something shaped like ${leak[0].slice(0, 6)}…` : '');
}
const b = got.broker;
check('SAI Broker: calls are listed with the person and the AI tool Idira SAI decided', b.calls.some((c) => c.outcome === 'allow' && c.person && c.agent && c.decisionId), `${b.calls.length} calls, ${b.stats?.allowed} allowed, ${b.stats?.denied} refused`);
check('SAI Broker: only newer calls come back after a cursor', (await get(`broker?since=${b.seq}`)).json.calls.length === 0);
const s = got.sai;
check('Idira SAI: sign-ins with person, AI tool, assurance and expiry', s.signIns.length > 0 && s.signIns.every((r) => r.person && r.agent && r.assurance && r.ticket_expires), `${s.signIns.length} sign-ins, ${s.approvals.length} approvals`);
check('Idira SAI: vendor connections are per person AND AI tool', s.connections.some((c) => c.vendor === 'github' && c.tool && c.connected), JSON.stringify(s.connections).slice(0, 200));
const st = got.stores;
const vrec = st.records?.credential_store?.records ?? [];
check('Stored tokens: the Credential Store lists person, AI tool and server, with a hash prefix and a length', st.up && vrec.some((r) => r.person && r.agent && r.server === 'github' && /^[0-9a-f]{16}$/.test(r.stored_sha256) && r.stored_length > 0), JSON.stringify(vrec[0] ?? null).slice(0, 220));
check('Stored tokens: Token Storage lists the IdP refresh tokens by person', (st.records?.token_storage?.records ?? []).length > 0, `${st.records?.token_storage?.records?.length} named, ${st.records?.token_storage?.unnamed} unnamed`);
check('Signed tokens: the composite is decoded and its signature checked live', got.tokens.github?.composite?.verified?.signature_ok === true, got.tokens.github?.none ?? '');
check('Logs: a tail of the Broker\'s own log', got['logs?service=broker'].exists && got['logs?service=broker'].lines.length > 0, `${got['logs?service=broker'].lines.length} lines`);



// ---- Activity: one timeline, each row from the component that did it -------------------------------------------------------------
console.log('== Activity: one timeline from Idira SAI, the SAI Broker, Kong and the Token Module');
const act = got['activity?all=1'];
const bySource = (n) => act.rows.filter((r) => r.source === n).length;
check('Activity: Idira SAI\'s own events are in it (sign-in, approval, connection)', bySource('Idira SAI') > 0 && act.rows.some((r) => r.source === 'Idira SAI' && ['signin', 'approve', 'vendor'].includes(r.kind)), `${bySource('Idira SAI')} events`);
check('Activity: the SAI Broker\'s decisions and Kong\'s requests are in it', bySource('SAI Broker') > 0 && bySource('Kong') > 0, `broker ${bySource('SAI Broker')}, kong ${bySource('Kong')}`);
check('Activity: the Token Module\'s stored records are in it', bySource('Token Module') > 0, `${bySource('Token Module')} records`);
check('Activity: rows are in time order and carry a source and a time', act.rows.every((r) => r.source && r.at && r.text) && act.rows.every((r, i) => i === 0 || act.rows[i - 1].at <= r.at));
const after = await get(`activity?sai=${act.seq.sai}&broker=${act.seq.broker}&at=${encodeURIComponent(act.now)}`);
check('Activity: only newer events come back after a cursor', after.json.rows.filter((r) => r.source === 'Idira SAI' || r.source === 'SAI Broker').length === 0);


// ---- the Activity read is stateless: two readers do not take rows from each other --------------------------------------------------
const a1 = await get('activity'), a2 = await get('activity');
check('Activity: two readers see the same Kong and Token Module rows (nothing is consumed by reading)', a1.json.rows.filter((r) => r.source === 'Kong').length === a2.json.rows.filter((r) => r.source === 'Kong').length && a1.json.rows.filter((r) => r.source === 'Kong').length > 0 && a1.json.rows.filter((r) => r.source === 'Token Module').length === a2.json.rows.filter((r) => r.source === 'Token Module').length);
check('Activity: every row has a stable id (a reader can drop what it has seen)', a1.json.rows.every((r) => r.id) && new Set(a1.json.rows.map((r) => r.id)).size === a1.json.rows.length);

// ---- Reveal (local dev): a value comes back only from the Reveal routes, one record at a time -----------------------------------
console.log('== Reveal: the actual values, one record at a time, from the component that holds them');
const sign0 = got.sai.signIns[0];
if (sign0) {
  const t = await get(`reveal?what=ticket&composite=${encodeURIComponent(sign0.record)}`);
  check('Reveal a sign-in: the AI tool\'s opaque ticket (ais-at-…), not a JWT, and the composite behind it', t.status === 200 && /^ais-at-/.test(t.json.access_token ?? '') && /^ais-rt-/.test(t.json.refresh_token ?? '') && t.json.is_jwt === false && t.json.composite?.claims?.sub, t.status === 200 ? `${String(t.json.access_token).length} chars` : `HTTP ${t.status}`);
  check('Reveal a sign-in: an unknown record is not found', (await get('reveal?what=ticket&composite=nope')).status === 404);
} else check('Reveal a sign-in: a sign-in to reveal', false, 'none listed');
const gh0 = (got.stores.records?.credential_store?.records ?? []).find((r) => r.server === 'github');
if (gh0) {
  const v = await get(`reveal?what=stored&issuer=${encodeURIComponent(gh0.issuer)}&person=${encodeURIComponent(gh0.person)}&agent=${encodeURIComponent(gh0.agent)}&server=${gh0.server}`);
  check('Reveal a GitHub connection: the stored token and the cached access token', v.status === 200 && v.json.stored_token?.length === gh0.stored_length && (v.json.access_tokens ?? []).length > 0, v.status === 200 ? `stored ${v.json.stored_token?.length} chars, ${(v.json.access_tokens ?? []).length} cached` : `HTTP ${v.status}`);
  check('Reveal: the value matches the hash the list showed', v.status === 200 && (await import('node:crypto')).createHash('sha256').update(v.json.stored_token ?? '').digest('hex').startsWith(gh0.stored_sha256));
  check('Reveal: another AI tool\'s record is not found', (await get(`reveal?what=stored&issuer=${encodeURIComponent(gh0.issuer)}&person=${encodeURIComponent(gh0.person)}&agent=some-other-tool&server=github`)).status === 404);
} else check('Reveal a GitHub connection: a connection to reveal', false, 'none listed');
const idp0 = (got.stores.records?.token_storage?.records ?? [])[0];
if (idp0) {
  const v = await get(`reveal?what=stored&issuer=${encodeURIComponent(idp0.issuer)}&person=${encodeURIComponent(idp0.person)}`);
  check('Reveal an IdP grant: the refresh token Token Storage holds', v.status === 200 && v.json.stored_token?.length === idp0.stored_length, v.status === 200 ? `${v.json.stored_token?.length} chars` : `HTTP ${v.status}`);
} else check('Reveal an IdP grant: a grant to reveal', false, 'none listed');
const gwd = got.gateways;
check('Gateways: Kong and the Prisma AIRS gateway, each with its own config or log', gwd.kong?.up !== undefined && gwd['prisma-airs']?.up !== undefined && (gwd.kong.config?.includes('ais-broker') ?? false) && Array.isArray(gwd['prisma-airs'].log) && !/client_key:\s*\/certs/.test(gwd.kong.config ?? ''), `kong ${gwd.kong?.up ? 'up' : 'down'}, prisma-airs ${gwd['prisma-airs']?.up ? 'up' : 'down'}`);

// ---- the page, in a headless browser -----------------------------------------------------------------------------------------
console.log('== The page: every tab draws, no JavaScript error');
const root = path.join(os.homedir(), '.cache/puppeteer/chrome-headless-shell');
const shell = fs.existsSync(root) ? fs.readdirSync(root).sort().reverse().map((v) => path.join(root, v, fs.readdirSync(path.join(root, v))[0] ?? '', 'chrome-headless-shell')).find((p) => fs.existsSync(p)) : undefined;
if (!shell) check('a headless browser (chrome-headless-shell) is installed', false, 'npx @puppeteer/browsers install chrome-headless-shell');
else {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'admin-check-'));
  const chrome = spawn(shell, ['--disable-gpu', '--no-first-run', `--user-data-dir=${dir}`, '--remote-debugging-port=0', '--window-size=1400,1000', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
  const wsUrl = await new Promise((r) => { let o = ''; chrome.stderr.on('data', (d) => { o += d; const m = /DevTools listening on (ws:\S+)/.exec(o); if (m) r(m[1]); }); setTimeout(() => r(null), 15000); });
  const ws = new WebSocket(wsUrl); await new Promise((r) => (ws.onopen = r));
  let id = 0; const pend = new Map(); const errors = [];
  ws.onmessage = (m) => { const x = JSON.parse(m.data); if (x.id && pend.has(x.id)) { pend.get(x.id)(x); pend.delete(x.id); } else if (x.method === 'Runtime.exceptionThrown') errors.push(x.params.exceptionDetails.exception?.description ?? x.params.exceptionDetails.text); else if (x.method === 'Page.javascriptDialogOpening') send('Page.handleJavaScriptDialog', { accept: true }, sid); };
  const send = (method, params = {}, s, ms = 15000) => new Promise((r, j) => { const n = ++id; const t = setTimeout(() => j(new Error(`no answer to ${method}`)), ms); pend.set(n, (v) => { clearTimeout(t); r(v); }); ws.send(JSON.stringify({ id: n, method, params, ...(s ? { sessionId: s } : {}) })); });
  const { result: { targetId } } = await send('Target.createTarget', { url: 'about:blank' });
  const sid = (await send('Target.attachToTarget', { targetId, flatten: true })).result.sessionId;
  for (const d of ['Runtime.enable', 'Page.enable']) await send(d, {}, sid);
  const ev = async (e) => (await send('Runtime.evaluate', { expression: e, awaitPromise: true, returnByValue: true }, sid)).result?.result?.value;
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  try {
    await send('Page.navigate', { url: `${BASE}/admin` }, sid);
    for (let i = 0; i < 50 && !(await ev('typeof VIEWS === "object"')); i++) await wait(100);
    const expect = { overview: /Where everything is/, activity: /one timeline|Nothing has happened/, broker: /Decisions/, sai: /Sign-ins/, stores: /Credential Store/, tokens: /composite/, gateways: /Configuration|Its own log/, logs: /token-shaped hidden/ };
    for (const [t, re] of Object.entries(expect)) {
      await ev(`(() => { document.querySelector('#tabs button[data-t="${t}"]').click(); return 1; })()`);
      let text = '';
      for (let i = 0; i < 40; i++) { await wait(150); text = await ev('document.getElementById("main").innerText'); if (re.test(text) && !/^\s*$/.test(text)) break; }
      const leak = LEAK.exec(await ev('document.documentElement.outerHTML'));
      check(`tab "${t}" draws, with no token value on the page`, re.test(text) && !leak, leak ? 'LEAK' : re.test(text) ? '' : text.slice(0, 120));
    }
    // The gateway switch changes what the Overview runs through, and the page remembers it.
    await ev(`(() => { document.querySelector('#tabs button[data-t="overview"]').click(); return 1; })()`);
    await wait(600);
    await ev(`(() => { document.querySelector('#gwsw button[data-gw="prisma-airs"]').click(); return 1; })()`);
    await wait(300);
    check('the gateway switch selects Prisma AIRS (map and buttons say so)', (await ev('gwSel')) === 'prisma-airs' && /through\s+prisma-airs/i.test(await ev('document.getElementById("main").innerText')) && /prisma-airs/.test(await ev('document.getElementById("demolink").href')));
    await ev(`(() => { document.querySelector('#gwsw button[data-gw="kong"]').click(); return 1; })()`);
    // A map box opens its tab.
    await ev(`(() => { document.querySelector('#tabs button[data-t="overview"]').click(); return 1; })()`);
    await wait(500);
    await ev(`(() => { document.querySelector('g.node[data-go="stores"]').dispatchEvent(new MouseEvent('click', { bubbles: true })); return 1; })()`);
    await wait(600);
    check('clicking the Token Module on the map opens the Stored tokens tab', (await ev('location.hash')) === '#stores' && /Credential Store/.test(await ev('document.getElementById("main").innerText')));
    // A row opens a drawer; the value is hidden until Reveal.
    await ev(`(() => { document.querySelector('#tabs button[data-t="stores"]').click(); return 1; })()`);
    await wait(800);
    await ev(`(() => { document.querySelector('tr[data-rec]').click(); return 1; })()`);
    await wait(300);
    const drawerText = await ev('document.getElementById("drawer").innerText');
    check('a stored-token row opens a drawer that hides the value until Reveal', await ev('drawerOpen()') && /Reveal/.test(drawerText) && !LEAK.test(await ev('document.getElementById("drawer").innerHTML')));
    await ev(`(() => { document.getElementById('rev').click(); return 1; })()`);
    let shown = ''; for (let i = 0; i < 30 && !/characters/.test(shown); i++) { await wait(150); shown = await ev('document.getElementById("revout").innerText'); }
    check('Reveal shows the value, its kind and its length', /characters/.test(shown) && /GitHub|IdP|vendor|opaque|JWT/.test(shown), shown.slice(0, 100).replace(/\s+/g, ' '));
    await ev('closeDrawer()');
    await ev(`(() => { document.querySelector('#tabs button[data-t="sai"]').click(); return 1; })()`);
    await wait(800);
    await ev(`(() => { document.querySelector('tr[data-signin]').click(); document.getElementById('rev').click(); return 1; })()`);
    let tk = ''; for (let i = 0; i < 30 && !/ais-at-/.test(tk); i++) { await wait(150); tk = await ev('document.getElementById("revout").innerText'); }
    check('a sign-in row reveals the AI tool\'s opaque ticket and the composite behind it', /ais-at-/.test(tk) && /opaque/i.test(await ev('document.getElementById("drawer").innerText')) && /composite/i.test(tk), tk.slice(0, 60).replace(/\s+/g, ' '));
    await ev('closeDrawer()');
    // The live caption bar: switched on, it tells each new event once, in plain words, and narrates the portal's own Reveal.
    await ev(`(() => { document.querySelector('#tabs button[data-t="overview"]').click(); return 1; })()`);
    await wait(500);
    await ev(`liveSwitch(true); 1`);
    await wait(2500);
    const quiet = await ev('JSON.stringify({ q: liveQ.length, shown: document.getElementById("live").className })');
    check('Captions on: what happened before they were switched on is not narrated', JSON.parse(quiet).q <= 1, quiet);
    await fetch('http://localhost:8801/step/challenge?gateway=kong', { method: 'POST', signal: AbortSignal.timeout(60000) }).catch(() => undefined);
    let said = ''; for (let i = 0; i < 40 && !/sign in first|Kong turns/.test(said); i++) { await wait(400); said = await ev('document.getElementById("live").innerText'); }
    check('Captions on: a new Kong refusal is told in plain words', /Kong turns the tool away|sign in first/.test(said), said.replace(/\s+/g, ' ').slice(0, 100));
    const told = await ev('liveSeen.size');
    await wait(4500);
    check('Captions on: an event is told once (the reader does not repeat itself)', (await ev('liveSeen.size')) >= told && !/Kong turns the tool away/.test(await ev('JSON.stringify(liveQ)')));
    check('Captions on: Kong\'s 202 acknowledgements are not narrated', await ev('(() => { const n = narrate({ source: "Kong", detail: { status: 202 } }); return n === null; })()'));
    await ev(`liveSwitch(false); 1`);
    check('Captions off: the bar is gone', (await ev('document.getElementById("live").className')) === '' && !(await ev('liveOn')));
    // Clear (Activity tab): hides what is listed now, including Kong's log lines (which cannot be wiped); later events still show.
    await ev(`(() => { document.querySelector('#tabs button[data-t="activity"]').click(); return 1; })()`);
    for (let i = 0; i < 40 && !(await ev('actRows.length > 3')); i++) await wait(200);
    const listed = await ev('actRows.length');
    await ev(`(() => { document.getElementById('actclear').click(); return 1; })()`);
    for (let i = 0; i < 40 && (await ev('actRows.length')) > 0; i++) await wait(200);
    await wait(2500);   // two refreshes: the old rows must not come back
    check('Activity Clear: the list empties and the old Kong, Broker and Token Module rows stay hidden', listed > 3 && (await ev('actRows.length')) === 0 && /Nothing has happened/.test(await ev('document.getElementById("main").innerText')), `${listed} rows before`);
    await fetch('http://localhost:8801/step/challenge?gateway=kong', { method: 'POST', signal: AbortSignal.timeout(60000) }).catch(() => undefined);
    for (let i = 0; i < 40 && !(await ev('actRows.some((r) => r.source === "Kong")')); i++) await wait(300);
    check('Activity Clear: what happens afterwards shows (a new Kong refusal), and only that', await ev('actRows.some((r) => r.source === "Kong" && r.kind === "deny")') && (await ev('actRows.length')) <= 4, `${await ev('actRows.length')} rows`);
    // The Broker tab keeps itself up to date: a new decision appears without a reload.
    await ev(`(() => { document.querySelector('#tabs button[data-t="broker"]').click(); return 1; })()`);
    await wait(800);
    const before = await ev('brokerCalls.length');
    // A call that MUST reach the Broker: a gateway caches allows (up to 5 min), never refusals. Step 9 sends made-up tickets.
    await fetch('http://localhost:8801/step/attacks?gateway=kong', { method: 'POST', signal: AbortSignal.timeout(60000) }).catch(() => undefined);
    let after = before;
    for (let i = 0; i < 20 && after <= before; i++) { await wait(500); after = await ev('brokerCalls.length'); }
    check('the Broker dashboard picks up new decisions by itself (no reload)', after > before, `${before} → ${after} calls`);
    check('no JavaScript error on the page', errors.length === 0, errors.slice(0, 2).join(' / ').slice(0, 300));
  } catch (e) { check('the page answered', false, e.message); }
  ws.close(); chrome.kill(); await wait(500); try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 }); } catch {}
}

// ---- actions --------------------------------------------------------------------------------------------------------------------
console.log('== Actions: each one changes what its owner reports');
const conn = ((await get('stores')).json.records?.credential_store?.records ?? [])[0];
if (conn) {
  const r = await post('vendor/disconnect', { server: conn.server, issuer: conn.issuer, person: conn.person, agent: conn.agent });
  const left = ((await get('stores')).json.records?.credential_store?.records ?? []).filter((x) => x.person === conn.person && x.agent === conn.agent && x.server === conn.server);
  check('Disconnect: the Credential Store forgets that person + AI tool + server, and GitHub revokes it', r.ok && r.answer?.disconnected === true && left.length === 0, `revoked at GitHub: ${r.answer?.revoked_at_vendor}`);
} else check('Disconnect: a connection to disconnect', false, 'none listed');
const sign = (await get('sai')).json.signIns[0];
if (sign) {
  const r = await post('sai/revoke', { composite: sign.record });
  const still = (await get('sai')).json.signIns.some((x) => x.record === sign.record);
  check('Revoke: Idira SAI ends that one sign-in', r.ok && !still);
} else check('Revoke: a sign-in to revoke', false, 'none listed');
const cl = await post('broker/clear');
check('Clear log: the Broker\'s log and counters are empty', cl.ok && (await get('broker')).json.calls.length === 0);

// Start over: forgets everything AND empties the Activity list (the old Kong lines cannot be wiped, so they are hidden).
const so = await post('start-over');
const aAfter = await get('activity');
check('Start over: the Activity list is empty afterwards (no Kong, Broker, Idira SAI or Token Module rows from before)', so.ok && aAfter.json.rows.length === 0, `${aAfter.json.rows.length} rows`);

const failed = results.filter((x) => !x).length;
console.log(`\n${failed ? `✘ ${failed} of ${results.length} checks failed` : `✔ all ${results.length} checks passed`}`);
process.exit(failed ? 1 : 0);
