#!/usr/bin/env node
// The automated check of the live demo (demo/index.html + demo/server.mjs). Run it after every change, before anyone presents:
//
//   node scripts/demo-check.mjs              rehearsal on stand-ins, then the live stack back, checked   (about 3 minutes)
//   node scripts/demo-check.mjs --rehearsal  the rehearsal only (leaves the stand-in stack running)
//   node scripts/demo-check.mjs --live       the live checks only (restarts the live stack and the demo server)
//
// 1. REHEARSAL. The whole demo, every step, on BOTH gateways, with nobody at the keyboard. The stack runs with stand-ins for the two
//    things that need a person: the simulated Idira Identity (IDIRA=sim) and a stand-in GitHub (GITHUB=fake). The demo server's
//    browser is scripted (DEMO_BROWSER=scripted). The page itself is driven in headless Chrome: each step is run by pressing its
//    button, exactly as the presenter does, and any JavaScript error on the page fails the check. Start over is pressed between the
//    gateways and must leave every store empty.
// 2. LIVE. The stack the presenter uses: the real tenant, the real GitHub app. Restarted, then checked without a person: the
//    demo server's own preflight, steps 1 and 2 on both gateways, and whether GitHub accepts the app's redirect address.
//    The steps that need a person (sign-in, approving GitHub) are listed as such; the rehearsal ran their code.
//
// Takes over the shared ports (one stack at a time). Exit code 1 if any check fails. Prints no secrets.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const POC = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const DO_REHEARSAL = !args.includes('--live');
const DO_LIVE = !args.includes('--rehearsal');
const DEMO = 'http://localhost:8801';
// DEMO_CHECK_TRACE=/tmp/file: log every DevTools call and event, to find a page that stops answering.
const TRACE = process.env.DEMO_CHECK_TRACE;
// The headless browser. chrome-headless-shell first (Puppeteer's cache, or DEMO_CHECK_CHROME): Google Chrome 159's own headless
// mode on macOS stops scheduling a page ~5 s after load (even a blank page; measured 2026-12-09), which froze every rehearsal.
function findChrome() {
  if (process.env.DEMO_CHECK_CHROME) return process.env.DEMO_CHECK_CHROME;
  const root = path.join(os.homedir(), '.cache/puppeteer/chrome-headless-shell');
  const shells = fs.existsSync(root) ? fs.readdirSync(root).sort().reverse().map((v) => path.join(root, v, fs.readdirSync(path.join(root, v))[0] ?? '', 'chrome-headless-shell')).filter((p) => fs.existsSync(p)) : [];
  return shells[0] ?? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
}
const CHROME = findChrome();
const IS_SHELL = /chrome-headless-shell$/.test(CHROME);
const STEP_IDS = ['health', 'challenge', 'signin', 'composite', 'connect', 'github', 'wiki', 'policy', 'attacks', 'revoke'];
const NEEDS_A_PERSON = { signin: 'signs in at the real tenant and, the first time for this tool, approves the GitHub App', wiki: 'approves the wiki' };

// Children get a clean environment: certificate checks ON (no NODE_TLS_REJECT_UNAUTHORIZED), no leftover stack switches.
// The check's own calls too (e.g. to github.com): certificate checks ON even if the shell turned them off.
if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') { delete process.env.NODE_TLS_REJECT_UNAUTHORIZED; spawnSync(process.execPath, process.argv.slice(1), { stdio: 'inherit', env: process.env }).status === 0 ? process.exit(0) : process.exit(1); }
const baseEnv = { ...process.env, PATH: `/opt/homebrew/opt/node@24/bin:${process.env.PATH}` };
for (const k of ['NODE_TLS_REJECT_UNAUTHORIZED', 'IDIRA', 'GITHUB', 'GATEWAY', 'DEMO_BROWSER']) delete baseEnv[k];

const results = [];
let section = '';
const check = (name, ok, detail = '') => { results.push({ section, name, ok }); console.log(`  ${ok ? '✔' : '✘'} ${name}${detail ? `  (${detail})` : ''}`); return ok; };
const note = (text) => console.log(`  · ${text}`);
const head = (t) => { section = t; console.log(`\n== ${t}`); };
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const getJson = (u, init = {}) => fetch(u, { signal: AbortSignal.timeout(60_000), ...init }).then(async (r) => ({ status: r.status, json: await r.json().catch(() => null) })).catch((e) => ({ status: 0, json: null, error: e.cause?.code ?? e.message }));

function run(script, env, log) {
  const out = fs.openSync(log, 'w');
  const r = spawnSync('bash', [path.join(POC, 'scripts', script)], { cwd: POC, env: { ...baseEnv, ...env }, stdio: ['ignore', out, out], timeout: 300_000 });
  fs.closeSync(out);
  return r.status === 0;
}
const tail = (log, n = 6) => fs.readFileSync(log, 'utf8').trim().split('\n').slice(-n).join(' | ');

function stopDemoServer() {
  for (const port of [8801, 8810]) {
    const pids = spawnSync('lsof', ['-ti', `tcp:${port}`, '-sTCP:LISTEN']).stdout.toString().trim().split('\n').filter(Boolean);
    for (const pid of pids) {
      const cmd = spawnSync('ps', ['-p', pid, '-o', 'command=']).stdout.toString();
      if (/demo\/server\.mjs/.test(cmd)) process.kill(Number(pid));
      else if (cmd) throw new Error(`port ${port} is held by another program (pid ${pid}): ${cmd.trim().slice(0, 80)}`);
    }
  }
}
async function startDemoServer(extra) {
  stopDemoServer();
  for (let i = 0; i < 30 && (await getJson(`${DEMO}/health`)).status; i++) await wait(200);
  const log = fs.openSync('/tmp/ais-demo.log', 'w');
  const child = spawn(process.execPath, ['demo/server.mjs'], { cwd: POC, env: { ...baseEnv, NODE_EXTRA_CA_CERTS: path.join(POC, 'certs/ca.pem'), ...extra }, detached: true, stdio: ['ignore', log, log] });
  child.unref();
  for (let i = 0; i < 50; i++) { if ((await getJson(`${DEMO}/health`)).status === 200) return true; await wait(200); }
  return false;
}

async function startStack(label, env) {
  const ok1 = run('ais2-up.sh', env, '/tmp/demo-check-stack.txt');
  check(`${label}: stack started (Idira SAI, Token Module, Broker, Kong, the servers)`, ok1, ok1 ? '' : tail('/tmp/demo-check-stack.txt'));
  const ok2 = run('airs-gateway-up.sh', { ...env, GITHUB_MCP_PORT: '8798' }, '/tmp/demo-check-airs.txt');
  check(`${label}: Prisma AIRS gateway started`, ok2, ok2 ? '' : tail('/tmp/demo-check-airs.txt'));
  return ok1 && ok2;
}

// ---- headless Chrome, driven over the DevTools protocol (no extra packages: Node's own WebSocket) ----------------------------
async function openPage(url) {
  if (!fs.existsSync(CHROME)) return null;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'demo-check-chrome-'));
  const chrome = spawn(CHROME, [...(IS_SHELL ? [] : ['--headless=new']), '--disable-gpu', '--no-first-run', '--no-default-browser-check', `--user-data-dir=${dir}`, '--remote-debugging-port=0', '--window-size=1400,1000',
    // A page left in the background has its timers slowed to once a minute after 5 minutes: keep it running at full speed.
    '--disable-background-timer-throttling', '--disable-renderer-backgrounding', '--disable-backgrounding-occluded-windows', '--disable-features=IntensiveWakeUpThrottling', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
  const wsUrl = await new Promise((resolve) => { let buf = ''; chrome.stderr.on('data', (d) => { buf += d; const m = /DevTools listening on (ws:\S+)/.exec(buf); if (m) resolve(m[1]); }); setTimeout(() => resolve(null), 15000); });
  if (!wsUrl) { chrome.kill(); return null; }
  const ws = new WebSocket(wsUrl);
  await new Promise((r, j) => { ws.onopen = r; ws.onerror = j; });
  let id = 0; const pending = new Map(); const errors = [];
  ws.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    if (TRACE && msg.id) fs.appendFileSync(TRACE, `${new Date().toISOString()} ← ${msg.id}${msg.error ? ' ERROR ' + msg.error.message : ''}\n`);
    if (TRACE && msg.method && !/^(Runtime.consoleAPICalled|Network)/.test(msg.method)) fs.appendFileSync(TRACE, `${new Date().toISOString()} ! ${msg.method}\n`);
    if (msg.id && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); return; }
    if (msg.method === 'Runtime.exceptionThrown') errors.push(msg.params.exceptionDetails.exception?.description ?? msg.params.exceptionDetails.text);
    if (msg.method === 'Runtime.consoleAPICalled' && msg.params.type === 'error') errors.push(msg.params.args.map((a) => a.value ?? a.description).join(' '));
    if (msg.method === 'Page.javascriptDialogOpening') send('Page.handleJavaScriptDialog', { accept: true }, sessionId);
  };
  // Every call has a deadline: a page that hangs fails the check (with a screenshot) instead of stalling it.
  const send = (method, params = {}, sid, ms = 90_000) => new Promise((r, j) => {
    const n = ++id;
    const t = setTimeout(() => { pending.delete(n); j(new Error(`the page did not answer ${method} within ${ms / 1000} s`)); }, ms);
    pending.set(n, (m) => { clearTimeout(t); r(m); });
    ws.send(JSON.stringify({ id: n, method, params, ...(sid ? { sessionId: sid } : {}) }));
    if (TRACE) fs.appendFileSync(TRACE, `${new Date().toISOString()} → ${n} ${method} ${method === 'Runtime.evaluate' ? String(params.expression).replace(/\s+/g, ' ').slice(0, 90) : ''}\n`);
  });
  const { result: { targetId } } = await send('Target.createTarget', { url: 'about:blank' });
  const { result: { sessionId } } = await send('Target.attachToTarget', { targetId, flatten: true });
  for (const d of ['Runtime.enable', 'Page.enable']) await send(d, {}, sessionId);
  await send('Page.navigate', { url }, sessionId);
  // Ready when the page's own script has run (render and STEPS exist), not after a guessed delay.
  for (let t = 0; t < 100; t++) {
    const v = (await send('Runtime.evaluate', { expression: 'typeof render === "function" && typeof STEPS === "object" && !!document.querySelector("svg.map")', returnByValue: true }, sessionId)).result?.result?.value;
    if (v) break;
    if (t === 99) throw new Error('the page did not load within 10 s');
    await wait(100);
  }
  const evaluate = async (expression, ms) => {
    const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId, ms);
    if (r.result?.exceptionDetails) throw new Error(r.result.exceptionDetails.exception?.description ?? 'evaluate failed');
    return r.result?.result?.value;
  };
  const screenshot = async (file) => { const r = await send('Page.captureScreenshot', { format: 'png' }, sessionId, 15_000); fs.writeFileSync(file, Buffer.from(r.result.data, 'base64')); };
  // Closing never fails the check: Chrome may still be writing its profile, so wait for it to exit and only then tidy up.
  const close = async () => {
    try { ws.close(); } catch {}
    const gone = new Promise((r) => { if (chrome.exitCode !== null) r(); else chrome.once('exit', r); });
    chrome.kill();
    await Promise.race([gone, wait(5000)]);
    try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {}
  };
  return { evaluate, errors, screenshot, close };
}

// Runs one step from the page: select it, press its button, wait for the result (as the presenter would). The waiting is done
// from here, in short looks at the page, so a slow step and a frozen page are told apart (and neither stalls the check).
async function runStepInPage(page, gw, i) {
  const key = `${gw}:${STEP_IDS[i]}`;
  await page.evaluate(`(() => { document.querySelector('#gw button[data-gw="${gw}"]').click(); cur = ${i}; render(); document.getElementById('go').click(); return true; })()`, 10_000);
  const until = Date.now() + 120_000;
  for (;;) {
    let state;
    try { state = await page.evaluate(`(() => { const r = result['${key}']; return !r ? 'none' : r === 'run' ? 'run' : 'done'; })()`, 5_000); }
    catch { return { ok: false, said: 'the PAGE stopped answering (frozen) while the step ran', evidence: [] }; }
    if (state === 'done') break;
    if (Date.now() > until) return { ok: false, said: `the step did not finish within 120 s (page state: ${state})`, evidence: [] };
    await wait(500);
  }
  return page.evaluate(`(() => { const r = result['${key}']; const svg = document.querySelector('svg.map');
    return { ok: r.ok, said: r.said?.join(' ') ?? '', evidence: (r.evidence ?? []).map((e) => e.title + ': ' + String(e.body ?? '').slice(0, 160)), boxes: svg ? svg.querySelectorAll('.box').length : 0 }; })()`, 10_000);
}

// ---- 1. the rehearsal ------------------------------------------------------------------------------------------------------
async function rehearsal() {
  head('Rehearsal: the whole demo, both gateways, on stand-ins (simulated Idira Identity, stand-in GitHub, scripted browser)');
  if (!(await startStack('stand-ins', { IDIRA: 'sim', GITHUB: 'fake' }))) return;
  check('demo server started (scripted browser)', await startDemoServer({ DEMO_BROWSER: 'scripted' }));
  const stack = (await getJson(`${DEMO}/stack`)).json;
  check('the demo\'s preflight accepts the stand-in stack', stack?.ok === true, stack?.ok ? `Identity ${stack.identityKind}, GitHub ${stack.github}` : (stack?.problems ?? []).join(' / '));

  const page = await openPage(DEMO);
  if (!check('the page opens in headless Chrome', Boolean(page), page ? (IS_SHELL ? 'chrome-headless-shell' : 'Google Chrome: may freeze; install chrome-headless-shell: npx @puppeteer/browsers install chrome-headless-shell') : `no Chrome at ${CHROME}, or it did not start`)) return;
  try {
    const shape = await page.evaluate(`({ boxes: document.querySelectorAll('svg.map .box').length, steps: document.querySelectorAll('nav .s').length, banner: document.getElementById('stack').className, flows: STEPS.filter((s) => s.flow && s.flow.length).length })`);
    check('the page draws the map (10 parts) and lists 10 steps', shape.boxes === 10 && shape.steps === 10, `${shape.boxes} parts, ${shape.steps} steps`);
    check('every step has an animated journey', shape.flows === 10, `${shape.flows} of 10`);
    // Start from nothing, as the presenter does: otherwise the sign-in finds GitHub already connected and connects nothing.
    await page.evaluate(`(async () => { window.confirm = () => true; await cleanStart(); })()`);
    for (const gw of ['kong', 'prisma-airs']) {
      console.log(`  -- through ${gw === 'kong' ? 'Kong' : 'Prisma AIRS'}`);
      for (let i = 0; i < STEP_IDS.length; i++) {
        let r;
        try { r = await runStepInPage(page, gw, i); } catch (e) { r = { ok: false, said: e.message, evidence: [] }; }
        // Each step must do its own job, not pass because an earlier run already did it.
        // Step 3: the approval page was shown AND GitHub got connected in the same trip, for this tool. Step 5: the first call found
        // it connected from that sign-in (the old way, connecting from a gateway's refusal, no longer happens).
        const own = STEP_IDS[i] === 'signin' ? /approval pages 0 → 1/.test(r.evidence.join(' ')) && /In the same trip/.test(r.said)
            && ((await getJson('http://localhost:8792/admin/vendor-connections')).json?.connections ?? []).some((c) => c.vendor === 'github' && c.connected && c.tool)
          : STEP_IDS[i] === 'connect' ? /connected for Maya and this AI tool during the sign-in/.test(r.said) : true;
        if (!check(`step ${i + 1} ${STEP_IDS[i]}`, r.ok === true && r.boxes === 10 && own, r.ok === true && own ? '' : `${r.ok === true && !own ? 'did not do its own job (left over from an earlier run): ' : ''}${r.said} ${r.evidence.join(' | ')}`.slice(0, 600))) {
          await page.screenshot(`/tmp/demo-check-fail-${gw}-${STEP_IDS[i]}.png`).catch(() => undefined);
          note(`screenshot of the failure: /tmp/demo-check-fail-${gw}-${STEP_IDS[i]}.png`);
        }
      }
      await page.screenshot(`/tmp/demo-check-${gw}.png`);
      // Start over, from the page (the confirm dialog is accepted), then every store must be empty.
      const reset = await page.evaluate(`(async () => { window.confirm = () => true; await cleanStart(); return document.getElementById('view').innerText.slice(0, 400); })()`);
      check('Start over: everything the POC keeps is forgotten', /Everything the POC keeps is forgotten/.test(reset), reset.split('\n')[1] ?? '');
      const held = (await getJson(`${DEMO}/inspect?gateway=${gw}`)).json;
      // The places that HOLD something (the Broker row is counters, the GitHub MCP row is a history of calls: neither is held).
      const holders = (held?.rows ?? []).filter((r) => !/SAI Broker|GitHub MCP|the gateway/.test(r.place));
      const full = holders.filter((r) => r.up === false || (r.items.length && !r.items.every((x) => /^EMPTY/.test(x))));
      check('What\'s held where answers for every place', holders.length >= 5, `${holders.length} places`);
      check('What\'s held where: every place is empty after Start over', full.length === 0, full.map((r) => `${r.place}: ${r.items.join('; ')}`).join(' / ').slice(0, 400));
    }
    const gh = (await getJson('http://localhost:8802/debug/state')).json;
    check('the stand-in GitHub saw real API calls, and Start over revoked the grants at GitHub', gh?.apiCalls > 0 && gh?.revoked >= 2, gh ? `API calls ${gh.apiCalls}, refused ${gh.refusedApiCalls}, grants revoked ${gh.revoked}` : 'no answer');
    check('no JavaScript error on the page', page.errors.length === 0, page.errors.slice(0, 3).join(' / ').slice(0, 400));
    note('screenshots: /tmp/demo-check-kong.png, /tmp/demo-check-prisma-airs.png');
  } finally { await page.close(); }
}

// ---- 2. the live stack -----------------------------------------------------------------------------------------------------
async function live() {
  head('Live: the stack the presenter uses (the real tenant, the real GitHub app)');
  if (!(await startStack('live', {}))) return;
  check('demo server started (your browser)', await startDemoServer({}));
  const stack = (await getJson(`${DEMO}/stack`)).json;
  check('the demo\'s preflight: real tenant, GitHub and the wiki present, demo server current', stack?.ok === true, stack?.ok ? `Identity ${stack.identityKind}, GitHub ${stack.github}` : (stack?.problems ?? []).join(' / '));
  for (const gw of ['kong', 'prisma-airs']) for (const id of ['health', 'challenge']) {
    const r = await getJson(`${DEMO}/step/${id}?gateway=${gw}`, { method: 'POST' });
    check(`step ${STEP_IDS.indexOf(id) + 1} ${id} through ${gw === 'kong' ? 'Kong' : 'Prisma AIRS'}`, r.json?.ok === true, r.json?.ok ? '' : JSON.stringify(r.json?.evidence ?? r.error).slice(0, 300));
  }
  // GitHub: does it accept the app's client id and Idira SAI's redirect address? Asked the way Idira SAI's connect link asks.
  const h = (await getJson('http://localhost:8792/health')).json;
  const gh = h?.vendors?.github;
  if (!gh) check('GitHub is configured (GITHUB_OAUTH_CLIENT_ID and _SECRET in .env.local)', false);
  else {
    if (gh.app !== 'GitHub App') note(`GitHub: the stack uses a GitHub ${gh.app} (a GitHub App's client id starts with Iv).`);
    const env = Object.fromEntries(fs.readFileSync(path.join(POC, '.env.local'), 'utf8').split('\n').filter((l) => l.includes('=')).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
    const q = new URLSearchParams({ client_id: env.GITHUB_OAUTH_CLIENT_ID, redirect_uri: 'http://localhost:8792/vendor/callback/github', state: 'demo-check', code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', code_challenge_method: 'S256' });
    const r = await fetch(`https://github.com/login/oauth/authorize?${q}`, { redirect: 'manual', signal: AbortSignal.timeout(15000) }).catch((e) => ({ status: 0, error: e.message }));
    const loc = r.headers?.get('location') ?? '';
    const body = r.status === 200 ? await r.text() : '';
    const mismatch = /redirect_uri_mismatch|redirect_uri is not associated/i.test(decodeURIComponent(loc) + body);
    const unknown = r.status === 404 || /application_suspended|not found/i.test(body);
    if (mismatch || unknown) check('GitHub accepts the app and Idira SAI\'s redirect address', false, mismatch ? `GitHub: the redirect_uri is not associated with this app. Add http://localhost:8792/vendor/callback/github to the ${gh.app}'s callback URLs` : 'GitHub does not know this client id');
    else if (/\/login\?/.test(loc)) note('GitHub wants a signed-in browser before it checks the redirect address; that part is checked by the rehearsal and when you connect');
    else check('GitHub accepts the app and Idira SAI\'s redirect address', r.status >= 200 && r.status < 400, `HTTP ${r.status}`);
  }
  for (const [id, who] of Object.entries(NEEDS_A_PERSON)) note(`step ${STEP_IDS.indexOf(id) + 1} ${id}: needs you (${who}); its code ran in the rehearsal`);
}

// The live stack is ALWAYS put back at the end (unless --rehearsal), even when the rehearsal failed or crashed: a failed check
// must never leave the stand-ins (simulated Idira Identity, stand-in GitHub) running where the presenter expects the real ones.
try {
  if (DO_REHEARSAL) await rehearsal();
} catch (e) { check('the rehearsal ran to the end', false, e.message); }
try {
  if (DO_LIVE) await live();
} catch (e) { check('the live checks ran to the end', false, e.message); }
const failed = results.filter((r) => !r.ok);
console.log(`\n${failed.length ? `✘ ${failed.length} of ${results.length} checks failed` : `✔ all ${results.length} checks passed`}`);
for (const f of failed) console.log(`   ✘ [${f.section.split(':')[0]}] ${f.name}`);
process.exit(failed.length ? 1 : 0);
