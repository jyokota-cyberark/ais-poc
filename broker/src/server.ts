import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer as createHttpServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import type { TLSSocket } from 'node:tls';

// The SAI Broker (SIMULATED): the one endpoint every gateway adapter calls. Contract: docs/broker-contract.md.
//
// Per call: authenticate the gateway by its credential (its TLS client certificate), check in the SAI Registry that it may fetch tokens for this resource, ask
// Idira SAI one question (who, may they, which scopes; a yes carries the composite Idira Identity signed), and only then ask the
// Token Module for the app token. A deny leaves before any app token exists. The Broker stores nothing and holds no secret beyond
// its own credentials.

export interface BrokerConfig {
  port: number;
  /** Idira SAI: the Registry and Policy (the AIS access token's record lives there). */
  idiraUrl: string;
  /** The Broker's credential at Idira SAI, standing in for mTLS between the two. */
  idiraBrokerToken: string;
  /** The Token Module (the .NET vault). Reached over mTLS with the Broker's own certificate. */
  tokenModuleUrl: string;
  /** TLS for the Token Module hop and, when set, for the Broker's own listener (which then requires a gateway certificate). */
  tls?: { cert: string; key: string; ca: string; requireGatewayCert: boolean };
  /** Cap on what an adapter may cache, seconds. */
  maxCacheSeconds: number;
  /** For the checks: when set, every call is recorded (no tokens). */
  recordCalls?: boolean;
  /** Test seam. */
  fetchImpl?: typeof fetch;
  /**
   * Test seam, NOT readable from a request: how a plain-HTTP unit test says which gateway is calling. In production this is unset,
   * and the only source of the gateway's identity is the TLS client certificate.
   */
  testGatewayThumbprint?: (req: IncomingMessage) => string | undefined;
  /** Optional fetch for the Token Module hop (mTLS). Defaults to fetchImpl. */
  tokenModuleFetch?: typeof fetch;
  eventsUrl?: string;
}

interface CallRecord {
  seq: number;
  at: string;
  gateway: string;
  resource: string;
  tool: string | null;
  outcome: 'allow' | 'deny';
  reason: string;
  route?: string;
  // Who it was for, as Idira SAI decided (absent when the Broker refused before asking): never a token.
  person?: string;
  agent?: string;
  assurance?: string;
  server?: string;
  tenant?: string; // the Idira Identity tenant the person signed in at, as Idira SAI says (absent when refused before asking)
  decisionId?: string;
  ms?: number;
}
const MAX_CALLS = 1000;

const form = (f: Record<string, string | undefined>) => new URLSearchParams(Object.entries(f).filter((e): e is [string, string] => e[1] !== undefined));
const sha = (v: Buffer | string) => createHash('sha256').update(v).digest('hex');

export function createBroker(config: BrokerConfig) {
  const f = config.fetchImpl ?? fetch;
  const tmFetch = config.tokenModuleFetch ?? f;
  const calls: CallRecord[] = [];
  let seq = 0;
  const record = (c: Omit<CallRecord, 'seq'>) => {
    if (!config.recordCalls) return;
    calls.push({ seq: ++seq, ...c });
    if (calls.length > MAX_CALLS) calls.splice(0, calls.length - MAX_CALLS);
  };
  const stats = { calls: 0, allowed: 0, denied: 0, tokenModuleCalls: 0, policyCalls: 0 };

  const emit = (label: string, detail?: Record<string, string>) => {
    if (!config.eventsUrl) return;
    void fetch(config.eventsUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ source: 'broker', step: 'broker', from: 'gateway', to: 'broker', label, detail }), signal: AbortSignal.timeout(2000) }).catch(() => undefined);
  };

  const deny = (status: number, error: string, reason: string, gateway: string, resource: string, tool: string | undefined, tenant?: string) => {
    stats.calls++;
    stats.denied++;
    record({ at: new Date().toISOString(), gateway, resource, tool: tool ?? null, outcome: 'deny', reason, ...(tenant ? { tenant } : {}) });
    emit(`SAI Broker refused: ${reason}`, { gateway, resource, tool: tool ?? '(none)', answered: `HTTP ${status} ${error}` });
    return { status, body: { error, error_description: reason, reason } };
  };


  const sai = (path: string, init: RequestInit = {}) =>
    f(`${config.idiraUrl}${path}`, { ...init, signal: AbortSignal.timeout(5000), headers: { ...(init.headers ?? {}), authorization: `Bearer ${config.idiraBrokerToken}` } });

  /**
   * `gatewayThumbprint` is the Registry key, and comes only from the gateway's credential: the TLS client certificate's SHA-256.
   * Nothing in the body can name or change it.
   */
  async function exchange(gatewayThumbprint: string | undefined, body: URLSearchParams) {
    const resource = body.get('resource') ?? '';
    const tool = body.get('tool') || undefined;
    const subject = body.get('subject_token') ?? '';
    if (!gatewayThumbprint) return deny(401, 'invalid_client', 'the gateway presented no credential', '(none)', resource, tool);
    const gateway = await sai(`/sai/gateways/${gatewayThumbprint}`);
    if (gateway.status === 404) return deny(401, 'invalid_client', 'this gateway is not registered with SAI', gatewayThumbprint.slice(0, 12), resource, tool);
    if (!gateway.ok) return deny(503, 'temporarily_unavailable', 'the SAI Registry is unavailable', gatewayThumbprint.slice(0, 12), resource, tool);
    const registered = (await gateway.json()) as { name: string; resources: string[] };

    if (body.get('grant_type') !== 'urn:ietf:params:oauth:grant-type:token-exchange') return deny(400, 'unsupported_grant_type', 'grant_type must be token exchange', registered.name, resource, tool);
    if (!resource) return deny(400, 'invalid_target', 'resource is required', registered.name, resource, tool);
    if (!subject) return deny(400, 'invalid_request', 'subject_token is required', registered.name, resource, tool);
    if (!registered.resources.includes(resource)) return deny(403, 'access_denied', `${registered.name} is not registered for ${resource}`, registered.name, resource, tool);

    // One question to Idira SAI: who is this, may they, with which scopes. A yes comes with the composite Idira Identity signed.
    stats.policyCalls++;
    const p = await sai('/broker/decide', { method: 'POST', body: form({ access_token: subject, resource, tool }) });
    const decision = (await p.json().catch(() => ({}))) as { allow?: boolean; error?: string; why?: string; scopes?: string[]; server?: string; route?: string; sub?: string; act?: { sub?: string; assurance?: string }; tenant?: string; composite?: string; composite_id?: string; connect_url?: string };
    if (p.status === 401) return deny(401, 'invalid_token', decision.why ?? 'the AIS access token is unknown, expired or revoked', registered.name, resource, tool, decision.tenant);
    if (p.status === 403) return deny(403, 'access_denied', decision.why ?? 'refused by SAI Policy', registered.name, resource, tool, decision.tenant);
    if (!p.ok || !decision.allow || !decision.composite || !decision.server) return deny(503, 'temporarily_unavailable', 'Idira SAI is unavailable', registered.name, resource, tool, decision.tenant);
    const scopes = decision.scopes ?? [];

    // Only now does an app token come into existence. The Token Module checks the composite itself.
    stats.tokenModuleCalls++;
    const t = await tmFetch(`${config.tokenModuleUrl}/token`, {
      method: 'POST',
      signal: AbortSignal.timeout(8000),
      body: form({ grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange', subject_token: decision.composite, subject_token_type: 'urn:ietf:params:oauth:token-type:jwt', resource: decision.server, scope: scopes.join(' ') }),
    });
    const tm = (await t.json().catch(() => ({}))) as { access_token?: string; expires_in?: number; scope?: string; error?: string; error_description?: string };
    if (!t.ok || !tm.access_token) {
      // The vendor route, first use: the person has not connected the vendor yet. Idira SAI gave the link with its decision; the
      // Broker only passes it on, and every gateway shows the refusal text to the agent as it is.
      if (tm.error === 'connect_required' && decision.connect_url) {
        record({ at: new Date().toISOString(), gateway: registered.name, resource, tool: tool ?? null, outcome: 'deny', reason: 'connect required', route: decision.route ?? '', person: decision.sub, agent: decision.act?.sub, assurance: decision.act?.assurance, server: decision.server, tenant: decision.tenant });
        emit(`SAI Broker: ${decision.server} is not connected for this person yet; the agent gets the connect link`, { route: decision.route ?? '', gateway: registered.name });
        return { status: 403, body: { error: 'connect_required', error_description: `Connect ${decision.server} once, then try again: ${decision.connect_url}`, connect_url: decision.connect_url } };
      }
      return t.status >= 500 || t.status === 0
        ? deny(503, 'temporarily_unavailable', 'the Token Module is unavailable', registered.name, resource, tool, decision.tenant)
        : deny(t.status === 401 ? 502 : 400, tm.error === 'invalid_target' ? 'invalid_target' : 'access_denied', tm.error_description ?? tm.error ?? 'the Token Module refused', registered.name, resource, tool, decision.tenant);
    }
    stats.calls++;
    stats.allowed++;
    const decisionId = `dec-${sha(`${String(decision.composite_id)}|${Date.now()}|${Math.random()}`).slice(0, 12)}`;
    const route = decision.route ?? '';
    record({ at: new Date().toISOString(), gateway: registered.name, resource, tool: tool ?? null, outcome: 'allow', reason: 'allowed', route, person: decision.sub, agent: decision.act?.sub, assurance: decision.act?.assurance, server: decision.server, tenant: decision.tenant, decisionId });
    emit(`SAI Broker issued an app token to ${registered.name} for ${decision.server}${tool ? ` / ${tool}` : ''}`, { route, scope: scopes.join(' '), 'decision id': decisionId });
    return {
      status: 200,
      body: {
        access_token: tm.access_token,
        issued_token_type: 'urn:ietf:params:oauth:token-type:access_token',
        token_type: 'Bearer',
        expires_in: Math.min(tm.expires_in ?? config.maxCacheSeconds, config.maxCacheSeconds),
        scope: tm.scope ?? scopes.join(' '),
        ais: { sub: decision.sub, act: { sub: decision.act?.sub, assurance: decision.act?.assurance }, tenant: decision.tenant ?? 'acme', decision_id: decisionId, route },
      },
    };
  }

  const send = (res: ServerResponse, status: number, body: unknown) => res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' }).end(JSON.stringify(body));
  const read = (req: IncomingMessage) => new Promise<string>((resolve, reject) => { const c: Buffer[] = []; req.on('data', (x: Buffer) => c.push(x)); req.on('end', () => resolve(Buffer.concat(c).toString('utf8'))); req.on('error', reject); });

  const handler = async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const url = new URL(req.url ?? '/', 'http://broker');
      if (req.method === 'GET' && url.pathname === '/health') return send(res, 200, { ok: true, simulated: true, service: 'sai-broker' });
      if (req.method === 'GET' && url.pathname === '/admin/stats') return send(res, 200, stats);
      // ?since=<seq>: only the newer entries (a dashboard polls this). Bounded to the last MAX_CALLS.
      if (req.method === 'GET' && url.pathname === '/admin/calls') { const since = Number(url.searchParams.get('since') ?? 0); return send(res, 200, { seq, max: MAX_CALLS, calls: since ? calls.filter((c) => c.seq > since) : calls }); }
      if (req.method === 'POST' && url.pathname === '/admin/calls/clear') { calls.length = 0; for (const k of Object.keys(stats) as Array<keyof typeof stats>) stats[k] = 0; return send(res, 200, { cleared: true }); }
      if (req.method === 'POST' && url.pathname === '/v1/token') {
        const socket = req.socket as TLSSocket;
        // The credential: the TLS client certificate. Over plain HTTP (unit tests only) there is none, unless the test names one.
        const cert = typeof socket.getPeerCertificate === 'function' && socket.authorized ? socket.getPeerCertificate() : undefined;
        const thumb = cert && cert.raw ? sha(cert.raw) : config.testGatewayThumbprint?.(req);
        const body = new URLSearchParams(await read(req));
        const out = await exchange(thumb, body);
        return send(res, out.status, out.body);
      }
      return send(res, 404, { error: 'not_found' });
    } catch (error) {
      // Fail closed: anything unexpected is a deny, with no detail that helps an attacker.
      stats.denied++;
      if (!res.headersSent) send(res, 503, { error: 'temporarily_unavailable', error_description: 'the SAI Broker could not answer', reason: 'internal' });
      if (config.recordCalls) console.error(String(error));
    }
  };

  const server = config.tls
    ? createHttpsServer({ cert: readFileSync(config.tls.cert), key: readFileSync(config.tls.key), ca: readFileSync(config.tls.ca), requestCert: true, rejectUnauthorized: false }, handler)
    : createHttpServer(handler);
  return Object.assign(server, { stats, calls });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const env = process.env;
  const need = (n: string) => { const v = env[n]; if (!v) throw new Error(`${n} is required`); return v; };
  const tls = env.BROKER_TLS_CERT ? { cert: need('BROKER_TLS_CERT'), key: need('BROKER_TLS_KEY'), ca: need('BROKER_TLS_CA'), requireGatewayCert: true } : undefined;
  const port = Number(env.BROKER_PORT ?? '8794');
  // The Token Module hop is mTLS, with the Broker's own certificate. Node's fetch has no client-cert option, so use https directly.
  const tokenModuleFetch: typeof fetch | undefined = tls
    ? (async (input, init) => {
        const { request } = await import('node:https');
        const u = new URL(String(input));
        return new Promise<Response>((resolve, reject) => {
          const r = request({ host: u.hostname, port: u.port, path: u.pathname, method: init?.method ?? 'GET', cert: readFileSync(env.BROKER_CLIENT_CERT ?? tls.cert), key: readFileSync(env.BROKER_CLIENT_KEY ?? tls.key), ca: readFileSync(tls.ca), headers: { 'content-type': 'application/x-www-form-urlencoded' }, timeout: 8000 }, (resp) => {
            const chunks: Buffer[] = [];
            resp.on('data', (c: Buffer) => chunks.push(c));
            resp.on('end', () => resolve(new Response(Buffer.concat(chunks), { status: resp.statusCode ?? 502 })));
          });
          r.on('error', reject);
          r.on('timeout', () => r.destroy(new Error('timeout')));
          r.end(String(init?.body ?? ''));
        });
      })
    : undefined;
  const host = env.BROKER_HOST ?? '127.0.0.1';
  createBroker({ port, idiraUrl: need('SAI_URL'), idiraBrokerToken: need('AIS_BROKER_TOKEN'), tokenModuleUrl: need('TOKEN_MODULE_URL'), tls, maxCacheSeconds: Number(env.BROKER_MAX_CACHE_SECONDS ?? '300'), recordCalls: env.BROKER_RECORD_CALLS === '1', tokenModuleFetch, eventsUrl: env.SAI_CONSOLE_EVENTS_URL || undefined }).listen(port, host, () =>
    console.log(JSON.stringify({ event: 'listening', simulated: true, port, mtls: Boolean(tls) }))
  );
}
