import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, timingSafeEqual, verify, type KeyObject } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import type { IncomingMessage, ServerResponse } from 'node:http';

// Small helpers shared by the simulated services (Idira Identity, Idira SAI, Idira SWA, Okta). Nothing here is product code.

export type Claims = Record<string, unknown>;

export const now = () => Math.floor(Date.now() / 1000);
export const sha256 = (v: string) => createHash('sha256').update(v).digest('hex');
/** A short fingerprint for logs and events: never the value itself. */
export const fp = (v: string) => `${sha256(v).slice(0, 16)}...`;
export const s256 = (verifier: string) => createHash('sha256').update(verifier).digest('base64url');
export const random = (bytes = 24) => randomBytes(bytes).toString('base64url');
export const stableId = (seed: string) => {
  const h = sha256(seed);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
};

export interface SigningKey {
  privateKey: KeyObject;
  publicKey: KeyObject;
  kid: string;
  jwk: Record<string, unknown>;
}

export function newKey(): SigningKey {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const kid = createHash('sha256').update(publicKey.export({ format: 'der', type: 'spki' })).digest('base64url').slice(0, 16);
  return { privateKey, publicKey, kid, jwk: { ...publicKey.export({ format: 'jwk' }), kid, alg: 'RS256', use: 'sig' } };
}

function keyFrom(privateKey: KeyObject): SigningKey {
  const publicKey = createPublicKey(privateKey);
  const kid = createHash('sha256').update(publicKey.export({ format: 'der', type: 'spki' })).digest('base64url').slice(0, 16);
  return { privateKey, publicKey, kid, jwk: { ...publicKey.export({ format: 'jwk' }), kid, alg: 'RS256', use: 'sig' } };
}

/**
 * A signing key that survives restarts: read from `path` (PKCS#8 PEM), or created there (mode 0600) on first use. The public half is
 * written next to it as `<path>.pub.pem`, ready to paste into a tenant's trusted issuer. Never printed.
 */
export function persistentKey(path: string): SigningKey {
  if (!existsSync(path)) {
    mkdirSync(dirname(path), { recursive: true });
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    writeFileSync(path, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  }
  const key = keyFrom(createPrivateKey(readFileSync(path, 'utf8')));
  writeFileSync(`${path}.pub.pem`, key.publicKey.export({ type: 'spki', format: 'pem' }));
  return key;
}

export function signJwt(key: SigningKey, claims: Claims, typ = 'JWT', withKid = true): string {
  const header = Buffer.from(JSON.stringify(withKid ? { alg: 'RS256', typ, kid: key.kid } : { alg: 'RS256', typ })).toString('base64url');
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
  return `${header}.${payload}.${sign('RSA-SHA256', Buffer.from(`${header}.${payload}`), key.privateKey).toString('base64url')}`;
}

/** Signature only (RS256, this key's kid). The caller checks the claims. */
export function verifyJwt(key: { publicKey: KeyObject; kid: string }, token: string | undefined | null): { header: Claims; claims: Claims } | null {
  const [h, p, s] = (token ?? '').split('.');
  if (!h || !p || !s) return null;
  try {
    const header = JSON.parse(Buffer.from(h, 'base64url').toString('utf8')) as Claims;
    if (header.alg !== 'RS256' || header.kid !== key.kid) return null;
    if (!verify('RSA-SHA256', Buffer.from(`${h}.${p}`), key.publicKey, Buffer.from(s, 'base64url'))) return null;
    return { header, claims: JSON.parse(Buffer.from(p, 'base64url').toString('utf8')) as Claims };
  } catch {
    return null;
  }
}

export const claimsOf = (jwt: string): Claims => {
  try {
    return JSON.parse(Buffer.from(jwt.split('.')[1] ?? '', 'base64url').toString('utf8')) as Claims;
  } catch {
    return {};
  }
};

/** Constant-time comparison of a presented secret with the expected one. */
export function secretMatches(presented: string | undefined | null, expected: string | undefined): boolean {
  if (!presented || !expected) return false;
  const a = Buffer.from(presented);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

/** `Authorization: Bearer <secret>` matches. */
export const bearerMatches = (req: IncomingMessage, expected: string | undefined) => secretMatches(req.headers.authorization, expected ? `Bearer ${expected}` : undefined);

/** Client id and secret from HTTP Basic or the form (RFC 6749 2.3.1). */
export function readClient(req: IncomingMessage, form: URLSearchParams): [string | undefined, string | undefined] {
  const header = req.headers.authorization;
  if (header?.startsWith('Basic ')) {
    const decoded = Buffer.from(header.slice(6), 'base64').toString('utf8');
    const i = decoded.indexOf(':');
    if (i > 0) return [decodeURIComponent(decoded.slice(0, i)), decodeURIComponent(decoded.slice(i + 1))];
  }
  return [form.get('client_id') ?? undefined, form.get('client_secret') ?? undefined];
}

export function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

export const sendJson = (res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}) =>
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers }).end(JSON.stringify(body));
export const sendHtml = (res: ServerResponse, status: number, html: string, headers: Record<string, string> = {}) =>
  res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', ...headers }).end(html);
export const redirect = (res: ServerResponse, location: string, headers: Record<string, string> = {}) => res.writeHead(302, { location, ...headers }).end();
export const escapeHtml = (v: string) => v.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

/** A form-encoded POST to another simulated service. */
export async function postForm(url: string, fields: Record<string, string | undefined>, headers: Record<string, string> = {}) {
  const body = new URLSearchParams(Object.entries(fields).filter((e): e is [string, string] => e[1] !== undefined));
  const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers }, body, signal: AbortSignal.timeout(8000) });
  return { status: r.status, json: (await r.json().catch(() => ({}))) as Record<string, unknown> };
}

/** Public keys from a JWKS URL, cached; one refetch on an unknown kid. */
export function remoteKeys(url: string) {
  let keys: Array<{ kid: string; publicKey: KeyObject }> = [];
  const load = async () => {
    const { createPublicKey } = await import('node:crypto');
    const r = await fetch(url, { signal: AbortSignal.timeout(8000) });
    const set = ((await r.json()) as { keys?: Array<Record<string, unknown>> }).keys ?? [];
    keys = set.map((k) => ({ kid: String(k.kid), publicKey: createPublicKey({ key: k as never, format: 'jwk' }) }));
  };
  return async (token: string | undefined | null) => {
    const kid = String(((): Claims => { try { return JSON.parse(Buffer.from((token ?? '').split('.')[0], 'base64url').toString('utf8')); } catch { return {}; } })().kid ?? '');
    if (!keys.some((k) => k.kid === kid)) await load().catch(() => undefined);
    const key = keys.find((k) => k.kid === kid) ?? (keys.length === 1 ? keys[0] : undefined);
    return key ? verifyJwt(key, token) : null;
  };
}

/** The last events this process emitted, newest last, for the admin portal's Activity tab. In memory only; no token value is ever in one. */
export type AisEvent = { seq: number; at: string; source: string; step: string; label: string; to: string; detail?: Record<string, string> };
const recent: AisEvent[] = [];
let eventSeq = 0;
const MAX_EVENTS = 500;
export const recentEvents = (since = 0) => ({ seq: eventSeq, max: MAX_EVENTS, events: recent.filter((e) => e.seq > since) });
export const clearEvents = () => { recent.length = 0; };

/** Records a step (and posts it to the presenter page, when one is configured). Fire and forget. */
export function eventPoster(url: string | undefined, source: string) {
  return (step: string, label: string, detail?: Record<string, string>, to = source) => {
    recent.push({ seq: ++eventSeq, at: new Date().toISOString(), source, step, label, to, ...(detail ? { detail } : {}) });
    if (recent.length > MAX_EVENTS) recent.splice(0, recent.length - MAX_EVENTS);
    if (!url) return;
    void fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ source, step, from: source, to, label, detail }), signal: AbortSignal.timeout(2000) }).catch(() => undefined);
  };
}

export function required(env: NodeJS.ProcessEnv, name: string): string {
  const v = env[name];
  if (!v) throw new Error(`${name} is required`);
  return v;
}

export const isMain = (metaUrl: string) => metaUrl === `file://${process.argv[1]}`;
