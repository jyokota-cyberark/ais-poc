import { createServer } from 'node:http';
import { eventPoster, fp, isMain, newKey, now, random, readBody, sendJson, signJwt } from './lib.js';

// SIMULATED Idira SWA (Secure Workload Access). Real SWA attests the program on the laptop (path, hash, signer, user) and issues a
// short-lived JWT-SVID. Here a local secret stands in for the attestation. Its trust bundle is what Idira SAI checks SVIDs against.
// Nothing else in AIS sees an SVID.

export interface SwaConfig {
  port: number;
  trustDomain: string;
  /** Stand-in for attestation: only a caller that knows it gets an SVID. */
  attestationSecret: string;
  /** The audience when the caller names none: the Idira SAI token endpoint. */
  defaultAudience?: string;
  svidTtlSeconds?: number;
  eventsUrl?: string;
}

export function createSwa(config: SwaConfig) {
  const key = newKey();
  const ttl = config.svidTtlSeconds ?? 300;
  const emit = eventPoster(config.eventsUrl, 'swa');
  const stats = { issued: 0, refused: 0 };

  return createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', 'http://swa');
      if (req.method === 'GET' && url.pathname === '/health') return sendJson(res, 200, { ok: true, simulated: true, service: 'idira-swa' });
      if (req.method === 'GET' && url.pathname === '/bundle') return sendJson(res, 200, { keys: [key.jwk] });
      if (req.method === 'GET' && url.pathname === '/admin/stats') return sendJson(res, 200, stats);
      if (req.method === 'POST' && url.pathname === '/svid') {
        const form = new URLSearchParams(await readBody(req));
        if (form.get('attestation') !== config.attestationSecret) {
          stats.refused++;
          return sendJson(res, 403, { error: 'not_attested' });
        }
        const spiffeId = form.get('spiffe_id') ?? '';
        const audience = form.get('audience') || config.defaultAudience;
        if (!spiffeId.startsWith(`spiffe://${config.trustDomain}/`) || !audience) return sendJson(res, 400, { error: 'invalid_request' });
        const t = now();
        const svid = signJwt(key, { iss: `spiffe://${config.trustDomain}`, sub: spiffeId, aud: audience, iat: t, exp: t + ttl, jti: random(12) });
        stats.issued++;
        emit('swa', `Idira SWA (simulated) vouched for ${spiffeId}`, { 'SPIFFE ID': spiffeId, audience, 'life seconds': String(ttl), 'SVID sha256': fp(svid) }, 'agent');
        return sendJson(res, 200, { svid, expires_in: ttl });
      }
      return sendJson(res, 404, { error: 'not_found' });
    } catch (error) {
      if (!res.headersSent) sendJson(res, 500, { error: 'server_error', error_description: String(error) });
    }
  });
}

if (isMain(import.meta.url)) {
  const env = process.env;
  const port = Number(env.SWA_PORT ?? '8797');
  createSwa({
    port,
    trustDomain: env.SWA_TRUST_DOMAIN ?? 'acme.test',
    attestationSecret: env.SWA_ATTESTATION_SECRET ?? random(16),
    defaultAudience: env.SWA_DEFAULT_AUDIENCE || undefined,
    eventsUrl: env.SAI_CONSOLE_EVENTS_URL || undefined,
  }).listen(port, '127.0.0.1', () => console.log(JSON.stringify({ event: 'listening', service: 'idira-swa', simulated: true, port })));
}
