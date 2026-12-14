#!/usr/bin/env bash
# Run this AFTER someone has signed in at the REAL Idira tenant (through Claude Code, or the scripted agent), for the Okta-token
# route (Fake Jira). Not needed for Fake Wiki (Idira-trusted route) or with IDIRA=sim.
#
# Why: the real Idira Identity does not yet keep the federated IdP's refresh token at sign-in (design task 3, "I1"), so the Token
# Module holds no Okta token for the person and Fake Jira's first call is refused with "no IdP token is held for this user". This
# stands in for that one step: it asks Idira SAI who signed in (the tenant's issuer and the person's subject there, identifiers only),
# gets that person a refresh token from the simulated Okta, and files it in the Token Module under that identity. The sign-in was real.
#
#   scripts/after-signin.sh            every person who has signed in since Idira SAI started
#   scripts/after-signin.sh <email>    only that person (the tenant's user name, e.g. maya@tenant-a.example.com)
set -euo pipefail
POC="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="/opt/homebrew/opt/node@24/bin:$PATH"

NODE_EXTRA_CA_CERTS="$POC/certs/ca.pem" exec node --input-type=module - "$POC" "${1:-}" <<'EOF'
import fs from 'node:fs';
const [poc, only] = process.argv.slice(2);
const env = Object.fromEntries(fs.readFileSync(`${poc}/.env.local`, 'utf8').split('\n').filter((l) => l.includes('=')).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
const people = (await (await fetch(`http://localhost:${env.SAI_PORT}/admin/people`)).json()).people.filter((p) => !only || p.email === only);
if (!people.length) { console.error(`Nobody${only ? ` called ${only}` : ''} has signed in at Idira SAI yet. Sign in through the tool first, then run this again.`); process.exit(1); }
let failed = 0;
for (const p of people) {
  const okta = await fetch(`http://localhost:${env.OKTA_PORT}/federation/sign-in`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${env.OKTA_FEDERATION_SECRET}` }, body: JSON.stringify({ email: p.email, sub: p.sub }) });
  const { refresh_token: refreshToken } = await okta.json();
  if (!refreshToken) { console.error(`${p.email}: the simulated Okta gave no refresh token (${okta.status})`); failed++; continue; }
  const v = await fetch(`https://localhost:${env.VAULT_PORT}/v1/refresh-tokens`, { method: 'PUT', headers: { 'content-type': 'application/json', authorization: `Bearer ${env.VAULT_INGEST_TOKEN}` }, body: JSON.stringify({ issuer: p.issuer, sub: p.sub, refreshToken }) });
  console.log(`${p.email}: filed an Okta refresh token under ${p.issuer} / ${p.sub} -> HTTP ${v.status}`);
  if (!v.ok) failed++;
}
if (!failed) console.log('Fake Jira (Okta-token route) can be called now.');
process.exit(failed ? 1 : 0);
EOF
