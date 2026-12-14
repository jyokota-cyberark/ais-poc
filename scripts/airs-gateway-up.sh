#!/usr/bin/env bash
# Starts the Prisma AIRS gateway (gateway-enterprise-node) on the ais-002 contract: AIS servers go through the SAI Broker, NO Albus,
# MySQL or Redis. Called by ais2-up.sh.   scripts/airs-gateway-up.sh [--stop]
# Settings are passed as process environment, which overrides the gateway's own .env without reading it.
set -euo pipefail
POC="$(cd "$(dirname "$0")/.." && pwd)"
CODE="$(dirname "$POC")"
# The gateway checkout: a sibling of this repo by default (../gateway-enterprise-node), or AIRS_GATEWAY_DIR.
GATEWAY_DIR="${AIRS_GATEWAY_DIR:-$CODE/gateway-enterprise-node}"
[ -f "$GATEWAY_DIR/src/start-server.ts" ] || { echo "!! No gateway-enterprise-node checkout at $GATEWAY_DIR. Clone it next to this repo, or set AIRS_GATEWAY_DIR. See docs/ONBOARDING.md." >&2; exit 1; }
[ -f "$GATEWAY_DIR/src/mcp/middleware/aisBroker/routes.ts" ] || { echo "!! $GATEWAY_DIR has no AIS adapter (src/mcp/middleware/aisBroker). Check out the POC branch: git -C $GATEWAY_DIR switch poc/ais-minimal" >&2; exit 1; }
[ -d "$GATEWAY_DIR/node_modules" ] || { echo "!! $GATEWAY_DIR has no node_modules. Run: (cd $GATEWAY_DIR && npm ci)" >&2; exit 1; }
# Its own .env is optional: everything the AIS route needs is passed below. A fresh clone has none, and Node refuses a missing --env-file.
# TRUSTED_CUSTOM_HOSTS=localhost: the gateway's SSRF policy blocks loopback by default, and the POC's MCP servers run on localhost.
# This is the gateway's own local-dev allowlist (src/utils/safeDnsLookup.ts); it adds localhost and removes none of the other blocks.
ENV_FILE_ARG=""; [ -f "$GATEWAY_DIR/.env" ] && ENV_FILE_ARG="--env-file=.env"
export PATH="/opt/homebrew/opt/node@24/bin:$PATH"   # the gateway does not start on Node 26 (avsc uses SlowBuffer)
val() { grep -m1 "^$1=" "$POC/.env.local" | cut -d= -f2-; }
PORT=$(val AIRS_GATEWAY_PORT)
stop() {
  pid=$(lsof -ti "tcp:$PORT" -sTCP:LISTEN 2>/dev/null | head -1 || true)
  [ -z "$pid" ] && return 0
  if ps -p "$pid" -o command= | grep -q "start-server.ts --mcp-node" || lsof -a -p "$pid" -d cwd -Fn 2>/dev/null | grep -qF "n$GATEWAY_DIR"; then kill "$pid" && sleep 2 && echo "stopped the earlier AIRS gateway"; else echo "port $PORT is held by another program (pid $pid); not touching it" >&2; return 1; fi
}
[ "${1:-}" = "--stop" ] && { stop; exit 0; }

BRANCH="$(git -C "$GATEWAY_DIR" branch --show-current 2>/dev/null || true)"; COMMIT="$(git -C "$GATEWAY_DIR" rev-parse --short HEAD 2>/dev/null || true)"
say() { printf '\n==> %s\n' "$*"; }
say "Prisma AIRS gateway: the product's own gateway (gateway-enterprise-node) with the AIS adapter"
cat <<INFO
    What it is   The AI gateway an AI agent talks to. For each MCP request it asks the SAI Broker "may this person's agent do this?",
                 and forwards to the MCP server only if the answer is yes. It holds no passwords and no tokens of its own.
                 Kong does the same job with a 171-line Lua plugin; this is the same contract done in the gateway's own code.
    Runs from    $GATEWAY_DIR
                 branch ${BRANCH:-unknown} at ${COMMIT:-unknown}   (the POC branch is poc/ais-minimal)
    Not used     Albus, MySQL, Redis: the AIS route does not need them.
INFO
say "Stopping an earlier copy of this gateway, if one is running (a program that is not ours on the port is left alone)"
stop || exit 1

# This gateway's own address for each server (RFC 8707 resource): an AIS token is bound to the exact address the client connected to,
# so it works here and at no other gateway. Idira SAI is told the same base (scripts/ais2-up.sh, AIS_GATEWAYS).
MCP_BASE="https://localhost:$PORT/ais"
GEN="$POC/gateways/prisma-airs/.generated"; mkdir -p "$GEN"
SAI_PUBLIC="${SAI_PUBLIC_URL:-http://localhost:$(val SAI_PORT)}"   # Idira SAI: the agent's authorization server
# One entry per AIS server: where the gateway forwards, which resource the AIS access token is bound to, where the 401 points.
# GitHub (vendor route) only when the thin GitHub MCP server runs: same adapter, one more entry.
# Nobody should have to remember GITHUB_MCP_PORT: if it is not set, serve github when the thin GitHub MCP server is running on its port.
if [ -z "${GITHUB_MCP_PORT:-}" ] && lsof -ti "tcp:8798" -sTCP:LISTEN >/dev/null 2>&1; then
  GITHUB_MCP_PORT=8798; echo "    (the GitHub MCP server is running on 8798, so github is included)"
fi
GITHUB_ENTRY=""
[ -n "${GITHUB_MCP_PORT:-}" ] && GITHUB_ENTRY=",
  \"github\": { \"url\": \"http://localhost:$GITHUB_MCP_PORT/mcp\", \"resource\": \"$MCP_BASE/github\", \"metadata_url\": \"https://localhost:$PORT/ais/.well-known/oauth-protected-resource/github\" }"
cat > "$GEN/ais-servers.json" <<JSON
{ "servers": {
  "fake-jira": { "url": "http://localhost:$(val FAKE_JIRA_PORT)/mcp", "resource": "$MCP_BASE/fake-jira", "metadata_url": "https://localhost:$PORT/ais/.well-known/oauth-protected-resource/fake-jira" },
  "fake-wiki": { "url": "http://localhost:$(val FAKE_WIKI_PORT)/mcp", "resource": "$MCP_BASE/fake-wiki", "metadata_url": "https://localhost:$PORT/ais/.well-known/oauth-protected-resource/fake-wiki" }$GITHUB_ENTRY
} }
JSON
# RFC 9728 metadata for each server, served by the gateway's own static route (no Albus): names Idira SAI as the authorization server.
for slug in fake-jira fake-wiki ${GITHUB_MCP_PORT:+github}; do
  cat > "$GEN/prm-$slug.json" <<JSON
{"resource":"$MCP_BASE/$slug","authorization_servers":["$SAI_PUBLIC"],"bearer_methods_supported":["header"]}
JSON
done

say "MCP servers this gateway serves (written to $GEN/ais-servers.json)"
printf '    %-10s %-46s %s\n' "SERVER" "A CLIENT CONNECTS TO" "THE GATEWAY FORWARDS TO"
printf '    %-10s %-46s %s\n' "fake-jira" "https://localhost:$PORT/ais/fake-jira/mcp" "http://localhost:$(val FAKE_JIRA_PORT)/mcp   (stand-in Jira; the Okta-token route)"
printf '    %-10s %-46s %s\n' "fake-wiki" "https://localhost:$PORT/ais/fake-wiki/mcp" "http://localhost:$(val FAKE_WIKI_PORT)/mcp   (stand-in wiki; the Idira-trusted route)"
if [ -n "${GITHUB_MCP_PORT:-}" ]; then
  printf '    %-10s %-46s %s\n' "github" "https://localhost:$PORT/ais/github/mcp" "http://localhost:$GITHUB_MCP_PORT/mcp   (the thin GitHub MCP server; the vendor route)"
else
  printf '    %-10s %s\n' "github" "NOT registered: GITHUB_MCP_PORT is not set, so https://localhost:$PORT/ais/github/mcp will answer 404."
  printf '    %-10s %s\n' "" "To include it:  GITHUB_MCP_PORT=8798 scripts/airs-gateway-up.sh"
  if grep -q "^GITHUB_OAUTH_CLIENT_ID=." "$POC/.env.local" 2>/dev/null && ! [ "${GITHUB:-real}" = fake ]; then
    printf '    %-10s %s\n' "" "WARNING: .env.local has GitHub credentials, so the stack started a GitHub MCP server on 8798. You probably want it."
  fi
fi
cat <<INFO

    Every request here is checked against the SAI Broker:  https://localhost:$(val BROKER_PORT)/v1/token
    The gateway proves who it is with its own client certificate, certs/airs-gateway.pem. The Broker knows a gateway only by that
    certificate, which is why this gateway and Kong each have their own.
    Settings it was started with (all passed on the command line; its own .env is not needed):
      AIS_BROKER_URL, AIS_SERVERS_CONFIG_PATH, AIS_PRM_DIR   the adapter's switches: with AIS_BROKER_URL unset, none of this runs
      TLS_KEY_PATH, TLS_CERT_PATH, TLS_CA_PATH               its HTTPS listener and its client certificate to the Broker
      TRUSTED_CUSTOM_HOSTS=localhost                         lets it reach the MCP servers on localhost (its SSRF policy blocks loopback otherwise)
      AIS_CACHE_SECONDS=${AIS_CACHE_TTL:-300}                          how long an "allowed" answer is remembered (a refusal never is)
INFO
say "Starting it (log: /tmp/ais2-airs-gateway.log)"

(cd "$GATEWAY_DIR" && perl -MPOSIX -e 'POSIX::setsid(); exec @ARGV or die "exec: $!"' \
  env MCP_PORT="$PORT" MCP_GATEWAY_BASE_URL="https://localhost:$PORT" CACHE_STORE=memory \
      TRUSTED_CUSTOM_HOSTS=localhost \
      TLS_KEY_PATH="$POC/certs/airs-gateway-key.pem" TLS_CERT_PATH="$POC/certs/airs-gateway.pem" TLS_CA_PATH="$POC/certs/ca.pem" \
      NODE_EXTRA_CA_CERTS="$POC/certs/ca.pem" \
      AIS_BROKER_URL="https://localhost:$(val BROKER_PORT)/v1/token" AIS_SERVERS_CONFIG_PATH="$GEN/ais-servers.json" AIS_PRM_DIR="$GEN" \
      AIS_CACHE_SECONDS="${AIS_CACHE_TTL:-300}" \
      npx tsx $ENV_FILE_ARG src/start-server.ts --mcp-node > /tmp/ais2-airs-gateway.log 2>&1 < /dev/null &)

up=0
for _ in $(seq 1 90); do
  if NODE_EXTRA_CA_CERTS="$POC/certs/ca.pem" node -e "fetch('https://localhost:$PORT/health',{signal:AbortSignal.timeout(3000)}).then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"; then up=1; break; fi
  sleep 1
done
if [ "$up" != 1 ]; then
  echo "    FAIL the AIRS gateway did not start; see /tmp/ais2-airs-gateway.log" >&2; tail -12 /tmp/ais2-airs-gateway.log >&2; exit 1
fi
echo "    ok   it is up and answers /health at https://localhost:$PORT"

say "Self-check: does each server behave like an AIS server? (no sign-in needed for these two questions)"
SLUGS="fake-jira fake-wiki${GITHUB_MCP_PORT:+ github}"
if ! NODE_EXTRA_CA_CERTS="$POC/certs/ca.pem" node - "$PORT" "$(val SAI_PORT)" $SLUGS <<'JS'
const [port, saiPort, ...slugs] = process.argv.slice(2);
let bad = 0;
const line = (ok, text) => { console.log(`    ${ok ? 'ok  ' : 'FAIL'} ${text}`); if (!ok) bad++; };
for (const slug of slugs) {
  const base = `https://localhost:${port}/ais`;
  try {
    const prm = await (await fetch(`${base}/.well-known/oauth-protected-resource/${slug}`)).json();
    line(String(prm.authorization_servers?.[0] ?? '').endsWith(`:${saiPort}`), `${slug}: its sign-in metadata names Idira SAI (:${saiPort}) as the authorization server, not this gateway`);
    const r = await fetch(`${base}/${slug}/mcp`, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' }, body: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' });
    line(r.status === 401 && /resource_metadata/.test(r.headers.get('www-authenticate') ?? ''), `${slug}: a request with no token gets 401 and is told where to sign in (got ${r.status})`);
  } catch (e) { line(false, `${slug}: ${e.message}`); }
}
process.exit(bad ? 1 : 0);
JS
then echo "    FAIL a server did not behave as expected; see /tmp/ais2-airs-gateway.log" >&2; exit 1; fi

cat <<INFO

==> Ready: Prisma AIRS gateway at https://localhost:$PORT  (ais-002 adapter, no Albus)
    Run the same checks you run on Kong:   node scripts/ais2-e2e.mjs --gateway prisma-airs
    Open the demo page on this gateway:    http://localhost:8801/?gateway=prisma-airs   (start the pages: scripts/portals-up.sh)
    Add it to Claude Code (VM or laptop):  claude mcp add --transport http --client-id <IDIRA_SIGNIN_CLIENT_ID> --callback-port 8810 github-airs https://localhost:$PORT/ais/github/mcp
                                           (<IDIRA_SIGNIN_CLIENT_ID> is in .env.local, usually ais-agent-client: NOT the GitHub App's id)
    Its log:                               /tmp/ais2-airs-gateway.log
    Stop it:                               scripts/airs-gateway-up.sh --stop
INFO
