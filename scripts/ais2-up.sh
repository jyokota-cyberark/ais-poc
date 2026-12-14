#!/usr/bin/env bash
# Starts the generic AIS stack: Idira SAI (simulated), Idira SWA and Okta (simulated), the Token Module, the SAI Broker, Fake Jira,
# Fake Wiki, and the gateway under test (Kong when GATEWAY=kong). Idira Identity is the REAL dev tenant; IDIRA=sim starts the
# simulated one instead (the scripted checks need it: see scripts/lib/identity.sh).
# NO Albus, NO MySQL, NO Redis: the point is that any gateway works without them.
#
#   scripts/ais2-up.sh                start everything, Idira Identity = the real tenant (GATEWAY=kong by default)
#   IDIRA=sim scripts/ais2-up.sh      the same with the simulated Idira Identity (for scripts/ais2-e2e.mjs)
#   scripts/ais2-up.sh --stop         stop the apps
#   scripts/ais2-up.sh --status       what is up
#
# Never pipe this script (`ais2-up.sh | tail`): the services inherit the pipe and the command hangs. Redirect to a file.
# Logs: /tmp/ais2-*.log. Secrets come from .env.local and are passed as environment variables; nothing here prints them.
set -euo pipefail
POC="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="/opt/homebrew/opt/node@24/bin:$PATH"
"$POC/scripts/init-local-secrets.sh" >/dev/null
# A fresh clone has no node_modules (git-ignored). Install each service's locked dependencies once, before the first start.
for d in sim-idp fake-jira broker; do
  if [ ! -x "$POC/$d/node_modules/.bin/tsx" ]; then
    printf '==> first run: installing %s dependencies (npm ci)\n' "$d"
    (cd "$POC/$d" && npm ci --no-audit --no-fund >"/tmp/ais2-npm-$d.log" 2>&1) || { echo "    FAIL npm ci in $d; see /tmp/ais2-npm-$d.log" >&2; exit 1; }
  fi
done
val() { grep -m1 "^$1=" "$POC/.env.local" | cut -d= -f2-; }
say() { printf '\n==> %s\n' "$*"; }
ok()  { printf '    ok   %s\n' "$*"; }
bad() { printf '    FAIL %s\n' "$*" >&2; }

SAI_PORT=$(val SAI_PORT); IDENTITY_PORT=$(val IDENTITY_PORT); OKTA_PORT=$(val OKTA_PORT); SWA_PORT=$(val SWA_PORT)
VAULT_PORT=$(val VAULT_PORT); FAKE_JIRA_PORT=$(val FAKE_JIRA_PORT); FAKE_WIKI_PORT=$(val FAKE_WIKI_PORT)
BROKER_PORT=$(val BROKER_PORT); KONG_PORT=$(val KONG_PORT)
# GitHub (vendor route): on when the GitHub App's client id and secret are in .env.local. Its tokens live in the Token Module
# (standing in for the Idira SAI Credential Store); the secret goes to the Token Module only.
#   GITHUB=fake   a stand-in GitHub (fake-jira/src/fake-github.ts, port 8802) for the automated demo check: no person, no real app.
GITHUB_MODE="${GITHUB:-real}"
GITHUB_WEB="https://github.com"; GITHUB_API="https://api.github.com"; FAKE_GITHUB_PORT=8802
if [ "$GITHUB_MODE" = fake ]; then
  GITHUB_CLIENT_ID="Iv-fake-github-app"; GITHUB_CLIENT_SECRET="$(openssl rand -hex 20)"
  GITHUB_WEB="http://localhost:$FAKE_GITHUB_PORT"; GITHUB_API="http://localhost:$FAKE_GITHUB_PORT"
else
  GITHUB_CLIENT_ID="$(val GITHUB_OAUTH_CLIENT_ID || true)"; GITHUB_CLIENT_SECRET="$(val GITHUB_OAUTH_CLIENT_SECRET || true)"
fi
GITHUB_MCP_PORT=""; [ -n "$GITHUB_CLIENT_ID" ] && [ -n "$GITHUB_CLIENT_SECRET" ] && GITHUB_MCP_PORT=8798
export GITHUB_MCP_PORT
GATEWAY="${GATEWAY:-kong}"
PORTS=(8798 "$FAKE_GITHUB_PORT" "$SAI_PORT" "$IDENTITY_PORT" "$(val IDENTITY_B_PORT)" "$OKTA_PORT" "$SWA_PORT" "$VAULT_PORT" "$FAKE_JIRA_PORT" "$FAKE_WIKI_PORT" "$BROKER_PORT")

healthy() { NODE_EXTRA_CA_CERTS="$POC/certs/ca.pem" node -e "fetch('$1',{signal:AbortSignal.timeout(4000)}).then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"; }
wait_for() { for _ in $(seq 1 90); do healthy "$1" && { ok "$2"; return 0; }; sleep 1; done; bad "$2 did not start; see /tmp/ais2-*.log"; return 1; }
start() { local dir=$1 log=$2; shift 2; (cd "$dir" && perl -MPOSIX -e 'POSIX::setsid(); exec @ARGV or die "exec: $!"' "$@" > "$log" 2>&1 < /dev/null &); }

mine() { ps -p "$1" -o command= | grep -qE "ais-poc|sim-idp|fake-jira|broker/src|Vault|tsx"; }
stop_ours() {
  for port in "${PORTS[@]}"; do
    pid=$(lsof -ti "tcp:$port" -sTCP:LISTEN 2>/dev/null | head -1 || true)
    [ -z "$pid" ] && continue
    if mine "$pid"; then kill "$pid" 2>/dev/null && echo "stopped port $port (pid $pid)"; else echo "port $port is held by another program (pid $pid); left alone" >&2; fi
  done
  docker rm -f ais2-kong >/dev/null 2>&1 && echo "stopped kong" || true
}

case "${1:-}" in
  --stop) stop_ours; exit 0 ;;
  --status)
    for pair in "idira sai (simulated):http://localhost:$SAI_PORT/health" "idira identity (simulated):http://localhost:$IDENTITY_PORT/health" "okta (simulated):http://localhost:$OKTA_PORT/health" "idira swa (simulated):http://localhost:$SWA_PORT/health" "token module (https):https://localhost:$VAULT_PORT/health" "sai broker (https):https://localhost:$BROKER_PORT/health" "fake jira:http://localhost:$FAKE_JIRA_PORT/health" "fake wiki:http://localhost:$FAKE_WIKI_PORT/health"; do
      if healthy "${pair#*:}"; then ok "${pair%%:*}"; else bad "${pair%%:*}"; fi
    done
    exit 0 ;;
  "") ;;
  *) echo "Usage: scripts/ais2-up.sh [--stop | --status]" >&2; exit 2 ;;
esac

# Refuse if something that is not ours holds a port; stop an earlier copy that is.
for port in "${PORTS[@]}"; do
  pid=$(lsof -ti "tcp:$port" -sTCP:LISTEN 2>/dev/null | head -1 || true)
  if [ -n "$pid" ] && ! mine "$pid"; then bad "port $port is held by another program (pid $pid); not touching it"; exit 1; fi
done
stop_ours >/dev/null 2>&1 || true
sleep 1

. "$POC/scripts/lib/identity.sh"
SAI="http://localhost:$SAI_PORT"; IDENTITY="$IDENTITY_URL"; OKTA="http://localhost:$OKTA_PORT"; SWA="http://localhost:$SWA_PORT"
. "$POC/scripts/lib/tenants.sh"      # more than one Idira Identity tenant (nothing happens unless TENANTS=2, or IDIRA_TENANTS lists more)
GW_THUMB="$(openssl x509 -in "$POC/certs/gateway.pem" -outform der | openssl dgst -sha256 -hex | awk '{print $NF}')"
AIRS_THUMB="$(openssl x509 -in "$POC/certs/airs-gateway.pem" -outform der | openssl dgst -sha256 -hex | awk '{print $NF}')"
BROKER_THUMB="$(openssl x509 -in "$POC/certs/broker.pem" -outform der | openssl dgst -sha256 -hex | awk '{print $NF}')"
MCP_BASE="$(val MCP_BASE_URL)"
TSX="$POC/sim-idp/node_modules/.bin/tsx"

say "AIS POC stack. Mode: Idira Identity = $([ "$IDIRA_MODE" = sim ] && echo "SIMULATED (stand-in, no real login)" || echo "the REAL dev tenant"), GitHub = $([ "$GITHUB_MODE" = fake ] && echo "STAND-IN (no real account)" || echo "the real GitHub App")"
cat <<INFO
    What this starts: everything an AI gateway needs behind it, in four steps. Nothing here needs Albus, MySQL or Redis.
      1  Idira's products, simulated: SWA (proves which program the agent is), Okta (a company IdP), Idira Identity (the person's
         sign-in; skipped in real-tenant mode), and Idira SAI (the agent's sign-in front, its approvals, registry and policy).
      2  The Token Module: the only place a person's real tokens live, encrypted, over mTLS.
      3  The MCP servers: Fake Jira, Fake Wiki, and a thin GitHub server when GitHub credentials exist.
      4  The SAI Broker: the one service every gateway asks "may this agent do this?". Then Kong (the first gateway).
    Logs are /tmp/ais2-*.log. Secrets and certificates were created for you on first run (.env.local, certs/) and are never printed.
INFO
TM_ISSUER="https://localhost:$VAULT_PORT/token-module"   # the name the Token Module signs Idira-trusted assertions under
say "1/4 The simulated products, one thin service each (Idira Identity: $([ "$IDIRA_MODE" = sim ] && echo simulated || echo "the REAL tenant $IDENTITY_URL, app $IDENTITY_APP_ID"))"
start "$POC/sim-idp" /tmp/ais2-swa.log env SWA_PORT="$SWA_PORT" SWA_ATTESTATION_SECRET="$(val SWA_ATTESTATION_SECRET)" \
  SWA_DEFAULT_AUDIENCE="$SAI/oauth2/token" "$TSX" src/swa.ts
wait_for "$SWA/health" "idira swa (SVIDs, trust bundle)"
start "$POC/sim-idp" /tmp/ais2-okta.log env OKTA_PORT="$OKTA_PORT" OKTA_ISSUER="$OKTA" \
  OKTA_VAULT_CLIENT_ID="$(val OKTA_VAULT_CLIENT_ID)" OKTA_VAULT_CLIENT_SECRET="$(val OKTA_VAULT_CLIENT_SECRET)" OKTA_RESOURCES=fake-jira \
  OKTA_FEDERATION_SECRET="$(val OKTA_FEDERATION_SECRET)" "$TSX" src/okta.ts
wait_for "$OKTA/health" "okta (the company IdP)"
if [ "$IDIRA_MODE" = sim ]; then
start "$POC/sim-idp" /tmp/ais2-identity.log env IDENTITY_PORT="$IDENTITY_PORT" IDENTITY_URL="$IDENTITY" NODE_EXTRA_CA_CERTS="$POC/certs/ca.pem" \
  IDENTITY_SAI_APP_ID="$(val SIM_IDENTITY_SAI_APP_ID)" IDENTITY_SAI_CLIENT_ID="$(val SIM_IDENTITY_SAI_CLIENT_ID)" IDENTITY_SAI_CLIENT_SECRET="$(val SIM_IDENTITY_SAI_CLIENT_SECRET)" \
  IDENTITY_SAI_REDIRECT_URIS="$SAI/oauth2/callback" \
  IDENTITY_USERS="${POC_USER_EMAIL:-maya@acme.test},checks@acme.test" IDENTITY_USER_GROUPS="${AIS_USER_GROUPS:-}" \
  SAI_ISSUER="$SAI" SAI_JWKS_URL="$SAI/keys" SAI_IDENTITY_EVENTS_URL="$SAI/events/identity" \
  OKTA_URL="$OKTA" OKTA_FEDERATION_SECRET="$(val OKTA_FEDERATION_SECRET)" \
  VAULT_URL="https://localhost:$VAULT_PORT" VAULT_INGEST_TOKEN="$(val VAULT_INGEST_TOKEN)" \
  "$TSX" src/identity.ts
wait_for "$IDENTITY/health" "idira identity, simulated (people: sign-in, groups, the composite)"
if [ -n "$EXTRA_TENANTS" ]; then
  # Tenant B: its own people, its own app secret for Idira SAI, and it trusts Idira SAI's statements under tenant B's own issuer name.
  B_URL="http://localhost:$(val IDENTITY_B_PORT)"
  start "$POC/sim-idp" /tmp/ais2-identity-b.log env IDENTITY_PORT="$(val IDENTITY_B_PORT)" IDENTITY_URL="$B_URL" NODE_EXTRA_CA_CERTS="$POC/certs/ca.pem" \
    IDENTITY_SAI_APP_ID="$(val SIM_IDENTITY_SAI_APP_ID)" IDENTITY_SAI_CLIENT_ID="$(val SIM_IDENTITY_B_SAI_CLIENT_ID)" IDENTITY_SAI_CLIENT_SECRET="$(val SIM_IDENTITY_B_SAI_CLIENT_SECRET)" \
    IDENTITY_SAI_REDIRECT_URIS="$SAI/oauth2/callback" \
    IDENTITY_USERS="sam@tenantb.test,checks-b@tenantb.test" IDENTITY_USER_GROUPS="" \
    SAI_ISSUER="$SAI/tenant-b" SAI_JWKS_URL="$SAI/keys" SAI_IDENTITY_EVENTS_URL="$SAI/events/identity" \
    OKTA_URL="$OKTA" OKTA_FEDERATION_SECRET="$(val OKTA_FEDERATION_SECRET)" \
    VAULT_URL="https://localhost:$VAULT_PORT" VAULT_INGEST_TOKEN="$(val VAULT_INGEST_TOKEN)" \
    "$TSX" src/identity.ts
  wait_for "$B_URL/health" "idira identity B, simulated (a second tenant: its own people and secret)"
fi
fi
# Which gateways exist, and which tenant each serves (the address a gateway uses for a tenant says which tenant it is).
#   one tenant (the default): Kong and Prisma AIRS, each on its own address, all for the one tenant.
#   TENANTS=2 (simulated) or IDIRA_TENANTS naming two: Kong serves BOTH tenants (/mcp for the first, /mcp-b for the second: one gateway,
#   two tenants), Prisma AIRS serves the first tenant only.
SERVERS_LIST="fake-jira|fake-wiki${GITHUB_MCP_PORT:+|github}"
if [ -z "$EXTRA_TENANTS" ]; then
  GATEWAY_REGISTRY="$GW_THUMB:kong:$SERVERS_LIST,$AIRS_THUMB:prisma-airs:$SERVERS_LIST::https://localhost:$(val AIRS_GATEWAY_PORT)/ais"
else
  SECOND="${EXTRA_TENANTS%% *}"
  GATEWAY_REGISTRY="$GW_THUMB:kong:$SERVERS_LIST::$DEFAULT_TENANT_ID=$MCP_BASE;$SECOND=$MCP_BASE-b"
  GATEWAY_REGISTRY="$GATEWAY_REGISTRY,$AIRS_THUMB:prisma-airs:$SERVERS_LIST::$DEFAULT_TENANT_ID=https://localhost:$(val AIRS_GATEWAY_PORT)/ais"
fi
start "$POC/sim-idp" /tmp/ais2-sai.log env SAI_PORT="$SAI_PORT" SAI_URL="$SAI" NODE_EXTRA_CA_CERTS="$IDENTITY_CA" NODE_OPTIONS="$IDENTITY_NODE_OPTIONS" \
  IDENTITY_URL="$IDENTITY" IDENTITY_SAI_APP_ID="$IDENTITY_APP_ID" IDENTITY_SAI_CLIENT_ID="$IDENTITY_CLIENT_ID" IDENTITY_SAI_CLIENT_SECRET="$IDENTITY_CLIENT_SECRET" \
  IDENTITY_DIRECTORY="$IDENTITY_DIRECTORY" SAI_STATEMENT_ISSUER="$STATEMENT_ISSUER" SAI_STATEMENT_KEY_FILE="$STATEMENT_KEY_FILE" AIS_USER_GROUPS="${AIS_USER_GROUPS:-$(val AIS_USER_GROUPS)}" \
  SWA_BUNDLE_URL="$SWA/bundle" \
  AIS_AGENT_CLIENT_IDS="$(val IDIRA_SIGNIN_CLIENT_ID)" \
  AIS_SERVERS="fake-jira:okta_token:read write:Fake Jira,fake-wiki:idira_trusted:read write:Fake Wiki${GITHUB_MCP_PORT:+,github:vendor:read:GitHub}" \
  AIS_TOOLS="fake-jira:whoami=read|get_issue=read|update_issue=write,fake-wiki:whoami=read|get_issue=read|update_issue=write${GITHUB_MCP_PORT:+,github:whoami=read|list_repos=read|get_issue=read}" \
  ${GITHUB_MCP_PORT:+SAI_VENDORS="github|$GITHUB_WEB/login/oauth/authorize|$GITHUB_CLIENT_ID|"} \
  CREDENTIAL_STORE_URL="https://localhost:$VAULT_PORT" CREDENTIAL_STORE_TOKEN="$(val VAULT_INGEST_TOKEN)" \
  AIS_POLICY="*:read,jira-writers:read write" \
  AIS_RESOURCE_BASE="$MCP_BASE" AIS_BROKER_TOKEN="$(val AIS_BROKER_TOKEN)" \
  AIS_GATEWAYS="$GATEWAY_REGISTRY" \
  "$TSX" src/sai.ts
wait_for "$SAI/health" "idira sai (agents: sign-in front, registry, policy)"

say "2/4 The Token Module (Idira Identity Token Storage; also stands in for the Idira SAI Credential Store), .NET, mTLS"
start "$POC/vault/src/Vault" /tmp/ais2-vault.log env \
  ASPNETCORE_URLS="https://localhost:$VAULT_PORT" \
  Vault__TlsCertPath="$POC/certs/vault.pem" Vault__TlsKeyPath="$POC/certs/vault-key.pem" Vault__ClientCaPath="$POC/certs/ca.pem" \
  Vault__GatewayCertThumbprint="$BROKER_THUMB" \
  Vault__EncryptionKey="$(val VAULT_ENCRYPTION_KEY)" Vault__IngestToken="$(val VAULT_INGEST_TOKEN)" \
  Vault__IdiraIssuer="$IDENTITY/$IDENTITY_APP_ID/" Vault__IdiraJwksUrl="$IDENTITY/OAuth2/Keys/$IDENTITY_APP_ID" Vault__SaiRegistryUrl="$SAI/sai/registry" \
  Vault__AssertionIssuer="$TM_ISSUER" \
  Vault__TrustedAs__fake-wiki__TokenUrl="http://localhost:$FAKE_WIKI_PORT/token" Vault__TrustedAs__fake-wiki__Audience="http://localhost:$FAKE_WIKI_PORT" \
  Vault__Audience="$IDENTITY_CLIENT_ID" Vault__StorePath="$POC/data/vault-ais2.json" \
  Vault__IdpTokenUrl="$OKTA/token" Vault__IdpClientId="$(val OKTA_VAULT_CLIENT_ID)" Vault__IdpClientSecret="$(val OKTA_VAULT_CLIENT_SECRET)" \
  ${GITHUB_MCP_PORT:+Vault__Vendor__github__TokenUrl=$GITHUB_WEB/login/oauth/access_token Vault__Vendor__github__ClientId="$GITHUB_CLIENT_ID" Vault__Vendor__github__ClientSecret="$GITHUB_CLIENT_SECRET" Vault__Vendor__github__RedirectUris="$SAI/vendor/callback/github" Vault__Vendor__github__RevokeUrl="$GITHUB_API/applications/$GITHUB_CLIENT_ID/grant"} \
  dotnet run --no-launch-profile
wait_for "https://localhost:$VAULT_PORT/health" "token module"

say "3/4 Fake Jira (Okta-token route) and Fake Wiki (Idira-trusted route)"
start "$POC/fake-jira" /tmp/ais2-fake-jira.log env \
  FAKE_JIRA_PORT="$FAKE_JIRA_PORT" FAKE_JIRA_CLIENT_ID="$(val FAKE_JIRA_CLIENT_ID)" FAKE_JIRA_CLIENT_SECRET="$(val FAKE_JIRA_CLIENT_SECRET)" \
  FAKE_JIRA_IDP_ISSUER="$OKTA" FAKE_JIRA_IDP_JWKS_URL="$OKTA/keys" FAKE_JIRA_AUDIENCE=fake-jira \
  node_modules/.bin/tsx src/server.ts
wait_for "http://localhost:$FAKE_JIRA_PORT/health" "fake jira"
start "$POC/fake-jira" /tmp/ais2-fake-wiki.log env \
  NODE_EXTRA_CA_CERTS="$POC/certs/ca.pem" \
  FAKE_JIRA_PORT="$FAKE_WIKI_PORT" FAKE_JIRA_CLIENT_ID=fake-wiki-own FAKE_JIRA_CLIENT_SECRET="$(val FAKE_JIRA_CLIENT_SECRET)" \
 FAKE_JIRA_IDIRA_TRUSTED_ISSUER="$TM_ISSUER" FAKE_JIRA_IDIRA_TRUSTED_JWKS_URL="https://localhost:$VAULT_PORT/jwks" \
  FAKE_JIRA_AUDIENCE=fake-wiki \
  node_modules/.bin/tsx src/server.ts
wait_for "http://localhost:$FAKE_WIKI_PORT/health" "fake wiki"

if [ "$GITHUB_MODE" = fake ]; then
  start "$POC/fake-jira" /tmp/ais2-fake-github.log env FAKE_GITHUB_PORT="$FAKE_GITHUB_PORT" FAKE_GITHUB_CLIENT_ID="$GITHUB_CLIENT_ID" FAKE_GITHUB_CLIENT_SECRET="$GITHUB_CLIENT_SECRET" \
    node_modules/.bin/tsx src/fake-github.ts
  wait_for "http://localhost:$FAKE_GITHUB_PORT/health" "github: the STAND-IN (checks only; the live demo uses the real GitHub)"
fi
if [ -n "$GITHUB_MCP_PORT" ]; then
  start "$POC/fake-jira" /tmp/ais2-github-mcp.log env GITHUB_MCP_PORT="$GITHUB_MCP_PORT" GITHUB_API_URL="$GITHUB_API" node_modules/.bin/tsx src/github-mcp.ts
  wait_for "http://localhost:$GITHUB_MCP_PORT/health" "github mcp (thin; calls $GITHUB_API with the token the gateway gives it)"
else
  ok "github: off (put GITHUB_OAUTH_CLIENT_ID and GITHUB_OAUTH_CLIENT_SECRET in .env.local to turn it on)"
fi

say "4/4 SAI Broker (simulated), https, requires the gateway's client certificate"
start "$POC/broker" /tmp/ais2-broker.log env \
  BROKER_PORT="$BROKER_PORT" SAI_URL="$SAI" AIS_BROKER_TOKEN="$(val AIS_BROKER_TOKEN)" TOKEN_MODULE_URL="https://localhost:$VAULT_PORT" \
  BROKER_TLS_CERT="$POC/certs/broker.pem" BROKER_TLS_KEY="$POC/certs/broker-key.pem" BROKER_TLS_CA="$POC/certs/ca.pem" \
  BROKER_RECORD_CALLS=1 BROKER_MAX_CACHE_SECONDS="${BROKER_MAX_CACHE_SECONDS:-300}" \
  node_modules/.bin/tsx src/server.ts
wait_for "https://localhost:$BROKER_PORT/health" "sai broker"

say "Gateway: $GATEWAY"
if [ "$GATEWAY" = kong ] && [ -x "$POC/scripts/kong-up.sh" ]; then KONG_TENANT_B="${EXTRA_TENANTS:+1}" "$POC/scripts/kong-up.sh" || exit 1
else ok "no gateway started (set GATEWAY=kong once scripts/kong-up.sh exists)"; fi

say "Ready. What is running, and what each part is for"
row() { printf '    %-5s %-26s %s\n' "$1" "$2" "$3"; }
row PORT PART "WHAT IT IS"
row "$SAI_PORT" "Idira SAI (simulated)" "the AI agent's authorization server: sign-in front, approvals, registry, policy"
row "$IDENTITY_PORT" "Idira Identity" "where the PERSON signs in and the signed composite comes from ($([ "$IDIRA_MODE" = sim ] && echo "simulated here" || echo "the real tenant $IDENTITY_URL, app $IDENTITY_APP_ID"))"
row "$SWA_PORT" "Idira SWA (simulated)" "proves which program an agent is (SVIDs)"
row "$OKTA_PORT" "Okta (simulated)" "the company IdP behind the Okta-token route"
row "$VAULT_PORT" "Token Module" "holds the real tokens, encrypted. Gateways and agents never see them"
row "$BROKER_PORT" "SAI Broker" "the one call every gateway makes per MCP request: https://localhost:$BROKER_PORT/v1/token"
row "$FAKE_JIRA_PORT" "Fake Jira" "MCP server, Okta-token route (answers with the user only)"
row "$FAKE_WIKI_PORT" "Fake Wiki" "MCP server, Idira-trusted route (answers with the user AND the agent)"
[ -n "$GITHUB_MCP_PORT" ] && row "$GITHUB_MCP_PORT" "GitHub MCP (thin)" "MCP server for GitHub (vendor route); calls $GITHUB_API with the token the gateway hands it"
[ "$GATEWAY" = kong ] && row "$KONG_PORT" "Kong" "gateway 1 of 2: https://localhost:$KONG_PORT/mcp/<server>"
cat <<EOF

    Idira SAI's sign-in address: $SAI/.well-known/oauth-authorization-server
    Gateway 2, Prisma AIRS (the product's own gateway), is started separately:
      GITHUB_MCP_PORT=${GITHUB_MCP_PORT:-8798} scripts/airs-gateway-up.sh
    Then prove both behave the same:   node scripts/ais2-e2e.mjs --gateway kong ; node scripts/ais2-e2e.mjs --gateway prisma-airs
    The two web pages (demo 8801, portal 8800):   scripts/portals-up.sh      (they are not started by this script)
    Status:   scripts/ais2-up.sh --status        Stop everything:   scripts/ais2-up.sh --stop
$([ "$IDIRA_MODE" = sim ] || echo "    After the first real sign-in, for the Okta-token route (Fake Jira): scripts/after-signin.sh")
EOF
