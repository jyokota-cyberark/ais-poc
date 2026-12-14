#!/usr/bin/env bash
# Starts Kong OSS 3.9.5 (DB-less) with the ais-broker plugin, in front of Fake Jira and Fake Wiki. Called by ais2-up.sh.
#   scripts/kong-up.sh            start (replaces an earlier copy)
#   scripts/kong-up.sh --stop     stop
# Kong runs in Docker and reaches the host's services through host.docker.internal. It listens on HTTPS (port KONG_PORT) so that
# an MCP client on the dev VM can use https://localhost:<port>, and it needs the local CA to verify the SAI Broker.
set -euo pipefail
POC="$(cd "$(dirname "$0")/.." && pwd)"
val() { grep -m1 "^$1=" "$POC/.env.local" | cut -d= -f2-; }
NAME=ais2-kong
if [ "${1:-}" = "--stop" ]; then docker rm -f "$NAME" >/dev/null 2>&1 && echo "stopped kong" || echo "kong not running"; exit 0; fi

KONG_PORT=$(val KONG_PORT); BROKER_PORT=$(val BROKER_PORT); FAKE_JIRA_PORT=$(val FAKE_JIRA_PORT); FAKE_WIKI_PORT=$(val FAKE_WIKI_PORT)
MCP_BASE=$(val MCP_BASE_URL)
CFG="$POC/gateways/kong/.generated"; mkdir -p "$CFG"

# Render the declarative config. One service + route + plugin per MCP server: this is how "the gateway maps a path to a resource URI"
# looks in Kong. The metadata route answers RFC 9728 statically and names Idira SAI as the authorization server.
SAI_PUBLIC="${SAI_PUBLIC_URL:-http://localhost:$(val SAI_PORT)}"   # Idira SAI: the agent's authorization server
{
cat <<YML
_format_version: "3.0"
services:
YML
# GitHub (vendor route) only when the thin GitHub MCP server runs: same plugin, same config, no adapter change.
SERVERS=("fake-jira:$FAKE_JIRA_PORT" "fake-wiki:$FAKE_WIKI_PORT")
[ -n "${GITHUB_MCP_PORT:-}" ] && SERVERS+=("github:$GITHUB_MCP_PORT")
render_servers() {
  local prefix="$1" base="$2" tag="$3" bare="$4" pair slug port extra
  for pair in "${SERVERS[@]}"; do
  slug="${pair%%:*}"; port="${pair##*:}"
  # The first tenant's metadata is also served at the bare /.well-known/... path (it always was); another tenant's is not.
  extra=""; [ -n "$bare" ] && extra=", \"/.well-known/oauth-protected-resource/$slug\""
  cat <<YML
  - name: mcp$tag-$slug
    url: http://host.docker.internal:$port/mcp
    routes:
      - name: mcp$tag-$slug
        paths: ["$prefix/$slug"]
        strip_path: true
        request_buffering: true
        response_buffering: false
    plugins:
      - name: ais-broker
        config:
          resource: "$base/$slug"
          metadata_url: "$base/.well-known/oauth-protected-resource/$slug"
          broker_url: "https://host.docker.internal:$BROKER_PORT/v1/token"
          client_cert: /certs/gateway.pem
          client_key: /certs/gateway-key.pem
          max_cache_ttl: ${AIS_CACHE_TTL:-300}
  - name: prm$tag-$slug
    url: http://localhost
    routes:
      - name: prm$tag-$slug
        paths: ["$prefix/.well-known/oauth-protected-resource/$slug", "/.well-known/oauth-protected-resource$prefix/$slug"$extra]
    plugins:
      - name: request-termination
        config:
          status_code: 200
          content_type: application/json
          body: '{"resource":"$base/$slug","authorization_servers":["$SAI_PUBLIC"],"bearer_methods_supported":["header"]}'
YML
  done
}
# The first tenant's routes are exactly what they always were: /mcp/<server>, with the bare /.well-known/... path as well.
render_servers /mcp "$MCP_BASE" "" yes
# A second tenant on the SAME Kong (KONG_TENANT_B=1): its own address for every server, /mcp-b/<server>, so an address says which tenant.
if [ -n "${KONG_TENANT_B:-}" ]; then render_servers /mcp-b "${MCP_BASE}-b" "-b" ""; fi
cat <<YML
  - name: health
    url: http://localhost
    routes:
      - name: health
        paths: ["/health"]
    plugins:
      - name: request-termination
        config:
          status_code: 200
          content_type: application/json
          body: '{"ok":true,"service":"kong"}'
YML
} > "$CFG/kong.yml"

docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" --add-host host.docker.internal:host-gateway \
  -e KONG_DATABASE=off -e KONG_DECLARATIVE_CONFIG=/kong/kong.yml \
  -e KONG_PROXY_LISTEN="0.0.0.0:8443 ssl" -e KONG_ADMIN_LISTEN=off \
  -e KONG_SSL_CERT=/certs/gateway.pem -e KONG_SSL_CERT_KEY=/certs/gateway-key.pem \
  -e KONG_PLUGINS=bundled,ais-broker -e KONG_LUA_PACKAGE_PATH='/opt/custom/?.lua;;' \
  -e KONG_LUA_SSL_TRUSTED_CERTIFICATE=system,/certs/ca.pem \
  -e KONG_NGINX_HTTP_CLIENT_BODY_BUFFER_SIZE=1m -e KONG_NGINX_HTTP_CLIENT_MAX_BODY_SIZE=1m \
  -e KONG_LOG_LEVEL=notice -e KONG_PROXY_ACCESS_LOG=/dev/stdout -e KONG_PROXY_ERROR_LOG=/dev/stderr \
  -v "$CFG/kong.yml:/kong/kong.yml:ro" -v "${AIS_PLUGIN_DIR:-$POC/gateways/kong/plugin/kong}:/opt/custom/kong:ro" -v "$POC/certs:/certs:ro" \
  -p "$KONG_PORT:8443" kong:3.9.5 >/dev/null

for _ in $(seq 1 40); do
  if NODE_EXTRA_CA_CERTS="$POC/certs/ca.pem" node -e "fetch('https://localhost:$KONG_PORT/.well-known/oauth-protected-resource/fake-jira',{signal:AbortSignal.timeout(3000)}).then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"; then
    echo "    ok   kong (https://localhost:$KONG_PORT, plugin ais-broker)"; exit 0
  fi
  sleep 1
done
echo "    FAIL kong did not become ready; docker logs $NAME" >&2; docker logs "$NAME" 2>&1 | tail -15 >&2; exit 1
