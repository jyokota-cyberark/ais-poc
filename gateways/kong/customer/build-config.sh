#!/usr/bin/env bash
# Builds the Kong declarative configuration that streams the AIS adapter into a stock Kong Gateway.
# No custom image, no plugin files on the gateway: the plugin travels inside this one configuration file.
#
#   AIS_BROKER_URL=https://broker.example.com/v1/token \
#   AIS_IDP_URL=https://idira.example.com/ais \
#   AIS_PUBLIC_BASE=https://gateway.example.com/mcp \
#   AIS_CLIENT_CERT=./gateway.pem AIS_CLIENT_KEY=./gateway-key.pem \
#   AIS_SERVERS="jira=https://jira-mcp.internal/mcp,wiki=https://wiki-mcp.internal/mcp" \
#   ./build-config.sh kong.yml
#
# AIS_SERVERS is slug=upstream-url, comma separated. Each becomes https://<AIS_PUBLIC_BASE>/<slug> for your AI agents.
# The output contains the gateway's private key (it is plugin configuration). The script writes it with mode 600. Keep kong.yml
# private and never commit it.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
need() { [ -n "${!1:-}" ] || { echo "$1 is required (see the comments at the top of this script)" >&2; exit 2; }; }
for v in AIS_BROKER_URL AIS_IDP_URL AIS_PUBLIC_BASE AIS_CLIENT_CERT AIS_CLIENT_KEY AIS_SERVERS; do need "$v"; done
[ -r "$AIS_CLIENT_CERT" ] && [ -r "$AIS_CLIENT_KEY" ] || { echo "cannot read the certificate or key" >&2; exit 2; }
ind() { sed "s/^\(.\)/$1\1/"; }   # indent non-empty lines
out="${1:-}"; [ -n "$out" ] || { echo "usage: $0 <output-file>   (see the settings at the top of this script)" >&2; exit 2; }
[ ! -e "$out" ] || { echo "$out already exists; remove it first (it holds a private key, so it is never overwritten silently)" >&2; exit 2; }

# Check every server BEFORE writing anything, so a mistake never leaves a half-written file.
IFS=',' read -ra pairs <<< "$AIS_SERVERS"
for pair in "${pairs[@]}"; do
  slug="${pair%%=*}"; up="${pair#*=}"
  [[ "$pair" == *=* && "$slug" =~ ^[a-z0-9-]+$ ]] || { echo "bad entry '$pair': expected slug=url with a lower-case slug (letters, digits, -)" >&2; exit 2; }
  [[ "$up" =~ ^https?://[^[:space:]]+$ ]] || { echo "bad upstream url for '$slug': $up" >&2; exit 2; }
done
case "$AIS_BROKER_URL" in https://*) ;; *) echo "AIS_BROKER_URL must be https:// (the gateway authenticates to it with a certificate)" >&2; exit 2;; esac

tmp="$(umask 077; mktemp "${out}.XXXXXX")"
trap 'rm -f "$tmp"' EXIT
{
  echo '_format_version: "3.0"'
  echo 'custom_plugins:'
  echo '  - name: ais-broker'
  echo '    schema: |';  ind '      ' < "$here/ais-broker.schema.lua"
  echo '    handler: |'; ind '      ' < "$here/ais-broker.handler.lua"
  echo 'services:'
  for pair in "${pairs[@]}"; do
    slug="${pair%%=*}"; up="${pair#*=}"
    cat <<YML
  - name: mcp-$slug
    url: $up
    routes:
      - name: mcp-$slug
        paths: ["/mcp/$slug"]
        strip_path: true
        request_buffering: true
        response_buffering: false
    plugins:
      - name: ais-broker
        config:
          resource: "$AIS_PUBLIC_BASE/$slug"
          metadata_url: "$AIS_PUBLIC_BASE/.well-known/oauth-protected-resource/$slug"
          broker_url: "$AIS_BROKER_URL"
          max_cache_ttl: 300
          client_cert: |
YML
    ind '            ' < "$AIS_CLIENT_CERT"
    echo '          client_key: |'
    ind '            ' < "$AIS_CLIENT_KEY"
    cat <<YML
  - name: prm-$slug
    url: http://localhost
    routes:
      - name: prm-$slug
        paths: ["/mcp/.well-known/oauth-protected-resource/$slug", "/.well-known/oauth-protected-resource/mcp/$slug", "/.well-known/oauth-protected-resource/$slug"]
    plugins:
      - name: request-termination
        config:
          status_code: 200
          content_type: application/json
          body: '{"resource":"$AIS_PUBLIC_BASE/$slug","authorization_servers":["$AIS_IDP_URL"],"bearer_methods_supported":["header"]}'
YML
  done
} > "$tmp"
mv "$tmp" "$out"; trap - EXIT
echo "wrote $out (mode $(stat -f %Lp "$out" 2>/dev/null || stat -c %a "$out")) for ${#pairs[@]} server(s). It contains the gateway's private key: keep it private."
