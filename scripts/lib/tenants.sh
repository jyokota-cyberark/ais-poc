# Sourced by scripts/ais2-up.sh after scripts/lib/identity.sh. Adds MORE Idira Identity tenants beside the first one that identity.sh chose
# (the "default" tenant, unchanged). Nothing here runs when only one tenant is wanted.
#
# Which extra tenants:
#   IDIRA=sim   one extra SIMULATED tenant, "tenant-b" (its own port, secret and people), so the checks can cross two tenants.
#               Opt in with TENANTS=2 (default 1: the stack is exactly what it was).
#   real        the tenants listed after the first in IDIRA_TENANTS (.env.local), each with its own keys:
#                 IDIRA_TENANTS=tenant-a,tenant-b            the first is the default tenant (identity.sh's), the rest are extra
#                 IDIRA_TENANT_B_URL / _APP_ID / _CLIENT_ID / _CLIENT_SECRET / _STATEMENT_ISSUER   (id in upper case, dashes as _)
#               A missing value is reported by its key NAME only. Each tenant has its own statement key, certs/sai-statement-key-<id>.pem
#               (made on first start), so a statement signed for one tenant means nothing at another.
#
# Sets (empty when there are no extra tenants), all as EXPORTED environment variables so a secret is never put on a command line (it
# would show in the process list, and a secret may contain spaces or quotes):
#   EXTRA_TENANTS, DEFAULT_TENANT_ID
#   AIS_TENANTS, AIS_DEFAULT_TENANT, SAI_TENANT_<ID>_URL / _APP_ID / _CLIENT_ID / _CLIENT_SECRET / _STATEMENT_ISSUER / _STATEMENT_KEY_FILE
#       for Idira SAI (start it with `env` and these are inherited)
#   Vault__Tenants__<ID>__Issuer / __JwksUrl / __Audience     for the Token Module (<ID> upper case, dashes as _: a shell name cannot hold a dash)
# Needs: POC, SAI, val(), pick(), IDIRA_MODE, IDENTITY_URL, IDENTITY_APP_ID (identity.sh).

EXTRA_TENANTS=""
DEFAULT_TENANT_ID="${DEFAULT_TENANT_ID:-default}"

# the upper-case, underscore form of a tenant id, for key names
tenant_key() { printf '%s' "$1" | tr 'a-z-' 'A-Z_'; }

if [ "$IDIRA_MODE" = sim ]; then
  if [ "${TENANTS:-1}" -ge 2 ] 2>/dev/null; then
    EXTRA_TENANTS="tenant-b"
    DEFAULT_TENANT_ID="tenant-a"
    B_URL="http://localhost:$(val IDENTITY_B_PORT)"
    B_ID="$(val SIM_IDENTITY_B_SAI_CLIENT_ID)"; B_SECRET="$(val SIM_IDENTITY_B_SAI_CLIENT_SECRET)"
    B_ISSUER="$SAI/tenant-b"          # the name Idira SAI signs tenant B's statements under; the simulated Identity B expects it
    export AIS_TENANTS=tenant-b AIS_DEFAULT_TENANT=tenant-a
    export SAI_TENANT_TENANT_B_URL="$B_URL" SAI_TENANT_TENANT_B_APP_ID="$IDENTITY_APP_ID" SAI_TENANT_TENANT_B_CLIENT_ID="$B_ID" SAI_TENANT_TENANT_B_CLIENT_SECRET="$B_SECRET"
    export SAI_TENANT_TENANT_B_DIRECTORY=1 SAI_TENANT_TENANT_B_STATEMENT_ISSUER="$B_ISSUER"
    # The Token Module trusts tenant B's composites: issuer = B's app, audience = SAI's client id there, keys at B.
    export Vault__Tenants__TENANT_B__Issuer="$B_URL/$IDENTITY_APP_ID/" Vault__Tenants__TENANT_B__JwksUrl="$B_URL/OAuth2/Keys/$IDENTITY_APP_ID" Vault__Tenants__TENANT_B__Audience="$B_ID"
  fi
else
  ids="$(pick IDIRA_TENANTS)"
  first=1
  for id in $(printf '%s' "$ids" | tr ',' ' '); do
    id="$(printf '%s' "$id" | tr 'A-Z' 'a-z')"
    if [ "$first" = 1 ]; then first=0; DEFAULT_TENANT_ID="$id"; continue; fi     # the first tenant is identity.sh's: unchanged
    K="$(tenant_key "$id")"
    url="$(pick "IDIRA_${K}_URL")"; app="$(pick "IDIRA_${K}_APP_ID")"; app="${app:-AisSaiTokenExchange}"
    cid="$(pick "IDIRA_${K}_CLIENT_ID")"; sec="$(pick "IDIRA_${K}_CLIENT_SECRET")"
    iss="$(pick "IDIRA_${K}_STATEMENT_ISSUER")"; iss="${iss:-https://ais-probe.sai.test/$id}"
    missing=""
    [ -n "$url" ] || missing="$missing IDIRA_${K}_URL"
    [ -n "$cid" ] || missing="$missing IDIRA_${K}_CLIENT_ID"
    [ -n "$sec" ] || missing="$missing IDIRA_${K}_CLIENT_SECRET"
    if [ -n "$missing" ]; then
      echo "Tenant $id is listed in IDIRA_TENANTS but .env.local lacks:$missing  (see docs/ONBOARDING.md section 9.6)" >&2
      exit 1
    fi
    url="${url%/}"
    EXTRA_TENANTS="$EXTRA_TENANTS $id"
    export "SAI_TENANT_${K}_URL=$url" "SAI_TENANT_${K}_APP_ID=$app" "SAI_TENANT_${K}_CLIENT_ID=$cid" "SAI_TENANT_${K}_CLIENT_SECRET=$sec"
    export "SAI_TENANT_${K}_STATEMENT_ISSUER=$iss" "SAI_TENANT_${K}_STATEMENT_KEY_FILE=$POC/certs/sai-statement-key-$id.pem"
    # The composite a real tenant issues: iss = Idira SAI's app at that tenant, aud = SAI's client id there.
    export "Vault__Tenants__${K}__Issuer=$url/$app/" "Vault__Tenants__${K}__JwksUrl=$url/OAuth2/Keys/$app" "Vault__Tenants__${K}__Audience=$cid"
  done
  EXTRA_TENANTS="${EXTRA_TENANTS# }"
  if [ -n "$EXTRA_TENANTS" ]; then
    export AIS_TENANTS="$(printf '%s' "$EXTRA_TENANTS" | tr ' ' ',')" AIS_DEFAULT_TENANT="$DEFAULT_TENANT_ID"
  fi
fi
export EXTRA_TENANTS DEFAULT_TENANT_ID
