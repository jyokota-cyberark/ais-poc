# Sourced by the launchers. Chooses the Idira Identity that Idira SAI signs people in at and asks for the composite:
#
#   default      the REAL dev tenant (Jason's), through Idira SAI's confidential app there (AisSaiTokenExchange)
#   IDIRA=sim    the simulated Idira Identity (scripted checks: they fill a sign-in form the real tenant does not have)
#
# Real-tenant settings, read from the environment, then .env.local (values are never printed):
#   IDIRA_TENANTS                  tenant ids, comma separated; the FIRST is this default tenant (e.g. tenant-a,tenant-b)
#   IDIRA_<ID>_URL                 tenant base URL                     required
#   IDIRA_<ID>_APP_ID              Idira SAI's app id there            default AisSaiTokenExchange
#   IDIRA_<ID>_CLIENT_ID           its client id                       REQUIRED (.env.local)
#   IDIRA_<ID>_CLIENT_SECRET       its client secret                   REQUIRED (.env.local)
#   IDIRA_<ID>_STATEMENT_ISSUER    the trusted issuer URI there        default https://ais-probe.sai.test
#     <ID> is the tenant id in upper case (TENANT_A). The older names REAL_IDIRA_URL, IDIRA_SAI_APP_ID, IDIRA_SAI_CLIENT_ID,
#     IDIRA_SAI_CLIENT_SECRET and SAI_STATEMENT_ISSUER are still read when the per-tenant one is absent.
#   REAL_IDIRA_CA                  extra CA file for the tenant's TLS   optional (else the system's trust)
#   AIS_USER_GROUPS                groups per user for SAI Policy       e.g. maya@tenant-a.example.com:jira-writers (no groups API yet)
#
# Sets: IDIRA_MODE, IDENTITY_URL, IDENTITY_APP_ID, IDENTITY_CLIENT_ID, IDENTITY_CLIENT_SECRET, STATEMENT_ISSUER, STATEMENT_KEY_FILE,
# IDENTITY_DIRECTORY, IDENTITY_CA (a CA bundle for Node: the POC's CA plus the tenant's, when given).
# Needs: POC, val(), IDENTITY_PORT.

IDIRA_MODE="${IDIRA:-real}"
IDENTITY_NODE_OPTIONS=""
STATEMENT_KEY_FILE="$POC/certs/sai-statement-key.pem"
# The environment first, then .env.local. A missing setting is empty, not an error (the launchers run with pipefail).
pick() { local v="${!1:-}"; [ -n "$v" ] && { printf '%s' "$v"; return; }; val "$1" || true; }

if [ "$IDIRA_MODE" = sim ]; then
  IDENTITY_URL="http://localhost:$IDENTITY_PORT"
  IDENTITY_APP_ID="$(val SIM_IDENTITY_SAI_APP_ID)"
  IDENTITY_CLIENT_ID="$(val SIM_IDENTITY_SAI_CLIENT_ID)"
  IDENTITY_CLIENT_SECRET="$(val SIM_IDENTITY_SAI_CLIENT_SECRET)"
  STATEMENT_ISSUER=""          # Idira SAI's own address; the simulated Identity trusts its published keys
  STATEMENT_KEY_FILE=""
  IDENTITY_DIRECTORY=1
  IDENTITY_CA="$POC/certs/ca.pem"
else
  # The default tenant is the first one in IDIRA_TENANTS, and takes the same per-tenant keys as every other tenant (IDIRA_<ID>_URL ...).
  # The older unsuffixed names still work when the per-tenant one is absent, so an existing .env.local keeps working.
  DEFAULT_TENANT_KEY="$(pick IDIRA_TENANTS | cut -d, -f1 | tr -d ' ' | tr 'a-z-' 'A-Z_')"
  tpick() { local v=""; [ -n "$DEFAULT_TENANT_KEY" ] && v="$(pick "IDIRA_${DEFAULT_TENANT_KEY}_$1")"; [ -n "$v" ] || v="$(pick "$2")"; printf '%s' "$v"; }
  IDENTITY_URL="$(tpick URL REAL_IDIRA_URL)"; IDENTITY_URL="${IDENTITY_URL%/}"
  IDENTITY_APP_ID="$(tpick APP_ID IDIRA_SAI_APP_ID)"; IDENTITY_APP_ID="${IDENTITY_APP_ID:-AisSaiTokenExchange}"
  IDENTITY_CLIENT_ID="$(tpick CLIENT_ID IDIRA_SAI_CLIENT_ID)"
  IDENTITY_CLIENT_SECRET="$(tpick CLIENT_SECRET IDIRA_SAI_CLIENT_SECRET)"
  # The default tenant keeps the issuer name and key file it always had (https://ais-probe.sai.test, certs/sai-statement-key.pem), because
  # that key is already pasted into the tenant's trusted issuer. Only the extra tenants get a per-tenant issuer and key file.
  STATEMENT_ISSUER="$(tpick STATEMENT_ISSUER SAI_STATEMENT_ISSUER)"; STATEMENT_ISSUER="${STATEMENT_ISSUER:-https://ais-probe.sai.test}"
  IDENTITY_DIRECTORY=0
  missing=""
  [ -n "$IDENTITY_URL" ] || missing="$missing IDIRA_${DEFAULT_TENANT_KEY:-<ID>}_URL"
  _p="${DEFAULT_TENANT_KEY:+IDIRA_${DEFAULT_TENANT_KEY}_}"; _p="${_p:-IDIRA_SAI_}"
  [ -n "$IDENTITY_CLIENT_ID" ] || missing="$missing ${_p}CLIENT_ID"
  [ -n "$IDENTITY_CLIENT_SECRET" ] || missing="$missing ${_p}CLIENT_SECRET"
  if [ -n "$missing" ]; then
    echo "Real tenant mode needs, in .env.local:$missing  (the $IDENTITY_APP_ID app's client id and secret)." >&2
    echo "Or run the simulated Idira Identity instead: IDIRA=sim $0" >&2
    exit 1
  fi
  IDENTITY_CA="$POC/certs/ca.pem"
  # curl trusts the tenant through the macOS trust store; Node does not read it unless told to (Node 22.15+/23.8+).
  IDENTITY_NODE_OPTIONS="--use-system-ca"
  tenant_ca="$(pick REAL_IDIRA_CA)"
  if [ -n "$tenant_ca" ]; then
    [ -f "$tenant_ca" ] || { echo "REAL_IDIRA_CA names a file that does not exist" >&2; exit 1; }
    cat "$POC/certs/ca.pem" "$tenant_ca" > "$POC/certs/ca-with-tenant.pem"
    IDENTITY_CA="$POC/certs/ca-with-tenant.pem"
  fi
fi
export IDENTITY_NODE_OPTIONS IDIRA_MODE IDENTITY_URL IDENTITY_APP_ID STATEMENT_ISSUER STATEMENT_KEY_FILE IDENTITY_DIRECTORY IDENTITY_CA
