#!/usr/bin/env bash
# Offline test of scripts/lib/tenants.sh: made-up values only, no .env.local, no services. Prints key NAMES, never values.
set -u
POC="$(cd "$(dirname "$0")/.." && pwd)"
fail=0
check() { if eval "$2"; then echo "  ok   $1"; else echo "  FAIL $1"; fail=1; fi; }

# --- simulated, two tenants
out="$(bash -c '
  POC="'"$POC"'"; SAI=http://localhost:8792; IDIRA_MODE=sim; TENANTS=2; IDENTITY_APP_ID=AisSai
  val() { case "$1" in IDENTITY_B_PORT) echo 8809;; SIM_IDENTITY_B_SAI_CLIENT_ID) echo idira-sai-b;; SIM_IDENTITY_B_SAI_CLIENT_SECRET) echo "s3cr et=with \"odd\" chars";; esac; }
  pick() { echo ""; }
  . "$POC/scripts/lib/tenants.sh"
  echo "extra=$EXTRA_TENANTS default=$DEFAULT_TENANT_ID"
  echo "secret_intact=$([ "$SAI_TENANT_TENANT_B_CLIENT_SECRET" = "s3cr et=with \"odd\" chars" ] && echo yes || echo no)"
  env | grep -E "^(AIS_TENANTS|AIS_DEFAULT_TENANT|SAI_TENANT_|Vault__Tenants)" | sed "s/=.*//" | sort
')"
echo "simulated, TENANTS=2:"
check "tenant-b is the extra tenant, tenant-a the default" 'echo "$out" | grep -q "extra=tenant-b default=tenant-a"'
check "a secret with spaces, quotes and = survives intact" 'echo "$out" | grep -q "secret_intact=yes"'
check "Idira SAI is told the tenant list and the default" 'echo "$out" | grep -q "^AIS_TENANTS$" && echo "$out" | grep -q "^AIS_DEFAULT_TENANT$"'
check "Idira SAI gets tenant B's url, client id and secret" 'for k in URL CLIENT_ID CLIENT_SECRET; do echo "$out" | grep -q "^SAI_TENANT_TENANT_B_$k$" || exit 1; done'
check "the Token Module is told tenant B's issuer, keys and audience" 'for k in Issuer JwksUrl Audience; do echo "$out" | grep -q "^Vault__Tenants__TENANT_B__$k$" || exit 1; done'

# --- simulated, one tenant (the default): nothing is added
out1="$(bash -c '
  POC="'"$POC"'"; SAI=http://localhost:8792; IDIRA_MODE=sim; IDENTITY_APP_ID=AisSai
  val() { echo x; }; pick() { echo ""; }
  . "$POC/scripts/lib/tenants.sh"
  echo "extra=[$EXTRA_TENANTS]"; env | grep -cE "^(AIS_TENANTS|SAI_TENANT_|Vault__Tenants)"
')"
echo "simulated, one tenant:"
check "nothing is added" 'echo "$out1" | grep -q "extra=\[\]" && [ "$(echo "$out1" | tail -1)" = 0 ]'

# --- real tenants from IDIRA_TENANTS
out2="$(bash -c '
  POC="'"$POC"'"; SAI=http://localhost:8792; IDIRA_MODE=real; IDENTITY_APP_ID=AisSaiTokenExchange
  val() { :; }
  pick() { case "$1" in IDIRA_TENANTS) echo "tenant-a,tenant-b";; IDIRA_TENANT_B_URL) echo "https://tenant-b.example/";; IDIRA_TENANT_B_CLIENT_ID) echo cid-two;; IDIRA_TENANT_B_CLIENT_SECRET) echo sec-two;; esac; }
  . "$POC/scripts/lib/tenants.sh"
  echo "extra=$EXTRA_TENANTS default=$DEFAULT_TENANT_ID"
  echo "issuer=$Vault__Tenants__TENANT_B__Issuer"
  echo "keyfile=${SAI_TENANT_TENANT_B_STATEMENT_KEY_FILE##*/}"
  echo "stmtissuer=$SAI_TENANT_TENANT_B_STATEMENT_ISSUER"
')"
echo "real, IDIRA_TENANTS=tenant-a,tenant-b:"
check "the first tenant is the default, the second is extra" 'echo "$out2" | grep -q "extra=tenant-b default=tenant-a"'
check "the Token Module issuer is the second tenant's own app (trailing slash)" 'echo "$out2" | grep -q "issuer=https://tenant-b.example/AisSaiTokenExchange/"'
check "the second tenant has its own statement key file and issuer" 'echo "$out2" | grep -q "keyfile=sai-statement-key-tenant-b.pem" && echo "$out2" | grep -q "stmtissuer=https://ais-probe.sai.test/tenant-b"'

# --- a missing key is reported by NAME only
err="$(bash -c '
  POC="'"$POC"'"; SAI=http://localhost:8792; IDIRA_MODE=real; IDENTITY_APP_ID=AisSaiTokenExchange
  val() { :; }
  pick() { case "$1" in IDIRA_TENANTS) echo "tenant-a,tenant-b";; IDIRA_TENANT_B_URL) echo "https://tenant-b.example";; IDIRA_TENANT_B_CLIENT_ID) echo cid-two;; esac; }
  . "$POC/scripts/lib/tenants.sh"
' 2>&1 >/dev/null)"
echo "real, a secret missing:"
check "it fails and names the missing key" 'echo "$err" | grep -q "IDIRA_TENANT_B_CLIENT_SECRET"'
check "it does not print the values it did read" '! echo "$err" | grep -q "cid-two"'

# --- the default (first) tenant: scripts/lib/identity.sh reads IDIRA_<ID>_*, and still the older unsuffixed names
# (made-up values come in through the environment, which `pick` reads first; `val` is stubbed empty so no .env.local is touched)
id_run() { env -i PATH="$PATH" "$@" bash -c 'POC="'"$POC"'"; IDENTITY_PORT=8795; val() { :; }; . "$POC/scripts/lib/identity.sh"; echo "url=$IDENTITY_URL app=$IDENTITY_APP_ID cid=$IDENTITY_CLIENT_ID sec=$IDENTITY_CLIENT_SECRET iss=$STATEMENT_ISSUER"' 2>&1; }
echo "default tenant keys:"
o="$(id_run IDIRA_TENANTS=tenant-a,tenant-b IDIRA_TENANT_A_URL=https://abc.example/ IDIRA_TENANT_A_CLIENT_ID=cid-abc IDIRA_TENANT_A_CLIENT_SECRET=sec-abc)"
check "IDIRA_TENANT_A_* is read for the first tenant" 'echo "$o" | grep -q "url=https://abc.example app=AisSaiTokenExchange cid=cid-abc sec=sec-abc iss=https://ais-probe.sai.test$"'
o="$(id_run IDIRA_SAI_CLIENT_ID=old-id IDIRA_SAI_CLIENT_SECRET=old-sec REAL_IDIRA_URL=https://old.example)"
check "the older unsuffixed names still work (no IDIRA_TENANTS)" 'echo "$o" | grep -q "url=https://old.example app=AisSaiTokenExchange cid=old-id sec=old-sec"'
o="$(id_run IDIRA_TENANTS=tenant-a IDIRA_TENANT_A_URL=https://abc.example IDIRA_TENANT_A_CLIENT_ID=new-id IDIRA_SAI_CLIENT_ID=old-id IDIRA_TENANT_A_CLIENT_SECRET=new-sec)"
check "the per-tenant key wins over the older name" 'echo "$o" | grep -q "cid=new-id sec=new-sec"'
o="$(id_run IDIRA_TENANTS=tenant-a IDIRA_TENANT_A_URL=https://abc.example IDIRA_TENANT_A_CLIENT_ID=only-id)"
check "a missing key is named with the per-tenant name, not its value" 'echo "$o" | grep -q "IDIRA_TENANT_A_CLIENT_SECRET" && ! echo "$o" | grep -q "only-id"'
o="$(id_run IDIRA_TENANTS=tenant-a IDIRA_TENANT_A_CLIENT_ID=x IDIRA_TENANT_A_CLIENT_SECRET=y)"
check "there is no default tenant address: a missing URL is named" 'echo "$o" | grep -q "IDIRA_TENANT_A_URL"'
o="$(id_run)"
check "with nothing set, the error names the older key (a first-time reader sees one name)" 'echo "$o" | grep -q "IDIRA_SAI_CLIENT_ID"'

[ "$fail" = 0 ] && echo "all tenants.sh checks passed" || { echo "FAILED"; exit 1; }
