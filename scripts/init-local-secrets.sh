#!/usr/bin/env bash
# Creates or completes .env.local with random values for the POC's local-only secrets.
# Never prints them, and never overwrites a value that is already set.
# These are throwaway values for a local run. Real tenant values are added separately, by hand.
set -euo pipefail
cd "$(dirname "$0")/.."
file=.env.local
umask 077
touch "$file"

set_if_missing() {
  local key=$1 value=$2
  if ! grep -q "^${key}=" "$file"; then
    echo "${key}=${value}" >> "$file"
    echo "added ${key}"
  fi
}

# Ports
set_if_missing FAKE_JIRA_PORT 8790
set_if_missing FAKE_WIKI_PORT 8793
set_if_missing VAULT_PORT 8791

# Fake Jira keeps its own OAuth client for the older routes; the company-login route does not use them.
set_if_missing FAKE_JIRA_CLIENT_ID ais-poc-connector
set_if_missing FAKE_JIRA_CLIENT_SECRET "$(openssl rand -hex 24)"

# Vault: encrypts refresh tokens at rest; the ingest token is what the simulated Idira presents to file one.
set_if_missing VAULT_ENCRYPTION_KEY "$(openssl rand -base64 32)"
set_if_missing VAULT_INGEST_TOKEN "$(openssl rand -hex 32)"

# Simulated Okta: the vault's own client at the IdP.
set_if_missing OKTA_VAULT_CLIENT_ID ais-vault
set_if_missing OKTA_VAULT_CLIENT_SECRET "$(openssl rand -hex 24)"

# Idira SAI: the AI tool's client id at the sign-in. The tool is a public PKCE client, so there is no secret.
set_if_missing IDIRA_SIGNIN_CLIENT_ID ais-agent-client

# SWA stand-in: only a program that knows this gets an SVID (real SWA attests the binary instead).
set_if_missing SWA_ATTESTATION_SECRET "$(openssl rand -hex 24)"

# mTLS: a local CA, the gateway's certificate (its client certificate to the Token Module, and its own
# HTTPS listener) and the Token Module's server certificate. Throwaway, local only, never committed (certs/ is git-ignored).
if [ ! -f certs/ca.pem ]; then
  mkdir -p certs && chmod 700 certs
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=AIS POC local CA" -keyout certs/ca-key.pem -out certs/ca.pem 2>/dev/null
  for who in gateway vault; do
    openssl req -newkey rsa:2048 -nodes -subj "/CN=ais-poc-$who" -keyout "certs/$who-key.pem" -out "certs/$who.csr" 2>/dev/null
    printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n' > "certs/$who.ext"
    openssl x509 -req -in "certs/$who.csr" -CA certs/ca.pem -CAkey certs/ca-key.pem -CAcreateserial -days 365 -extfile "certs/$who.ext" -out "certs/$who.pem" 2>/dev/null
    rm -f "certs/$who.csr" "certs/$who.ext"
  done
  chmod 600 certs/*-key.pem
  echo "added certs/ (local CA, gateway and Token Module certificates)"
fi


# ais-002: the SAI Broker. Its credential at Idira (a stand-in for mTLS between the two), its own port, and its own certificate
# (listener, and client certificate to the Token Module). The gateway certificate above is what the Broker authenticates callers by.
set_if_missing BROKER_PORT 8794
set_if_missing AIS_BROKER_TOKEN "$(openssl rand -hex 32)"
set_if_missing KONG_PORT 8000
set_if_missing MCP_BASE_URL "https://localhost:8000/mcp"
if [ ! -f certs/broker.pem ]; then
  openssl req -newkey rsa:2048 -nodes -subj "/CN=ais-poc-broker" -keyout certs/broker-key.pem -out certs/broker.csr 2>/dev/null
  printf 'subjectAltName=DNS:localhost,DNS:host.docker.internal,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n' > certs/broker.ext
  openssl x509 -req -in certs/broker.csr -CA certs/ca.pem -CAkey certs/ca-key.pem -CAcreateserial -days 365 -extfile certs/broker.ext -out certs/broker.pem 2>/dev/null
  rm -f certs/broker.csr certs/broker.ext
  chmod 600 certs/broker-key.pem
  echo "added certs/broker.pem (the SAI Broker's certificate)"
fi


# ais-002: the Prisma AIRS gateway gets its OWN certificate. The SAI Broker knows a gateway only by its certificate, so two gateways
# must not share one. Kong uses certs/gateway.pem; the enterprise gateway uses certs/airs-gateway.pem.
set_if_missing AIRS_GATEWAY_PORT 8788
if [ ! -f certs/airs-gateway.pem ]; then
  openssl req -newkey rsa:2048 -nodes -subj "/CN=ais-poc-airs-gateway" -keyout certs/airs-gateway-key.pem -out certs/airs-gateway.csr 2>/dev/null
  printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n' > certs/airs-gateway.ext
  openssl x509 -req -in certs/airs-gateway.csr -CA certs/ca.pem -CAkey certs/ca-key.pem -CAcreateserial -days 365 -extfile certs/airs-gateway.ext -out certs/airs-gateway.pem 2>/dev/null
  rm -f certs/airs-gateway.csr certs/airs-gateway.ext
  chmod 600 certs/airs-gateway-key.pem
  echo "added certs/airs-gateway.pem (the Prisma AIRS gateway's own certificate)"
fi


# The simulated Idira products, as separate thin services: Idira SAI keeps port 8792 (the agent's sign-in address), Idira Identity,
# Okta and Idira SWA get their own. Idira SAI is a confidential client at Idira Identity; Okta's back channel has its own secret.
set_if_missing SAI_PORT "$(grep '^SIM_IDP_PORT=' "$file" | cut -d= -f2)"
set_if_missing IDENTITY_PORT 8795
set_if_missing OKTA_PORT 8796
set_if_missing SWA_PORT 8797
# SIMULATED Idira Identity only (IDIRA=sim): Idira SAI's app there. Not the real tenant's, which are IDIRA_SAI_CLIENT_ID/_SECRET.
# Earlier versions called these IDENTITY_SAI_*: rename in place, keeping the values (never printed).
for k in APP_ID CLIENT_ID CLIENT_SECRET; do
  if grep -q "^IDENTITY_SAI_${k}=" "$file" && ! grep -q "^SIM_IDENTITY_SAI_${k}=" "$file"; then
    sed -i '' "s/^IDENTITY_SAI_${k}=/SIM_IDENTITY_SAI_${k}=/" "$file" && echo "renamed IDENTITY_SAI_${k} to SIM_IDENTITY_SAI_${k}"
  fi
done
set_if_missing SIM_IDENTITY_SAI_APP_ID AisSai
set_if_missing SIM_IDENTITY_SAI_CLIENT_ID idira-sai
set_if_missing SIM_IDENTITY_SAI_CLIENT_SECRET "$(openssl rand -hex 24)"
set_if_missing OKTA_FEDERATION_SECRET "$(openssl rand -hex 24)"
# A SECOND simulated Idira Identity tenant (IDIRA=sim, scripts/ais2-up.sh): its own port and its own app secret for Idira SAI, so a
# test can prove one tenant's secret and people mean nothing at the other. Tenant ids: SIM_TENANT_A (the default, port IDENTITY_PORT)
# and SIM_TENANT_B.
set_if_missing IDENTITY_B_PORT 8809
set_if_missing SIM_IDENTITY_B_SAI_CLIENT_ID idira-sai-b
set_if_missing SIM_IDENTITY_B_SAI_CLIENT_SECRET "$(openssl rand -hex 24)"

echo "$file ready (values not shown)"
