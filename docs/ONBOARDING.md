# Onboarding: run the AIS POC from nothing, with Prisma AIRS and Kong

For an engineer who has never seen this POC. Follow it top to bottom on a Mac; every command is meant to be copied as it is. At
the end you will have run the same automated checks against **Prisma AIRS** and **Kong**, both using the same Idira backend.

What you will run, all on your laptop:

```
AI agent ──▶ gateway (Prisma AIRS :8788 or Kong :8000) ──▶ SAI Broker :8794 ──▶ Idira SAI :8792, Token Module :8791
                         │                                                          │
                         └──────── forwards with the app token ─────▶ MCP server (Fake Jira, Fake Wiki, GitHub)
```

The gateway asks the SAI Broker once per MCP request. It never holds a person's credential and never sees Idira's tokens.
Contract: [broker-contract.md](broker-contract.md).

## 0. What is real here and what is not

| Part | In this POC |
|---|---|
| Prisma AIRS gateway | **Real product code** (`gateway-enterprise-node`), plus the AIS adapter (section 7) |
| Kong | **Real** Kong OSS 3.9.5 in Docker, plus a 171-line Lua plugin |
| Idira SAI, SAI Broker, Idira SWA, Okta | Simulated, in this repo |
| Token Module | New code (.NET 10), in this repo |
| Idira Identity (where the person signs in) | Simulated by default (`IDIRA=sim`); the real dev tenant is optional (section 9) |
| GitHub | A stand-in by default (`GITHUB=fake`); the real GitHub App is optional (section 9) |
| Albus, MySQL, Redis | **Not used.** The ais-002 route runs without them |

## 1. Install the tools (once)

| Tool | Version | Install |
|---|---|---|
| Git | any recent | `xcode-select --install` |
| Homebrew | any | <https://brew.sh> |
| Node.js | **24** exactly. The gateway does not start on Node 26, and the POC's own scripts refuse to run on it (see the table at the end) | `brew install node@24` |
| .NET SDK | **10** | `brew install --cask dotnet-sdk` |
| Docker Desktop | running | <https://www.docker.com/products/docker-desktop> (Kong runs in it) |
| OpenSSL | any (macOS ships one) | already there |
| Headless Chrome | for the browser checks only | `npx @puppeteer/browsers install chrome-headless-shell@stable` |

Node 24 is "keg-only": Homebrew does not put it on your `PATH`. Every command below that needs it starts with the `PATH` line in
section 4. Check:

```bash
/opt/homebrew/opt/node@24/bin/node -v     # v24.x
dotnet --version                          # 10.x
docker info --format '{{.ServerVersion}}' # any version: Docker is running
```

## 2. Get access (once)

You need read access to two repos. Ask the owner (Jason Yokota) to add you.

| Repo | Where | Branch |
|---|---|---|
| `airs-ais-poc` (this one) | `https://github.com/jyokota-cyberark/airs-ais-poc` | the default branch |
| `gateway-enterprise-node` (Prisma AIRS gateway) | `https://code.pan.run/airs/agent-gateway/backend/gateway-enterprise-node` | `poc/ais-minimal` (the owner has to push it first: it is not in the unchanged product) |

Kong needs only this repo. The Prisma AIRS half needs the second one, so without it you can still run everything except `--gateway prisma-airs`.

## 3. Clone both repos, side by side (once)

The POC's scripts look for the gateway **next to** this repo: `../gateway-enterprise-node`. Keep that layout, or set
`AIRS_GATEWAY_DIR` to wherever you cloned it.

```bash
mkdir -p ~/Code && cd ~/Code
git clone https://github.com/jyokota-cyberark/airs-ais-poc.git
git clone --branch poc/ais-minimal https://code.pan.run/airs/agent-gateway/backend/gateway-enterprise-node.git
```

Result:

```
~/Code/airs-ais-poc
~/Code/gateway-enterprise-node
```

## 4. Install the gateway's dependencies (once)

```bash
export PATH="/opt/homebrew/opt/node@24/bin:$PATH"
cd ~/Code/gateway-enterprise-node && npm ci
```

This is a large install: allow **10 to 15 minutes**. It needs no `.env` file: everything the AIS route needs is passed by the POC's
start script.

The POC's own Node dependencies (`sim-idp`, `fake-jira`, `broker`) install themselves the first time you start the stack.

## 5. Start the stack and the Prisma AIRS gateway

Run these in **one terminal**. The first start takes a few minutes (dependencies, the .NET build, the Kong image).

```bash
export PATH="/opt/homebrew/opt/node@24/bin:$PATH"
unset NODE_TLS_REJECT_UNAUTHORIZED
cd ~/Code/airs-ais-poc
export NODE_EXTRA_CA_CERTS=$PWD/certs/ca.pem

IDIRA=sim GITHUB=fake scripts/ais2-up.sh > /tmp/ais2-up.txt 2>&1; tail -8 /tmp/ais2-up.txt
GITHUB_MCP_PORT=8798 IDIRA=sim GITHUB=fake scripts/airs-gateway-up.sh
```

What happens on the first run, without you doing anything:

- `.env.local` is created with random local secrets, and `certs/` with a local CA and one certificate per component (each gateway
  gets its own: the SAI Broker knows a gateway only by its certificate). Neither is committed. Nothing is printed.
- `npm ci` runs in `sim-idp`, `fake-jira` and `broker`.

Expected last lines:

```
    ok   sai broker
...
    ok   prisma airs gateway (https://localhost:8788, ais-002 adapter, no Albus)
```

Two rules that will save you an hour:

- **Never pipe the start scripts** (`ais2-up.sh | tail`). The services inherit the pipe and the command hangs. Redirect to a file,
  as above.
- **`NODE_EXTRA_CA_CERTS` must point at `certs/ca.pem`** in any terminal that talks to the gateways: they are HTTPS with the local CA.

## 6. Prove it works: the same checks on both gateways

```bash
node scripts/ais2-e2e.mjs --gateway prisma-airs
node scripts/ais2-e2e.mjs --gateway kong
```

Each prints `ok` lines and ends with a count. **Both must pass the same checks, with no failures.** The script is identical for both; only the
gateway's address differs. Every claim is checked against the record of the component that owns it (the MCP server says who it
served, the SAI Broker says what it decided), not against what the script was told.

The full rehearsal, with the demo page driven in headless Chrome, every step on both gateways:

```bash
node scripts/demo-check.mjs --rehearsal     # under a minute, 35 checks
```

## 7. What Prisma AIRS had to change, exactly

The whole change is on branch `poc/ais-minimal`, **4 files, all new except one 4-line hook**:

```bash
cd ~/Code/gateway-enterprise-node && git diff --stat main poc/ais-minimal
```

| File | Lines | What it does |
|---|---|---|
| `src/mcp/middleware/aisBroker/index.ts` | 233 (198 code) | The adapter: one RFC 8693 call to the SAI Broker per MCP request, over mTLS; forward with the app token, or refuse. Caches allows only, never a deny. Reads the tool name from the JSON-RPC body. |
| `src/mcp/middleware/aisBroker/routes.ts` | 129 (109 code) | `/ais/:serverId/mcp` and its RFC 9728 metadata (names Idira SAI as the authorization server), for servers listed in `AIS_SERVERS_CONFIG_PATH`. |
| `src/mcp/mcp-index.ts` | +6 (4 code) | Mounts those routes when `AIS_BROKER_URL` is set. |
| `src/mcp/__tests__/unit/aisBrokerAdapter.test.ts` | 237 | 15 unit tests. |

**No existing gateway file changes behaviour.** The app token reaches the MCP server through the gateway's **existing** `headers`
auth type, and connection pooling is switched off with the **existing** per-server `disablePooling` flag. With `AIS_BROKER_URL`
unset, the gateway is exactly `main`.

For comparison, Kong's adapter is 171 lines of Lua (`gateways/kong/plugin/kong/plugins/ais-broker/`). Same contract, same job.

Settings the adapter reads (all passed by `scripts/airs-gateway-up.sh`):

| Variable | Meaning |
|---|---|
| `AIS_BROKER_URL` | The SAI Broker's token endpoint. Unset = the adapter is off. |
| `AIS_SERVERS_CONFIG_PATH` | JSON: each AIS server's upstream URL, resource URI and metadata URL. The resource URI is **this gateway's own address** for the server (`https://localhost:8788/ais/<server>`): see "One address per gateway" below. |
| `AIS_PRM_DIR` | Folder with each server's RFC 9728 metadata. |
| `AIS_CACHE_SECONDS` | Longest an allow is cached (300). |
| `TLS_KEY_PATH`, `TLS_CERT_PATH`, `TLS_CA_PATH` | The gateway's existing TLS settings: its HTTPS listener and its mTLS client certificate to the Broker. |
| `TRUSTED_CUSTOM_HOSTS=localhost` | The gateway's existing SSRF allowlist. Its SSRF policy blocks loopback by default, and the POC's MCP servers run on `localhost`. Without this every forward fails with "rejected by SSRF policy". Adds `localhost` only; every other block stays. |

### One address per gateway (what "resource" means here)

A person signs in for **one server at one gateway's address**. The address is the RFC 8707 `resource`, and the AIS access token Idira SAI
issues is bound to exactly that string:

- Kong's address for GitHub is `https://localhost:8000/mcp/github`. Prisma AIRS's is `https://localhost:8788/ais/github`. **No two gateways share an address.**
- A token for one is **refused at the other**, even for the same server. Prisma AIRS's own copy of this is the `resource` in its
  `ais-servers.json` and its protected-resource metadata.
- **Isolation rule:** being signed in through gateway A gives no access through gateway B; the person signs in again at B. Two things
  enforce it, and the checks test both: the Broker accepts a request only for an address **that calling gateway registered** (a gateway's
  certificate cannot redeem another gateway's address), and Idira SAI answers only when the token is **bound to that exact address**.
  `ais2-e2e.mjs` proves it for every pair of gateways; `sim-idp` has a test that no address is registered twice.
- The person's **GitHub connection is not per gateway**: it belongs to the person, the AI tool and the server, so one connection serves any
  number of gateways. Only the sign-in at Idira SAI is repeated when the tool goes to a second gateway.
- Each gateway tells Idira SAI its address when it registers: the `AIS_GATEWAYS` setting in `scripts/ais2-up.sh` is
  `thumbprint:name:servers[:email[:resource base]]`; a gateway with no base of its own uses the stack's (`MCP_BASE_URL`).
  A customer with several Kong gateways registers each with its own base.
- Claude Code (the MCP SDK) also checks that the metadata's `resource` matches the URL it connected to, so a gateway must publish its
  own address, not another gateway's. That is why Prisma AIRS needs its own base.

### What the AIS route does not run today

For AIS servers the adapter replaces the gateway's Albus-backed request chain, so these **do not run** on `/ais/...` requests:

- **Prisma AIRS guardrails** (`mcpHooksMiddleware`). They are resolved from the Albus control plane
  (`src/mcp/services/mcpGuardrailResolver.ts`).
- **The CIE user-access check** (`mcpUserAccessMiddleware`).
- **Albus token introspection and the control-plane server config** (`oauthMiddleware`, `hydrateContext`).

This is the "thin adapter" port, and it is the question for a product version: which of these AIS should keep, and where the
guardrail configuration would come from without Albus. Servers that are not AIS servers keep the full chain, unchanged.

## 8. Look at it: the two web pages

`ais2-up.sh` starts the services; the two pages you look at are separate, and one script starts both:

```bash
# the SAME mode as the stack you started in section 5 (stand-ins):
IDIRA=sim GITHUB=fake scripts/portals-up.sh
scripts/portals-up.sh --status      # is each page up, and which stack are they showing
scripts/portals-up.sh --stop
```

| Page | What it is |
|---|---|
| <http://localhost:8801> | **The demo page.** Ten steps on a map. Pick the gateway at the top (**Kong** or **Prisma AIRS**), press a step, watch the journey, read the evidence under it. Both gateways run the same ten steps. |
| <http://localhost:8800> | **The AIS portal.** What each component holds and decided. Leave it on **Activity**: one live timeline. **SAI Broker**, **Idira SAI**, **Stored tokens** and **Signed tokens** list what each part has; click a row and press **Reveal** for the real value. **Start over (everything)** forgets all sign-ins and tokens. |

Use `?gateway=prisma-airs` on either address to open on Prisma AIRS: <http://localhost:8801/?gateway=prisma-airs>.

With `IDIRA=sim GITHUB=fake` the demo page runs the sign-in steps itself (a scripted browser), so nobody has to log in. Without them
it uses the real tenant and real GitHub (section 9) and waits for a person.

### Check both pages automatically

```bash
node scripts/admin-check.mjs --fill     # the portal, in headless Chrome: 63 checks
node scripts/demo-check.mjs > /tmp/demo-check.txt 2>&1; tail -30 /tmp/demo-check.txt   # the demo page, both gateways: 43 checks
```

`demo-check.mjs` **takes over the shared ports and replaces the stack**: it starts its own stand-in stack, runs every step on both
gateways, then restarts the **live** stack (real tenant and real GitHub) and leaves the demo page on 8801 running. It needs the live
credentials in `.env.local` (section 9) for its second half; `node scripts/demo-check.mjs --rehearsal` runs only the stand-in half
(36 checks) and leaves the stand-in stack up. After it, run `scripts/portals-up.sh --status`: the portal on 8800 is not started by
the check, and it shows whichever stack is running, so restart it with `scripts/portals-up.sh` if it is down.

## 9. Optional: the real tenant (Idira Identity) and the real GitHub

Everything above ran on stand-ins. This section is only for signing in as a real person, or for using real GitHub from a real
Claude Code. It needs **admin access to an Idira Identity dev tenant** and a GitHub account. **Use a dev tenant only**: this
changes how that tenant mints tokens.

### 9.1 What the tenant does for the POC, in two sentences

Idira SAI signs the person in at one app on the tenant (an ordinary OpenID Connect login). It then asks the tenant, by RFC 8693
token exchange, to **mint one token that says "this person (`sub`), acting through this AI tool (`act`)"**: the composite. The
tenant will only name an AI tool as the actor if Idira SAI proves the statement with a key the tenant has been told to trust.

```
person ──sign in──▶ app "AisSaiTokenExchange" ──▶ Idira SAI keeps the person's access + refresh token
                                                        │
Idira SAI signs a 2-minute statement "the actor is spiffe://…"  with ITS OWN key
                                                        │  RFC 8693: subject_token = the person's token, actor_token = the statement
                                                        ▼
                     tenant checks: statement signed by the TRUSTED ISSUER's key? actor is a spiffe:// name? policy allows it?
                                                        ▼
                     composite: sub = the person, act = { sub: the AI tool }, 10 minutes, no refresh token
```

You configure four things on the tenant (9.2 to 9.5), then give three values to the POC (9.6). **The setting names below are the
Admin Portal's as measured on the 2026-12-02 dev tenant; the screens can differ by tenant version. If one is missing, stop and ask
the owner** (Jason Yokota): do not guess.

### 9.2 The app Idira SAI signs people in through, and exchanges at

Admin Portal (Identity Administration) → **Apps & Widgets → Web Apps → Add Web Apps**, a **Web - OpenID Connect** app:

| Setting | Value |
|---|---|
| Name | any, for example "AIS - Idira SAI Token Exchange" |
| **Application ID** | `AisSaiTokenExchange` (the POC's default; if you choose another, set `IDIRA_<ID>_APP_ID` in 9.6) |
| Client type | **Confidential** (it has a secret) |
| Redirect URI | `http://localhost:8792/oauth2/callback` |
| Grant types | **Authorization code** and **Refresh token** |
| **Token exchange** | **Enabled** for this app. Not in the standard sign-in settings: look for "Token Exchange allowed for this app" |
| **Token lifetime** | **10 minutes** (600 s). This app's lifetime becomes the composite's lifetime; without it the composite lives 5 hours |
| Who can use it | **Permissions**: add the demo user(s) who will sign in |

#### Generate the client secret (on the app's **Trust** tab, before you press Save)

The secret is made in the same app you are creating. The **Client Secrets** list on the Trust tab is required, so the app cannot be saved
until it has one. Measured on the dev tenant, from its screens:

1. On the app's **Trust** tab, under client authentication, choose **client secret** (not "none") and leave **Enforce PKCE** ticked (Idira SAI's sign-in to the tenant already sends a PKCE challenge, S256).
   (The Trust tab also shows the OpenID Connect **client id** and the tenant's endpoints: copy the client id for 9.6.)
2. In **Client Secrets** ("0 of 10 secrets used"), press **+ Generate New Secret**. A dialog **Generate New Client Secret** opens:

   | Field | Value |
   |---|---|
   | Description | required; anything, for example `ais-poc-local` |
   | Secret length | `32` (the default) |
   | Include special characters | leave ticked: the scripts read the secret as plain text, so any character is fine |
   | Enable Client Secret Expiry | ticked (the default). Choose **30 / 60 / 90 days**, or **Custom** and a date. A dev app can take 90 days; **put the date in your calendar**, because when it passes every sign-in fails until a new secret is made |

3. Press **Generate Secret**. The dialog's notice says it all: **the secret is displayed only once.** Copy it **immediately** into
   `.env.local` as `IDIRA_<ID>_CLIENT_SECRET` (9.6; `<ID>` is the tenant id in upper case, for example `IDIRA_tenant A_CLIENT_SECRET`), or into a password manager. Never paste it into chat, a ticket or a screenshot.
4. Finish the other settings above and press **Save**.

If you lose the secret, generate another (step 2) before the old one expires: the list holds up to 10, so the new one works while you
switch over, then you delete the old one. A wrong, expired or deleted secret makes the first sign-in fail at the tenant: Idira SAI's log
(`/tmp/ais2-sai.log`) and `curl -s http://localhost:8792/admin/refused` say what the tenant answered.

### 9.3 The trusted issuer: tell the tenant to trust Idira SAI's key

The tenant has to be able to check the statement Idira SAI signs. Idira SAI makes its own signing key the first time it starts
against the real tenant (`certs/sai-statement-key.pem`, mode 600, never leave this machine). The **public** half is written next to it.
**Each tenant has its own key**: the first (default) tenant's is `certs/sai-statement-key.pem`, a further tenant's is
`certs/sai-statement-key-<id>.pem`, and the public half is that file's name plus `.pub.pem` (`certs/sai-statement-key-tenant-b.pem.pub.pem`). A statement signed for one tenant means nothing at another. See 9.10.

```bash
cd ~/Code/airs-ais-poc
scripts/ais2-up.sh > /tmp/ais2-up.txt 2>&1     # real-tenant mode needs 9.6 first; or run it once with IDIRA=sim to create the key
cat certs/sai-statement-key.pem.pub.pem        # a PUBLIC key: safe to paste into the Admin Portal
```

Admin Portal → **Settings → Authentication → Other → External token issuers → Add** (steps: General details, Trust & cryptography, Human identity mapping). Domain topology: **Cross-domain (external)**, Active on:

| Setting | Value |
|---|---|
| Format | **Custom JWT** |
| Key | **static PEM**: paste the contents of `certs/sai-statement-key.pem.pub.pem` |
| **Issuer URI** | `https://ais-probe.sai.test` for the first (default) tenant; `https://ais-probe.sai.test/<id>` for each further tenant, for example `https://ais-probe.sai.test/tenant-b` (to use another name, set `IDIRA_<ID>_STATEMENT_ISSUER` in 9.6) |
| Human identity mapping | incoming external claim `sub`; mapped directory service "Any Directory Service"; local directory attribute **Name (login)**. The AI tool maps to no user, and that is allowed for an actor |

The issuer URI is only a name the statement and the tenant agree on; it need not resolve on the internet.

### 9.4 The token exchange policy: let an AI tool be the actor

This is the step the tenant's standard "Configure OAuth 2.0 Token Exchange" guide **leaves out**, and without it the exchange fails
with *"could not resolve the identity of the actor token"*. An AI tool is not a tenant user, so no user or group rule can match it.

Admin Portal → the app from 9.2 → **Token exchange** tab → tick **Enable token exchange** → **Add** a policy (the measured name: "AIS probe - SAI vouches for agent"). The policy editor has six steps: Basics, Token sources, Subjects, **Actors**, Scopes, Audience:

| Setting | Value |
|---|---|
| Token sources: allowed issuers | **both** the internal app `AisSaiTokenExchange` (the person's token comes from it) **and** the trusted issuer `https://ais-probe.sai.test`; or "Any issuer" on a dev tenant. Otherwise: "Token exchange policy evaluation failed" |
| Subjects: allowed subjects | the demo user(s) from 9.2 (not just one person) |
| **Actors → NHI identification tab → "Enable NHI identification for actors"** | script (the last line of the editor's script): `claimStartsWith('sub', 'spiffe://')` |
| Scopes, audiences | Any scopes, none |

The NHI script is also the safety rule: only an actor whose name starts with `spiffe://` is accepted. A real Claude Code cannot
present a workload identity yet, so Idira SAI names it `spiffe://acme.test/ais-client/<client id>` and records in its own books that
this was proven by the client registration only (assurance `client`).

### 9.5 Check the tenant before you start anything else

Two checks that need no person and no POC code beyond Idira SAI's key:

```bash
# 1. The tenant's discovery document for the app exists (proves the app id is right and the tenant is reachable):
curl -s https://<your-tenant>/AisSaiTokenExchange/.well-known/openid-configuration | head -c 300
# 2. After 9.6 and a start, Idira SAI is talking to this tenant, with its app and key:
curl -s http://localhost:8792/health ; echo
```

`/health` must show `"identity":{"url":"https://<your-tenant>","app":"AisSaiTokenExchange"}`. The real test is the first sign-in
(9.8): if the tenant refuses a step, `curl -s http://localhost:8792/admin/refused` and `/tmp/ais2-sai.log` say which and why.

### 9.6 Give the POC the tenant's values

Put these in `.env.local` yourself, by hand (the scripts never print them). Every tenant has the same set of keys, named by its id in
upper case (`tenant-a` becomes `tenant A`). `IDIRA_TENANTS` lists the tenant ids; **the first one is the default tenant**.

```bash
IDIRA_TENANTS=tenant-a                        # one tenant. For two: tenant-a,tenant-b (9.10)

IDIRA_tenant A_URL=https://tenant-a.example.com
IDIRA_tenant A_APP_ID=AisSaiTokenExchange     # optional: this is the default
IDIRA_tenant A_CLIENT_ID=                     # from 9.2: you fill this in
IDIRA_tenant A_CLIENT_SECRET=                 # from 9.2: you fill this in
# IDIRA_tenant A_STATEMENT_ISSUER=https://ais-probe.sai.test     # optional: this is the default for the first tenant
```

| Key (per tenant) | What | Required |
|---|---|---|
| `IDIRA_<ID>_URL` | the tenant's base URL | **yes** |
| `IDIRA_<ID>_CLIENT_ID`, `IDIRA_<ID>_CLIENT_SECRET` | from 9.2 | **yes** |
| `IDIRA_<ID>_APP_ID` | the Application ID from 9.2 | only if not `AisSaiTokenExchange` |
| `IDIRA_<ID>_STATEMENT_ISSUER` | the issuer URI from 9.3 | only if not the default: `https://ais-probe.sai.test` (first tenant), `https://ais-probe.sai.test/<id>` (others) |

The older names `REAL_IDIRA_URL`, `IDIRA_SAI_APP_ID`, `IDIRA_SAI_CLIENT_ID`, `IDIRA_SAI_CLIENT_SECRET` and `SAI_STATEMENT_ISSUER` still work for the
first tenant when its per-tenant key is absent (an older `.env.local` keeps working). If a required key is missing, the start script
stops and names the key (never its value). Settings that are not per tenant:

| Key | What | Required |
|---|---|---|
| `AIS_USER_GROUPS` | groups per person for Idira SAI's policy, for example `maya@tenant-a.example.com:jira-writers`. The tenant has no groups API Idira SAI can call yet | optional: without it every person gets read only |
| `REAL_IDIRA_CA` | a CA file, only if Node does not trust the tenant's certificate | optional |
| `GITHUB_OAUTH_CLIENT_ID`, `GITHUB_OAUTH_CLIENT_SECRET` | a GitHub App you own (9.7) | only for real GitHub |

### 9.7 Real GitHub (optional)

github.com → Settings → Developer settings → **GitHub Apps → New GitHub App**: any name that does not start with "GitHub"; callback
URL `http://localhost:8792/vendor/callback/github`; keep "Expire user access tokens" on; generate a client secret. Put its client id
and secret in `.env.local` (9.6). GitHub tokens never reach the AI tool: the Token Module holds them.

### 9.8 Start it for real

```bash
scripts/ais2-up.sh > /tmp/ais2-up.txt 2>&1; tail -30 /tmp/ais2-up.txt     # no IDIRA=sim, no GITHUB=fake
GITHUB_MCP_PORT=8798 scripts/airs-gateway-up.sh
scripts/portals-up.sh
```

The first real sign-in proves the tenant configuration: sign in on the demo page (step 3) or from Claude Code. A person signs in at the
tenant, approves the AI tool at Idira SAI, and the composite comes back. If it does not:

| The tenant says | Cause | Fix |
|---|---|---|
| `Token exchange could not validate the 'actor_token'` | the trusted issuer's key is not Idira SAI's, or its issuer URI differs | 9.3: paste `certs/sai-statement-key.pem.pub.pem`, and match `SAI_STATEMENT_ISSUER` |
| `Token exchange could not resolve the identity of the actor token` | the actor is not `spiffe://…`, or the NHI script is missing | 9.4 |
| `Token exchange policy evaluation failed` | the policy's allowed issuers or subjects exclude the app, the issuer or this user | 9.4 |
| `OAuthApplicationNotAllowed` | Token exchange is not enabled for the app | 9.2 |
| the sign-in fails at the tenant before any page | the client id or secret in `.env.local` is wrong, or was replaced by generating a new secret | 9.2: generate a new secret and update `.env.local`, then restart the stack |
| redirect or `invalid_redirect_uri` at sign-in | the app's redirect URI is not exactly `http://localhost:8792/oauth2/callback` | 9.2 |
| the composite lives 5 hours, not 10 minutes | the app's token lifetime was not changed | 9.2 |

Measured details, with the exact claims the tenant returns: `~/Code/airs-ais-design/handoff/idira-exchange-probe-result.md`.

### 9.9 A real Claude Code through the dev VM

Company policy blocks adding an MCP server on the laptop, so Claude Code runs on a Windows dev VM through one reverse SSH tunnel
(`scripts/tunnel.sh`; it asks for the VM password). On the VM:

```
claude mcp add --transport http --client-id ais-agent-client --callback-port 8810 github-airs https://localhost:8788/ais/github/mcp
```

`ais-agent-client` is the client id Idira SAI knows the AI tool by (`IDIRA_SIGNIN_CLIENT_ID` in `.env.local`). It is **not** the GitHub
App's client id (`Iv23…`): that one gets `invalid_request`. Copy `certs/ca.pem` to the VM and set `NODE_EXTRA_CA_CERTS` to it before
starting `claude`. (An older `.env.local` may still hold `albus-agent-client`, the name this POC used before. It works as it is; to
use the new name, change that one line, restart the stack, connect GitHub once more, and re-add the server with the new `--client-id`.
Everything else is unchanged: the real tenants never see this id.) Run sheet: [RECORDING-RUNSHEET.md](RECORDING-RUNSHEET.md). A real Claude Code has been run through both Kong and
Prisma AIRS (Prisma AIRS on 2026-12-11).

#### If the machine already has a CA file: combine them

`NODE_EXTRA_CA_CERTS` takes **one file**, not a list. If the VM (or your laptop) already sets it to another CA bundle (a corporate
proxy CA, for example), pointing it at the POC's `ca.pem` **replaces** that one: the POC works, and everything that needed the old CA
(`claude` logging in, npm, the company proxy) fails with a certificate error. Likewise, if you ended up with more than one `ca.pem`
(one from `certs/`, one from an earlier copy), Node only reads the one you point at.

Put every CA you need into one file and point at that:

```
:: Windows (cmd), on the VM: the POC CA copied to C:\ais\ca.pem, the existing CA at C:\ais\corp-ca.pem
copy /b C:\ais\corp-ca.pem + C:\ais\ca.pem C:\ais\combined-ca.pem
set NODE_EXTRA_CA_CERTS=C:\ais\combined-ca.pem
claude
```

```bash
# macOS / Linux
cat /path/to/existing-ca.pem certs/ca.pem > certs/combined-ca.pem
export NODE_EXTRA_CA_CERTS=$PWD/certs/combined-ca.pem
```

- Each file must end with a newline, or the last line of one runs into the first line of the next (`-----END CERTIFICATE----------BEGIN
  CERTIFICATE-----`) and the second CA is silently ignored. Check with `grep -c BEGIN combined-ca.pem`: it must equal the number of CAs.
- `set` in `cmd` lasts for that window only; open `claude` from the same window. In PowerShell it is `$env:NODE_EXTRA_CA_CERTS = 'C:\ais\combined-ca.pem'`.
- Re-combine whenever `certs/ca.pem` is regenerated (`scripts/init-local-secrets.sh` after deleting `certs/`): the copy on the VM is
  a snapshot, so the old one stops matching the gateway's certificate.

### 9.10 More than one tenant

Idira SAI serves any number of Idira Identity tenants at once, and a gateway can serve one tenant or several. **The address a client
uses says which tenant it is**: no request ever carries a tenant name, so a token signed in through one tenant's address is refused at
another's (the Broker and Idira SAI both check it). Each tenant has its own app, secret, signing key and trusted issuer.

**Add a tenant (the second one, tenant B, as the example)**

1. On that tenant, do 9.2 to 9.4 again, with two differences: in 9.3 the **Issuer URI** is `https://ais-probe.sai.test/tenant-b`, and the
   public key you paste is the **tenant's own** (step 3 below). In 9.2 and 9.4, add the demo user(s) who will sign in there. Use a
   **different email** from the first tenant's user, so a test can tell whose token is whose.
2. In `.env.local`, list both tenants (the first is still the default) and add the second one's keys (9.6):

   ```bash
   IDIRA_TENANTS=tenant-a,tenant-b

   IDIRA_tenant B_URL=https://tenant-b.example.com
   IDIRA_tenant B_APP_ID=AisSaiTokenExchange
   IDIRA_tenant B_CLIENT_ID=                    # from the Trust tab of that tenant's app
   IDIRA_tenant B_CLIENT_SECRET=                # generated on that tab (9.2): shown once
   ```

3. Start the stack once. Idira SAI makes the tenant's own signing key, then you paste its public half into that tenant's trusted issuer (9.3):

   ```bash
   scripts/ais2-up.sh > /tmp/ais2-up.txt 2>&1
   cat certs/sai-statement-key-tenant-b.pem.pub.pem      # a PUBLIC key: safe to paste into the Admin Portal
   ```

   The first start before this step cannot complete a sign-in at that tenant yet, and that is expected: its trusted issuer has no key.
4. Check Idira SAI sees both: `curl -s http://localhost:8792/health` lists `"tenants":["tenant-a","tenant-b"]`.

**Which gateway serves which tenant.** A gateway's registry entry holds one address per tenant it serves (`tenant=address;tenant=address`).
In the two-tenant stack the scripts register:

| Gateway | Serves | Addresses |
|---|---|---|
| Kong | **both** (one gateway, two tenants) | `https://localhost:8000/mcp/<server>` (first tenant), `https://localhost:8000/mcp-b/<server>` (second) |
| Prisma AIRS | the first tenant only | `https://localhost:8788/ais/<server>/mcp` |

Kong shows one gateway serving several tenants. Prisma AIRS serves the first tenant only.

**Check it, simulated first.** The scripts can run two *simulated* tenants (no real login, nothing to configure):

```bash
IDIRA=sim GITHUB=fake TENANTS=2 scripts/ais2-up.sh > /tmp/ais2-up.txt 2>&1
GITHUB_MCP_PORT=8798 scripts/airs-gateway-up.sh      # Prisma AIRS (first tenant)
node scripts/ais2-tenants-e2e.mjs                    # tenant checks: tenant A's token fails at tenant B's address, and the reverse
```

(`scripts/test-tenants-sh.sh` tests the `.env.local` handling offline, with made-up values.) The real tenants cannot be scripted: a
real sign-in needs your browser. The manual check is [REAL-TENANTS-RUNSHEET.md](REAL-TENANTS-RUNSHEET.md).

## 10. Stop

```bash
cd ~/Code/airs-ais-poc
scripts/airs-gateway-up.sh --stop
scripts/ais2-up.sh --stop
```

## If something is off

| Symptom | Cause | Fix |
|---|---|---|
| `No gateway-enterprise-node checkout at …` | the gateway is not next to this repo | clone it there, or `export AIRS_GATEWAY_DIR=/path/to/it` |
| `has no AIS adapter` | the gateway is on `main` | `git -C ../gateway-enterprise-node switch poc/ais-minimal` |
| The gateway exits with `SlowBuffer` | Node 26 | use Node 24 (the `PATH` line in section 4) |
| `These scripts need Node 24; this is Node 26…` | the POC's scripts refuse other Node versions, because under Node 26 some calls through Prisma AIRS come back as an empty HTTP 200 (8 of 20 measured; 0 of 40 on Node 24; cause not yet found) | `export PATH="/opt/homebrew/opt/node@24/bin:$PATH"` |
| `invalid_target … is not registered for https://…` | the token was asked for an address no gateway registered with Idira SAI | start the stack with `scripts/ais2-up.sh` (it registers both gateways' addresses), then the gateway |
| `fetch failed` or a certificate error from Node | the local CA is not trusted | `export NODE_EXTRA_CA_CERTS=$PWD/certs/ca.pem` |
| The POC works but `claude` login, npm or the company proxy now fails with a certificate error | `NODE_EXTRA_CA_CERTS` was already set to another CA file and you replaced it (it takes one file) | combine both CAs into one file: section 9.9, "If the machine already has a CA file" |
| A start script hangs | it was piped | redirect to a file instead |
| Gateway log: `Outbound request rejected by SSRF policy: localhost …` | the gateway was started without `TRUSTED_CUSTOM_HOSTS=localhost` | start it with `scripts/airs-gateway-up.sh`, which sets it |
| `port … is held by another program` | something else holds a POC port | the scripts refuse to stop programs they did not start; stop it yourself |
| `invalid_request` at `localhost:8792/oauth2/authorize` | wrong `--client-id` | use `IDIRA_SIGNIN_CLIENT_ID` (`ais-agent-client`) |
| Prisma AIRS URL `…/<workspace>/<server>/mcp` says `fetch failed` | that is the older Albus route | use `https://localhost:8788/ais/<server>/mcp` |
| Kong answers without a new SAI Broker row | Kong caches an allow for up to 5 minutes | normal; a refusal is never cached |
