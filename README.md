# AIS POC: an AI agent acting for a person, without holding her credentials

A working proof of concept of how an AI agent (Claude Code) uses a service like GitHub **as a specific person, without ever holding that person's token**. It runs the same design through two gateways, **Prisma AIRS** and **Kong**, with Idira at the centre of identity.

![An AI tool uses GitHub as Maya: five steps through the gateway, the SAI Broker and the Credential Store](docs/ais-overview.png)

Solid border: a real product, real code or the real tenant. Dashed: a stand-in built for this proof of concept.

**New here? Start with [docs/ONBOARDING.md](docs/ONBOARDING.md).** It takes you from a clean Mac to a running stack and a passing set of checks on both gateways. Setup is not trivial, so allow a morning.

## What it shows

1. **The AI tool holds nothing real.** It holds an opaque ticket. It has no GitHub password and no GitHub token.
2. **The gateway asks, once per request.** Prisma AIRS or Kong sends the ticket and the tool name to the **SAI Broker** ([the contract](docs/broker-contract.md)), over mutual TLS. The Broker answers with a token for that one call, or a refusal.
3. **Policy decides.** The Broker asks Idira SAI whether this person's AI tool may do this. A "no" is final and comes before any token is fetched.
4. **Tokens live in one place.** The Token Module (Idira's Token Storage) keeps the person's tokens, encrypted, and lends one for a single call. GitHub's token never reaches the tool.
5. **The person and the tool are both named.** Idira Identity (the real tenant) signs one token naming Maya (`sub`) and the AI tool (`act`). The company wiki (the Idira-trusted route) sees both. GitHub's own audit log names Maya only.
6. **Revoking works.** Remove the tool's access at Idira SAI and its next call fails.

## The gateway is the only part that changes

| | Kong | Prisma AIRS |
|---|---|---|
| What it is | Kong OSS 3.9.5 in Docker | the real gateway code (`gateway-enterprise-node`, branch `poc/ais-minimal`) |
| The adapter | a Lua plugin, [gateways/kong/plugin](gateways/kong/plugin) | a TypeScript middleware, 4 files |
| Address | `https://localhost:8000/mcp/<server>` | `https://localhost:8788/ais/<server>/mcp` |

Sign-in, policy and token minting are shared and have nothing gateway-specific in them. Whether another gateway fits depends on whether its plug-in or extension model lets it do what the design needs: it makes one call to the Broker per MCP request, forwards with the app token it gets back, and refuses on a deny. That has to be checked for each gateway. What Prisma AIRS had to change is in [ONBOARDING.md section 7](docs/ONBOARDING.md); a guide for adding AIS to your own Kong is in [gateways/kong/customer](gateways/kong/customer/README.md).

## What is real and what is not

| Part | Status |
|---|---|
| Prisma AIRS gateway and its adapter | **Real** product code |
| Kong and its plugin | **Real** Kong, real plugin code |
| Idira Identity (where the person signs in) | **The real dev tenant** by default; simulated with `IDIRA=sim` |
| GitHub | **The real GitHub App** by default; a stand-in with `GITHUB=fake` |
| Token Module (Token Storage and token routes) | New code (.NET 10), not yet a product |
| Idira SAI, SAI Broker, Idira SWA, Okta | Stand-ins, in this repo |
| Fake Jira, Fake Wiki | Stand-ins |
| The AI agent | A real Claude Code, run from the dev VM; or a script that plays it |
| Certificates | A throwaway local CA. TLS verification is on for every call |

Not shown: load, latency, regions, Konnect, a customer-network path to a cloud Broker. The credential a gateway uses to identify itself (today a client certificate) is under review.

## The pieces

| Part | Port | Code |
|---|---|---|
| Kong | 8000 (https) | `gateways/kong/` |
| Prisma AIRS gateway | 8788 (https) | `../gateway-enterprise-node`, branch `poc/ais-minimal` |
| SAI Broker | 8794 (https, mTLS) | `broker/` |
| Idira SAI (agent sign-in, approvals, Registry, Policy) | 8792 | `sim-idp/src/sai.ts` |
| Token Module | 8791 (https, mTLS) | `vault/` |
| Idira Identity (simulated) | 8795 | `sim-idp/src/identity.ts` |
| Okta (simulated), Idira SWA (simulated) | 8796, 8797 | `sim-idp/` |
| Fake Jira, Fake Wiki | 8790, 8793 | `fake-jira/` |
| The AIS portal | 8800 | `proof/` |
| The demo page | 8801 | `demo/` |

## Run it

Needs Docker, Node 24 (`brew install node@24`; the gateway does not start on Node 26), .NET 10, and the Prisma AIRS gateway checked out next to this repo. The full guide is [docs/ONBOARDING.md](docs/ONBOARDING.md); in short:

```bash
export PATH="/opt/homebrew/opt/node@24/bin:$PATH"
cd ~/Code/airs-ais-poc
export NODE_EXTRA_CA_CERTS=$PWD/certs/ca.pem

IDIRA=sim GITHUB=fake scripts/ais2-up.sh > /tmp/ais2-up.txt 2>&1; tail -8 /tmp/ais2-up.txt   # the stack, with Kong
GITHUB_MCP_PORT=8798 IDIRA=sim GITHUB=fake scripts/airs-gateway-up.sh                          # Prisma AIRS
node scripts/ais2-e2e.mjs --gateway kong                                                       # the same checks on both
node scripts/ais2-e2e.mjs --gateway prisma-airs
IDIRA=sim GITHUB=fake scripts/portals-up.sh                                                    # the two web pages
```

**Never pipe the start scripts** (`ais2-up.sh | tail`): the services inherit the pipe and the command hangs. Redirect to a file, as above.

Then open the **demo page**, <http://localhost:8801>: ten steps on a map, with Kong and Prisma AIRS selectable at the top. The **AIS portal**, <http://localhost:8800>, shows what each component holds and decided, as one live timeline.

Stop with `scripts/airs-gateway-up.sh --stop` and `scripts/ais2-up.sh --stop`.

## Try it with a real Claude Code

Company policy blocks adding an MCP server on a laptop, so Claude Code runs on the Windows dev VM and reaches the laptop's gateways through one reverse SSH tunnel.

```bash
scripts/tunnel.sh                 # laptop, own terminal: forwards Kong, Prisma AIRS and Idira SAI to the VM
```

On the VM, with `certs/ca.pem` copied over (`set NODE_EXTRA_CA_CERTS=C:\ais\ca.pem`):

```
claude mcp add --transport http --client-id <IDIRA_SIGNIN_CLIENT_ID> --callback-port 8810 github       https://localhost:8000/mcp/github
claude mcp add --transport http --client-id <IDIRA_SIGNIN_CLIENT_ID> --callback-port 8810 github-airs https://localhost:8788/ais/github/mcp
```

`<IDIRA_SIGNIN_CLIENT_ID>` is in `.env.local` on the laptop (it defaults to `ais-agent-client`). It is **not** the GitHub App's own id (`Iv23…`). Then in Claude Code run `/mcp`, pick the server, and sign in. A first sign-in is two stops: the Idira tenant, and an approval page at Idira SAI. The GitHub App's approval comes in the same trip.

Both gateways have been run with a real Claude Code (Kong, and Prisma AIRS on 2026-12-11). The recording run sheet is [docs/RECORDING-RUNSHEET.md](docs/RECORDING-RUNSHEET.md).

## The checks

| Check | What it proves |
|---|---|
| `node scripts/ais2-e2e.mjs --gateway <kong\|prisma-airs>` | the same checks on each gateway, each claim read from the component that owns it |
| `node scripts/ais2-tenants-e2e.mjs` | two tenants stay isolated: one tenant's token fails at the other's address (needs `TENANTS=2`) |
| `node scripts/tenants-portal-check.mjs` | the portal names the tenant when there are two, and only then (18 checks, headless Chrome) |
| `node scripts/demo-check.mjs --rehearsal` | all ten demo steps on both gateways, driven in headless Chrome, on stand-ins (35 checks) |
| `node scripts/demo-check.mjs` | the rehearsal, then the live stack (real tenant, real GitHub) up to the steps that need a person (43 checks, about 3 minutes) |
| `node scripts/admin-check.mjs --fill` | the portal, in headless Chrome |
| `cd broker && npm test`, `cd sim-idp && npm test`, `cd fake-jira && npm test` | unit tests (20, 46 and 22) |
| `cd vault && dotnet test` | the Token Module (41) |

## Where things are

```
broker/         the SAI Broker: the one call every gateway makes
vault/          the Token Module (.NET 10)
sim-idp/        Idira SAI, Idira Identity, Okta and Idira SWA, as thin separate services
fake-jira/      Fake Jira and Fake Wiki, and a stand-in GitHub
gateways/kong/  the Kong plugin and a customer guide
scripts/        start, stop, tunnel and check scripts
demo/, proof/   the demo page and the AIS portal
docs/           ONBOARDING.md, broker-contract.md, the run sheets, the diagram
```

## Safety notes

- Secrets are generated into `.env.local` and `certs/` (both git-ignored, keys mode 600) by `scripts/init-local-secrets.sh`, and never printed.
- The portal's **Reveal** buttons (the Token Module's `/v1/reveal`, Idira SAI's `/admin/reveal`) exist for this local dev stack only, and should not exist anywhere real. Tokens revealed on the real tenant are working dev-tenant credentials until you press **Start over** in the portal.
- **Use a dev tenant only.** Setting up the real tenant changes how it mints tokens ([ONBOARDING.md section 9](docs/ONBOARDING.md)).
- Recordings of a run show real tenant identifiers. They are kept off git.

## Known limitations

- **One AI-tool registration.** Idira SAI registers the AI tools it signs in from one list of client ids (`AIS_AGENT_CLIENT_IDS`), and
  every id gets the same display name ("Claude Code"), redirect addresses (`localhost:8810`), scope ceiling and SPIFFE rules. So any
  MCP client using `ais-agent-client` is recorded as Claude Code. Approvals and GitHub connections are already kept per client id, and
  the gateways are unaffected (they never see the tool: only the ticket, the server and the tool call). Real multi-tool support means a
  registry in `sim-idp/src/sai.ts` with a name, redirect addresses and scopes per client id, and the portal showing the tool's name.
- **Two real tenants have not been run.** Two simulated tenants are checked (`ais2-tenants-e2e.mjs`, `tenants-portal-check.mjs`); [docs/REAL-TENANTS-RUNSHEET.md](docs/REAL-TENANTS-RUNSHEET.md) is the by-hand run for two real ones, and has not been run yet.
- **The Kong customer guide targets Kong 3.15 and later** ([gateways/kong/customer](gateways/kong/customer/README.md)). The stack here runs Kong 3.9.5 with the plug-in in `gateways/kong/plugin`; the customer variant was not re-run for this hand-off.
- **Prisma AIRS needs the POC branch of the gateway** (`poc/ais-minimal` in `gateway-enterprise-node`). It is not in the unchanged product.

## Design

The design is ADR `ais-001` and the glossary in `airs-ais-design` (a sibling repo, not required to run this). The Broker contract this repo builds to is [docs/broker-contract.md](docs/broker-contract.md).
