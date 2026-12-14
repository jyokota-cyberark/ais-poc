# Run sheet: two real Idira Identity tenants (tenant A and tenant B), by hand

The scripted checks (`scripts/ais2-tenants-e2e.mjs`) use two *simulated* tenants. A real tenant needs a person in a browser, so this
is the manual version: one Kong, two tenants, a real Claude Code on the dev VM. About 20 minutes. Nothing here is automatic, and
**this run sheet has not been run yet** against a second real tenant: the first run is the test of the tenant setup as much as of the POC.

**What it proves**
1. Each tenant signs in its own person, and the composite comes from **that** tenant.
2. One Kong serves both tenants, and the address says which: `/mcp/...` is tenant A, `/mcp-b/...` is tenant B.
3. A person of one tenant cannot get in at the other tenant's address.
4. The SAI Broker's log (portal, Broker tab) names the tenant of each call.
5. Optional, with a real GitHub App: the same GitHub account connected at one tenant is **not** connected at the other.

## Before you start

| Check | How | Expect |
|---|---|---|
| Both tenants set up | `docs/ONBOARDING.md` 9.2 to 9.4, on each tenant. tenant B's trusted issuer URI is `https://ais-probe.sai.test/tenant-b` | |
| `.env.local` has the keys | `IDIRA_TENANTS=tenant-a,tenant-b`, and `IDIRA_tenant A_*`, `IDIRA_tenant B_*` (URL, CLIENT_ID, CLIENT_SECRET) | the start script names a missing key and stops |
| tenant B trusts Idira SAI's key | after the first start, paste `certs/sai-statement-key-tenant-b.pem.pub.pem` into tenant B's trusted issuer (9.3, 9.10) | |
| A demo user on each tenant, with **different emails** | call them *person A* and *person B* below | |
| The tunnel is up | `scripts/tunnel.sh --status` (it needs your VM password: you run it, not me) | Kong reachable from the VM |

## Start the stack (laptop)

```bash
cd ~/Code/airs-ais-poc
scripts/ais2-up.sh > /tmp/ais2-up.txt 2>&1; tail -30 /tmp/ais2-up.txt     # real tenants: no IDIRA=sim
scripts/portals-up.sh
```

(Never pipe `ais2-up.sh`: redirect it to a file.) Then check Idira SAI sees both tenants:

```bash
curl -s http://localhost:8792/health ; echo
```

It must list `"tenants":["tenant-a","tenant-b"]` (the default tenant first). If it lists one, `IDIRA_TENANTS` was not read: check the
spelling in `.env.local`. Open the portal at <http://localhost:8800/#broker> and press **Start over** so the log starts empty.

## The take (VM, cmd.exe, in a Claude Code session)

Your client id is `IDIRA_SIGNIN_CLIENT_ID` in `.env.local` on the laptop. `ca.pem` is `certs/ca.pem` copied to the VM once.

```
set NODE_EXTRA_CA_CERTS=C:\ais\ca.pem
claude mcp add --transport http --client-id <IDIRA_SIGNIN_CLIENT_ID> --callback-port 8810 wiki-a https://localhost:8000/mcp/fake-wiki
claude mcp add --transport http --client-id <IDIRA_SIGNIN_CLIENT_ID> --callback-port 8810 wiki-b https://localhost:8000/mcp-b/fake-wiki
```

| # | You do | Expect |
|---|---|---|
| 1 | `claude`, `/mcp`, **wiki-a**, Authenticate. The browser opens: sign in as **person A** at **tenant A's** sign-in page | the page is tenant A's; Idira SAI asks you to approve the AI tool; approve |
| 2 | ask Claude Code to call the `whoami` tool of **wiki-a** | it names **person A** (and the AI tool). Portal, Broker tab: an **allow** row, gateway `kong` |
| 3 | `/mcp`, **wiki-b**, Authenticate. Sign in as **person B** at **tenant B's** sign-in page | the page is tenant B's, a different tenant host; approve |
| 4 | call `whoami` of **wiki-b** | it names **person B**, not person A. A second **allow** row |
| 5 | Portal, Broker tab | a **Tenant** column appears (it shows only when more than one tenant has called), `tenant-a` for step 2 and `tenant-b` for step 4. The filter has **Tenant: tenant-a** and **Tenant: tenant-b** |
| 6 | portal, **Idira SAI** tab | two sign-in records, one per tenant, each naming its tenant |

**The negative check (a person of one tenant at the other's address).** Remove and add wiki-b's sign-in again, but this time sign in
as **person A** (tenant A's person) on tenant B's sign-in page. Expect: tenant B refuses (it does not know that person), and no ticket is
made. The mirror: sign in as person B on tenant A's page through wiki-a: refused. This is the whole point of "the address says the tenant":
a person cannot reach a tenant they are not in, by using the other tenant's address.

**What the Broker does with a mismatch.** The scripted checks (`ais2-tenants-e2e.mjs`, simulated tenants) go further: they present
tenant A's ticket at tenant B's address and the Broker refuses with HTTP 403. That needs a ticket in hand and a raw call, so it is not
part of this by-hand sheet.

## Optional: real GitHub, separate per tenant

Only with a real GitHub App in `.env.local` (`docs/ONBOARDING.md` 9.7). Add the two GitHub addresses on the VM:

```
claude mcp add --transport http --client-id <IDIRA_SIGNIN_CLIENT_ID> --callback-port 8810 gh-a https://localhost:8000/mcp/github
claude mcp add --transport http --client-id <IDIRA_SIGNIN_CLIENT_ID> --callback-port 8810 gh-b https://localhost:8000/mcp-b/github
```

1. Authenticate **gh-a** as person A, then call `list_repos`: Idira SAI gives a link to connect GitHub once; open it and approve.
   The tool answers.
2. Authenticate **gh-b** as person B and call `list_repos`. **Expect the connect link again.** Person B (a different tenant, and
   probably a different `sub`) has no GitHub connection even if you use the same GitHub account: a connection belongs to the tenant,
   the person and the AI tool. The Token Module's own test proves this with the same `sub` at two tenants.
3. Portal, **Stores** tab, the Credential Store: two separate connections, one per tenant.

## If something fails

| You see | Likely cause | Fix |
|---|---|---|
| the start script says `Tenant tenant-b is listed in IDIRA_TENANTS but .env.local lacks: ...` | a key is missing (its NAME is printed, never its value) | add it (9.6) |
| `/health` lists one tenant | `IDIRA_TENANTS` has one id, or a typo | `IDIRA_TENANTS=tenant-a,tenant-b` |
| person B's sign-in fails with `could not validate the 'actor_token'` | tenant B's trusted issuer does not hold tenant B's key, or its issuer URI is not `https://ais-probe.sai.test/tenant-b` | 9.3 and 9.10: paste `certs/sai-statement-key-tenant-b.pem.pub.pem` |
| person B's sign-in fails at tenant B before any page | tenant B's client id or secret is wrong, or a secret was regenerated | 9.2: generate a new secret, update `.env.local`, restart |
| `Token exchange policy evaluation failed` at tenant B | the policy's issuers or subjects exclude the app, the issuer or person B | 9.4 |
| wiki-b gets HTTP 404 from Kong | Kong was not started by this stack, so `/mcp-b` does not exist | `scripts/ais2-up.sh --stop`, then start again (real mode with two tenants adds `/mcp-b`) |
| person B signs in but `whoami` answers 403 | the person is not in the tenant policy, or Idira SAI has no record for that address | `curl -s http://localhost:8792/admin/refused` and `/tmp/ais2-sai.log` |

When you finish, press **Start over** in the portal. The tokens in a Reveal are working dev-tenant credentials until then.
