# SAI Broker contract (POC slice 1)

Written 2026-11-27. Names follow `~/Code/airs-ais-design/reference/ais-glossary.md`. This is the one call every gateway adapter makes. It is a draft for ais-002 and the POC builds to it. Nothing here is measured yet.

## What the call is

A gateway adapter sends the **AIS access token** it received from the AI agent, the **resource** (the MCP server) and, on `tools/call`, the **tool** name. The SAI Broker returns an **app token** plus who is acting, or a deny. The gateway never sees a composite, an IdP grant, or an assertion.

```
AI agent ──AIS access token──▶ Gateway adapter ──(1) this call, mTLS──▶ SAI Broker ──▶ MCP server (app token)
```

## Request: RFC 8693 token exchange with one extension

`POST /v1/token`, `application/x-www-form-urlencoded`, over mTLS.

| Field | Value |
|---|---|
| `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange` |
| `subject_token` | the AIS access token, exactly as the AI agent sent it (never forwarded upstream) |
| `subject_token_type` | `urn:ietf:params:oauth:token-type:access_token` |
| `resource` | the MCP server's resource URI (RFC 8707). Required. |
| `tool` | extension. The `params.name` of a `tools/call`, read from the JSON-RPC body. Absent on every other MCP request. |

The gateway's identity comes only from its credential: **its TLS client certificate** (mTLS), registered with SAI by SHA-256 thumbprint. Kong and the Prisma AIRS gateway both use it. Nothing in the body can name or change the gateway.

## Success: 200

```json
{
  "access_token": "<app token>",
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
  "token_type": "Bearer",
  "expires_in": 300,
  "scope": "read",
  "ais": {
    "sub": "<user's stable Idira subject>",
    "act": { "sub": "spiffe://acme.test/...", "assurance": "svid" },
    "tenant": "<tenant id>",
    "decision_id": "<id for audit>",
    "route": "okta_token"
  }
}
```

The adapter puts `access_token` in `Authorization: Bearer ...` and forwards. It may log `ais` and use it for rate limits or its own narrowing. `expires_in` is already capped by the Broker (see Caching).

## Failure: nothing is forwarded

| Status | `error` | Adapter does | Meaning |
|---|---|---|---|
| 401 | `invalid_token` | answer the AI agent 401 with `WWW-Authenticate: Bearer resource_metadata=...` so it signs in again | the AIS access token is unknown, expired, or revoked |
| 401 | `invalid_client` | 502 to the AI agent, alert the operator | the gateway's certificate is missing, invalid or unknown |
| 403 | `access_denied` | 403 to the AI agent | SAI Policy denied, or this gateway is not registered for this resource, or the user has not approved this server. `reason` is a stable code. |
| 400 | `invalid_target` | 502 | the resource is unknown, or its route issues no app token |
| 502/503/timeout | any | **fail closed**: 503 to the AI agent. No retry that widens access. | Broker or a dependency is down |

The adapter treats anything other than a 200 with `access_token` as a deny.

## What the Broker does on each call

1. **Authenticate the gateway** from its certificate. Look up the **resources it is registered for** in the SAI Registry. Refuse any other resource (`access_denied`, `gateway_not_registered`).
2. **Look up the AIS access token** by hash in Token Storage. It must be live and bound to this resource (aggregated URLs: the Broker resolves the target from `resource`). This finds the **composite** record.
3. **Get a short-lived signed assertion** from Idira built from that record (aud = SAI Policy). Idira will not mint one for a revoked or expired record.
4. **Ask SAI Policy** with the assertion, `resource` and `tool`. Deny ends the call here, before any app token exists.
5. **Issue the app token** by the route in the SAI Registry (the Token Module for Okta token and Idira-trusted; the Token Module's vendor path for vendor), with scopes capped to what Policy allowed.
6. **Answer** with the app token and `ais`, or the failure.

## Caching (adapter side)

- Cache only `200` answers, keyed by (AIS access token hash, `resource`, `tool` or empty). Never cache a failure.
- Keep an entry for at most `min(expires_in, 300)` seconds. This is the revocation bound.
- Open point for the ADR: keying on `tool` can multiply misses (one per tool per agent per 5 minutes). The Broker may later return a `cache_scope` of `resource` to let the adapter reuse one answer across tools. Not in the POC.

## Non-`tools/call` requests

`initialize`, `tools/list`, notifications and the SSE `GET` also go through the call, with no `tool`. Policy answers "may this agent use this server at all". The AIS access token is never forwarded upstream on any of them.

## POC stand-ins and open assumptions (labelled in the demo)

- Broker, Idira and the SAI Registry are simulated; the Token Module is the existing .NET vault. The POC adds the Broker as `broker/` so three teams' code stays separate.
- Gateway credential: mTLS, certificate thumbprint registered per resource. The ADR says "a credential bound to the gateway"; `private_key_jwt` and a workload SVID are equally valid.
- Agent source: SWA SVID only. Agent secrets, assurance levels beyond `svid`/`client`, and other agent issuers (Q36, Q38) are assumed per the recommendations and not built.
- Standards for the other interfaces (Q37) are assumed, not built: SVID as `client_assertion`, RFC 8693 between Broker and Token Module, AuthZEN for Policy.
