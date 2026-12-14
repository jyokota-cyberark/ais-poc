# Add AIS to Kong: customer guide

Written for: a platform engineer who runs Kong and wants to let AI agents (Claude Code, Cursor) reach MCP servers through it **without those agents holding real credentials**.

You do not build an image and you do not copy plugin files onto your gateways. The adapter is a small Kong plugin that **travels inside Kong's own configuration** (Kong calls this a *streaming custom plugin*).

## What you need

| You need | Where it comes from |
|---|---|
| Kong Gateway **3.15 or later** | The `kong/kong-gateway` image on Docker Hub, or your existing deployment. **Open-source `kong` stops at 3.9.5 and does not have this feature** (see "Which Kong" below). |
| The three files in this folder | `ais-broker.schema.lua`, `ais-broker.handler.lua`, `build-config.sh` |
| A gateway credential registered with SAI | Your gateway's certificate and private key, **registered with SAI** for the MCP servers it fronts (an SAI step; the registration flow is not built yet in this POC) |
| The Broker's address and its CA certificate | From SAI |
| Idira's address | From SAI |

## Which Kong

| Your Kong | Works? | Notes |
|---|---|---|
| **Self-managed Gateway 3.15+** (Docker, VM, Kubernetes), with or without a licence | **Yes, tested** (3.16.0.3, no licence, DB-less) | The route in this guide |
| **Konnect, hybrid data planes 3.15+** | **Expected, not tested** | Kong documents streaming plugins for Konnect. I have not used a Konnect control plane. |
| **Konnect Dedicated Cloud Gateways** | **Expected, not tested** | Kong lists streaming as supported. The sandbox settings below must be settable on a managed data plane; I have not checked this. |
| **Konnect Serverless Gateways** | **No** | Kong states streaming plugins are not supported there. |
| **Open-source Kong (3.9.5, the latest free image)** | **No streaming.** Possible by installing the plugin files on each node | I tested the plugin as mounted files on 3.9.5 (36/36 checks), but that is the "install files on every node" route. |
| **Kong below 3.15 (Enterprise or Konnect)** | Files on each data plane node | Konnect also needs the schema uploaded to the control plane. |

## Steps (self-managed, Kong 3.15+)

**1. Build the configuration.** On your machine, with the three files in one folder:

```bash
export AIS_BROKER_URL=https://broker.example.com/v1/token   # from SAI, must be https
export AIS_IDP_URL=https://idira.example.com/ais            # from SAI
export AIS_PUBLIC_BASE=https://gateway.example.com/mcp      # the public address of THIS gateway, ending /mcp
export AIS_CLIENT_CERT=./gateway.pem                        # the credential registered with SAI
export AIS_CLIENT_KEY=./gateway-key.pem
export AIS_SERVERS="jira=https://jira-mcp.internal/mcp,wiki=https://wiki-mcp.internal/mcp"   # slug=upstream URL
./build-config.sh kong.yml
```

The script refuses bad input and writes nothing in that case. It writes `kong.yml` with mode 600, because **the file contains your gateway's private key**. Keep it private and never commit it.

**2. Start Kong with this configuration** and these settings (shown as environment variables):

```bash
docker run -d --name kong \
  -e KONG_DATABASE=off -e KONG_DECLARATIVE_CONFIG=/kong/kong.yml \
  -e KONG_PROXY_LISTEN="0.0.0.0:8443 ssl" -e KONG_ADMIN_LISTEN=off \
  -e KONG_CUSTOM_PLUGIN_STREAMING_ENABLED=on \
  -e KONG_UNTRUSTED_LUA=sandbox \
  -e KONG_UNTRUSTED_LUA_SANDBOX_REQUIRES="resty.http,ngx.ssl,cjson.safe" \
  -e KONG_UNTRUSTED_LUA_SANDBOX_ENVIRONMENT="ngx,io" \
  -e KONG_LUA_SSL_TRUSTED_CERTIFICATE=system,/certs/broker-ca.pem \
  -e KONG_NGINX_HTTP_CLIENT_BODY_BUFFER_SIZE=1m -e KONG_NGINX_HTTP_CLIENT_MAX_BODY_SIZE=1m \
  -v "$PWD/kong.yml:/kong/kong.yml:ro" -v "$PWD/broker-ca.pem:/certs/broker-ca.pem:ro" \
  -p 443:8443 kong/kong-gateway:3.16.0.3
```

Plus your own TLS certificate for the gateway's listener (`KONG_SSL_CERT`, `KONG_SSL_CERT_KEY`).

What each AIS-specific setting does:

| Setting | Why |
|---|---|
| `KONG_CUSTOM_PLUGIN_STREAMING_ENABLED=on` | Lets the plugin arrive in the configuration (Kong 3.15+) |
| `KONG_UNTRUSTED_LUA=sandbox` | Keeps Kong's sandbox on. **Do not set this to `on`**: that removes the sandbox. |
| `KONG_UNTRUSTED_LUA_SANDBOX_REQUIRES` | Allows the plugin to load three libraries: an HTTP client, TLS and JSON |
| `KONG_UNTRUSTED_LUA_SANDBOX_ENVIRONMENT=ngx,io` | Exposes Nginx's API to the plugin. **Both sandbox settings are needed**: with only the first, the plugin cannot load the HTTP client (tested). |
| `KONG_LUA_SSL_TRUSTED_CERTIFICATE` | Makes Kong trust the Broker's certificate authority |
| the two `BUFFER_SIZE` / `MAX_BODY_SIZE` settings | The plugin reads each request body to find the tool name. Kong refuses to inspect bodies larger than the buffer, so a request above 1 MB is rejected (fail closed). |

**3. Check it.** Without a token, a request must be answered with a pointer to Idira:

```bash
curl -si -X POST https://gateway.example.com/mcp/jira -H 'content-type: application/json' -d '{}' | head -5
# expect: HTTP 401 and a WWW-Authenticate header containing resource_metadata=...
curl -s https://gateway.example.com/mcp/.well-known/oauth-protected-resource/jira
# expect JSON naming your Idira address under authorization_servers
```

**4. Point your AI agents at** `https://gateway.example.com/mcp/jira`. They sign in at Idira on first use.

## What this adds and what it does not

- The agent holds only an opaque AIS access token. Kong asks the SAI Broker on each request and forwards with a short-lived token the Broker returns (cached at most 5 minutes; a refusal is never cached). The agent's token is never forwarded to your MCP server.
- Revocation takes effect within that 5-minute cache limit.
- A failure to reach the Broker **refuses the request** (503). It never lets one through.
- **Kong's own MCP plugins** (`ai-mcp-oauth2`, `ai-mcp-proxy`, Enterprise) are not needed and should not be enabled on the same route: by default the OAuth plugin strips the inbound token, which this adapter needs. Their order relative to this plugin has not been tested.

## Known limits (read these)

1. **The gateway's private key lives in Kong's configuration.** A streamed plugin cannot read files, so the credential travels as plugin configuration. Anyone who can read your Kong configuration (the control plane, decK files, backups) can read it. Protect those, and prefer a short-lived or rotatable credential. **The credential type is still being decided; this section will change.**
2. **Updating the plugin is a maintenance-window operation.** Kong's documented path for changing a streamed plugin is to create a new version, move instances over, and remove the old one.
3. **Not tested:** Konnect (any variant), Kong running behind a corporate TLS-inspecting proxy, a Broker reached over the internet (all my runs used one machine), and load.
4. **Registration is manual in this POC.** SAI's step to register your gateway and servers is simulated by configuration.
5. The Kong versions tested: Enterprise 3.16.0.3 (no licence, DB-less, streamed plugin: 36/36 checks), and open-source 3.9.5 with the plugin mounted as files (36/36 checks).
