local typedefs = require "kong.db.schema.typedefs"

return {
  name = "ais-broker",
  fields = {
    { protocols = typedefs.protocols_http },
    { config = {
        type = "record",
        fields = {
          -- The RFC 8707 resource URI of this MCP server (what the AIS access token is bound to).
          { resource = { type = "string", required = true } },
          -- Where the 401 sends the AI agent: this server's protected-resource metadata (RFC 9728).
          { metadata_url = { type = "string", required = true } },
          { broker_url = { type = "string", required = true } },
          { client_cert = { type = "string", required = true } },
          { client_key = { type = "string", required = true } },
          -- Upper bound on how long an answer is kept (the revocation bound). The Broker's expires_in may lower it.
          { max_cache_ttl = { type = "number", default = 300, between = { 1, 3600 } } },
          { timeout_ms = { type = "number", default = 4000 } },
        },
    } },
  },
}
