-- ais-broker: the Kong adapter for the SAI Broker (ais-002, docs/broker-contract.md).
--
-- Per request: read the AIS access token, read the tool name from the JSON-RPC body, make ONE mTLS call to the SAI Broker, and
-- either forward with the app token it returns or refuse. The AIS access token is never forwarded upstream. Anything that is not
-- a clear "allow" is a deny: fail closed. Only allows are cached, for at most max_cache_ttl seconds.
local http  = require "resty.http"
local cjson = require "cjson.safe"
local ssl   = require "ngx.ssl"

local AisBroker = { PRIORITY = 1000, VERSION = "0.1.0" }

local function read_file(path)
  local f, err = io.open(path, "rb")
  if not f then return nil, err end
  local data = f:read("*a")
  f:close()
  return data
end

-- Parsed once per worker and per certificate path, not per request.
local mtls_cache = {}
local function get_mtls(conf)
  local key = conf.client_cert .. "|" .. conf.client_key
  if mtls_cache[key] then return mtls_cache[key] end
  local cert_pem, e1 = read_file(conf.client_cert)
  local key_pem, e2 = read_file(conf.client_key)
  if not cert_pem or not key_pem then return nil, e1 or e2 end
  local cert, e3 = ssl.parse_pem_cert(cert_pem)
  local priv, e4 = ssl.parse_pem_priv_key(key_pem)
  if not cert or not priv then return nil, e3 or e4 end
  mtls_cache[key] = { cert = cert, key = priv }
  return mtls_cache[key]
end

local function www_authenticate(conf)
  return 'Bearer resource_metadata="' .. conf.metadata_url .. '"'
end

local function unauthorized(conf, why)
  return kong.response.exit(401, { error = "invalid_token", error_description = why or "authorization required" },
    { ["WWW-Authenticate"] = www_authenticate(conf) })
end

local function url_encode(s)
  return (tostring(s):gsub("[^%w%-_%.~]", function(c) return string.format("%%%02X", string.byte(c)) end))
end

-- The one call. Returns the Broker's decoded answer and its HTTP status, or nil and a reason.
local function ask_broker(conf, token, tool)
  local mtls, merr = get_mtls(conf)
  if not mtls then return nil, "gateway credential unavailable: " .. tostring(merr) end
  local client = http.new()
  client:set_timeout(conf.timeout_ms)
  local uri, perr = client:parse_uri(conf.broker_url)
  if not uri then return nil, "bad broker_url: " .. tostring(perr) end
  local ok, cerr = client:connect {
    scheme = uri[1], host = uri[2], port = uri[3],
    ssl_verify = true, ssl_server_name = uri[2],
    ssl_client_cert = mtls.cert, ssl_client_priv_key = mtls.key,
  }
  if not ok then return nil, "connect: " .. tostring(cerr) end
  local body = "grant_type=" .. url_encode("urn:ietf:params:oauth:grant-type:token-exchange")
    .. "&subject_token_type=" .. url_encode("urn:ietf:params:oauth:token-type:access_token")
    .. "&subject_token=" .. url_encode(token)
    .. "&resource=" .. url_encode(conf.resource)
  if tool then body = body .. "&tool=" .. url_encode(tool) end
  local res, rerr = client:request {
    method = "POST", path = uri[4],
    headers = { ["Content-Type"] = "application/x-www-form-urlencoded", ["Host"] = uri[2] },
    body = body,
  }
  if not res then return nil, "request: " .. tostring(rerr) end
  local raw = res:read_body()
  client:close()
  return cjson.decode(raw) or {}, res.status
end

function AisBroker:access(conf)
  -- P1: no bearer token means 401 pointing at the protected-resource metadata, which names Idira as the authorization server.
  local auth = kong.request.get_header("authorization")
  local token = auth and auth:match("^[Bb]earer%s+(%S+)$")
  if not token then return unauthorized(conf) end

  -- P2a: the tool name is in the JSON-RPC body. Failing to read the body is a deny, never a pass-through.
  local tool
  local method = kong.request.get_method()
  if method == "POST" then
    local raw, berr = kong.request.get_raw_body()
    if not raw then
      return kong.response.exit(413, { error = "request_too_large", error_description = "the body could not be inspected: " .. tostring(berr) })
    end
    if raw ~= "" then
      local msg = cjson.decode(raw)
      if type(msg) ~= "table" then return kong.response.exit(400, { error = "invalid_request", error_description = "not JSON-RPC" }) end
      -- A JSON-RPC batch could hide a tools/call behind another message. Refuse it rather than guess.
      if #msg > 0 then return kong.response.exit(400, { error = "invalid_request", error_description = "JSON-RPC batches are not supported" }) end
      if msg.method == "tools/call" then
        tool = type(msg.params) == "table" and msg.params.name or nil
        if type(tool) ~= "string" or tool == "" then return kong.response.exit(400, { error = "invalid_request", error_description = "tools/call without a tool name" }) end
        -- MCP 2026-07-28 clients also send the tool in a header. The body is authoritative; a mismatch is refused.
        local header_tool = kong.request.get_header("mcp-name")
        if header_tool and header_tool ~= tool then
          return kong.response.exit(400, { error = "invalid_request", error_description = "Mcp-Name does not match the request body" })
        end
      end
    end
  end

  -- Cache only allows, keyed by token, resource and tool. A cache hit is the only way to skip the Broker.
  local cache_key = "ais-broker:" .. ngx.md5(token .. "|" .. conf.resource .. "|" .. (tool or ""))
  local cached = kong.cache:get(cache_key, { ttl = 0, neg_ttl = 0 }, function() return nil end)
  local app_token = cached and cached.app_token

  if not app_token then
    local answer, status = ask_broker(conf, token, tool)
    if not answer then
      kong.log.err("SAI Broker unreachable: ", status)
      return kong.response.exit(503, { error = "temporarily_unavailable", error_description = "the SAI Broker could not be reached" })
    end
    if status == 401 and answer.error == "invalid_token" then return unauthorized(conf, answer.error_description) end
    if status ~= 200 or type(answer.access_token) ~= "string" then
      local code = (status == 403 or status == 400) and status or 503
      return kong.response.exit(code, { error = answer.error or "access_denied", error_description = answer.error_description or "refused" })
    end
    app_token = answer.access_token
    local ttl = math.min(tonumber(answer.expires_in) or conf.max_cache_ttl, conf.max_cache_ttl)
    if ttl > 0 then
      -- Written only for an allow. kong.cache:get with a callback stores what the callback returns; here the value is the answer.
      kong.cache:invalidate_local(cache_key)
      kong.cache:get(cache_key, { ttl = ttl }, function() return { app_token = app_token } end)
    end
    if type(answer.ais) == "table" then
      kong.ctx.shared.ais = answer.ais
    end
  end

  -- P2c: replace the Authorization header. The AIS access token goes nowhere upstream.
  kong.service.request.set_header("Authorization", "Bearer " .. app_token)
  kong.service.request.clear_header("Mcp-Name")
end

function AisBroker:header_filter(conf)
  -- Tell the AI agent who the gateway thinks is acting, for the checks. Never a token.
  local ais = kong.ctx.shared.ais
  if ais and ais.decision_id then kong.response.set_header("X-AIS-Decision", ais.decision_id) end
end

return AisBroker
