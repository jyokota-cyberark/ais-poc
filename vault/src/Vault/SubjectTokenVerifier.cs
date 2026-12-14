using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AisPoc.Vault;

/// <summary>
/// Who a verified composite names: Maya as her IdP knows her (the key for her stored refresh token), the agent acting, the agent's
/// client, the server asked for, and the scopes the request may carry (requested ∩ the composite's own).
/// </summary>
internal sealed record Subject(string Issuer, string Sub, string Agent, string ServerId, DateTimeOffset ExpiresAt, string ClientId = "", string Email = "", string IdiraSub = "", string AgentAssurance = "", IReadOnlyList<string>? Scopes = null);

/// <summary>One thing the vault checked about a note, and whether it held. For the presenter page: facts, never the note.</summary>
internal sealed record Check(string Name, bool Held, string Detail);

internal sealed record VerifyResult(Subject? Subject, string? Failure, IReadOnlyList<Check>? Checks = null)
{
    public static VerifyResult Ok(Subject subject, IReadOnlyList<Check>? checks = null) => new(subject, null, checks);

    public static VerifyResult Fail(string reason, IReadOnlyList<Check>? checks = null) => new(null, reason, checks);
}

/// <summary>
/// The Token Module accepts one thing: a composite Idira signed, naming the user (sub) and the agent (act).
/// Two shapes are accepted. The real tenant's (measured 2026-12-02): iss = Idira SAI's app at the tenant, aud = that app's client id,
/// sub = the person, act = { sub = the agent's SPIFFE ID } and nothing else: the person's stored IdP token is found by (iss, sub), the
/// agent's registration by act.sub, and the scopes are what Idira SAI Policy decided (the Broker's request), capped by the registration.
/// The older simulated shape also carries idp_iss / idp_sub, client_id, scope and act.assurance; when present they are used.
/// It checks the signature against Idira's published keys, the issuer, the audience (ais), the expiry, that the agent is registered
/// for the server asked for (SAI registry), and caps the requested scopes by the composite's. RS256 only.
/// </summary>
internal sealed class SubjectTokenVerifier(ISubjectKeys keys, VaultOptions options, TimeProvider clock, ISaiRegistry registry)
{
    private static readonly TimeSpan MaxLifetime = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan parameters_skew = TimeSpan.FromSeconds(30);

    public async Task<VerifyResult> VerifyAsync(string? token, string? requestedServerId, CancellationToken ct, string? requestedScope = null)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            return VerifyResult.Fail("missing subject_token");
        }

        if (string.IsNullOrWhiteSpace(requestedServerId))
        {
            return VerifyResult.Fail("missing resource");
        }

        var handler = new JsonWebTokenHandler();
        JsonWebToken parsed;
        try
        {
            parsed = handler.ReadJsonWebToken(token);
        }
        catch (ArgumentException)
        {
            return VerifyResult.Fail("the composite is not a JWT");
        }

        if (!string.Equals(parsed.Alg, SecurityAlgorithms.RsaSha256, StringComparison.Ordinal))
        {
            return VerifyResult.Fail("unsupported signing algorithm");
        }

        // Which tenant signed this? Its issuer says, and the issuer must be one this module was told to trust: the default tenant's, or one
        // of the extra tenants'. The token is then checked against THAT tenant's keys, issuer and audience only, so one tenant's key can
        // never vouch for a composite that names another tenant.
        string expectedIssuer = options.IdiraIssuer;
        string expectedAudience = options.Audience;
        IReadOnlyList<SecurityKey> signingKeys;
        var tenant = options.Tenants.Values.FirstOrDefault(t => string.Equals(t.Issuer, parsed.Issuer, StringComparison.Ordinal));
        if (tenant is not null && !string.Equals(options.IdiraIssuer, parsed.Issuer, StringComparison.Ordinal))
        {
            expectedIssuer = tenant.Issuer;
            expectedAudience = tenant.Audience;
            signingKeys = await keys.GetForAsync(tenant.JwksUrl, parsed.Kid, ct).ConfigureAwait(false);
        }
        else
        {
            signingKeys = await keys.GetAsync(parsed.Kid, ct).ConfigureAwait(false);
        }

        if (signingKeys.Count == 0)
        {
            return VerifyResult.Fail("no signing key for this token");
        }

        var parameters = new TokenValidationParameters
        {
            ValidIssuer = expectedIssuer,
            ValidAudience = expectedAudience,
            IssuerSigningKeys = signingKeys,
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            RequireExpirationTime = true,
            RequireSignedTokens = true,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromSeconds(30),
            // Time comes from the injected clock, so tests (and the vault) agree on "now". A failure throws the standard
            // lifetime exceptions so the refusal says why.
            LifetimeValidator = (notBefore, expires, _, _) =>
            {
                var now = clock.GetUtcNow().UtcDateTime;
                if (expires is null || expires <= now - parameters_skew)
                {
                    throw new SecurityTokenExpiredException("expired") { Expires = expires ?? DateTime.MinValue };
                }

                if (notBefore is not null && notBefore > now + parameters_skew)
                {
                    throw new SecurityTokenNotYetValidException("not yet valid");
                }

                return true;
            },
        };

        var result = await handler.ValidateTokenAsync(token, parameters).ConfigureAwait(false);
        if (!result.IsValid)
        {
            return VerifyResult.Fail(Describe(result.Exception));
        }

        var jwt = (JsonWebToken)result.SecurityToken;
        var checks = new List<Check>
        {
            new("signature", true, $"RS256, key {parsed.Kid}, matches Idira's published composite key"),
            new("issuer", true, $"{jwt.Issuer} = Idira"),
            new("audience", true, $"{string.Join(",", jwt.Audiences)} = AIS (this Token Module)"),
            new("lifetime", true, $"expires {jwt.ValidTo:HH:mm:ss}Z, {(int)(jwt.ValidTo - clock.GetUtcNow().UtcDateTime).TotalSeconds}s left"),
        };
        if (jwt.ValidTo - jwt.ValidFrom > MaxLifetime + TimeSpan.FromSeconds(30) && jwt.ValidFrom != DateTime.MinValue)
        {
            return VerifyResult.Fail("the composite lives too long");
        }

        var issuer = Claim(jwt, "idp_iss") ?? jwt.Issuer;
        var sub = Claim(jwt, "idp_sub") ?? jwt.Subject;
        var (agent, assurance) = ActorOf(jwt);
        if (string.IsNullOrEmpty(issuer) || string.IsNullOrEmpty(sub) || agent is null)
        {
            return VerifyResult.Fail("the composite is missing required claims");
        }

        // Without act.assurance (the tenant copies only act.sub): Idira SAI names an agent that brought no SVID under /ais-client/.
        assurance ??= agent.Contains("/ais-client/", StringComparison.Ordinal) ? "client" : "svid";

        // The agent must be registered for this server (SAI registry), found by its client id or, without one, by act.sub.
        var registration = await registry.GetAsync(Claim(jwt, "client_id") ?? agent, ct).ConfigureAwait(false);
        if (registration is null || !registration.Servers.TryGetValue(requestedServerId, out var serverEntry))
        {
            return VerifyResult.Fail("the agent is not registered for this server");
        }

        // Scope cap: what was asked for, within the composite's scope and the server's registration. No request means the server's registered scopes.
        // An empty composite scope (the tenant's) does not narrow: the request carries Idira SAI Policy's decision.
        var compositeScopes = (Claim(jwt, "scope") ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.Ordinal);
        var asked = string.IsNullOrWhiteSpace(requestedScope) ? serverEntry.Scopes : requestedScope.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var granted = asked.Where(s => (compositeScopes.Count == 0 || compositeScopes.Contains(s)) && serverEntry.Scopes.Contains(s, StringComparer.Ordinal)).Distinct(StringComparer.Ordinal).ToList();
        if (granted.Count == 0)
        {
            return VerifyResult.Fail("no requested scope is within the composite and the server's registration");
        }

        checks.Add(new Check("server", true, $"{registration.Name} is registered for '{requestedServerId}' (route {serverEntry.Route})"));
        checks.Add(new Check("scopes", true, $"asked {string.Join(' ', asked)}; composite allows {(compositeScopes.Count == 0 ? "(no limit: Idira SAI Policy decided)" : string.Join(' ', compositeScopes))}; granted {string.Join(' ', granted)}"));
        checks.Add(new Check("user and agent", true, $"user {sub} at {issuer}, acting through {agent} ({assurance})"));
        return VerifyResult.Ok(new Subject(issuer, sub, agent, requestedServerId, new DateTimeOffset(jwt.ValidTo, TimeSpan.Zero), registration.ClientId, Claim(jwt, "email") ?? Claim(jwt, "unique_name") ?? string.Empty, jwt.Subject ?? string.Empty, assurance ?? string.Empty, granted), checks);
    }

    private static string? Claim(JsonWebToken jwt, string name) =>
        jwt.TryGetPayloadValue<string>(name, out var value) && !string.IsNullOrWhiteSpace(value) ? value : null;

    private static (string? Agent, string? Assurance) ActorOf(JsonWebToken jwt)
    {
        // RFC 8693 `act`: the agent acting for the user, and how Idira proved it (an SVID, or the registered client only).
        if (!jwt.TryGetPayloadValue<JsonElement>("act", out var act) || act.ValueKind != JsonValueKind.Object)
        {
            return (null, null);
        }

        var sub = act.TryGetProperty("sub", out var s) && s.ValueKind == JsonValueKind.String ? s.GetString() : null;
        var assurance = act.TryGetProperty("assurance", out var a) && a.ValueKind == JsonValueKind.String ? a.GetString() : null;
        return (sub, assurance);
    }

    private static string Describe(Exception? exception) => exception switch
    {
        SecurityTokenExpiredException => "the composite has expired",
        SecurityTokenNotYetValidException => "the composite is not valid yet",
        SecurityTokenInvalidAudienceException => "the composite is for a different audience",
        SecurityTokenInvalidIssuerException => "the composite was not issued by Idira",
        SecurityTokenSignatureKeyNotFoundException => "the composite's signing key is unknown",
        SecurityTokenInvalidSignatureException => "the composite's signature is not valid",
        _ => "the composite is not valid",
    };
}
