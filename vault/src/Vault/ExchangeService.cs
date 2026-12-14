namespace AisPoc.Vault;

internal sealed record ExchangeOutcome(int Status, string? AccessToken, int ExpiresIn, string? Error, string? Description, bool CacheHit, string? Scope = null)
{
    public static ExchangeOutcome Ok(string token, int expiresIn, bool cacheHit) => new(200, token, expiresIn, null, null, cacheHit);

    public static ExchangeOutcome Fail(int status, string error, string description) => new(status, null, 0, error, description, false);
}

/// <summary>
/// RFC 8693 token exchange: a verified subject token in, an app token for the user out.
/// The caller never names the user. The user comes only from the signed note, so a gateway cannot ask for someone else's token.
/// </summary>
internal sealed class ExchangeService(SubjectTokenVerifier verifier, TokenStore store, IdpClient idp, TrustedTokenClient trustedClient, AssertionSigner signer, ISaiRegistry registry, VaultOptions options, TimeProvider clock, IEventSink events, VendorService vendors)
{
    public async Task<ExchangeOutcome> ExchangeAsync(string? subjectToken, string? resource, CancellationToken ct, string? scope = null)
    {
        var (outcome, granted) = await RouteAsync(subjectToken, resource, scope, ct).ConfigureAwait(false);
        return outcome.AccessToken is null || granted is null ? outcome : outcome with { Scope = string.Join(' ', granted) };
    }

    private async Task<(ExchangeOutcome Outcome, IReadOnlyList<string>? Granted)> RouteAsync(string? subjectToken, string? resource, string? scope, CancellationToken ct)
    {
        var verifiedEarly = await verifier.VerifyAsync(subjectToken, resource, ct, scope).ConfigureAwait(false);
        return (await RouteVerifiedAsync(verifiedEarly, ct).ConfigureAwait(false), verifiedEarly.Subject?.Scopes);
    }

    private async Task<ExchangeOutcome> RouteVerifiedAsync(VerifyResult verified, CancellationToken ct)
    {
        if (verified.Subject is not { } subject)
        {
            events.Emit("exchange", "Exchange refused", new() { ["reason"] = verified.Failure ?? "invalid" });
            return ExchangeOutcome.Fail(400, "invalid_grant", verified.Failure ?? "subject_token is not valid");
        }

        events.Emit("exchange", "Token Module checked Idira's composite and accepted it", Facts(verified.Checks, subject));

        var registration = await registry.GetAsync(subject.ClientId, ct).ConfigureAwait(false);
        var route = registration?.Servers.GetValueOrDefault(subject.ServerId)?.Route ?? "okta_token";
        // Cached per user, agent, server and scope set: a token for "read" is never handed out for a "read write" request, or the reverse.
        var cacheServer = $"{subject.ServerId}|{subject.Agent}|{string.Join(' ', subject.Scopes ?? [])}";

        // The vendor route (GitHub): the vendor's own token, held here (standing in for the Idira SAI Credential Store), when the
        // vendor app is configured. Without it the gateway holds the vendor token and none is given.
        if (route == "vendor" && options.Vendor.ContainsKey(subject.ServerId))
        {
            return await vendors.TokenAsync(subject, subject.ServerId, ct).ConfigureAwait(false);
        }

        if (route is not ("okta_token" or "idira_trusted"))
        {
            events.Emit("exchange", "Exchange refused", new() { ["reason"] = $"route {route} has no Token Module token", ["server"] = subject.ServerId });
            return ExchangeOutcome.Fail(400, "invalid_target", $"{subject.ServerId} uses the {route} route; the Token Module issues no token for it");
        }

        if (route == "idira_trusted")
        {
            return await ViaIdiraTrustedAsync(subject, cacheServer, ct).ConfigureAwait(false);
        }

        using var userLock = await store.LockUserAsync(subject.Issuer, subject.Sub, ct).ConfigureAwait(false);

        // Reuse an app token that is still good. No call to the IdP.
        var margin = TimeSpan.FromSeconds(options.TokenReuseMarginSeconds);
        if (store.GetAppToken(subject.Issuer, subject.Sub, cacheServer) is { } cached && cached.ExpiresAt - margin > clock.GetUtcNow())
        {
            events.Emit("exchange", "App token served from the vault's cache (no call to the IdP)", new() { ["server"] = subject.ServerId });
            return ExchangeOutcome.Ok(cached.AccessToken, (int)(cached.ExpiresAt - clock.GetUtcNow()).TotalSeconds, cacheHit: true);
        }

        var refreshToken = store.GetRefreshToken(subject.Issuer, subject.Sub);
        if (refreshToken is null)
        {
            events.Emit("exchange", "No refresh token held for this user", new() { ["server"] = subject.ServerId });
            return ExchangeOutcome.Fail(400, "invalid_grant", "no IdP token is held for this user; sign in again");
        }

        events.Emit("exchange", "Vault asks the IdP for an app token with the stored refresh token", new()
        {
            ["request"] = "POST the IdP's token endpoint",
            ["grant_type"] = "refresh_token",
            ["API asked for (resource)"] = subject.ServerId,
            ["refresh token sent"] = "the one decrypted from the vault's file for this user (not shown)",
            ["authenticated as"] = "the vault's own client at the IdP",
        });
        var result = await idp.RefreshAsync(refreshToken, subject.ServerId, ct).ConfigureAwait(false);
        if (result.Tokens is not { } tokens)
        {
            if (result.UserGone)
            {
                // The IdP no longer honours this user. Drop what we hold.
                store.Delete(subject.Issuer, subject.Sub);
                events.Emit("exchange", "IdP refused the refresh: the user's stored token was removed", new() { ["server"] = subject.ServerId });
                return ExchangeOutcome.Fail(400, "invalid_grant", "the IdP no longer honours this user");
            }

            events.Emit("exchange", "IdP could not be reached or refused", new() { ["error"] = result.Error ?? "unknown" });
            return ExchangeOutcome.Fail(502, "temporarily_unavailable", "the IdP could not be reached");
        }

        // Save a rotated refresh token BEFORE answering. If the process died after the IdP rotated the token
        // but before we stored the new one, the user would be locked out with no valid token anywhere.
        if (!string.IsNullOrEmpty(tokens.RefreshToken) && !string.Equals(tokens.RefreshToken, refreshToken, StringComparison.Ordinal))
        {
            store.PutRefreshToken(subject.Issuer, subject.Sub, tokens.RefreshToken);
            events.Emit("exchange", "Vault saves the rotated refresh token before replying", new() { ["what changed"] = "the IdP returned a NEW refresh token; the old one is now useless", ["saved"] = "encrypted, to disk, BEFORE this reply goes back", ["why"] = "a crash after the IdP rotated but before saving would lock the user out" });
        }

        var expiresAt = clock.GetUtcNow().AddSeconds(tokens.ExpiresInSeconds);
        store.PutAppToken(subject.Issuer, subject.Sub, cacheServer, new CachedAppToken(tokens.AccessToken, expiresAt));
        return ExchangeOutcome.Ok(tokens.AccessToken, tokens.ExpiresInSeconds, cacheHit: false);
    }

    /// <summary>
    /// The Idira-trusted route: no IdP and no stored refresh token. The Token Module signs an assertion (sub = the user,
    /// act = the agent, only the granted scopes) and redeems it at the customer's authorization server, which trusts this key. The server's
    /// token therefore names the agent: the only route that carries it to the server.
    /// </summary>
    private async Task<ExchangeOutcome> ViaIdiraTrustedAsync(Subject subject, string cacheServer, CancellationToken ct)
    {
        var margin = TimeSpan.FromSeconds(options.TokenReuseMarginSeconds);
        if (store.GetAppToken(subject.Issuer, subject.Sub, cacheServer) is { } cached && cached.ExpiresAt - margin > clock.GetUtcNow())
        {
            events.Emit("exchange", "Server token served from the Token Module's cache (no assertion needed)", new() { ["server"] = subject.ServerId });
            return ExchangeOutcome.Ok(cached.AccessToken, (int)(cached.ExpiresAt - clock.GetUtcNow()).TotalSeconds, cacheHit: true);
        }

        if (!options.TrustedAs.TryGetValue(subject.ServerId, out var trusted))
        {
            return ExchangeOutcome.Fail(400, "invalid_target", "this server has no trusted authorization server configured");
        }

        var assertion = signer.Sign(options.AssertionIssuer, trusted.Audience, subject, subject.ServerId, clock);
        events.Emit("exchange", "Token Module signs an assertion for the customer's authorization server (Idira-trusted route)", new()
        {
            ["sub (the user)"] = subject.IdiraSub,
            ["act (the agent)"] = subject.Agent,
            ["scopes"] = string.Join(' ', subject.Scopes ?? []),
            ["audience"] = trusted.Audience,
            ["life seconds"] = "120, single use",
            ["no IdP involved"] = "no stored refresh token is used on this route",
        });
        var redeemed = await trustedClient.RedeemAsync(assertion, trusted.TokenUrl, ct).ConfigureAwait(false);
        if (redeemed.AccessToken is null)
        {
            events.Emit("exchange", "The customer's authorization server refused Idira's assertion", new() { ["error"] = redeemed.Error ?? "unknown" });
            var transient = redeemed.Error is "as_unreachable" or "as_timeout";
            return ExchangeOutcome.Fail(transient ? 502 : 400, transient ? "temporarily_unavailable" : "invalid_grant", "the server's authorization server would not accept Idira's assertion");
        }

        store.PutAppToken(subject.Issuer, subject.Sub, cacheServer, new CachedAppToken(redeemed.AccessToken, clock.GetUtcNow().AddSeconds(redeemed.ExpiresInSeconds)));
        events.Emit("exchange", "The customer's authorization server issued its own token, naming the user and the agent", new() { ["kept for"] = $"{redeemed.ExpiresInSeconds} seconds, in memory" });
        return ExchangeOutcome.Ok(redeemed.AccessToken, redeemed.ExpiresInSeconds, cacheHit: false);
    }

    /// <summary>The checks the vault made, as plain facts for the presenter page. Never the note itself.</summary>
    private static Dictionary<string, string> Facts(IReadOnlyList<Check>? checks, Subject subject)
    {
        var facts = new Dictionary<string, string>();
        foreach (var check in checks ?? [])
        {
            facts[$"check: {check.Name}"] = (check.Held ? "held: " : "FAILED: ") + check.Detail;
        }

        facts["Token Module then"] = "uses the route the SAI registry names for this server";
        return facts;
    }
}
