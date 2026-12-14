using System.Text.Json;

namespace AisPoc.Vault;

/// <summary>One vendor app (GitHub) whose tokens this module holds, as the Idira SAI Credential Store would.</summary>
internal sealed class VendorOptions
{
    /// <summary>The vendor's token endpoint (GitHub: https://github.com/login/oauth/access_token).</summary>
    public string TokenUrl { get; set; } = "";

    public string ClientId { get; set; } = "";

    public string ClientSecret { get; set; } = "";

    /// <summary>Redirect URIs the code may have been issued for; anything else is refused before the vendor is called.</summary>
    public string RedirectUris { get; set; } = "";

    /// <summary>Where the vendor revokes a person's grant (GitHub: https://api.github.com/applications/{client_id}/grant). Empty: not revoked at the vendor.</summary>
    public string RevokeUrl { get; set; } = "";
}

internal sealed record VendorTokens(string AccessToken, DateTimeOffset ExpiresAt, string? RefreshToken);

/// <summary>Talks to a vendor's token endpoint: redeem a code, refresh a token. GitHub answers 200 with an "error" field on failure.</summary>
internal sealed class VendorClient(HttpClient http, TimeProvider clock)
{
    public Task<(VendorTokens? Tokens, string? Error)> RedeemAsync(VendorOptions vendor, string code, string? verifier, string redirectUri, CancellationToken ct) =>
        SendAsync(vendor, new() { ["grant_type"] = "authorization_code", ["code"] = code, ["redirect_uri"] = redirectUri, ["code_verifier"] = verifier ?? "" }, ct);

    public Task<(VendorTokens? Tokens, string? Error)> RefreshAsync(VendorOptions vendor, string refreshToken, CancellationToken ct) =>
        SendAsync(vendor, new() { ["grant_type"] = "refresh_token", ["refresh_token"] = refreshToken }, ct);

    /// <summary>Revokes the person's grant at the vendor (GitHub: DELETE /applications/{client_id}/grant, app credentials, the token in the body). True on 204.</summary>
    public async Task<bool> RevokeAsync(VendorOptions vendor, string accessToken, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Delete, new Uri(vendor.RevokeUrl))
        {
            Content = new StringContent(JsonSerializer.Serialize(new { access_token = accessToken }), System.Text.Encoding.UTF8, "application/json"),
        };
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Basic", Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes($"{vendor.ClientId}:{vendor.ClientSecret}")));
        request.Headers.Accept.ParseAdd("application/vnd.github+json");
        request.Headers.UserAgent.ParseAdd("ais-poc-credential-store");
        try
        {
            using var response = await http.SendAsync(request, ct).ConfigureAwait(false);
            return (int)response.StatusCode == 204;
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException)
        {
            return false;
        }
    }

    private async Task<(VendorTokens? Tokens, string? Error)> SendAsync(VendorOptions vendor, Dictionary<string, string> form, CancellationToken ct)
    {
        form["client_id"] = vendor.ClientId;
        form["client_secret"] = vendor.ClientSecret;
        foreach (var empty in form.Where(kv => kv.Value.Length == 0).Select(kv => kv.Key).ToList())
        {
            form.Remove(empty);
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(vendor.TokenUrl)) { Content = new FormUrlEncodedContent(form) };
        request.Headers.Accept.ParseAdd("application/json");
        HttpResponseMessage response;
        try
        {
            response = await http.SendAsync(request, ct).ConfigureAwait(false);
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException)
        {
            return (null, "vendor_unreachable");
        }

        using (response)
        {
            JsonElement root;
            try
            {
                root = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false)).RootElement.Clone();
            }
            catch (JsonException)
            {
                return (null, $"vendor answered {(int)response.StatusCode} with no JSON");
            }

            // GitHub reports a failed grant as HTTP 200 with an "error" field: treat any error field as a failure.
            if (root.TryGetProperty("error", out var err))
            {
                return (null, err.GetString() ?? "error");
            }

            if (!response.IsSuccessStatusCode || !root.TryGetProperty("access_token", out var at) || at.GetString() is not { Length: > 0 } access)
            {
                return (null, $"vendor answered {(int)response.StatusCode}");
            }

            // A GitHub App user token lives about 8 hours; an OAuth App token has no expiry (treated as one hour here).
            var seconds = root.TryGetProperty("expires_in", out var exp) && exp.TryGetInt32(out var s) ? s : 3600;
            var refresh = root.TryGetProperty("refresh_token", out var rt) ? rt.GetString() : null;
            return (new VendorTokens(access, clock.GetUtcNow().AddSeconds(seconds), refresh), null);
        }
    }
}

/// <summary>
/// The vendor route (design 7.3): the Idira SAI Credential Store holds the vendor's tokens for the user; the POC's Token Module
/// stands in for it. The refresh token is kept on disk with the same encryption and lease as IdP refresh tokens, filed under the
/// person (issuer, sub), the AI tool (its client id in the SAI Registry) and the server (design 7.3: tenant, user, agent, server).
/// The access token is kept in memory only. Nobody else ever holds either. Another AI tool of the same person has its own connection.
/// </summary>
internal sealed class VendorService
{
    // The Credential Store's own file, apart from Idira Identity's Token Storage (two stores in the design, one process in the POC).
    private readonly TokenStore store;
    private readonly VendorClient client;
    private readonly VaultOptions options;
    private readonly TimeProvider clock;
    private readonly IEventSink events;

    public VendorService(SecretProtector protector, VendorClient client, VaultOptions options, TimeProvider clock, IEventSink events)
    {
        store = new TokenStore(protector, new VaultOptions { StorePath = $"{options.StorePath}.credential-store" });
        this.client = client;
        this.options = options;
        this.clock = clock;
        this.events = events;
    }

    public StoreSummary Summary() => store.Summary();

    public (IReadOnlyList<RecordView> Named, int Unnamed) List() => store.List();

    /// <summary>LOCAL DEV ONLY: the values held for one person + AI tool + server (see TokenStore.Reveal).</summary>
    public object? Reveal(string vendorId, string issuer, string sub, string agent) => store.Reveal(issuer, VendorSub(vendorId, agent, sub));

    /// <summary>Forgets the person's vendor connection, after revoking their grant at the vendor when the vendor offers it.</summary>
    public async Task<(bool Had, bool? RevokedAtVendor)> DisconnectAsync(string vendorId, string issuer, string sub, string agent, CancellationToken ct)
    {
        var vsub = VendorSub(vendorId, agent, sub);
        using var lease = await store.LockUserAsync(issuer, vsub, ct).ConfigureAwait(false);
        var had = store.Has(issuer, vsub);
        bool? revoked = null;
        if (had && options.Vendor.TryGetValue(vendorId, out var vendor) && !string.IsNullOrEmpty(vendor.RevokeUrl))
        {
            var access = store.GetAppToken(issuer, vsub, vendorId)?.AccessToken;
            var stored = store.GetRefreshToken(issuer, vsub);
            if (access is null && stored is not null)
            {
                access = stored.StartsWith("at:", StringComparison.Ordinal) ? stored[3..] : (await client.RefreshAsync(vendor, stored, ct).ConfigureAwait(false)).Tokens?.AccessToken;
            }

            if (access is not null)
            {
                revoked = await client.RevokeAsync(vendor, access, ct).ConfigureAwait(false);
            }
        }

        store.Delete(issuer, vsub);
        events.Emit("vendor", had ? "Credential Store forgot the vendor connection" : "Nothing to forget for this person", new() { ["vendor"] = vendorId, ["revoked at the vendor"] = revoked is null ? "not attempted" : revoked.Value ? "yes" : "no" });
        return (had, revoked);
    }

    /// <summary>Forgets every vendor connection (a clean start). Grants at the vendor are revoked only for people disconnected one by one.</summary>
    public void Wipe()
    {
        store.Clear();
        events.Emit("vendor", "Credential Store wiped: no vendor connection is held", new());
    }

    /// <summary>The record's subject: the person, for one AI tool and one server (the server is the vendor app here). The issuer is the tenant.</summary>
    public static string VendorSub(string server, string agent, string sub) => $"vendor|{server}|{agent}|{sub}";

    public bool Has(string issuer, string sub, string agent, string vendor) => store.Has(issuer, VendorSub(vendor, agent, sub));

    public async Task<(bool Ok, string? Error)> ConnectAsync(string vendorId, string issuer, string sub, string agent, string code, string? verifier, string redirectUri, CancellationToken ct)
    {
        if (!options.Vendor.TryGetValue(vendorId, out var vendor))
        {
            return (false, "unknown vendor");
        }

        if (!vendor.RedirectUris.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Contains(redirectUri, StringComparer.Ordinal))
        {
            return (false, "redirect_uri is not allowed for this vendor app");
        }

        var (tokens, error) = await client.RedeemAsync(vendor, code, verifier, redirectUri, ct).ConfigureAwait(false);
        if (tokens is null)
        {
            events.Emit("vendor", "The vendor refused the code", new() { ["vendor"] = vendorId, ["error"] = error ?? "unknown" });
            return (false, error);
        }

        var vsub = VendorSub(vendorId, agent, sub);
        using (await store.LockUserAsync(issuer, vsub, ct).ConfigureAwait(false))
        {
            // No refresh token (an OAuth App): keep the access token itself as the stored credential.
            store.PutRefreshToken(issuer, vsub, tokens.RefreshToken ?? $"at:{tokens.AccessToken}");
            store.PutAppToken(issuer, vsub, vendorId, new CachedAppToken(tokens.AccessToken, tokens.ExpiresAt));
        }

        events.Emit("vendor", "Credential Store keeps the vendor's tokens: refresh token encrypted on disk, access token in memory", new()
        {
            ["vendor"] = vendorId,
            ["access token lives until"] = tokens.ExpiresAt.ToString("u"),
            ["refresh token"] = tokens.RefreshToken is null ? "none (OAuth App)" : "yes, encrypted, filed under the person, the AI tool and the server",
            ["held by the gateway or the agent"] = "no",
        });
        return (true, null);
    }

    /// <summary>The vendor's access token for this person: from memory, or refreshed (the rotated refresh token is saved first).</summary>
    public async Task<ExchangeOutcome> TokenAsync(Subject subject, string vendorId, CancellationToken ct)
    {
        if (!options.Vendor.TryGetValue(vendorId, out var vendor))
        {
            return ExchangeOutcome.Fail(400, "invalid_target", $"{vendorId} has no vendor app configured");
        }

        // The AI tool as the SAI Registry knows it (verified from the composite), not a name the caller chose.
        var vsub = VendorSub(vendorId, subject.ClientId, subject.Sub);
        using var lease = await store.LockUserAsync(subject.Issuer, vsub, ct).ConfigureAwait(false);
        var margin = TimeSpan.FromSeconds(options.TokenReuseMarginSeconds);
        if (store.GetAppToken(subject.Issuer, vsub, vendorId) is { } cached && cached.ExpiresAt - margin > clock.GetUtcNow())
        {
            events.Emit("vendor", "Credential Store serves the vendor token it holds (no call to the vendor)", new() { ["vendor"] = vendorId });
            return ExchangeOutcome.Ok(cached.AccessToken, (int)(cached.ExpiresAt - clock.GetUtcNow()).TotalSeconds, cacheHit: true);
        }

        var stored = store.GetRefreshToken(subject.Issuer, vsub);
        if (stored is null)
        {
            events.Emit("vendor", "No vendor connection for this person yet: connect once", new() { ["vendor"] = vendorId });
            return ExchangeOutcome.Fail(400, "connect_required", $"{vendorId} is not connected for this person yet");
        }

        if (stored.StartsWith("at:", StringComparison.Ordinal))
        {
            // An OAuth App token that does not expire: serve it as is.
            var at = stored[3..];
            store.PutAppToken(subject.Issuer, vsub, vendorId, new CachedAppToken(at, clock.GetUtcNow().AddHours(1)));
            return ExchangeOutcome.Ok(at, 3600, cacheHit: false);
        }

        var (tokens, error) = await client.RefreshAsync(vendor, stored, ct).ConfigureAwait(false);
        if (tokens is null)
        {
            if (error is not "vendor_unreachable")
            {
                store.Delete(subject.Issuer, vsub);
            }

            events.Emit("vendor", "The vendor refused the refresh: connect again", new() { ["vendor"] = vendorId, ["error"] = error ?? "unknown" });
            return error is "vendor_unreachable"
                ? ExchangeOutcome.Fail(502, "temporarily_unavailable", $"{vendorId} could not be reached")
                : ExchangeOutcome.Fail(400, "connect_required", $"{vendorId} needs to be connected again");
        }

        if (!string.IsNullOrEmpty(tokens.RefreshToken) && !string.Equals(tokens.RefreshToken, stored, StringComparison.Ordinal))
        {
            store.PutRefreshToken(subject.Issuer, vsub, tokens.RefreshToken);
            events.Emit("vendor", "Credential Store saves the vendor's rotated refresh token before answering", new() { ["vendor"] = vendorId });
        }

        store.PutAppToken(subject.Issuer, vsub, vendorId, new CachedAppToken(tokens.AccessToken, tokens.ExpiresAt));
        events.Emit("vendor", "Credential Store refreshed the vendor token", new() { ["vendor"] = vendorId, ["lives until"] = tokens.ExpiresAt.ToString("u") });
        return ExchangeOutcome.Ok(tokens.AccessToken, (int)(tokens.ExpiresAt - clock.GetUtcNow()).TotalSeconds, cacheHit: false);
    }
}
