using Microsoft.IdentityModel.Tokens;

namespace AisPoc.Vault;

/// <summary>Where the Token Module gets Idira's public keys for composites. (Kept under its old interface name to limit churn.)</summary>
internal interface ISubjectKeys
{
    /// <summary>Keys that could have signed a token with this key ID. Empty when none match.</summary>
    Task<IReadOnlyList<SecurityKey>> GetAsync(string? kid, CancellationToken ct);

    /// <summary>The same, for another tenant's published keys. A tenant's keys are cached apart and never tried on another tenant's token.</summary>
    Task<IReadOnlyList<SecurityKey>> GetForAsync(string jwksUrl, string? kid, CancellationToken ct);
}

/// <summary>
/// Reads Idira's composite JWKS and caches it. A key ID it does not know triggers one refetch (key rotation),
/// but never more than once a minute, so a flood of forged tokens cannot turn into a flood of fetches.
/// </summary>
internal sealed class TenantKeys(HttpClient http, VaultOptions options, TimeProvider clock) : ISubjectKeys, IDisposable
{
    private readonly Dictionary<string, TenantKeys> others = new(StringComparer.Ordinal);
    private readonly object othersLock = new();
    private string? jwksOverride;

    private static readonly TimeSpan MinRefetch = TimeSpan.FromMinutes(1);
    private readonly SemaphoreSlim gate = new(1, 1);
    private List<JsonWebKey> cached = [];
    private DateTimeOffset fetchedAt = DateTimeOffset.MinValue;

    public void Dispose()
    {
        gate.Dispose();
        lock (othersLock)
        {
            foreach (var other in others.Values)
            {
                other.Dispose();
            }
        }
    }

    public Task<IReadOnlyList<SecurityKey>> GetForAsync(string jwksUrl, string? kid, CancellationToken ct)
    {
        TenantKeys keysForTenant;
        lock (othersLock)
        {
            if (!others.TryGetValue(jwksUrl, out keysForTenant!))
            {
                keysForTenant = new TenantKeys(http, options, clock) { jwksOverride = jwksUrl };
                others[jwksUrl] = keysForTenant;
            }
        }

        return keysForTenant.GetAsync(kid, ct);
    }

    public async Task<IReadOnlyList<SecurityKey>> GetAsync(string? kid, CancellationToken ct)
    {
        var match = Match(kid);
        if (match.Count > 0)
        {
            return match;
        }

        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            match = Match(kid);
            if (match.Count > 0)
            {
                return match;
            }

            if (clock.GetUtcNow() - fetchedAt < MinRefetch && cached.Count > 0)
            {
                return [];
            }

            using var response = await http.GetAsync(new Uri(jwksOverride ?? options.IdiraJwksUrl), ct).ConfigureAwait(false);
            fetchedAt = clock.GetUtcNow();
            if (!response.IsSuccessStatusCode)
            {
                return [];
            }

            var body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            cached = new JsonWebKeySet(body).Keys.Where(k => string.Equals(k.Kty, "RSA", StringComparison.Ordinal)).ToList();
            return Match(kid);
        }
        finally
        {
            gate.Release();
        }
    }

    private List<SecurityKey> Match(string? kid) =>
        cached.Where(k => kid is null || string.Equals(k.Kid, kid, StringComparison.Ordinal)).Cast<SecurityKey>().ToList();
}

/// <summary>One agent's entry in the SAI registry: its servers, with each one's route and registered scopes.</summary>
internal sealed record Registration(string ClientId, string Name, IReadOnlyDictionary<string, ServerEntry> Servers);

internal sealed record ServerEntry(string Route, IReadOnlyList<string> Scopes, string Name);

internal interface ISaiRegistry
{
    /// <summary>The agent's entry, by its client id or by the agent's SPIFFE ID (act.sub).</summary>
    Task<Registration?> GetAsync(string clientId, CancellationToken ct);
}

/// <summary>Reads the SAI registry (who may use which server, and by which route). Cached for a minute per agent.</summary>
internal sealed class SaiRegistry(HttpClient http, VaultOptions options, TimeProvider clock) : ISaiRegistry
{
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, (Registration? Value, DateTimeOffset At)> cache = new(StringComparer.Ordinal);

    public async Task<Registration?> GetAsync(string clientId, CancellationToken ct)
    {
        if (cache.TryGetValue(clientId, out var held) && clock.GetUtcNow() - held.At < TimeSpan.FromMinutes(1))
        {
            return held.Value;
        }

        Registration? value = null;
        using var response = await http.GetAsync(new Uri($"{options.SaiRegistryUrl.TrimEnd('/')}/{Uri.EscapeDataString(clientId)}"), ct).ConfigureAwait(false);
        if (response.IsSuccessStatusCode)
        {
            using var doc = System.Text.Json.JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false));
            var root = doc.RootElement;
            var servers = new Dictionary<string, ServerEntry>(StringComparer.Ordinal);
            if (root.TryGetProperty("servers", out var s) && s.ValueKind == System.Text.Json.JsonValueKind.Object)
            {
                foreach (var server in s.EnumerateObject())
                {
                    var scopes = server.Value.TryGetProperty("scopes", out var sc) ? sc.EnumerateArray().Select(x => x.GetString() ?? string.Empty).ToList() : [];
                    servers[server.Name] = new ServerEntry(server.Value.GetProperty("route").GetString() ?? string.Empty, scopes, server.Value.TryGetProperty("name", out var n) ? n.GetString() ?? server.Name : server.Name);
                }
            }

            var id = root.TryGetProperty("client_id", out var cid) && cid.ValueKind == System.Text.Json.JsonValueKind.String ? cid.GetString() ?? clientId : clientId;
            value = new Registration(id, root.TryGetProperty("name", out var nm) ? nm.GetString() ?? clientId : clientId, servers);
        }

        cache[clientId] = (value, clock.GetUtcNow());
        return value;
    }
}
