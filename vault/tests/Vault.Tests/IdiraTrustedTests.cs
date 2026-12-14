using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Vault.Tests;

/// <summary>The Idira-trusted route. No IdP, no stored refresh token; the Token Module signs, the customer AS redeems.</summary>
public sealed class IdiraTrustedTests : IDisposable
{
    private readonly VaultHost host = new();

    public void Dispose() => host.Dispose();

    private async Task<(HttpStatusCode Status, JsonElement Body)> ExchangeAsync(string composite, string server = "fake-wiki", string? scope = null)
    {
        using var client = host.Client;
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange",
            ["subject_token_type"] = "urn:ietf:params:oauth:token-type:jwt",
            ["subject_token"] = composite,
            ["resource"] = server,
        };
        if (scope is not null)
        {
            form["scope"] = scope;
        }

        using var response = await client.PostAsync("/token", new FormUrlEncodedContent(form));
        return (response.StatusCode, JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.Clone());
    }

    [Fact]
    public async Task A_vendor_route_server_gets_no_token_and_the_IdP_is_never_asked()
    {
        // GitHub: the vendor's own token, held by the gateway. An unknown route must not fall through to the Okta route.
        host.Registry.Servers["github"] = new("vendor", ["read"], "GitHub");
        var (status, body) = await ExchangeAsync(host.Tenant.Token(server: "github"), server: "github");

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("invalid_target", body.GetProperty("error").GetString());
        Assert.Equal(0, host.Okta.Calls);
        Assert.Equal(0, host.TrustedAs.Calls);
    }

    [Fact]
    public async Task The_server_token_comes_from_the_customer_AS_with_no_IdP_call_and_no_stored_refresh_token()
    {
        // Nothing stored for the user: this route does not need it.
        var (status, body) = await ExchangeAsync(host.Tenant.Token());

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal("trusted-as-token-1", body.GetProperty("access_token").GetString());
        Assert.Equal(0, host.Okta.Calls);
        Assert.Equal(1, host.TrustedAs.Calls);
    }

    [Fact]
    public async Task The_assertion_names_the_user_and_the_agent_and_only_the_granted_scope_and_is_signed_by_the_published_key()
    {
        await ExchangeAsync(host.Tenant.Token(scope: "read write"), scope: "read write");
        var assertion = host.TrustedAs.Last["assertion"]!;
        Assert.Equal("urn:ietf:params:oauth:grant-type:jwt-bearer", host.TrustedAs.Last["grant_type"]);
        Assert.Null(host.TrustedAs.Last["client_secret"]);

        using var client = host.Client;
        var jwks = new JsonWebKeySet(await client.GetStringAsync("/jwks"));
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(assertion, new TokenValidationParameters
        {
            ValidIssuer = "http://idira.test/token-module",
            ValidAudience = "https://wiki.test",
            IssuerSigningKeys = jwks.Keys,
        });
        Assert.True(result.IsValid, result.Exception?.Message);
        var jwt = (JsonWebToken)result.SecurityToken;
        Assert.Equal("idira-sub-maya", jwt.Subject);
        Assert.Contains("spiffe://acme.test/workstation/laptop/claude-code", jwt.GetPayloadValue<JsonElement>("act").GetRawText(), StringComparison.Ordinal);
        // fake-wiki is registered for read only, so write is never in the assertion even though the composite and request allow it.
        Assert.Equal("read", jwt.GetPayloadValue<string>("scope"));
        Assert.Equal("fake-wiki", jwt.GetPayloadValue<string>("resource"));
        Assert.True(jwt.ValidTo - jwt.ValidFrom <= TimeSpan.FromMinutes(2));
    }

    [Fact]
    public async Task A_second_call_is_served_from_the_cache_and_a_new_assertion_is_never_reused()
    {
        await ExchangeAsync(host.Tenant.Token());
        await ExchangeAsync(host.Tenant.Token());
        Assert.Equal(1, host.TrustedAs.Calls);
    }

    [Fact]
    public async Task When_the_customer_AS_refuses_the_assertion_no_token_is_returned()
    {
        host.TrustedAs.Refuse = true;
        var (status, _) = await ExchangeAsync(host.Tenant.Token());
        Assert.Equal(HttpStatusCode.BadRequest, status);
    }

    [Fact]
    public async Task A_forged_composite_never_reaches_the_customer_AS()
    {
        var (status, _) = await ExchangeAsync(host.Tenant.Token(wrongKey: true));
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(0, host.TrustedAs.Calls);
    }
}

/// <summary>One refresh at a time per user across Token Module processes that share one store.</summary>
public sealed class SingleFlightTests : IDisposable
{
    private readonly string dir = Path.Combine(Path.GetTempPath(), "sf-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(dir))
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task Two_stores_on_one_file_never_hold_the_lease_at_the_same_time_and_the_second_sees_the_rotated_token()
    {
        Directory.CreateDirectory(dir);
        var key = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        var options = new AisPoc.Vault.VaultOptions { StorePath = Path.Combine(dir, "vault.json"), EncryptionKey = key };
        var protector = new AisPoc.Vault.SecretProtector(key);
        var a = new AisPoc.Vault.TokenStore(protector, options);
        var b = new AisPoc.Vault.TokenStore(protector, options);
        a.PutRefreshToken("iss", "maya", "rt-1");

        var inside = 0;
        var maxInside = 0;
        var seen = new System.Collections.Concurrent.ConcurrentBag<string>();
        async Task Refresh(AisPoc.Vault.TokenStore store)
        {
            using var lease = await store.LockUserAsync("iss", "maya", CancellationToken.None);
            var now = Interlocked.Increment(ref inside);
            maxInside = Math.Max(maxInside, now);
            var current = store.GetRefreshToken("iss", "maya")!;
            seen.Add(current);
            await Task.Delay(20);
            store.PutRefreshToken("iss", "maya", $"rt-{int.Parse(current[3..], System.Globalization.CultureInfo.InvariantCulture) + 1}");
            Interlocked.Decrement(ref inside);
        }

        await Task.WhenAll(Enumerable.Range(0, 10).Select(i => Refresh(i % 2 == 0 ? a : b)));

        Assert.Equal(1, maxInside);
        // Each refresh presented the token the previous one saved: no token was presented twice (an IdP would see reuse).
        Assert.Equal(10, seen.Distinct().Count());
        Assert.Equal("rt-11", b.GetRefreshToken("iss", "maya"));
    }
}
