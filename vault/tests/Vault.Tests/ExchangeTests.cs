using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace Vault.Tests;

public sealed class ExchangeTests : IDisposable
{
    private readonly VaultHost host = new();

    public void Dispose() => host.Dispose();

    private async Task StoreRefreshAsync(string? token = null, string? bearer = null)
    {
        using var client = host.Client;
        using var request = new HttpRequestMessage(HttpMethod.Put, "/v1/refresh-tokens")
        {
            Content = JsonContent.Create(new { issuer = Fx.IdpIssuer, sub = Fx.UserSub, refreshToken = token ?? Fx.RefreshToken1 }),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer ?? Fx.IngestToken);
        using var response = await client.SendAsync(request);
        response.EnsureSuccessStatusCode();
    }

    private async Task<(HttpStatusCode Status, JsonElement Body)> ExchangeAsync(string? subjectToken, string? resource = Fx.Server, string subjectType = "urn:ietf:params:oauth:token-type:jwt", string? scope = null)
    {
        using var client = host.Client;
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange",
            ["subject_token_type"] = subjectType,
        };
        if (subjectToken is not null)
        {
            form["subject_token"] = subjectToken;
        }

        if (resource is not null)
        {
            form["resource"] = resource;
        }

        if (scope is not null)
        {
            form["scope"] = scope;
        }

        using var response = await client.PostAsync("/token", new FormUrlEncodedContent(form));
        var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.Clone();
        return (response.StatusCode, body);
    }

    [Fact]
    public async Task A_valid_note_gets_an_app_token_for_that_user()
    {
        await StoreRefreshAsync();
        var (status, body) = await ExchangeAsync(host.Tenant.Token());

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal("okta-app-token-1", body.GetProperty("access_token").GetString());
        Assert.Equal("Bearer", body.GetProperty("token_type").GetString());
        Assert.Equal("urn:ietf:params:oauth:token-type:access_token", body.GetProperty("issued_token_type").GetString());
    }

    [Fact]
    public async Task A_second_call_reuses_the_cached_app_token_without_calling_the_idp()
    {
        await StoreRefreshAsync();
        var first = await ExchangeAsync(host.Tenant.Token());
        var second = await ExchangeAsync(host.Tenant.Token());

        Assert.Equal(HttpStatusCode.OK, second.Status);
        Assert.Equal(first.Body.GetProperty("access_token").GetString(), second.Body.GetProperty("access_token").GetString());
        Assert.Equal(1, host.Okta.Calls);
    }

    [Fact]
    public async Task A_rotated_refresh_token_is_saved_before_the_reply_and_next_refresh_uses_it()
    {
        await StoreRefreshAsync();
        var first = await ExchangeAsync(host.Tenant.Token());
        Assert.Equal(HttpStatusCode.OK, first.Status);
        Assert.Equal("okta-refresh-2", host.Okta.Current);

        // A different server forces a second refresh. If the vault had kept the old token, the IdP would refuse it.
        var second = await ExchangeAsync(host.Tenant.Token(server: "other-app"), "other-app");
        Assert.Equal(HttpStatusCode.OK, second.Status);
        Assert.Equal(2, host.Okta.Calls);
        Assert.Equal("okta-refresh-3", host.Okta.Current);
    }

    [Fact]
    public async Task The_refresh_token_is_encrypted_on_disk()
    {
        await StoreRefreshAsync();
        var file = await File.ReadAllTextAsync(host.StoreFile);
        Assert.DoesNotContain(Fx.RefreshToken1, file, StringComparison.Ordinal);
        // Neither the token nor who it belongs to is readable in the file.
        Assert.DoesNotContain(Fx.UserSub, file, StringComparison.Ordinal);
        Assert.DoesNotContain(Fx.IdpIssuer, file, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_forged_note_signed_with_another_key_is_refused()
    {
        await StoreRefreshAsync();
        var (status, body) = await ExchangeAsync(host.Tenant.Token(wrongKey: true));

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());
        Assert.Equal(0, host.Okta.Calls);
    }

    [Fact]
    public async Task An_expired_note_is_refused()
    {
        await StoreRefreshAsync();
        var (status, body) = await ExchangeAsync(host.Tenant.Token(lifetime: TimeSpan.FromMinutes(-10)));

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Contains("expired", body.GetProperty("error_description").GetString(), StringComparison.Ordinal);
        Assert.Equal(0, host.Okta.Calls);
    }

    [Fact]
    public async Task A_composite_gets_nothing_for_a_server_the_agent_is_not_registered_for()
    {
        // A composite is not bound to one server. The rule is that the agent must be registered for the server asked for, in the
        // SAI registry. "payroll" is not.
        await StoreRefreshAsync();
        var (status, body) = await ExchangeAsync(host.Tenant.Token(), "payroll");

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Contains("not registered for this server", body.GetProperty("error_description").GetString(), StringComparison.Ordinal);
        Assert.Equal(0, host.Okta.Calls);
    }

    [Fact]
    public async Task The_real_tenants_composite_gets_an_app_token_for_the_person_it_names()
    {
        // Stored under the composite's own issuer and sub: Idira SAI files the person's IdP token under what the tenant called them.
        using (var client = host.Client)
        using (var request = new HttpRequestMessage(HttpMethod.Put, "/v1/refresh-tokens") { Content = JsonContent.Create(new { issuer = Fx.TenantIssuer, sub = Fx.UserSub, refreshToken = Fx.RefreshToken1 }) })
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Fx.IngestToken);
            (await client.SendAsync(request)).EnsureSuccessStatusCode();
        }

        var (status, body) = await ExchangeAsync(host.Tenant.TenantToken(), scope: "read");
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal("read", body.GetProperty("scope").GetString());
        Assert.Equal(1, host.Okta.Calls);

        // An agent the registry does not know, named only by act.sub, gets nothing.
        var stranger = await ExchangeAsync(host.Tenant.TenantToken(agent: "spiffe://elsewhere.test/agent"), scope: "read");
        Assert.Equal(HttpStatusCode.BadRequest, stranger.Status);
        Assert.Contains("not registered", stranger.Body.GetProperty("error_description").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Wiping_Token_Storage_forgets_every_refresh_token_and_needs_the_ingest_token()
    {
        await StoreRefreshAsync();
        using var client = host.Client;
        using (var refused = await client.PostAsync("/v1/token-storage/wipe", null))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        }

        using var wipe = new HttpRequestMessage(HttpMethod.Post, "/v1/token-storage/wipe");
        wipe.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Fx.IngestToken);
        (await client.SendAsync(wipe)).EnsureSuccessStatusCode();
        var (status, body) = await ExchangeAsync(host.Tenant.Token());
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Contains("sign in again", body.GetProperty("error_description").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_composite_for_an_agent_the_registry_does_not_know_gets_nothing()
    {
        await StoreRefreshAsync();
        var (status, _) = await ExchangeAsync(host.Tenant.Token(clientId: "unknown-agent"));

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(0, host.Okta.Calls);
    }

    [Fact]
    public async Task Scopes_are_capped_by_the_composite_and_the_server_registration()
    {
        await StoreRefreshAsync();
        // The composite allows read only; the request asks read and write: only read is granted.
        var (status, body) = await ExchangeAsync(host.Tenant.Token(scope: "read"), scope: "read write");
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal("read", body.GetProperty("scope").GetString());

        // other-app is registered for read only, whatever the composite allows.
        var other = await ExchangeAsync(host.Tenant.Token(scope: "read write"), "other-app", scope: "write");
        Assert.Equal(HttpStatusCode.BadRequest, other.Status);
        Assert.Contains("no requested scope", other.Body.GetProperty("error_description").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_token_cached_for_read_is_not_handed_out_for_a_write_request()
    {
        await StoreRefreshAsync();
        await ExchangeAsync(host.Tenant.Token(), scope: "read");
        var write = await ExchangeAsync(host.Tenant.Token(), scope: "read write");

        Assert.Equal(HttpStatusCode.OK, write.Status);
        Assert.Equal("read write", write.Body.GetProperty("scope").GetString());
        Assert.Equal(2, host.Okta.Calls);
    }

    [Fact]
    public async Task A_note_for_another_audience_is_refused()
    {
        await StoreRefreshAsync();
        var (status, body) = await ExchangeAsync(host.Tenant.Token(audience: "some-other-service"));

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Contains("audience", body.GetProperty("error_description").GetString(), StringComparison.Ordinal);
        Assert.Equal(0, host.Okta.Calls);
    }

    [Fact]
    public async Task A_note_from_another_issuer_is_refused()
    {
        await StoreRefreshAsync();
        var (status, _) = await ExchangeAsync(host.Tenant.Token(issuer: "http://not-albus.test"));

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(0, host.Okta.Calls);
    }

    // ---- more than one Idira Identity tenant: each is trusted for its own issuer, keys and audience, and nothing else -------------
    private const string SecondIssuer = "http://tenant-two.test/AisSai/";
    private const string SecondJwks = "http://tenant-two.test/OAuth2/Keys/AisSai";
    private const string SecondAudience = "ais-tenant-two";

    private (VaultHost Host, TenantStandIn Second) TwoTenantHost()
    {
        var two = new VaultHost(extraSettings: new Dictionary<string, string?>
        {
            ["Vault:Tenants:tenant-b:Issuer"] = SecondIssuer,
            ["Vault:Tenants:tenant-b:JwksUrl"] = SecondJwks,
            ["Vault:Tenants:tenant-b:Audience"] = SecondAudience,
        });
        var second = new TenantStandIn();
        two.Keys.OtherTenants[SecondJwks] = second;
        return (two, second);
    }

    [Fact]
    public async Task A_composite_from_a_second_tenant_is_accepted_when_that_tenant_is_trusted()
    {
        var (two, second) = TwoTenantHost();
        using var _ = two;
        await StoreRefreshAsync(two);
        var (status, _) = await ExchangeVia(two, second.Token(issuer: SecondIssuer, audience: SecondAudience));
        Assert.Equal(HttpStatusCode.OK, status);
        // ... and the first tenant's still is.
        var (first, _) = await ExchangeVia(two, two.Tenant.Token());
        Assert.Equal(HttpStatusCode.OK, first);
    }

    [Fact]
    public async Task A_composite_that_claims_one_tenants_issuer_but_is_signed_by_anothers_key_is_refused()
    {
        var (two, second) = TwoTenantHost();
        using var _ = two;
        await StoreRefreshAsync(two);
        // Signed with the FIRST tenant's key, claiming the SECOND tenant's issuer: the second tenant's keys do not match.
        var (status, _) = await ExchangeVia(two, two.Tenant.Token(issuer: SecondIssuer, audience: SecondAudience));
        Assert.Equal(HttpStatusCode.BadRequest, status);
        // And the other way round: the second tenant's key claiming the first tenant's issuer.
        var (status2, _) = await ExchangeVia(two, second.Token(issuer: Fx.TenantIssuer, audience: Fx.Audience));
        Assert.Equal(HttpStatusCode.BadRequest, status2);
        Assert.Equal(0, two.Okta.Calls);
    }

    [Fact]
    public async Task A_composite_for_the_wrong_tenants_audience_or_from_an_unlisted_tenant_is_refused()
    {
        var (two, second) = TwoTenantHost();
        using var _ = two;
        await StoreRefreshAsync(two);
        var (wrongAudience, _) = await ExchangeVia(two, second.Token(issuer: SecondIssuer, audience: Fx.Audience));
        Assert.Equal(HttpStatusCode.BadRequest, wrongAudience);
        var (unlisted, _) = await ExchangeVia(two, second.Token(issuer: "http://tenant-three.test/AisSai/", audience: SecondAudience));
        Assert.Equal(HttpStatusCode.BadRequest, unlisted);
        Assert.Equal(0, two.Okta.Calls);
    }

    private static async Task StoreRefreshAsync(VaultHost on)
    {
        using var client = on.Client;
        using var request = new HttpRequestMessage(HttpMethod.Put, "/v1/refresh-tokens")
        {
            Content = JsonContent.Create(new { issuer = Fx.IdpIssuer, sub = Fx.UserSub, refreshToken = Fx.RefreshToken1 }),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Fx.IngestToken);
        using var response = await client.SendAsync(request);
        response.EnsureSuccessStatusCode();
    }

    private static async Task<(HttpStatusCode Status, JsonElement Body)> ExchangeVia(VaultHost on, string token)
    {
        using var client = on.Client;
        using var response = await client.PostAsync("/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange",
            ["subject_token"] = token,
            ["subject_token_type"] = "urn:ietf:params:oauth:token-type:jwt",
            ["resource"] = Fx.Server,
        }));
        return (response.StatusCode, JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.Clone());
    }

    [Fact]
    public async Task A_note_without_the_acting_agent_is_refused()
    {
        await StoreRefreshAsync();
        var (status, _) = await ExchangeAsync(host.Tenant.Token(withAgent: false));

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(0, host.Okta.Calls);
    }

    [Fact]
    public async Task A_note_signed_with_the_none_algorithm_is_refused()
    {
        await StoreRefreshAsync();
        var header = Convert.ToBase64String("{\"alg\":\"none\",\"typ\":\"JWT\"}"u8.ToArray()).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var payload = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(
            $"{{\"iss\":\"{Fx.TenantIssuer}\",\"aud\":\"{Fx.Audience}\",\"idp_iss\":\"{Fx.IdpIssuer}\",\"idp_sub\":\"{Fx.UserSub}\",\"server_id\":\"{Fx.Server}\",\"act\":{{\"sub\":\"a\"}},\"exp\":{DateTimeOffset.UtcNow.AddMinutes(4).ToUnixTimeSeconds()}}}"))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var (status, _) = await ExchangeAsync($"{header}.{payload}.");

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(0, host.Okta.Calls);
    }

    [Fact]
    public async Task The_caller_cannot_name_the_user_only_a_signed_note_can()
    {
        // A note for a user the vault holds nothing for gets nothing, however the request is shaped.
        await StoreRefreshAsync();
        var (status, body) = await ExchangeAsync(host.Tenant.Token(idpSub: "someone-else"));

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Contains("sign in again", body.GetProperty("error_description").GetString(), StringComparison.Ordinal);
        Assert.Equal(0, host.Okta.Calls);
    }

    [Fact]
    public async Task Missing_or_wrong_request_shapes_are_refused()
    {
        Assert.Equal(HttpStatusCode.BadRequest, (await ExchangeAsync(null)).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await ExchangeAsync(host.Tenant.Token(), resource: null)).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await ExchangeAsync(host.Tenant.Token(), subjectType: "urn:ietf:params:oauth:token-type:access_token")).Status);
    }

    [Fact]
    public async Task When_the_idp_no_longer_honours_the_user_the_stored_token_is_removed()
    {
        await StoreRefreshAsync();
        host.Okta.UserGone = true;
        var (status, _) = await ExchangeAsync(host.Tenant.Token());
        Assert.Equal(HttpStatusCode.BadRequest, status);

        // The vault no longer holds a token for this user.
        using var client = host.Client;
        using var holds = new HttpRequestMessage(HttpMethod.Get, $"/v1/exists?issuer={Uri.EscapeDataString(Fx.IdpIssuer)}&sub={Fx.UserSub}");
        holds.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Fx.IngestToken);
        using var response = await client.SendAsync(holds);
        var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;
        Assert.False(body.GetProperty("exists").GetBoolean());
    }

    [Fact]
    public async Task Only_the_sign_in_service_can_store_a_refresh_token()
    {
        using var client = host.Client;
        using var request = new HttpRequestMessage(HttpMethod.Put, "/v1/refresh-tokens")
        {
            Content = JsonContent.Create(new { issuer = Fx.IdpIssuer, sub = Fx.UserSub, refreshToken = "attacker-token" }),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "not-the-ingest-token");
        using var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Concurrent_exchanges_for_one_user_refresh_only_once()
    {
        await StoreRefreshAsync();
        var results = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => ExchangeAsync(host.Tenant.Token())));

        Assert.All(results, r => Assert.Equal(HttpStatusCode.OK, r.Status));
        Assert.Equal(1, host.Okta.Calls);
    }
}
