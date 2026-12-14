using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace Vault.Tests;

/// <summary>Stands in for GitHub's token endpoint: errors as HTTP 200 with an "error" field; refresh tokens rotate and a spent one is refused.</summary>
internal sealed class GitHubStandIn : HttpMessageHandler
{
    private readonly object gate = new();
    private string refresh = "ghr_1";
    private int n = 1;

    public int Calls { get; private set; }

    public string GoodCode { get; set; } = "good-code";

    public string? LastRedirect { get; private set; }

    public int Revoked { get; private set; }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        if (request.Method == HttpMethod.Delete)
        {
            // DELETE /applications/{client_id}/grant: app credentials in Basic, the token in the JSON body. 204 on success.
            Revoked++;
            return new HttpResponseMessage(HttpStatusCode.NoContent);
        }

        var form = new FormUrlEncodedContentParser(await request.Content!.ReadAsStringAsync(ct));
        lock (gate)
        {
            Calls++;
            if (form["client_secret"] != "gh-secret")
            {
                return Ok(new { error = "incorrect_client_credentials" });
            }

            if (form["grant_type"] == "authorization_code")
            {
                LastRedirect = form["redirect_uri"];
                return form["code"] == GoodCode ? Ok(Issue()) : Ok(new { error = "bad_verification_code" });
            }

            return form["refresh_token"] == refresh ? Ok(Issue()) : Ok(new { error = "bad_refresh_token" });
        }
    }

    private object Issue()
    {
        n++;
        refresh = $"ghr_{n}";
        return new { access_token = $"ghu_{n}", expires_in = 28800, refresh_token = refresh, refresh_token_expires_in = 15897600, token_type = "bearer" };
    }

    private static HttpResponseMessage Ok(object body) => new(HttpStatusCode.OK) { Content = JsonContent.Create(body) };
}

public sealed class VendorTests : IDisposable
{
    private const string Redirect = "http://sai.test/vendor/callback/github";
    private readonly GitHubStandIn github = new();
    private readonly VaultHost host;
    private readonly TenantStandIn second;
    private const string SecondIssuer = "http://tenant-two.test/AisSai/";
    private const string SecondJwks = "http://tenant-two.test/OAuth2/Keys/AisSai";
    private const string SecondAudience = "ais-tenant-two";

    public VendorTests()
    {
        host = new VaultHost(extraSettings: new Dictionary<string, string?>
        {
            ["Vault:Vendor:github:TokenUrl"] = "https://github.test/login/oauth/access_token",
            ["Vault:Vendor:github:ClientId"] = "gh-client",
            ["Vault:Vendor:github:ClientSecret"] = "gh-secret",
            ["Vault:Vendor:github:RedirectUris"] = Redirect,
            ["Vault:Vendor:github:RevokeUrl"] = "https://github.test/applications/gh-client/grant",
            ["Vault:Tenants:tenant-b:Issuer"] = SecondIssuer,
            ["Vault:Tenants:tenant-b:JwksUrl"] = SecondJwks,
            ["Vault:Tenants:tenant-b:Audience"] = SecondAudience,
        }, vendor: github);
        second = new TenantStandIn();
        host.Keys.OtherTenants[SecondJwks] = second;
        // The registry stand-in learns a vendor-route server.
        host.Registry.Servers["github"] = new AisPoc.Vault.ServerEntry("vendor", ["read"], "GitHub");
    }

    public void Dispose() => host.Dispose();

    private async Task<HttpStatusCode> ConnectAsync(string code = "good-code", string redirect = Redirect, string bearer = Fx.IngestToken, string agent = Fx.ClientId, string issuer = Fx.TenantIssuer)
    {
        using var client = host.Client;
        using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/vendor/connect")
        {
            Content = JsonContent.Create(new { vendor = "github", issuer, sub = Fx.UserSub, agent, code, codeVerifier = "v", redirectUri = redirect }),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        using var response = await client.SendAsync(request);
        return response.StatusCode;
    }

    private async Task<(HttpStatusCode Status, JsonElement Body)> TokenAsync(bool secondTenant = false)
    {
        using var client = host.Client;
        using var response = await client.PostAsync("/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange",
            ["subject_token_type"] = "urn:ietf:params:oauth:token-type:jwt",
            ["subject_token"] = secondTenant ? second.TenantToken(issuer: SecondIssuer, audience: SecondAudience) : host.Tenant.TenantToken(),
            ["resource"] = "github",
            ["scope"] = "read",
        }));
        var text = await response.Content.ReadAsStringAsync();
        Assert.True(text.StartsWith('{'), $"HTTP {(int)response.StatusCode}: {text[..Math.Min(text.Length, 900)]}");
        return (response.StatusCode, JsonDocument.Parse(text).RootElement.Clone());
    }

    [Fact]
    public async Task Before_connecting_the_answer_is_connect_required_and_no_vendor_call_is_made()
    {
        var (status, body) = await TokenAsync();
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("connect_required", body.GetProperty("error").GetString());
        Assert.Equal(0, github.Calls);
    }

    [Fact]
    public async Task Connect_once_then_the_token_is_served_from_memory_without_asking_the_vendor_again()
    {
        Assert.Equal(HttpStatusCode.OK, await ConnectAsync());
        Assert.Equal(Redirect, github.LastRedirect);
        var first = await TokenAsync();
        var second = await TokenAsync();
        Assert.Equal(HttpStatusCode.OK, first.Status);
        Assert.Equal("ghu_2", first.Body.GetProperty("access_token").GetString());
        Assert.Equal("ghu_2", second.Body.GetProperty("access_token").GetString());
        Assert.Equal(1, github.Calls); // the code redemption only
    }

    [Fact]
    public async Task The_store_file_holds_no_readable_vendor_token()
    {
        await ConnectAsync();
        // The Credential Store has its own file, apart from Idira Identity's Token Storage.
        var file = await File.ReadAllTextAsync($"{host.StoreFile}.credential-store");
        Assert.DoesNotContain("ghr_", file, StringComparison.Ordinal);
        Assert.DoesNotContain("ghu_", file, StringComparison.Ordinal);
        Assert.DoesNotContain("github", file, StringComparison.Ordinal);
    }

    private async Task<JsonElement> PostAsync(string path, object body)
    {
        using var client = host.Client;
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = JsonContent.Create(body) };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Fx.IngestToken);
        using var response = await client.SendAsync(request);
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.Clone();
    }

    [Fact]
    public async Task Disconnecting_revokes_the_grant_at_the_vendor_and_forgets_the_connection()
    {
        await ConnectAsync();
        Assert.Equal(HttpStatusCode.OK, (await TokenAsync()).Status);

        var answer = await PostAsync("/v1/vendor/disconnect", new { vendor = "github", issuer = Fx.TenantIssuer, sub = Fx.UserSub, agent = Fx.ClientId });
        Assert.True(answer.GetProperty("disconnected").GetBoolean());
        Assert.True(answer.GetProperty("revoked_at_vendor").GetBoolean());
        Assert.Equal(1, github.Revoked);
        Assert.Equal("connect_required", (await TokenAsync()).Body.GetProperty("error").GetString());

        // Disconnecting someone who was never connected is harmless and revokes nothing.
        var again = await PostAsync("/v1/vendor/disconnect", new { vendor = "github", issuer = Fx.TenantIssuer, sub = Fx.UserSub, agent = Fx.ClientId });
        Assert.False(again.GetProperty("disconnected").GetBoolean());
        Assert.Equal(1, github.Revoked);
    }

    [Fact]
    public async Task Wiping_forgets_every_vendor_connection_and_needs_the_ingest_token()
    {
        await ConnectAsync();
        using (var client = host.Client)
        using (var refused = await client.PostAsync("/v1/vendor/wipe", null))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        }

        Assert.Equal(HttpStatusCode.OK, (await TokenAsync()).Status);
        await PostAsync("/v1/vendor/wipe", new { });
        Assert.Equal("connect_required", (await TokenAsync()).Body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task A_bad_code_a_foreign_redirect_or_a_wrong_caller_connects_nothing()
    {
        Assert.Equal(HttpStatusCode.BadRequest, await ConnectAsync(code: "stolen"));
        Assert.Equal(HttpStatusCode.BadRequest, await ConnectAsync(redirect: "https://evil.test/cb"));
        Assert.Equal(HttpStatusCode.Unauthorized, await ConnectAsync(bearer: "not-the-ingest-token"));
        Assert.Equal("connect_required", (await TokenAsync()).Body.GetProperty("error").GetString());
        Assert.Equal(1, github.Calls); // only the bad code reached GitHub; the foreign redirect was refused before
    }

    [Fact]
    public async Task A_connection_belongs_to_one_tenant_the_same_person_id_at_another_tenant_must_connect_on_their_own()
    {
        // Two tenants can hand out the SAME subject id for two different people. GitHub is connected for the first tenant's person only.
        Assert.Equal(HttpStatusCode.OK, await ConnectAsync());
        Assert.Equal(HttpStatusCode.OK, (await TokenAsync()).Status);

        var other = await TokenAsync(secondTenant: true);
        Assert.Equal(HttpStatusCode.BadRequest, other.Status);
        Assert.Equal("connect_required", other.Body.GetProperty("error").GetString());

        // Connecting at the second tenant makes a second, separate connection: the first one is untouched.
        Assert.Equal(HttpStatusCode.OK, await ConnectAsync(issuer: SecondIssuer));
        var firstToken = (await TokenAsync()).Body.GetProperty("access_token").GetString();
        var secondToken = (await TokenAsync(secondTenant: true)).Body.GetProperty("access_token").GetString();
        Assert.NotEqual(firstToken, secondToken);

        // Disconnecting at the second tenant leaves the first tenant's connection in place.
        var answer = await PostAsync("/v1/vendor/disconnect", new { vendor = "github", issuer = SecondIssuer, sub = Fx.UserSub, agent = Fx.ClientId });
        Assert.True(answer.GetProperty("disconnected").GetBoolean());
        Assert.Equal("connect_required", (await TokenAsync(secondTenant: true)).Body.GetProperty("error").GetString());
        Assert.Equal(HttpStatusCode.OK, (await TokenAsync()).Status);
    }

    [Fact]
    public async Task A_connection_belongs_to_one_AI_tool_another_tool_of_the_same_person_gets_nothing_from_it()
    {
        // The same person connects GitHub for ANOTHER AI tool. Claude Code (the composite's tool) must still be asked to connect.
        Assert.Equal(HttpStatusCode.OK, await ConnectAsync(agent: "agent-cursor-client"));
        var (status, body) = await TokenAsync();
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("connect_required", body.GetProperty("error").GetString());

        // A connect without naming the AI tool is refused: a connection always belongs to one tool.
        using var client = host.Client;
        using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/vendor/connect")
        {
            Content = JsonContent.Create(new { vendor = "github", issuer = Fx.TenantIssuer, sub = Fx.UserSub, code = "good-code", codeVerifier = "v", redirectUri = Redirect }),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Fx.IngestToken);
        using var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);

        // Connected for Claude Code too: now it works, and the Cursor connection is a separate record.
        Assert.Equal(HttpStatusCode.OK, await ConnectAsync());
        Assert.Equal(HttpStatusCode.OK, (await TokenAsync()).Status);
    }

    [Fact]
    public async Task The_admin_listing_names_the_person_the_AI_tool_and_the_server_and_never_shows_a_token()
    {
        await ConnectAsync();
        Assert.Equal(HttpStatusCode.OK, (await TokenAsync()).Status);
        using var client = host.Client;
        using var request = new HttpRequestMessage(HttpMethod.Get, "/v1/records");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Fx.IngestToken);
        using var response = await client.SendAsync(request);
        var text = await response.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.DoesNotContain("ghr_", text, StringComparison.Ordinal);
        Assert.DoesNotContain("ghu_", text, StringComparison.Ordinal);
        var rec = JsonDocument.Parse(text).RootElement.GetProperty("credential_store").GetProperty("records")[0];
        Assert.Equal(Fx.UserSub, rec.GetProperty("person").GetString());
        Assert.Equal(Fx.ClientId, rec.GetProperty("agent").GetString());
        Assert.Equal("github", rec.GetProperty("server").GetString());
        Assert.Equal(16, rec.GetProperty("stored_sha256").GetString()!.Length);
        Assert.NotNull(rec.GetProperty("access_token_expires").GetString());

        using var anon = await client.GetAsync("/v1/records");
        Assert.Equal(HttpStatusCode.Unauthorized, anon.StatusCode);
    }
    [Fact]
    public async Task Reveal_returns_the_stored_and_cached_tokens_only_with_the_ingest_token_and_only_for_that_record()
    {
        await ConnectAsync();
        Assert.Equal(HttpStatusCode.OK, (await TokenAsync()).Status);
        using var client = host.Client;
        var url = $"/v1/reveal?issuer={Uri.EscapeDataString(Fx.TenantIssuer)}&person={Uri.EscapeDataString(Fx.UserSub)}&agent={Uri.EscapeDataString(Fx.ClientId)}&server=github";
        using var anon = await client.GetAsync(url);
        Assert.Equal(HttpStatusCode.Unauthorized, anon.StatusCode);

        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Fx.IngestToken);
        using var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;
        Assert.False(string.IsNullOrEmpty(doc.GetProperty("stored_token").GetString()));
        Assert.True(doc.GetProperty("access_tokens").GetArrayLength() > 0);

        // The person's IdP grant (Token Storage) is a different store from the Credential Store: it has its own record.
        using var idp = new HttpRequestMessage(HttpMethod.Get, $"/v1/reveal?issuer={Uri.EscapeDataString(Fx.TenantIssuer)}&person={Uri.EscapeDataString(Fx.UserSub)}");
        idp.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Fx.IngestToken);
        using var idpAnswer = await client.SendAsync(idp);
        Assert.NotEqual(HttpStatusCode.Unauthorized, idpAnswer.StatusCode);

        using var other = new HttpRequestMessage(HttpMethod.Get, url.Replace("agent=" + Uri.EscapeDataString(Fx.ClientId), "agent=some-other-tool"));
        other.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Fx.IngestToken);
        using var none = await client.SendAsync(other);
        Assert.Equal(HttpStatusCode.NotFound, none.StatusCode);
    }
}
