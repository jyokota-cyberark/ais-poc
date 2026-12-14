using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Vault.Tests;

internal static class Fx
{
    // The issuer of composites (Idira). Kept under the old name so the tests read as before.
    public const string TenantIssuer = "http://idira.test/ais";
    public const string Audience = "ais";
    public const string ClientId = "agent-claude-code-client";
    public const string IdpIssuer = "https://idira.test/SaiOidc/";
    public const string UserSub = "user-maya-1";
    public const string Server = "fake-jira";
    public const string IngestToken = "ingest-secret";
    public const string RefreshToken1 = "okta-refresh-1";
}

/// <summary>An Idira Identity tenant's composite signing key, as the test's stand-in for the tenant.</summary>
internal sealed class TenantStandIn
{
    private readonly RSA rsa = RSA.Create(2048);
    private readonly RSA other = RSA.Create(2048);

    public string Kid { get; } = "idira-composite-1";

    public JsonWebKey PublicJwk
    {
        get
        {
            var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(new RsaSecurityKey(rsa.ExportParameters(false)) { KeyId = Kid });
            jwk.Use = "sig";
            jwk.Alg = "RS256";
            return jwk;
        }
    }

    public string Token(
        string? issuer = null,
        string? audience = null,
        string? server = null,
        TimeSpan? lifetime = null,
        bool wrongKey = false,
        string? idpSub = null,
        bool withAgent = true,
        string? alg = null,
        string scope = "read write",
        string? clientId = null)
    {
        _ = server; // A composite is not for one server; the server is named per request. Kept so call sites read as before.
        var now = DateTime.UtcNow;
        var life = lifetime ?? TimeSpan.FromMinutes(4);
        var signing = new RsaSecurityKey(wrongKey ? other : rsa) { KeyId = Kid };
        var claims = new Dictionary<string, object>
        {
            ["idp_iss"] = Fx.IdpIssuer,
            ["idp_sub"] = idpSub ?? Fx.UserSub,
            ["email"] = "maya@acme.test",
            ["client_id"] = clientId ?? Fx.ClientId,
            ["scope"] = scope,
            ["sub"] = "idira-sub-maya",
        };
        if (withAgent)
        {
            claims["act"] = new Dictionary<string, object> { ["sub"] = "spiffe://acme.test/workstation/laptop/claude-code", ["assurance"] = "svid" };
        }

        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = issuer ?? Fx.TenantIssuer,
            Audience = audience ?? Fx.Audience,
            IssuedAt = life < TimeSpan.Zero ? now + life - TimeSpan.FromMinutes(1) : now,
            NotBefore = life < TimeSpan.Zero ? now + life - TimeSpan.FromMinutes(1) : now,
            Expires = now + life,
            Claims = claims,
            SigningCredentials = new SigningCredentials(signing, alg ?? SecurityAlgorithms.RsaSha256),
        };
        return new JsonWebTokenHandler().CreateToken(descriptor);
    }

    /// <summary>
    /// The composite exactly as the real tenant issues it (measured 2026-12-02): iss = Idira SAI's app, aud = its client id, sub = the
    /// person, act = { sub } only. No idp_iss, idp_sub, client_id, email or assurance; scope empty.
    /// </summary>
    public string TenantToken(string agent = "spiffe://acme.test/workstation/laptop/claude-code", string? sub = null, string? issuer = null, string? audience = null)
    {
        var now = DateTime.UtcNow;
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = issuer ?? Fx.TenantIssuer,
            Audience = audience ?? Fx.Audience,
            IssuedAt = now,
            NotBefore = now,
            Expires = now + TimeSpan.FromMinutes(10),
            Claims = new Dictionary<string, object>
            {
                ["sub"] = sub ?? Fx.UserSub,
                ["unique_name"] = "maya@acme.test",
                ["app_id"] = "AisSaiTokenExchange",
                ["scope"] = string.Empty,
                ["act"] = new Dictionary<string, object> { ["sub"] = agent },
            },
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(rsa) { KeyId = Kid }, SecurityAlgorithms.RsaSha256),
        };
        return new JsonWebTokenHandler().CreateToken(descriptor);
    }
}

/// <summary>Stands in for Okta: honours one refresh token at a time and rotates it each use.</summary>
internal sealed class OktaStandIn : HttpMessageHandler
{
    private readonly object gate = new();
    private string current = Fx.RefreshToken1;
    private int counter = 1;

    public int Calls { get; private set; }

    public string Current
    {
        get
        {
            lock (gate)
            {
                return current;
            }
        }
    }

    public bool Rotate { get; set; } = true;

    public bool UserGone { get; set; }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var form = new FormUrlEncodedContentParser(await request.Content!.ReadAsStringAsync(cancellationToken));
        lock (gate)
        {
            Calls++;
            if (UserGone || form["refresh_token"] != current)
            {
                // A reused (already rotated) refresh token is refused, as real IdPs do.
                return Json(HttpStatusCode.BadRequest, new { error = "invalid_grant" });
            }

            var body = new Dictionary<string, object>
            {
                ["token_type"] = "Bearer",
                ["expires_in"] = 300,
            };
            body["access_token"] = $"okta-app-token-{Calls}";
            if (Rotate)
            {
                counter++;
                current = $"okta-refresh-{counter}";
                body["refresh_token"] = current;
            }

            return Json(HttpStatusCode.OK, body);
        }
    }

    private static HttpResponseMessage Json(HttpStatusCode status, object body) =>
        new(status) { Content = JsonContent.Create(body) };
}

/// <summary>Stands in for the customer's authorization server that trusts Idira: takes an assertion, answers with its own token.</summary>
internal sealed class TrustedAsStandIn : HttpMessageHandler
{
    public int Calls { get; private set; }

    public bool Refuse { get; set; }

    public Dictionary<string, string?> Last { get; } = new();

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var form = new FormUrlEncodedContentParser(await request.Content!.ReadAsStringAsync(cancellationToken));
        Calls++;
        foreach (var name in new[] { "grant_type", "assertion", "client_id", "client_secret" })
        {
            Last[name] = form[name];
        }

        return Refuse
            ? new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = JsonContent.Create(new { error = "invalid_grant" }) }
            : new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(new { access_token = $"trusted-as-token-{Calls}", token_type = "Bearer", expires_in = 300 }) };
    }
}

internal sealed class FormUrlEncodedContentParser(string raw)
{
    private readonly Dictionary<string, string> values = raw.Split('&', StringSplitOptions.RemoveEmptyEntries)
        .Select(p => p.Split('=', 2))
        .ToDictionary(p => Uri.UnescapeDataString(p[0]), p => p.Length > 1 ? Uri.UnescapeDataString(p[1].Replace('+', ' ')) : "");

    public string? this[string key] => values.GetValueOrDefault(key);
}

/// <summary>The SAI registry, as the tests want it: Fake Jira (Okta token), other-app and another-app (Okta token), Fake Wiki (Idira-trusted).</summary>
internal sealed class RegistryStandIn : AisPoc.Vault.ISaiRegistry
{
    public Dictionary<string, AisPoc.Vault.ServerEntry> Servers { get; } = new(StringComparer.Ordinal)
    {
        [Fx.Server] = new("okta_token", ["read", "write"], "Fake Jira"),
        ["other-app"] = new("okta_token", ["read"], "Other app"),
        ["another-app"] = new("okta_token", ["read"], "Another app"),
        ["fake-wiki"] = new("idira_trusted", ["read"], "Fake Wiki"),
    };

    /// <summary>By client id, or by the agent's SPIFFE ID as Idira SAI's registry answers it (the real tenant's composite has no client id).</summary>
    public Task<AisPoc.Vault.Registration?> GetAsync(string clientId, CancellationToken ct) =>
        Task.FromResult<AisPoc.Vault.Registration?>(clientId == Fx.ClientId || clientId.StartsWith("spiffe://acme.test/workstation/", StringComparison.Ordinal) || clientId == $"spiffe://acme.test/ais-client/{Fx.ClientId}" ? new AisPoc.Vault.Registration(Fx.ClientId, "Claude Code", Servers) : null);
}

/// <summary>The tenant's keys, served from the test's stand-in instead of over HTTP.</summary>
internal sealed class StandInTenantKeys(TenantStandIn albus) : AisPoc.Vault.ISubjectKeys
{
    public int Fetches { get; private set; }

    /// <summary>Other tenants' published keys, by their JWKS URL. A tenant's keys are served for its own URL only.</summary>
    public Dictionary<string, TenantStandIn> OtherTenants { get; } = new(StringComparer.Ordinal);

    public Task<IReadOnlyList<SecurityKey>> GetForAsync(string jwksUrl, string? kid, CancellationToken ct)
    {
        Fetches++;
        IReadOnlyList<SecurityKey> keys = OtherTenants.TryGetValue(jwksUrl, out var tenant) && (string.Equals(kid, tenant.Kid, StringComparison.Ordinal) || kid is null) ? [tenant.PublicJwk] : [];
        return Task.FromResult(keys);
    }

    public Task<IReadOnlyList<SecurityKey>> GetAsync(string? kid, CancellationToken ct)
    {
        Fetches++;
        IReadOnlyList<SecurityKey> keys = string.Equals(kid, albus.Kid, StringComparison.Ordinal) || kid is null ? [albus.PublicJwk] : [];
        return Task.FromResult(keys);
    }
}

internal sealed class VaultHost : IDisposable
{
    private readonly string dir = Path.Combine(Path.GetTempPath(), "vault-test-" + Guid.NewGuid().ToString("N"));
    private readonly WebApplicationFactory<Program> factory;

    public VaultHost(Dictionary<string, string?>? extraSettings = null, HttpMessageHandler? vendor = null)
    {
        Tenant = new TenantStandIn();
        Okta = new OktaStandIn();
        TrustedAs = new TrustedAsStandIn();
        Keys = new StandInTenantKeys(Tenant);
        Registry = new RegistryStandIn();
        factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Vault:EncryptionKey"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
                ["Vault:IdiraIssuer"] = Fx.TenantIssuer,
                ["Vault:IdiraJwksUrl"] = "http://idira.test/ais/keys",
                ["Vault:SaiRegistryUrl"] = "http://idira.test/sai/registry",
                ["Vault:AssertionIssuer"] = "http://idira.test/token-module",
                ["Vault:TrustedAs:fake-wiki:TokenUrl"] = "https://wiki.test/token",
                ["Vault:TrustedAs:fake-wiki:Audience"] = "https://wiki.test",
                ["Vault:Audience"] = Fx.Audience,
                ["Vault:StorePath"] = Path.Combine(dir, "vault.json"),
                ["Vault:IngestToken"] = Fx.IngestToken,
                ["Vault:IdpTokenUrl"] = "https://okta.test/token",
                ["Vault:IdpClientId"] = "vault-client",
                ["Vault:IdpClientSecret"] = "vault-secret",
            }));
            if (extraSettings is not null)
            {
                builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(extraSettings));
            }

            builder.ConfigureServices(services =>
            {
                services.RemoveAll<AisPoc.Vault.ISubjectKeys>();
                services.AddSingleton<AisPoc.Vault.ISubjectKeys>(Keys);
                services.RemoveAll<AisPoc.Vault.ISaiRegistry>();
                services.AddSingleton<AisPoc.Vault.ISaiRegistry>(Registry);
                // The IdP client talks to the Okta stand-in instead of the network.
                services.AddHttpClient<AisPoc.Vault.IdpClient>().ConfigurePrimaryHttpMessageHandler(() => Okta);
                services.AddHttpClient<AisPoc.Vault.TrustedTokenClient>().ConfigurePrimaryHttpMessageHandler(() => TrustedAs);
                if (vendor is not null)
                {
                    services.AddHttpClient<AisPoc.Vault.VendorClient>().ConfigurePrimaryHttpMessageHandler(() => vendor);
                }
            });
        });
    }

    public TenantStandIn Tenant { get; }

    public OktaStandIn Okta { get; }

    public TrustedAsStandIn TrustedAs { get; }

    public StandInTenantKeys Keys { get; }

    public RegistryStandIn Registry { get; }

    public string Dir => dir;

    public HttpClient Client => factory.CreateClient();


    public string StoreFile => Path.Combine(dir, "vault.json");

    public void Dispose()
    {
        factory.Dispose();
        if (Directory.Exists(dir))
        {
            Directory.Delete(dir, recursive: true);
        }
    }
}
