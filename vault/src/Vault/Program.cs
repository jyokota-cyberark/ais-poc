using System.Security.Cryptography;
using AisPoc.Vault;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Server.Kestrel.Https;

var builder = WebApplication.CreateBuilder(args);

// mTLS: when a server certificate is configured the Token Module listens on HTTPS only and requires a client
// certificate from the gateway. The thumbprint check is in the /token handler, so the refusal is an OAuth error the caller can read.
var tlsCert = builder.Configuration["Vault:TlsCertPath"];
var tlsKey = builder.Configuration["Vault:TlsKeyPath"];
if (!string.IsNullOrEmpty(tlsCert) && !string.IsNullOrEmpty(tlsKey))
{
    var serverCert = System.Security.Cryptography.X509Certificates.X509Certificate2.CreateFromPemFile(tlsCert, tlsKey);
    // Kestrel on macOS needs an exportable certificate; round-trip through PKCS#12.
    var exportable = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12(serverCert.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pkcs12), null);
    var caPath = builder.Configuration["Vault:ClientCaPath"];
    var clientCa = string.IsNullOrEmpty(caPath) ? null : System.Security.Cryptography.X509Certificates.X509Certificate2.CreateFromPem(File.ReadAllText(caPath));
    builder.WebHost.ConfigureKestrel(k => k.ConfigureHttpsDefaults(h =>
    {
        h.ServerCertificate = exportable;
        h.ClientCertificateMode = ClientCertificateMode.AllowCertificate;
        // Accept only client certificates issued by the local CA; the handler then checks which one.
        h.ClientCertificateValidation = (cert, _, _) =>
        {
            if (clientCa is null)
            {
                return false;
            }

            using var chain = new System.Security.Cryptography.X509Certificates.X509Chain();
            chain.ChainPolicy.TrustMode = System.Security.Cryptography.X509Certificates.X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(clientCa);
            chain.ChainPolicy.RevocationMode = System.Security.Cryptography.X509Certificates.X509RevocationMode.NoCheck;
            return chain.Build(cert);
        };
    }));
}

builder.Services.AddOptions<VaultOptions>().BindConfiguration(VaultOptions.Section).ValidateDataAnnotations().ValidateOnStart();
builder.Services.AddSingleton(sp => sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<VaultOptions>>().Value);
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddHttpClient("events", c => c.Timeout = TimeSpan.FromSeconds(2));
builder.Services.AddHttpClient<ISubjectKeys, TenantKeys>(c => c.Timeout = TimeSpan.FromSeconds(10));
builder.Services.AddHttpClient<ISaiRegistry, SaiRegistry>(c => c.Timeout = TimeSpan.FromSeconds(10));
builder.Services.AddSingleton<AssertionSigner>();
builder.Services.AddHttpClient<IdpClient>(c => c.Timeout = TimeSpan.FromSeconds(15));
builder.Services.AddHttpClient<TrustedTokenClient>(c => c.Timeout = TimeSpan.FromSeconds(15));
builder.Services.AddSingleton(sp => new SecretProtector(sp.GetRequiredService<VaultOptions>().EncryptionKey));
builder.Services.AddSingleton<TokenStore>();
builder.Services.AddSingleton<IEventSink, HttpEventSink>();
builder.Services.AddSingleton<SubjectTokenVerifier>();
builder.Services.AddHttpClient<VendorClient>(c => c.Timeout = TimeSpan.FromSeconds(15));
builder.Services.AddSingleton<VendorService>();
builder.Services.AddSingleton<ExchangeService>();

var app = builder.Build();

app.MapGet("/health", () => Results.Json(new { ok = true, service = "idira-token-module" }));

// The Token Module's public key for the Idira-trusted route: customer authorization servers trust this.
app.MapGet("/jwks", (AssertionSigner signer) => Results.Json(signer.Jwks()));

// For the proof: the lease counters of this process (single-flight refresh across processes).
app.MapGet("/v1/leases", () => Results.Json(new { taken = TokenStore.LeasesTaken, waited = TokenStore.LeaseWaits, process = Environment.ProcessId }));

// RFC 8693 token exchange. The only door the gateway uses. Standard request, standard response.
app.MapPost("/token", async (HttpRequest request, ExchangeService exchange, VaultOptions options, IEventSink events, CancellationToken ct) =>
{
    // mTLS: the composite alone is not enough. Only the gateway, by its certificate, may present one.
    if (!string.IsNullOrEmpty(options.GatewayCertThumbprint))
    {
        var cert = await request.HttpContext.Connection.GetClientCertificateAsync(ct).ConfigureAwait(false);
        var thumb = cert is null ? null : Convert.ToHexString(SHA256.HashData(cert.RawData));
        if (thumb is null || !string.Equals(thumb, options.GatewayCertThumbprint, StringComparison.OrdinalIgnoreCase))
        {
            events.Emit("exchange", "Token Module refused a caller without the gateway's client certificate", new() { ["presented"] = cert is null ? "no client certificate" : "a certificate that is not the gateway's" });
            return Results.Json(new { error = "invalid_client", error_description = "the gateway's client certificate is required" }, statusCode: 401);
        }
    }

    if (!request.HasFormContentType)
    {
        return Results.Json(new { error = "invalid_request", error_description = "form body required" }, statusCode: 400);
    }

    var form = await request.ReadFormAsync(ct).ConfigureAwait(false);
    if (!string.Equals(form["grant_type"], "urn:ietf:params:oauth:grant-type:token-exchange", StringComparison.Ordinal))
    {
        return Results.Json(new { error = "unsupported_grant_type" }, statusCode: 400);
    }

    if (!string.Equals(form["subject_token_type"], "urn:ietf:params:oauth:token-type:jwt", StringComparison.Ordinal))
    {
        return Results.Json(new { error = "invalid_request", error_description = "subject_token_type must be a jwt" }, statusCode: 400);
    }

    var outcome = await exchange.ExchangeAsync(form["subject_token"], form["resource"], ct, form["scope"]).ConfigureAwait(false);
    if (outcome.AccessToken is null)
    {
        return Results.Json(new { error = outcome.Error, error_description = outcome.Description }, statusCode: outcome.Status);
    }

    return Results.Json(
        new
        {
            access_token = outcome.AccessToken,
            issued_token_type = "urn:ietf:params:oauth:token-type:access_token",
            token_type = "Bearer",
            expires_in = outcome.ExpiresIn,
            scope = outcome.Scope,
        },
        statusCode: 200);
});

// Sign-in hand-off: the identity provider's sign-in service files the user's IdP refresh token here.
// Authenticated with a shared ingest token. The gateway is never given that token.
app.MapPut("/v1/refresh-tokens", (
    [FromBody] StoreRequest body,
    HttpRequest request,
    TokenStore store,
    VaultOptions options,
    IEventSink events) =>
{
    var presented = request.Headers.Authorization.ToString();
    var expected = $"Bearer {options.IngestToken}";
    if (!CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(presented), System.Text.Encoding.UTF8.GetBytes(expected)))
    {
        return Results.Json(new { error = "unauthorized" }, statusCode: 401);
    }

    if (string.IsNullOrWhiteSpace(body.Issuer) || string.IsNullOrWhiteSpace(body.Sub) || string.IsNullOrWhiteSpace(body.RefreshToken))
    {
        return Results.Json(new { error = "invalid_request" }, statusCode: 400);
    }

    store.PutRefreshToken(body.Issuer, body.Sub, body.RefreshToken);
    events.Emit("store", "Refresh token stored, encrypted, filed under the user's IdP issuer and subject", new() { ["sub"] = body.Sub });
    return Results.Json(new { stored = true });
});

// Does Token Storage hold a record for this user? Yes or no, never a token. Idira asks it before an AIS sign-in.
app.MapGet("/v1/exists", (string issuer, string sub, HttpRequest request, TokenStore store, VaultOptions options) =>
{
    var expected = $"Bearer {options.IngestToken}";
    if (!CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(request.Headers.Authorization.ToString()), System.Text.Encoding.UTF8.GetBytes(expected)))
    {
        return Results.Json(new { error = "unauthorized" }, statusCode: 401);
    }

    return Results.Json(new { exists = store.Has(issuer, sub) });
});

// The vendor route, connect once (design 7.3, the connect link): Idira SAI hands over the vendor's authorization code for this person;
// the module redeems it and keeps the tokens, filed under the person, the AI tool (client id) and the server. Authenticated with the ingest token (the sign-in side, never the gateway). The answer
// is never a token.
app.MapPost("/v1/vendor/connect", async ([FromBody] VendorConnectRequest body, HttpRequest request, VendorService vendors, VaultOptions options, CancellationToken ct) =>
{
    if (!CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(request.Headers.Authorization.ToString()), System.Text.Encoding.UTF8.GetBytes($"Bearer {options.IngestToken}")))
    {
        return Results.Json(new { error = "unauthorized" }, statusCode: 401);
    }

    if (string.IsNullOrWhiteSpace(body.Vendor) || string.IsNullOrWhiteSpace(body.Issuer) || string.IsNullOrWhiteSpace(body.Sub) || string.IsNullOrWhiteSpace(body.Agent) || string.IsNullOrWhiteSpace(body.Code) || string.IsNullOrWhiteSpace(body.RedirectUri))
    {
        return Results.Json(new { error = "invalid_request" }, statusCode: 400);
    }

    var (ok, error) = await vendors.ConnectAsync(body.Vendor, body.Issuer, body.Sub, body.Agent, body.Code, body.CodeVerifier, body.RedirectUri, ct).ConfigureAwait(false);
    return ok ? Results.Json(new { connected = true }) : Results.Json(new { error = "invalid_grant", error_description = error }, statusCode: 400);
});

// What each store holds right now, without a secret: counts, sizes and times. Read with the ingest token.
app.MapGet("/v1/inspect", (HttpRequest request, TokenStore store, VendorService vendors, VaultOptions options) =>
{
    if (!CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(request.Headers.Authorization.ToString()), System.Text.Encoding.UTF8.GetBytes($"Bearer {options.IngestToken}")))
    {
        return Results.Json(new { error = "unauthorized" }, statusCode: 401);
    }

    return Results.Json(new
    {
        token_storage = new { holds = "the IdP (Okta) refresh token per person, encrypted", summary = store.Summary() },
        credential_store = new { holds = "the vendor (GitHub) tokens per person, encrypted", summary = vendors.Summary(), vendors = options.Vendor.Keys },
    });
});

// The admin view: every record by person (and, for the Credential Store, AI tool and server), with a hash prefix, length and
// expiry of its token. Never a token value. Read with the ingest token.
app.MapGet("/v1/records", (HttpRequest request, TokenStore store, VendorService vendors, VaultOptions options) =>
{
    if (!CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(request.Headers.Authorization.ToString()), System.Text.Encoding.UTF8.GetBytes($"Bearer {options.IngestToken}")))
    {
        return Results.Json(new { error = "unauthorized" }, statusCode: 401);
    }

    static object View(RecordView r)
    {
        // A vendor record's subject is vendor|<server>|<AI tool>|<person>.
        var parts = r.Sub.Split('|');
        var vendor = r.Kind == "vendor" && parts.Length == 4;
        return new
        {
            issuer = r.Issuer,
            person = vendor ? parts[3] : r.Sub,
            agent = vendor ? parts[2] : null,
            server = vendor ? parts[1] : null,
            kind = r.Kind == "vendor" ? "vendor refresh token (or access token for an OAuth App), encrypted" : "IdP refresh token, encrypted",
            stored_sha256 = r.StoredSha256,
            stored_length = r.StoredLength,
            stored_at = r.StoredAt,
            access_token_sha256 = r.AppTokenSha256,
            access_token_expires = r.AppTokenExpires,
        };
    }

    var (idp, idpUnnamed) = store.List();
    var (ven, venUnnamed) = vendors.List();
    return Results.Json(new
    {
        token_storage = new { records = idp.Select(View), unnamed = idpUnnamed },
        credential_store = new { records = ven.Select(View), unnamed = venUnnamed },
        note = "unnamed: encrypted records written before the Token Module restarted; the file names them only by a hash",
    });
});

// LOCAL DEV ONLY (the admin portal's Reveal button): the actual token values for one record. Read with the ingest token.
//   /v1/reveal?issuer=..&person=..                      the person's IdP refresh token (Token Storage)
//   /v1/reveal?issuer=..&person=..&agent=..&server=..   a vendor connection (Credential Store)
app.MapGet("/v1/reveal", (HttpRequest request, TokenStore idpStore, VendorService vendors, VaultOptions options) =>
{
    if (!CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(request.Headers.Authorization.ToString()), System.Text.Encoding.UTF8.GetBytes($"Bearer {options.IngestToken}")))
    {
        return Results.Json(new { error = "unauthorized" }, statusCode: 401);
    }

    string Q(string k) => request.Query[k].ToString();
    var found = string.IsNullOrEmpty(Q("server")) ? idpStore.Reveal(Q("issuer"), Q("person")) : vendors.Reveal(Q("server"), Q("issuer"), Q("person"), Q("agent"));
    return found is null ? Results.Json(new { error = "not_found" }, statusCode: 404) : Results.Json(found);
});

// A clean start: forget one person's vendor connection (revoking their grant at the vendor), or every connection.
app.MapPost("/v1/vendor/disconnect", async ([FromBody] VendorDisconnectRequest body, HttpRequest request, VendorService vendors, VaultOptions options, CancellationToken ct) =>
{
    if (!CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(request.Headers.Authorization.ToString()), System.Text.Encoding.UTF8.GetBytes($"Bearer {options.IngestToken}")))
    {
        return Results.Json(new { error = "unauthorized" }, statusCode: 401);
    }

    var (had, revoked) = await vendors.DisconnectAsync(body.Vendor, body.Issuer, body.Sub, body.Agent, ct).ConfigureAwait(false);
    return Results.Json(new { disconnected = had, revoked_at_vendor = revoked });
});

// A clean start for Token Storage: forget every IdP refresh token and every cached app token.
app.MapPost("/v1/token-storage/wipe", (HttpRequest request, TokenStore store, VaultOptions options, IEventSink events) =>
{
    if (!CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(request.Headers.Authorization.ToString()), System.Text.Encoding.UTF8.GetBytes($"Bearer {options.IngestToken}")))
    {
        return Results.Json(new { error = "unauthorized" }, statusCode: 401);
    }

    store.Clear();
    events.Emit("store", "Token Storage wiped: no IdP refresh token is held", new());
    return Results.Json(new { wiped = true });
});

app.MapPost("/v1/vendor/wipe", (HttpRequest request, VendorService vendors, VaultOptions options) =>
{
    if (!CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(request.Headers.Authorization.ToString()), System.Text.Encoding.UTF8.GetBytes($"Bearer {options.IngestToken}")))
    {
        return Results.Json(new { error = "unauthorized" }, statusCode: 401);
    }

    vendors.Wipe();
    return Results.Json(new { wiped = true });
});

// Is this person connected to the vendor? Yes or no, never a token.
app.MapGet("/v1/vendor/exists", (string vendor, string issuer, string sub, string agent, HttpRequest request, VendorService vendors, VaultOptions options) =>
{
    if (!CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(request.Headers.Authorization.ToString()), System.Text.Encoding.UTF8.GetBytes($"Bearer {options.IngestToken}")))
    {
        return Results.Json(new { error = "unauthorized" }, statusCode: 401);
    }

    return Results.Json(new { exists = vendors.Has(issuer, sub, agent, vendor) });
});

await app.RunAsync().ConfigureAwait(false);

/// <summary>Entry point, public so integration tests can host the app.</summary>
public partial class Program;

internal sealed record StoreRequest(string Issuer, string Sub, string RefreshToken);

internal sealed record VendorDisconnectRequest(string Vendor, string Issuer, string Sub, string Agent);

internal sealed record VendorConnectRequest(string Vendor, string Issuer, string Sub, string Agent, string Code, string? CodeVerifier, string RedirectUri);
