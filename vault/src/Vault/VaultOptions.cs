using System.ComponentModel.DataAnnotations;

namespace AisPoc.Vault;

/// <summary>Settings, bound from the "Vault" section (environment variables Vault__Name).</summary>
internal sealed class VaultOptions
{
    public const string Section = "Vault";

    /// <summary>32 bytes, base64. Encrypts refresh tokens at rest.</summary>
    [Required]
    public string EncryptionKey { get; set; } = "";

    /// <summary>Who signs composites (Idira). Compared exactly with the token's iss.</summary>
    [Required]
    public string IdiraIssuer { get; set; } = "";

    /// <summary>Where Idira publishes the public keys for composites.</summary>
    [Required]
    public string IdiraJwksUrl { get; set; } = "";

    /// <summary>The SAI registry: base URL; the agent's entry is at {url}/{client_id}.</summary>
    [Required]
    public string SaiRegistryUrl { get; set; } = "";

    /// <summary>The composite's audience. A composite for any other audience is refused.</summary>
    [Required]
    public string Audience { get; set; } = "ais";

    /// <summary>Idira-trusted route: this Token Module's issuer name in the assertions it signs.</summary>
    public string AssertionIssuer { get; set; } = "";

    /// <summary>Idira-trusted route, per server id: the customer authorization server's token endpoint and audience.</summary>
    public Dictionary<string, TrustedAsOptions> TrustedAs { get; set; } = new(StringComparer.Ordinal);

    /// <summary>Required client certificate thumbprint (SHA-256 hex) of the gateway. Empty: no client certificate check (tests).</summary>
    public string GatewayCertThumbprint { get; set; } = "";

    /// <summary>Path of the encrypted store file.</summary>
    [Required]
    public string StorePath { get; set; } = "data/vault.json";

    /// <summary>Shared secret the simulated Idira presents to store a refresh token. Never given to the gateway.</summary>
    [Required]
    public string IngestToken { get; set; } = "";

    /// <summary>The IdP (Okta) the vault refreshes against.</summary>
    [Required]
    public string IdpTokenUrl { get; set; } = "";

    [Required]
    public string IdpClientId { get; set; } = "";

    [Required]
    public string IdpClientSecret { get; set; } = "";

    /// <summary>
    /// Send the server id as <c>resource</c> on the refresh (Okta: one token per API). False for an IdP that has no such parameter,
    /// such as an Idira tenant acting as the federated IdP: its refresh returns a token for its own app, whatever is asked.
    /// </summary>
    public bool IdpSendsResource { get; set; } = true;

    /// <summary>Vendor apps (GitHub) whose tokens this module holds for the vendor route, keyed by server id. Vault__Vendor__{id}__Name.</summary>
    public Dictionary<string, VendorOptions> Vendor { get; set; } = new(StringComparer.Ordinal);

    /// <summary>
    /// More Idira Identity tenants whose composites this module accepts, besides the one above (IdiraIssuer, IdiraJwksUrl, Audience).
    /// Each tenant is trusted for ITS OWN issuer, keys and audience only: a composite is checked against the tenant its issuer names, and
    /// a key from one tenant is never tried on another's. Bound from Vault__Tenants__{id}__Issuer, __JwksUrl, __Audience.
    /// </summary>
    public Dictionary<string, TenantOptions> Tenants { get; set; } = new(StringComparer.Ordinal);

    /// <summary>Optional: where to post flow events for the presenter page.</summary>
    public string? EventsUrl { get; set; }

    /// <summary>Seconds before expiry at which a cached app token is no longer reused.</summary>
    public int TokenReuseMarginSeconds { get; set; } = 30;
}

/// <summary>One extra Idira Identity tenant: who signs its composites, where its public keys are, and the audience it addresses them to.</summary>
internal sealed class TenantOptions
{
    /// <summary>The tenant's issuer for composites (Idira SAI's app there), compared exactly with the token's iss.</summary>
    [Required]
    public string Issuer { get; set; } = "";

    /// <summary>Where this tenant publishes the public keys for its composites.</summary>
    [Required]
    public string JwksUrl { get; set; } = "";

    /// <summary>The audience this tenant addresses composites to (Idira SAI's app client id there).</summary>
    [Required]
    public string Audience { get; set; } = "";
}

/// <summary>A customer authorization server that trusts Idira as an assertion issuer.</summary>
internal sealed class TrustedAsOptions
{
    [Required]
    public string TokenUrl { get; set; } = "";

    [Required]
    public string Audience { get; set; } = "";
}
