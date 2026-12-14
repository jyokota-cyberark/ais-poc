using System.Security.Cryptography;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AisPoc.Vault;

/// <summary>
/// The Token Module's own signing key for the Idira-trusted route. A customer's authorization server trusts this key
/// (published at /jwks), and the assertion names the user as subject and the agent as actor. Created at start; a real Token Module keeps
/// it in an HSM per tenant.
/// </summary>
internal sealed class AssertionSigner : IDisposable
{
    private readonly RSA rsa = RSA.Create(2048);
    private readonly RsaSecurityKey key;

    public AssertionSigner()
    {
        key = new RsaSecurityKey(rsa) { KeyId = Convert.ToHexString(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo()))[..16].ToLowerInvariant() };
    }

    public void Dispose() => rsa.Dispose();

    public object Jwks()
    {
        var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(new RsaSecurityKey(rsa.ExportParameters(false)) { KeyId = key.KeyId });
        return new { keys = new[] { new { kty = jwk.Kty, n = jwk.N, e = jwk.E, kid = key.KeyId, alg = "RS256", use = "sig" } } };
    }

    /// <summary>A two-minute, single-use assertion: sub = the user, act = the agent, only the granted scopes, for one authorization server.</summary>
    public string Sign(string issuer, string audience, Subject subject, string resource, TimeProvider clock)
    {
        var now = clock.GetUtcNow().UtcDateTime;
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = audience,
            IssuedAt = now,
            NotBefore = now,
            Expires = now.AddMinutes(2),
            TokenType = "JWT",
            Claims = new Dictionary<string, object>
            {
                ["sub"] = subject.IdiraSub,
                ["email"] = subject.Email,
                ["act"] = new Dictionary<string, object> { ["sub"] = subject.Agent, ["assurance"] = subject.AgentAssurance },
                ["client_id"] = subject.ClientId,
                ["resource"] = resource,
                ["scope"] = string.Join(' ', subject.Scopes ?? []),
                ["jti"] = Guid.NewGuid().ToString("N"),
            },
            SigningCredentials = new SigningCredentials(key, SecurityAlgorithms.RsaSha256),
        });
    }
}
