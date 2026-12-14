using System.Security.Cryptography;
using System.Text;

namespace AisPoc.Vault;

/// <summary>
/// AES-GCM for refresh tokens at rest. Each value gets a fresh nonce; nonce, tag and ciphertext are stored together.
/// The record's identity is bound in as associated data, so a ciphertext copied to another record does not decrypt.
/// </summary>
internal sealed class SecretProtector
{
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private readonly byte[] key;

    public SecretProtector(string base64Key)
    {
        key = Convert.FromBase64String(base64Key);
        if (key.Length != 32)
        {
            throw new InvalidOperationException("Vault:EncryptionKey must be 32 bytes, base64-encoded.");
        }
    }

    public byte[] Protect(string plaintext, string context)
    {
        var data = Encoding.UTF8.GetBytes(plaintext);
        var output = new byte[NonceSize + TagSize + data.Length];
        var nonce = output.AsSpan(0, NonceSize);
        RandomNumberGenerator.Fill(nonce);
        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(nonce, data, output.AsSpan(NonceSize + TagSize), output.AsSpan(NonceSize, TagSize), Encoding.UTF8.GetBytes(context));
        return output;
    }

    public string Unprotect(byte[] protectedValue, string context)
    {
        ArgumentNullException.ThrowIfNull(protectedValue);
        var plaintext = new byte[protectedValue.Length - NonceSize - TagSize];
        using var aes = new AesGcm(key, TagSize);
        aes.Decrypt(
            protectedValue.AsSpan(0, NonceSize),
            protectedValue.AsSpan(NonceSize + TagSize),
            protectedValue.AsSpan(NonceSize, TagSize),
            plaintext,
            Encoding.UTF8.GetBytes(context));
        return Encoding.UTF8.GetString(plaintext);
    }
}
