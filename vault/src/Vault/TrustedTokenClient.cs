using System.Text.Json;

namespace AisPoc.Vault;

internal sealed record TrustedTokenResult(string? AccessToken, int ExpiresInSeconds, string? Error);

/// <summary>
/// A customer's authorization server that trusts Idira as an assertion issuer (the Idira-trusted route, RFC 7523 jwt-bearer):
/// the Token Module presents the assertion it signed and gets that server's own access token back.
/// </summary>
internal sealed class TrustedTokenClient(HttpClient http)
{
    public async Task<TrustedTokenResult> RedeemAsync(string assertion, string tokenUrl, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(tokenUrl))
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer",
                ["assertion"] = assertion,
            }),
        };

        HttpResponseMessage response;
        try
        {
            response = await http.SendAsync(request, ct).ConfigureAwait(false);
        }
        catch (HttpRequestException)
        {
            return new TrustedTokenResult(null, 0, "as_unreachable");
        }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested)
        {
            return new TrustedTokenResult(null, 0, "as_timeout");
        }

        using (response)
        {
            var body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            JsonDocument? doc = null;
            try
            {
                doc = JsonDocument.Parse(body);
            }
            catch (JsonException)
            {
            }

            using (doc)
            {
                var root = doc?.RootElement;
                if (!response.IsSuccessStatusCode)
                {
                    var error = root is { ValueKind: JsonValueKind.Object } r && r.TryGetProperty("error", out var e) ? e.GetString() : null;
                    return new TrustedTokenResult(null, 0, error ?? $"as_{(int)response.StatusCode}");
                }

                if (root is not { ValueKind: JsonValueKind.Object } ok || !ok.TryGetProperty("access_token", out var access) || access.GetString() is not { Length: > 0 } token)
                {
                    return new TrustedTokenResult(null, 0, "as_bad_response");
                }

                var expires = ok.TryGetProperty("expires_in", out var ttl) && ttl.TryGetInt32(out var seconds) ? seconds : 300;
                return new TrustedTokenResult(token, expires, null);
            }
        }
    }
}
