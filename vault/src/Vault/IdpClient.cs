using System.Text.Json;

namespace AisPoc.Vault;

internal sealed record IdpTokens(string AccessToken, int ExpiresInSeconds, string? RefreshToken);

internal sealed record IdpResult(IdpTokens? Tokens, string? Error, bool UserGone);

/// <summary>Talks to the IdP (Okta): trades a stored refresh token for an access token (the Okta-token route). The IdP may rotate the refresh token.</summary>
internal sealed class IdpClient(HttpClient http, VaultOptions options)
{
    /// <summary>The refresh token buys the IdP's own access token for one API. The IdP may rotate the refresh token.</summary>
    public async Task<IdpResult> RefreshAsync(string refreshToken, string resource, CancellationToken ct)
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refreshToken,
            ["client_id"] = options.IdpClientId,
            ["client_secret"] = options.IdpClientSecret,
        };
        if (options.IdpSendsResource)
        {
            form["resource"] = resource;
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(options.IdpTokenUrl)) { Content = new FormUrlEncodedContent(form) };
        HttpResponseMessage response;
        try
        {
            response = await http.SendAsync(request, ct).ConfigureAwait(false);
        }
        catch (HttpRequestException)
        {
            return new IdpResult(null, "idp_unreachable", UserGone: false);
        }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested)
        {
            return new IdpResult(null, "idp_timeout", UserGone: false);
        }

        using (response)
        {
            var body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = TryParse(body);
            var root = doc?.RootElement;

            if (!response.IsSuccessStatusCode)
            {
                var error = root is { ValueKind: JsonValueKind.Object } r && r.TryGetProperty("error", out var e) ? e.GetString() : null;
                // invalid_grant from a refresh means the IdP no longer honours this user's session.
                return new IdpResult(null, error ?? $"idp_{(int)response.StatusCode}", UserGone: string.Equals(error, "invalid_grant", StringComparison.Ordinal));
            }

            if (root is not { ValueKind: JsonValueKind.Object } ok || !ok.TryGetProperty("access_token", out var access) || access.GetString() is not { Length: > 0 } accessToken)
            {
                return new IdpResult(null, "idp_bad_response", UserGone: false);
            }

            var expires = ok.TryGetProperty("expires_in", out var ttl) && ttl.TryGetInt32(out var seconds) ? seconds : 300;
            var rotated = ok.TryGetProperty("refresh_token", out var rt) ? rt.GetString() : null;
            return new IdpResult(new IdpTokens(accessToken, expires, rotated), null, UserGone: false);
        }
    }

    private static JsonDocument? TryParse(string body)
    {
        try
        {
            return JsonDocument.Parse(body);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
