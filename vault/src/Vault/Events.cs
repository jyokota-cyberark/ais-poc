using System.Text;
using System.Text.Json;

namespace AisPoc.Vault;

/// <summary>Flow events for the presenter page. Details never carry a token or a secret.</summary>
internal interface IEventSink
{
    void Emit(string step, string label, Dictionary<string, string>? detail = null);
}

internal sealed class NullEventSink : IEventSink
{
    public void Emit(string step, string label, Dictionary<string, string>? detail = null)
    {
    }
}

/// <summary>Posts events to the collector, fire and forget. A slow or absent collector never slows the vault.</summary>
internal sealed class HttpEventSink(IHttpClientFactory factory, VaultOptions options) : IEventSink
{
    public void Emit(string step, string label, Dictionary<string, string>? detail = null)
    {
        if (string.IsNullOrEmpty(options.EventsUrl))
        {
            return;
        }

        // Steps that are the vault calling the IdP are drawn as an arrow to it; the rest are the vault's own.
        var to = step == "exchange" && (label.StartsWith("Vault asks the IdP", StringComparison.Ordinal) || label.StartsWith("IdP ", StringComparison.Ordinal)) ? "okta"
            : step == "exchange" && (label.StartsWith("Vault asks the SaaS", StringComparison.Ordinal) || label.StartsWith("The SaaS ", StringComparison.Ordinal)) ? "jira"
            : "vault";
        var body = JsonSerializer.Serialize(new { source = "vault", step, from = "vault", to, label, detail });
        _ = Task.Run(async () =>
        {
            try
            {
                using var http = factory.CreateClient("events");
                using var content = new StringContent(body, Encoding.UTF8, "application/json");
                using var response = await http.PostAsync(new Uri(options.EventsUrl), content).ConfigureAwait(false);
            }
            catch (HttpRequestException)
            {
                // The collector being down must not affect the vault.
            }
            catch (TaskCanceledException)
            {
            }
        });
    }
}
