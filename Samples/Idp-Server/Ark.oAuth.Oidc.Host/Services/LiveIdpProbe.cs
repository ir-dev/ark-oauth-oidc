using System.Diagnostics;
using System.Text.Json;
using Ark.oAuth.Oidc.Host.Models;
using Microsoft.Extensions.Options;

namespace Ark.oAuth.Oidc.Host.Services
{
    /// <summary>What the live identity provider said about itself the last time it was asked.</summary>
    public sealed record LiveIdpStatus
    {
        /// <summary>"live": discovery and keys answered and name the expected issuer. "waiting": not yet. "off": none configured.</summary>
        public string State { get; init; } = "off";
        public string? Reason { get; init; }
        public string? Issuer { get; init; }
        public string? Host { get; init; }
        public long? Ms { get; init; }
        public DateTimeOffset CheckedAt { get; init; } = DateTimeOffset.UtcNow;
        public string[] GrantTypes { get; init; } = [];
        public string[] ResponseModes { get; init; } = [];
        public string[] Scopes { get; init; } = [];
        public string[] ClientAuthMethods { get; init; } = [];
        public string[] SigningAlgs { get; init; } = [];
        public string[] KeyIds { get; init; } = [];
        public bool PkceS256 { get; init; }
        public bool IssuerInResponse { get; init; }
        public bool PushedRequests { get; init; }
        public bool DeviceFlow { get; init; }
        public bool DynamicRegistration { get; init; }
        public bool BackChannelLogout { get; init; }
        public bool TokenExchange { get; init; }
    }

    /// <summary>
    /// Reads the live identity provider's discovery document and key set, from the server, so the
    /// landing page can say "live" and mean it. From the server because the provider answers
    /// cross-origin requests only for the origins it was told about, and this check should not be
    /// one more thing to configure there.
    ///
    /// It asks one fixed address, the one in Showcase:LiveIdp, never one a visitor supplied; it
    /// follows no redirect; and it asks again at most once a minute however many people are
    /// looking at the page.
    /// </summary>
    public sealed class LiveIdpProbe
    {
        public const string HttpClientName = "showcase-live-idp";
        private const int MaxBytes = 256 * 1024;
        private static readonly TimeSpan Fresh = TimeSpan.FromSeconds(60);
        private static readonly TimeSpan Retry = TimeSpan.FromSeconds(15);

        private readonly IHttpClientFactory _http;
        private readonly IOptionsMonitor<ShowcaseOptions> _options;
        private readonly SemaphoreSlim _one = new(1, 1);
        private LiveIdpStatus? _last;
        private DateTimeOffset _until;

        public LiveIdpProbe(IHttpClientFactory http, IOptionsMonitor<ShowcaseOptions> options)
        {
            _http = http;
            _options = options;
        }

        public async Task<LiveIdpStatus> GetAsync(CancellationToken cancel)
        {
            var live = _options.CurrentValue.LiveIdp;
            if (!live.Configured) return new LiveIdpStatus();

            var last = _last;
            if (last != null && last.Issuer == live.Issuer && DateTimeOffset.UtcNow < _until) return last;

            await _one.WaitAsync(cancel);
            try
            {
                last = _last;
                if (last != null && last.Issuer == live.Issuer && DateTimeOffset.UtcNow < _until) return last;

                // Not the caller's token: one visitor closing the tab must not cancel the answer
                // everybody else is about to be given.
                var status = await ProbeAsync(live);
                _last = status;
                _until = DateTimeOffset.UtcNow + (status.State == "live" ? Fresh : Retry);
                return status;
            }
            finally { _one.Release(); }
        }

        private async Task<LiveIdpStatus> ProbeAsync(LiveIdpOptions live)
        {
            var waiting = new LiveIdpStatus { State = "waiting", Issuer = live.Issuer, Host = live.HostName };
            var client = _http.CreateClient(HttpClientName);
            var clock = Stopwatch.StartNew();
            try
            {
                using var discovery = await ReadJsonAsync(client, live.Discovery);
                if (discovery == null)
                    return waiting with { Reason = $"{live.HostName} answers, but no identity provider is set up at this issuer yet." };

                var root = discovery.RootElement;
                var issuer = Text(root, "issuer");
                if (!string.Equals(issuer, live.Issuer, StringComparison.Ordinal))
                    return waiting with { Reason = "The discovery document there names a different issuer." };

                // The key set is read from the address the provider names, but only on the
                // provider's own origin: a discovery document is not allowed to send this server
                // somewhere else.
                var keyIds = Array.Empty<string>();
                var jwksUri = Text(root, "jwks_uri");
                if (SameOrigin(jwksUri, live.Root))
                {
                    using var jwks = await ReadJsonAsync(client, jwksUri!);
                    if (jwks != null && jwks.RootElement.TryGetProperty("keys", out var keys) && keys.ValueKind == JsonValueKind.Array)
                        keyIds = keys.EnumerateArray().Select(k => Text(k, "kid") ?? "").Where(k => k.Length > 0).Take(8).ToArray();
                }
                if (keyIds.Length == 0)
                    return waiting with { Reason = "Discovery answers, but the key set does not." };

                clock.Stop();
                var grants = List(root, "grant_types_supported");
                return new LiveIdpStatus
                {
                    State = "live",
                    Issuer = live.Issuer,
                    Host = live.HostName,
                    Ms = clock.ElapsedMilliseconds,
                    GrantTypes = grants,
                    ResponseModes = List(root, "response_modes_supported"),
                    Scopes = List(root, "scopes_supported"),
                    ClientAuthMethods = List(root, "token_endpoint_auth_methods_supported"),
                    SigningAlgs = List(root, "id_token_signing_alg_values_supported"),
                    KeyIds = keyIds,
                    PkceS256 = List(root, "code_challenge_methods_supported").Contains("S256"),
                    IssuerInResponse = Flag(root, "authorization_response_iss_parameter_supported"),
                    PushedRequests = Text(root, "pushed_authorization_request_endpoint") != null,
                    DeviceFlow = Text(root, "device_authorization_endpoint") != null,
                    DynamicRegistration = Text(root, "registration_endpoint") != null,
                    BackChannelLogout = Flag(root, "backchannel_logout_supported"),
                    TokenExchange = grants.Contains("urn:ietf:params:oauth:grant-type:token-exchange")
                };
            }
            catch (Exception e) when (e is HttpRequestException or TaskCanceledException or JsonException or IOException)
            {
                return waiting with { Reason = $"No answer from {live.HostName} yet." };
            }
        }

        /// <summary>The body as JSON, or null when the address answered with anything else.</summary>
        private static async Task<JsonDocument?> ReadJsonAsync(HttpClient client, string url)
        {
            using var response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead);
            if (!response.IsSuccessStatusCode) return null;
            if (response.Content.Headers.ContentLength > MaxBytes) return null;

            await using var body = await response.Content.ReadAsStreamAsync();
            using var buffer = new MemoryStream();
            var chunk = new byte[8192];
            int read;
            while ((read = await body.ReadAsync(chunk)) > 0)
            {
                if (buffer.Length + read > MaxBytes) return null;
                buffer.Write(chunk, 0, read);
            }
            try { return JsonDocument.Parse(buffer.ToArray()); }
            catch (JsonException) { return null; }
        }

        private static bool SameOrigin(string? url, string root) =>
            Uri.TryCreate(url, UriKind.Absolute, out var a) && Uri.TryCreate(root, UriKind.Absolute, out var b)
            && a.Scheme == b.Scheme && a.Host == b.Host && a.Port == b.Port;

        private static string? Text(JsonElement e, string name) =>
            e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String
                ? v.GetString() : null;

        private static bool Flag(JsonElement e, string name) =>
            e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;

        private static string[] List(JsonElement e, string name) =>
            e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Array
                ? v.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!).Take(40).ToArray()
                : [];
    }
}
