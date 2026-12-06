using Ark.oAuth.Oidc.Mcp.Tools;

namespace Ark.oAuth.Oidc.Support
{
    /// <summary>
    /// What this server can see for itself when somebody reports a problem: the state of one
    /// client's registration, and how requests reach the server. Each finding names the support
    /// skill that explains it (<see cref="ArkSupport"/>), where the lexicon has one.
    ///
    /// Read-only, and nothing here is a secret or a value somebody typed: findings name clients,
    /// redirect URIs and settings, never a key, a token or a password.
    /// </summary>
    public static class ArkIdpSupport
    {
        /// <summary>One thing found. <c>Severity</c> is error, warning or info.</summary>
        public sealed record Finding(string Severity, string Code, string Message, string? Skill);

        /// <summary>The registration findings of the MCP tools (<c>client_get</c>), by the skill that explains each.</summary>
        private static readonly Dictionary<string, string> Skills = new(StringComparer.Ordinal)
        {
            ["no_redirect_uri"] = "redirect-uri-not-registered",
            ["plain_http_redirect"] = "redirect-uri-http-behind-proxy",
            ["nobody_has_access"] = "user-not-mapped-to-client",
            ["no_sign_out_return"] = "post-logout-uri-not-registered"
        };

        /// <summary>A skill id, when the lexicon this build carries knows it.</summary>
        private static string? Known(string? id) => id != null && ArkSupport.Skill(id) != null ? id : null;

        /// <summary>
        /// What is wrong, unfinished or worth knowing about one client's registration.
        /// </summary>
        /// <param name="client">The client.</param>
        /// <param name="people">How many accounts have access to it.</param>
        /// <param name="siblings">The tenant's clients, for the agent caller list.</param>
        /// <param name="serverHost">This server's public host, to tell an application on another one.</param>
        /// <param name="serverDefaultMode">The server's default response mode (<c>Oidc:DefaultResponseMode</c>).</param>
        public static List<Finding> CheckClient(ArkClient client, int people, IReadOnlyCollection<ArkClient> siblings, string? serverHost,
            string? serverDefaultMode = null)
        {
            var found = ArkMcpOps.Inspect(client, people, siblings)
                .Select(f => new Finding(f.Severity, f.Code, f.Message, Known(Skills.GetValueOrDefault(f.Code))))
                .ToList();

            var about = client.client_id;
            var interactive = client.EffectiveGrantTypes.Contains("authorization_code", StringComparer.OrdinalIgnoreCase);
            var registered = ArkResponseModes.Registered(client);
            if (registered != null)
            {
                found.Add(new Finding("info", "response_mode_registered",
                    $"'{about}' is registered for response_mode {registered}: a sign-in that names no mode is answered so, and one that names another is refused.",
                    Known("response-mode-not-allowed-for-client")));
            }
            else if (interactive && ArkResponseModes.ServerDefault(serverDefaultMode, client,
                         client.EffectiveRedirectUris.FirstOrDefault(u => u.StartsWith("http", StringComparison.OrdinalIgnoreCase))) is { } byDefault)
            {
                found.Add(new Finding("info", "response_mode_server_default",
                    $"'{about}' names no response mode of its own, so a sign-in that names none is answered by {byDefault}, this server's default. " +
                    "One that names a mode gets that mode. An application that cannot read a form post needs Query string as its own Sign-in answer.",
                    null));
            }
            else if (interactive && client.application_type != "native")
            {
                // Only where it can matter: the application is somewhere a firewall of its own may stand.
                var elsewhere = client.EffectiveRedirectUris
                    .Select(u => Uri.TryCreate(u, UriKind.Absolute, out var parsed) ? parsed : null)
                    .FirstOrDefault(u => u != null && (u.Scheme == Uri.UriSchemeHttp || u.Scheme == Uri.UriSchemeHttps) && !u.IsLoopback
                        && !string.IsNullOrEmpty(serverHost) && !string.Equals(u.Host, serverHost, StringComparison.OrdinalIgnoreCase));
                if (elsewhere != null)
                    found.Add(new Finding("info", "answer_in_query_string",
                        $"'{about}' is on another host ({elsewhere.Host}) and gets the answer to a sign-in in the query string unless it asks otherwise. " +
                        "If people land on a 403 from its web server straight after signing in, a firewall there is refusing iss=https://…: set its Sign-in answer to Form post.",
                        Known("callback-403-firewall-iss")));
            }
            return found;
        }

        /// <summary>
        /// How this request reached the server, against the address the server is configured to
        /// have. The one mistake it finds costs the most time of all: a proxy in front that ends
        /// TLS, with forwarded headers not applied, so that everything the server builds from the
        /// request (its console's own redirect URI first) is http.
        /// </summary>
        public static List<Finding> CheckServer(HttpContext http, string? baseUrl, string? databaseProvider)
        {
            var found = new List<Finding>();
            var request = http.Request;
            var forwardedProto = request.Headers["X-Forwarded-Proto"].ToString();
            Uri.TryCreate(baseUrl, UriKind.Absolute, out var configured);

            if (request.Scheme == "http" && forwardedProto.Contains("https", StringComparison.OrdinalIgnoreCase))
                found.Add(new Finding("error", "forwarded_headers_not_applied",
                    "This request arrived as http, and the proxy in front says the browser used https (X-Forwarded-Proto). Forwarded headers are not applied on this host, " +
                    "so every address built from the request is http: the console's own sign-in sends an http redirect URI and is refused.",
                    Known("redirect-uri-http-behind-proxy")));
            else if (configured != null && configured.Scheme == Uri.UriSchemeHttps && request.Scheme == "http" && !IsLoopback(request.Host.Host))
                found.Add(new Finding("warning", "request_is_http",
                    $"This request arrived as http while BaseUrl is {configured.GetLeftPart(UriPartial.Authority)}. If a proxy in front ends TLS, it is not sending X-Forwarded-Proto, or this host is not reading it.",
                    Known("redirect-uri-http-behind-proxy")));

            if (configured == null)
                found.Add(new Finding("warning", "base_url_not_set",
                    "ark_oauth_server:BaseUrl is not set, so the issuer follows whatever host each request names. Set it to the public https address.", null));
            else if (!string.Equals(configured.Host, request.Host.Host, StringComparison.OrdinalIgnoreCase) && !IsLoopback(request.Host.Host))
                found.Add(new Finding("info", "host_differs_from_base_url",
                    $"This request named the host {request.Host.Host}, and BaseUrl is {configured.Host}. Tokens are issued under BaseUrl; applications must use that address as their authority.", null));

            if ((databaseProvider ?? "").Contains("Sqlite", StringComparison.OrdinalIgnoreCase))
                found.Add(new Finding("info", "sqlite_single_instance",
                    "The database is SQLite: right for one instance. A second instance needs PostgreSQL or MySQL, which also holds the key ring both must share.",
                    Known("second-instance-key-ring-400")));

            if (found.Count == 0)
                found.Add(new Finding("info", "nothing_found", "Nothing about how this request reached the server looks wrong.", null));
            return found;
        }

        private static bool IsLoopback(string host) =>
            host is "localhost" or "127.0.0.1" or "[::1]" or "::1";

        public static object View(Finding f) => new { severity = f.Severity, code = f.Code, message = f.Message, skill = f.Skill };
    }
}
