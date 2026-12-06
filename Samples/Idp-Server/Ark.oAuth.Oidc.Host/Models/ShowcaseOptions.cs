namespace Ark.oAuth.Oidc.Host.Models
{
    /// <summary>
    /// What the public pages of this host need to know that the identity provider does not: where
    /// the site is published, and which running identity provider it sends visitors to when they
    /// want to do something real. Bound from the "Showcase" configuration section; every value is
    /// optional, and with none of them the pages describe this host alone.
    /// </summary>
    public class ShowcaseOptions
    {
        /// <summary>The public address of this site, e.g. https://ark-oauth-host.immanuel.co. Empty: the request's own origin.</summary>
        public string? SiteUrl { get; set; }

        /// <summary>Let search engines index the landing page. Off, every page says noindex.</summary>
        public bool AllowIndexing { get; set; }

        /// <summary>
        /// Where the reports and guides are read when the repository's site/ folder is not beside
        /// this app (see <see cref="ShowcaseDocs"/>): the project's published pages.
        /// </summary>
        public string DocsUrl { get; set; } = "https://ir-dev.github.io/ark-oauth-oidc/";

        public LiveIdpOptions LiveIdp { get; set; } = new();
    }

    /// <summary>The running identity provider the site points at: the QuickStart sample, deployed.</summary>
    public class LiveIdpOptions
    {
        /// <summary>Its public address, e.g. https://ark-oauth-idp.immanuel.co. Empty turns every live section off.</summary>
        public string? BaseUrl { get; set; }

        /// <summary>The tenant named when it was set up. Its issuer is {BaseUrl}/{TenantId}.</summary>
        public string TenantId { get; set; } = "ark_idp";

        /// <summary>
        /// A public client (PKCE, no secret) registered there for the "try a real sign-in" page,
        /// with {SiteUrl}/try as its redirect URI and its post-logout redirect URI. Empty: the
        /// page explains what to register instead of offering the button.
        /// </summary>
        public string? DemoClientId { get; set; }

        /// <summary>
        /// A demonstration account to show beside the button. Only ever an account made for this
        /// page, mapped to the demo client and nothing else: whatever is set here is printed on a
        /// public page.
        /// </summary>
        public string? DemoUser { get; set; }
        public string? DemoPassword { get; set; }

        public bool Configured =>
            Uri.TryCreate(BaseUrl, UriKind.Absolute, out var uri)
            && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp)
            && !string.IsNullOrWhiteSpace(TenantId);

        public string Root => (BaseUrl ?? "").TrimEnd('/');
        public string Issuer => $"{Root}/{TenantId}";
        public string Discovery => $"{Issuer}/.well-known/openid-configuration";
        public string Jwks => $"{Issuer}/.well-known/jwks.json";
        public string Console => $"{Issuer}/admin";
        public string McpServerCard => $"{Root}/ark-idp/mcp/server-card";
        /// <summary>How the provider is named on the page: its host, with the port only when that is unusual.</summary>
        public string HostName => Uri.TryCreate(BaseUrl, UriKind.Absolute, out var uri) ? (uri.IsDefaultPort ? uri.Host : uri.Authority) : "";
    }

    /// <summary>
    /// The reports and guides (OpenID conformance, security reviews, performance tests, the
    /// agents and webhooks guides) live once, in the repository's site/ folder, which is also
    /// what GitHub Pages publishes. This host serves that same folder under /docs: from the copy
    /// a publish places beside the app, or straight from the repository when run from source.
    /// </summary>
    public static class ShowcaseDocs
    {
        public const string RequestPath = "/docs";

        /// <summary>The folder to serve, or null when there is none (the project was copied on its own).</summary>
        public static string? Find(string contentRoot)
        {
            var published = Path.Combine(contentRoot, "docs");
            if (IsSite(published)) return published;

            var dir = new DirectoryInfo(contentRoot);
            for (var up = 0; up < 5 && dir != null; up++, dir = dir.Parent)
            {
                var candidate = Path.Combine(dir.FullName, "site");
                if (IsSite(candidate)) return candidate;
            }
            return null;
        }

        // A folder merely called "site" is not enough to start serving it.
        private static bool IsSite(string path) =>
            Directory.Exists(Path.Combine(path, "conformance")) && File.Exists(Path.Combine(path, "agents.html"));
    }
}
