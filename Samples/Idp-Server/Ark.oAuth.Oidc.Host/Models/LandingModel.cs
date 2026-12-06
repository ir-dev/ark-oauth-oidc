using Ark.oAuth.Oidc.Protocol;

namespace Ark.oAuth.Oidc.Host.Models
{
    /// <summary>Everything the public pages state about this deployment, read from its own configuration.</summary>
    public class LandingModel
    {
        public required string TenantId { get; init; }
        public required ArkOidcEndpoints Endpoints { get; init; }
        public required ArkOidcOptions Oidc { get; init; }
        public required string Provider { get; init; }
        public required string PackageVersion { get; init; }
        public required ShowcaseOptions Showcase { get; init; }
        /// <summary>This site's public origin: Showcase:SiteUrl, or the request's own.</summary>
        public required string SiteUrl { get; init; }
        /// <summary>Where the reports and guides are: "/docs/" on this host, or the published pages.</summary>
        public required string DocsBase { get; init; }
        public string? AuthError { get; init; }

        public LiveIdpOptions Live => Showcase.LiveIdp;
        public bool HasLive => Showcase.LiveIdp.Configured;
        public string ConsoleUrl => $"/{TenantId}/admin";
        /// <summary>The redirect URI (and post-logout redirect URI) the "try a real sign-in" page uses.</summary>
        public string TryUrl => $"{SiteUrl}/try";
        public string Doc(string relative) => DocsBase + relative;
    }
}
