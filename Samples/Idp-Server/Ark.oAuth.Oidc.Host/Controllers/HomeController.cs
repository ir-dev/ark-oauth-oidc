using Ark.oAuth;
using Ark.oAuth.Oidc;
using Ark.oAuth.Oidc.Host.Models;
using Ark.oAuth.Oidc.Protocol;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using System.Diagnostics;
using System.Reflection;

namespace Ark.oAuth.Oidc.Host.Controllers
{
    // Public landing page of the host.
    public class HomeController : Controller  // nosemgrep: csharp.dotnet.security.audit.missing-or-broken-authorization.missing-or-broken-authorization
    {
        private readonly IConfiguration _config;
        private readonly IOptionsMonitor<ShowcaseOptions> _showcase;
        private readonly IWebHostEnvironment _environment;

        public HomeController(IConfiguration config, IOptionsMonitor<ShowcaseOptions> showcase, IWebHostEnvironment environment)
        {
            _config = config;
            _showcase = showcase;
            _environment = environment;
        }

        private ArkAuthServerConfig ServerConfig =>
            _config.GetSection("ark_oauth_server").Get<ArkAuthServerConfig>()
            ?? throw new ApplicationException("the 'ark_oauth_server' configuration section is missing.");

        public IActionResult Index()
        {
            var showcase = _showcase.CurrentValue;
            ViewData["Robots"] = showcase.AllowIndexing ? "index, follow" : null;
            return View(Landing(showcase, Request.Query["auth_error"].ToString()));
        }

        /// <summary>
        /// "Try a real sign-in": the authorization code flow with PKCE, run by the visitor's own
        /// browser against the live identity provider, with every step shown. The page is the
        /// flow's redirect URI, so its address carries a one-time code for a moment: it is never
        /// cached, and it tells no other site where the visitor came from.
        /// </summary>
        [HttpGet("/try")]
        public IActionResult Try()
        {
            Response.Headers.CacheControl = "no-store";
            Response.Headers["Referrer-Policy"] = "no-referrer";
            return View(Landing(_showcase.CurrentValue, null));
        }

        // The pages state what this deployment actually has switched on, read from the same
        // options the discovery document is built from, so the two cannot disagree.
        private LandingModel Landing(ShowcaseOptions showcase, string? authError)
        {
            var ser = ServerConfig;
            var site = (showcase.SiteUrl ?? "").Trim().TrimEnd('/');
            if (site.Length == 0) site = $"{Request.Scheme}://{Request.Host}{Request.PathBase}";

            var docs = ShowcaseDocs.Find(_environment.ContentRootPath) != null
                ? $"{Request.PathBase}{ShowcaseDocs.RequestPath}/"
                : showcase.DocsUrl.TrimEnd('/') + "/";

            return new LandingModel
            {
                TenantId = ser.TenantId,
                Endpoints = ArkOidcEndpoints.For(Request, ser, ser.TenantId),
                Oidc = ser.Oidc,
                Provider = string.IsNullOrWhiteSpace(ser.Provider) ? "sqlite" : ser.Provider,
                PackageVersion = PackageVersion,
                Showcase = showcase,
                SiteUrl = site,
                DocsBase = docs,
                AuthError = authError
            };
        }

        /// <summary>The Ark.oAuth.Oidc package version serving this host, without Source Link's "+commit".</summary>
        private static readonly string PackageVersion = ReadPackageVersion();

        private static string ReadPackageVersion()
        {
            var assembly = typeof(ArkOidcEndpoints).Assembly;
            var informational = assembly
                .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
            if (string.IsNullOrWhiteSpace(informational)) return assembly.GetName().Version?.ToString() ?? "";
            var plus = informational.IndexOf('+');
            return plus < 0 ? informational : informational[..plus];
        }

        /// <summary>Starts an authorization request; the OIDC handler returns here signed in.</summary>
        [Authorize]
        public IActionResult SignIn() => RedirectToAction("Index", "Admin");

        /// <summary>
        /// RP-initiated logout. Signing out of both schemes clears the local cookie and sends the
        /// browser to the server's end_session_endpoint, which is where the IdP session actually
        /// lives. Dropping only the local cookie would leave the user silently signed straight
        /// back in on the next authorization request.
        ///
        /// The console's Sign out link, a typed address and a bookmark sign out straight away. A
        /// request another site started is asked about first: taken at its word it ended the
        /// operator's session here and, with the id_token_hint the redirect carries, the provider's
        /// for every other application too, because somebody followed a link.
        /// </summary>
        [Authorize]
        [HttpGet]
        public IActionResult SignOutAll()
        {
            if (Request.Headers["Sec-Fetch-Site"] == "cross-site")
            {
                Response.Headers.CacheControl = "no-store";
                Response.Headers.XFrameOptions = "DENY";
                return View();
            }
            return SignOutOfBoth();
        }

        /// <summary>The button of that question: a POST this site's own page made.</summary>
        [Authorize]
        [HttpPost, ActionName(nameof(SignOutAll))]
        [ValidateAntiForgeryToken]
        public IActionResult SignOutAllConfirmed() => SignOutOfBoth();

        private IActionResult SignOutOfBoth() =>
            SignOut(
                new AuthenticationProperties { RedirectUri = "/" },
                ArkOidcClient.CookieScheme,
                ArkOidcClient.OidcScheme);

        [ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
        public IActionResult Error() =>
            View(new ErrorViewModel { RequestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier });
    }
}
