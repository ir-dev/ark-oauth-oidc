using System.Reflection;
using Ark.oAuth.Oidc.Protocol;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Ark.oAuth.Oidc.Controllers
{
    /// <summary>
    /// The v2 admin console — tenants, clients, users, scopes, claims and the per-user-per-client
    /// access mapping — served from inside this package.
    ///
    /// It used to live in the sample host, which meant the only way to get a console with a
    /// NuGet reference was to copy a controller, a view, a stylesheet and 800 lines of JavaScript
    /// out of this repository and keep them in step by hand. Everything it needs now ships in the
    /// assembly: the view sets <c>Layout = null</c> and brings its own shell, and
    /// <see cref="Asset"/> serves the stylesheet and script as embedded resources, so a host that
    /// references the package gets /{tenant}/admin with no wiring at all.
    ///
    /// It replaces the v1 console at /oauth/{tenant}/v1/server/{client}/manage, which is still
    /// served for existing deployments. Every URL this one hands out is a current one:
    ///
    ///   * management API   /api/oauth/v1/...
    ///   * client setup     /{tenant}/oauth2/integrate/{client_id}
    ///   * discovery        /{tenant}/.well-known/openid-configuration
    ///
    /// Identity comes off the authenticated principal, built by the host's OIDC handler from the
    /// ID token and UserInfo. The v1 console read it from a separate /userinfo call whose result
    /// it then had to trust.
    /// </summary>
    [Authorize]
    public class AdminController : Controller
    {
        private readonly DataAccess _da;
        private readonly IConfiguration _config;

        public AdminController(DataAccess da, IConfiguration config)
        {
            _da = da;
            _config = config;
        }

        private ArkAuthServerConfig ServerConfig =>
            Protocol.ArkConfigSnapshot.Server(_config)
            ?? throw new ApplicationException("the 'ark_oauth_server' configuration section is missing.");

        /// <summary>Convenience entry point: sends the operator to their own tenant's console.</summary>
        [HttpGet("/admin")]
        public IActionResult Index() => RedirectToAction(nameof(Manage), new { tenant_id = ServerConfig.TenantId });

        [HttpGet("/{tenant_id}/admin")]
        public async Task<IActionResult> Manage([FromRoute] string tenant_id)
        {
            var tenant = await _da.GetTenant(tenant_id);
            if (tenant == null) return NotFound($"unknown tenant '{tenant_id}'.");
            await BuildConsoleViewAsync(tenant, "console");
            return View();
        }

        /// <summary>
        /// Onboarding: provision an application, and switch applications or accounts off and on.
        ///
        /// A page of its own rather than two more panels on the console, because these two are the
        /// only operations there that are not "edit a row" — they create an application and its
        /// user in one call, and they revoke sessions and refresh tokens. Both are worth reaching
        /// deliberately rather than scrolling past on the way to the scope catalogue.
        ///
        /// Restricted to the operator account (see <see cref="IsOperatorAsync"/>). That is a narrowing
        /// of the console's own model, where every signed-in user is a global operator over every
        /// tenant — the link is hidden for everybody else and the route refuses them, so this page
        /// does not become the way an ordinary console user discovers it.
        /// </summary>
        [HttpGet("/{tenant_id}/admin/provisioning")]
        public async Task<IActionResult> Provisioning([FromRoute] string tenant_id)
        {
            var tenant = await _da.GetTenant(tenant_id);
            if (tenant == null) return NotFound($"unknown tenant '{tenant_id}'.");
            if (!await IsOperatorAsync())
                return StatusCode(403, "Provisioning and activation are restricted to the administrator account.");

            await BuildConsoleViewAsync(tenant, "provisioning");

            // The machine-to-machine client seeded beside the console. It is what the generated
            // curl authenticates as, so the page needs its client_id and whether it can hold a
            // secret at all — a public client cannot run client_credentials.
            var machine = await _da.GetClient(tenant.tenant_id, $"{ServerConfig.TenantId}_machine");
            ViewBag.MachineClientId = machine?.client_id ?? "";
            ViewBag.MachineHasSecret = !string.IsNullOrEmpty(machine?.client_secret_hash);
            // Set from Management:MachineClientSecret: the API refuses to regenerate it, so the
            // page says so rather than offering a button that fails.
            ViewBag.MachineSecretManaged = ServerConfig.Management?.ConfiguredMachineClientSecret != null;

            // Absolute, and taken from the same builder the discovery document uses — a command
            // meant to be pasted into somebody else's shell cannot be built from
            // window.location, which is whatever address this particular browser happened to
            // reach the server on.
            var ep = ArkOidcEndpoints.For(Request, ServerConfig, tenant.tenant_id);
            ViewBag.TokenEndpoint = ep.Token;
            ViewBag.ApiRoot = $"{ep.BaseUrl}/api/oauth/v1";
            return View();
        }

        /// <summary>
        /// Export, import and factory reset of the whole server.
        ///
        /// Operator only, for the same reason as provisioning and more so: an export carries every
        /// private signing key and password hash, and the other two can replace or delete
        /// everything. The page is a shell — what each mode of an import would do is worked out by
        /// the API (<see cref="ArkDataTools"/>), so a script gets the same answers the screen does.
        /// </summary>
        [HttpGet("/{tenant_id}/admin/data")]
        public async Task<IActionResult> Data([FromRoute] string tenant_id)
        {
            var tenant = await _da.GetTenant(tenant_id);
            if (tenant == null) return NotFound($"unknown tenant '{tenant_id}'.");
            if (!DataToolsEnabled) return NotFound();
            if (!await IsOperatorAsync())
                return StatusCode(403, "Export, import and reset are restricted to the administrator account.");

            await BuildConsoleViewAsync(tenant, "data");
            var tools = ServerConfig.Admin?.DataTools ?? new ArkDataToolsConfig();
            ViewBag.OperatorTenant = ServerConfig.TenantId;
            ViewBag.AllowReset = tools.AllowReset;
            ViewBag.AllowImport = tools.AllowImport;
            ViewBag.AllowReplace = tools.AllowImport && tools.AllowReplace;
            return View();
        }

        private bool DataToolsEnabled => ServerConfig.Admin?.DataTools?.Enabled ?? true;

        /// <summary>
        /// Webhooks: endpoints, their shard plans, delivery history, analytics and the dead-letter
        /// queue (see <see cref="global::Ark.oAuth.Oidc.Webhooks.ArkWebhookService"/>).
        ///
        /// Operator only, like provisioning: an endpoint sends identity events — who signed in,
        /// from which address — to a URL of the caller's choosing. Answers 404 unless the host
        /// called <c>AddArkWebhooks()</c>, so a host that did not opt in has neither the link nor the page.
        /// </summary>
        [HttpGet("/{tenant_id}/admin/webhooks")]
        public async Task<IActionResult> Webhooks([FromRoute] string tenant_id)
        {
            var tenant = await _da.GetTenant(tenant_id);
            if (tenant == null) return NotFound($"unknown tenant '{tenant_id}'.");
            if (!WebhooksEnabled) return NotFound();
            if (!await IsOperatorAsync())
                return StatusCode(403, "Webhooks are restricted to the administrator account.");

            await BuildConsoleViewAsync(tenant, "webhooks");
            ViewBag.WebhooksCss = AssetUrl((string)ViewBag.AppRoot, WebhooksCssAsset);
            ViewBag.WebhooksJs = AssetUrl((string)ViewBag.AppRoot, WebhooksJsAsset);
            return View();
        }

        /// <summary>
        /// Every MCP endpoint of this server, to look through and open: the host's, one per tenant
        /// and one per application (see <see cref="global::Ark.oAuth.Oidc.Mcp.ArkMcpDirectory"/>).
        ///
        /// Operator only, because it names every tenant and application on the server. Answers 404
        /// when MCP is switched off (<c>Mcp:Enabled</c>), as the endpoints themselves do.
        /// </summary>
        [HttpGet("/{tenant_id}/admin/mcp")]
        public async Task<IActionResult> Mcp([FromRoute] string tenant_id)
        {
            var tenant = await _da.GetTenant(tenant_id);
            if (tenant == null) return NotFound($"unknown tenant '{tenant_id}'.");
            if (!McpEnabled) return NotFound();
            if (!await IsOperatorAsync())
                return StatusCode(403, "The list of MCP endpoints is restricted to the administrator account.");

            await BuildConsoleViewAsync(tenant, "mcp");
            return View();
        }

        private bool McpEnabled => global::Ark.oAuth.Oidc.Mcp.ArkMcpDirectory.Any(ServerConfig.Mcp);

        /// <summary>
        /// The audit trail: where this server's record of who did what is sent, how that is going,
        /// and a form to change the destination while the server runs (see
        /// <see cref="ArkAuditTrailController"/>, which the page drives).
        ///
        /// Operator only: it can turn the record of the operator's own actions off. Always there,
        /// since the trail is part of every server; read-only when configuration pins it
        /// (<c>Watch:AllowConsoleChanges = false</c>).
        /// </summary>
        [HttpGet("/{tenant_id}/admin/audit")]
        public async Task<IActionResult> Audit([FromRoute] string tenant_id)
        {
            var tenant = await _da.GetTenant(tenant_id);
            if (tenant == null) return NotFound($"unknown tenant '{tenant_id}'.");
            if (!await IsOperatorAsync())
                return StatusCode(403, "The audit trail settings are restricted to the administrator account.");

            await BuildConsoleViewAsync(tenant, "audit");
            return View();
        }

        /// <summary>
        /// Ark Support: paste what was seen, get the known issue behind it and the fix, with what
        /// this server can see about the client involved (see <see cref="ArkSupportController"/>,
        /// which the page drives, and <see cref="global::Ark.oAuth.Oidc.Support.ArkSupport"/>).
        ///
        /// Operator only, like the API behind it: the registration check names clients and their
        /// redirect URIs. It changes nothing.
        /// </summary>
        [HttpGet("/{tenant_id}/admin/support")]
        public async Task<IActionResult> Support([FromRoute] string tenant_id)
        {
            var tenant = await _da.GetTenant(tenant_id);
            if (tenant == null) return NotFound($"unknown tenant '{tenant_id}'.");
            if (!await IsOperatorAsync())
                return StatusCode(403, "Support is restricted to the administrator account.");

            await BuildConsoleViewAsync(tenant, "support");
            ViewBag.SupportCss = AssetUrl((string)ViewBag.AppRoot, SupportCssAsset);
            ViewBag.SupportJs = AssetUrl((string)ViewBag.AppRoot, SupportJsAsset);
            return View();
        }

        /// <summary>Whether the host registered the webhook module (<c>AddArkWebhooks()</c>).</summary>
        private bool WebhooksEnabled =>
            HttpContext.RequestServices.GetService(typeof(global::Ark.oAuth.Oidc.Webhooks.ArkWebhookRegistry)) != null;

        /// <summary>
        /// The view data both console pages share: branding, endpoints, asset URLs and identity.
        /// </summary>
        private async Task BuildConsoleViewAsync(ArkTenant tenant, string page)
        {
            ConsoleHeaders(Response);
            var ser = ServerConfig;

            var endpoints = ArkOidcEndpoints.For(Request, ser, tenant.tenant_id);

            // Everything the page fetches is relative to the app root, which is not necessarily
            // "/" — it is whatever the app is mounted under. Reading it from PathBase keeps the
            // console working under a sub-path without a second setting to keep in step.
            var appRoot = Request.PathBase.HasValue ? Request.PathBase.Value!.TrimEnd('/') : "";
            ViewBag.AppRoot = appRoot;

            ViewBag.Tenant = tenant;
            ViewBag.TenantId = tenant.tenant_id;
            ViewBag.Issuer = endpoints.Issuer;
            ViewBag.Discovery = endpoints.Discovery;
            ViewBag.Jwks = endpoints.Jwks;
            // The same two marks the sign-in page shows, in the same order, so the console and
            // the pages it configures read as one product rather than two. The client mark here
            // is the configured default — the per-client ones are drawn against their own rows.
            ViewBag.HostLogo = ser.EmailConfig?.host_logo ?? "";
            ViewBag.ClientLogo = ser.EmailConfig?.client_logo ?? "";
            ViewBag.HostName = ser.EmailConfig?.host_company_display ?? ser.EmailConfig?.host_company_name ?? "Identity Provider";
            ViewBag.ConsoleCss = AssetUrl(appRoot, CssAsset);
            ViewBag.ConsoleJs = AssetUrl(appRoot, JsAsset);
            ViewBag.ThemeCss = AssetUrl(appRoot, ThemeCssAsset);
            ViewBag.ThemeJs = AssetUrl(appRoot, ThemeJsAsset);
            ViewBag.ShieldUrl = AssetUrl(appRoot, ShieldAsset);
            ViewBag.ShowPoweredBy = ser.ShowPoweredBy;
            // Named in the footer: which build of the server package is serving this console.
            ViewBag.PackageVersion = PackageVersion;
            // ...and whether the audit trail is being sent anywhere, and how that is going.
            ViewBag.AuditTrail = (HttpContext.RequestServices.GetService(typeof(ArkWatchAudit)) as ArkWatchAudit)?.Status();
            // What a client left to "the application decides" gets on this server (the Ark.WayMaker's Sign-in answer).
            ViewBag.DefaultResponseMode = ArkResponseModes.ForServer(ser.Oidc?.DefaultResponseMode) ?? "";
            ViewBag.UserPasswordMode = ser.EffectiveUserPasswordMode switch
            {
                ArkUserPasswordMode.AdminManaged => "admin_managed",
                ArkUserPasswordMode.EmailBased => "email_based",
                _ => "auto"
            };

            // The console's session is the host's authentication cookie, and only the host can
            // drop it. With no route configured, end_session at least ends the session at the IdP
            // and lands on its signed-out page — no post_logout_redirect_uri, because the endpoint
            // honours only URIs the client registered and would ignore anything passed here.
            var signOut = ser.Admin?.SignOutUrl;
            ViewBag.SignOutUrl = string.IsNullOrWhiteSpace(signOut) ? endpoints.EndSession : signOut;

            var name = User.FindFirst("name")?.Value;
            var email = User.FindFirst("email")?.Value ?? User.FindFirst("preferred_username")?.Value;
            ViewBag.UserName = string.IsNullOrWhiteSpace(name) ? (email ?? "signed in") : name;
            ViewBag.UserEmail = email ?? "";

            // Which page is being drawn, and what the nav should offer. The provisioning link is
            // drawn only for the operator: a link that answers 403 is worse than no link.
            ViewBag.Page = page;
            ViewBag.IsOperator = await IsOperatorAsync();
            ViewBag.ConsoleUrl = $"{appRoot}/{tenant.tenant_id}/admin";
            ViewBag.ProvisioningUrl = $"{appRoot}/{tenant.tenant_id}/admin/provisioning";
            ViewBag.DataUrl = $"{appRoot}/{tenant.tenant_id}/admin/data";
            ViewBag.DataToolsEnabled = DataToolsEnabled;
            ViewBag.WebhooksUrl = $"{appRoot}/{tenant.tenant_id}/admin/webhooks";
            ViewBag.WebhooksEnabled = WebhooksEnabled;
            ViewBag.McpUrl = $"{appRoot}/{tenant.tenant_id}/admin/mcp";
            ViewBag.McpEnabled = McpEnabled;
            ViewBag.AuditUrl = $"{appRoot}/{tenant.tenant_id}/admin/audit";
            ViewBag.SupportUrl = $"{appRoot}/{tenant.tenant_id}/admin/support";
        }

        /// <summary>Whether the signed-in principal is the operator account, as of now — see <see cref="ArkOperator"/>.</summary>
        private Task<bool> IsOperatorAsync() => ArkOperator.IsOperatorNowAsync(HttpContext, User, ServerConfig);

        // ------------------------------------------------------------------ response headers

        /// <summary>
        /// What every console page is served with: framed by nobody but this origin, read as the
        /// type it is, kept in no cache, and its address given away to nobody.
        ///
        /// SameSite keeps the console's cookie out of a frame on another site, but not on another
        /// name under the same domain, which is where the applications usually are.
        /// </summary>
        internal static void ConsoleHeaders(HttpResponse response)
        {
            response.Headers["Content-Security-Policy"] = "frame-ancestors 'self'";
            response.Headers["X-Content-Type-Options"] = "nosniff";
            response.Headers["Referrer-Policy"] = "same-origin";
            response.Headers["Cache-Control"] = "no-store";
        }

        /// <summary>
        /// The policy the package's own console pages add: script from this server, and Tabulator
        /// from where the page loads it, and nothing written into the page. Set by each view
        /// rather than by the action, so a host that replaces a view with its own is not held to a
        /// policy written for this one.
        /// </summary>
        public static void ConsolePolicy(HttpResponse response)
        {
            if (response.HasStarted) return;
            response.Headers["Content-Security-Policy"] =
                "default-src 'self'; " +
                $"script-src 'self' {TabulatorSource}; " +
                // A few style attributes in the markup; a stylesheet cannot act for the operator.
                $"style-src 'self' 'unsafe-inline' {TabulatorSource}; " +
                // Logos are addresses an operator or a registration gave, or images written out.
                "img-src 'self' data: blob: https: http:; " +
                "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'self'";
        }

        private const string TabulatorSource = "https://unpkg.com/tabulator-tables@5.5.2/";

        // ------------------------------------------------------------------ static assets

        public const string CssAsset = "ark-admin.css";
        public const string JsAsset = "ark-admin.js";
        /// <summary>Appearance (theme, text size) script — every IdP page, see wwwroot/js/ark-theme.js.</summary>
        public const string ThemeJsAsset = "ark-theme.js";
        /// <summary>The appearance picker and "Powered by" mark styling, beside <see cref="ThemeJsAsset"/>.</summary>
        public const string ThemeCssAsset = "ark-theme.css";
        /// <summary>The Ark shield, small: the "Powered by" mark.</summary>
        public const string ShieldAsset = "ark-shield-64.png";
        /// <summary>The Ark shield, full size, for touch icons and anywhere it is drawn large.</summary>
        public const string ShieldLargeAsset = "ark-shield-512.png";
        /// <summary>The webhooks page's script and styles — only that page loads them.</summary>
        public const string WebhooksJsAsset = "ark-webhooks.js";
        public const string WebhooksCssAsset = "ark-webhooks.css";
        /// <summary>The Support page's script and styles: only that page loads them.</summary>
        public const string SupportJsAsset = "ark-support.js";
        public const string SupportCssAsset = "ark-support.css";

        /// <summary>
        /// The files the console and the sign-in pages are built from, as embedded resources.
        ///
        /// An allow-list rather than a name-to-resource translation: the route segment is
        /// attacker-supplied, and every string in this assembly's manifest — the migration
        /// scripts included — is one resource lookup away from a caller who can shape it.
        /// </summary>
        private static readonly Dictionary<string, (string Resource, string ContentType)> Assets =
            new(StringComparer.OrdinalIgnoreCase)
            {
                [CssAsset] = ("Ark.oAuth.Oidc.wwwroot.css.ark-admin.css", "text/css; charset=utf-8"),
                [JsAsset] = ("Ark.oAuth.Oidc.wwwroot.js.ark-admin.js", "text/javascript; charset=utf-8"),
                [ThemeCssAsset] = ("Ark.oAuth.Oidc.wwwroot.css.ark-theme.css", "text/css; charset=utf-8"),
                [ThemeJsAsset] = ("Ark.oAuth.Oidc.wwwroot.js.ark-theme.js", "text/javascript; charset=utf-8"),
                [ShieldAsset] = ("Ark.oAuth.Oidc.wwwroot.img.ark-shield-64.png", "image/png"),
                [ShieldLargeAsset] = ("Ark.oAuth.Oidc.wwwroot.img.ark-shield-512.png", "image/png"),
                [WebhooksJsAsset] = ("Ark.oAuth.Oidc.wwwroot.js.ark-webhooks.js", "text/javascript; charset=utf-8"),
                [WebhooksCssAsset] = ("Ark.oAuth.Oidc.wwwroot.css.ark-webhooks.css", "text/css; charset=utf-8"),
                [SupportJsAsset] = ("Ark.oAuth.Oidc.wwwroot.js.ark-support.js", "text/javascript; charset=utf-8"),
                [SupportCssAsset] = ("Ark.oAuth.Oidc.wwwroot.css.ark-support.css", "text/css; charset=utf-8")
            };

        /// <summary>The package version, used to bust the cache of the URLs below on upgrade.</summary>
        private static readonly string AssetVersion =
            typeof(AdminController).Assembly.GetName().Version?.ToString() ?? "1";

        /// <summary>
        /// The version the console names in its footer.
        ///
        /// The informational version rather than <see cref="AssetVersion"/>: that one is the
        /// four-part assembly version and exists only to bust a cache, while this is the version
        /// as published to nuget.org — "2.0.4", the number a support conversation starts from.
        /// Source Link appends "+{commit}" on a CI build, which is trimmed off.
        /// </summary>
        private static readonly string PackageVersion = ReadPackageVersion();

        private static string ReadPackageVersion()
        {
            var assembly = typeof(AdminController).Assembly;
            var informational = assembly
                .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;

            if (string.IsNullOrWhiteSpace(informational))
                return assembly.GetName().Version?.ToString() ?? "";

            var plus = informational.IndexOf('+');
            return plus < 0 ? informational : informational.Substring(0, plus);
        }

        /// <summary>
        /// The console's stylesheet and script, at a stable path a host page can link to as well —
        /// see <see cref="AssetUrl"/>.
        ///
        /// Anonymous: this is the same static CSS and JavaScript for every caller and holds
        /// nothing worth authenticating for. Behind <c>[Authorize]</c> an expired session would
        /// answer the stylesheet request with the sign-in page, at which point the console renders
        /// unstyled instead of redirecting.
        /// </summary>
        [AllowAnonymous]
        [HttpGet("/ark-admin/asset/{file}")]
        [ResponseCache(Duration = 31536000, Location = ResponseCacheLocation.Any)]
        public IActionResult Asset([FromRoute] string file)
        {
            if (!Assets.TryGetValue(file ?? "", out var asset)) return NotFound();

            var stream = typeof(AdminController).Assembly.GetManifestResourceStream(asset.Resource);
            if (stream == null) return NotFound();

            return File(stream, asset.ContentType);
        }

        /// <summary>
        /// Absolute-path URL for one of the console assets, version-stamped.
        ///
        /// Public because the assets carry the shell styling (top bar, panels, buttons, the
        /// landing layout) that a host's own pages sit inside — the sample host links its layout
        /// here rather than keeping a second copy of the same stylesheet.
        /// </summary>
        public static string AssetUrl(string appRoot, string file) =>
            $"{(appRoot ?? "").TrimEnd('/')}/ark-admin/asset/{file}?v={AssetVersion}";
    }
}
