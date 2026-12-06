using Microsoft.AspNetCore.Http;

namespace Ark.oAuth.Oidc.Protocol
{
    /// <summary>
    /// Server-wide switches for the standard OAuth surface. Bound from the
    /// "ark_oauth_server:Oidc" configuration section; every value has a working default,
    /// so the section can be omitted entirely.
    /// </summary>
    public class ArkOidcOptions
    {
        /// <summary>Serve RFC 7591 dynamic client registration. Off by default — it creates clients.</summary>
        public bool EnableDynamicRegistration { get; set; } = false;
        /// <summary>Require an initial access token on /register when dynamic registration is on.</summary>
        public bool RequireRegistrationAccessToken { get; set; } = true;

        /// <summary>
        /// Clients that may introspect tokens issued to other clients — a resource server asking
        /// about its callers' tokens. Every client may introspect its own. Anyone else's token
        /// answers <c>active: false</c> (RFC 7662 §4), so holding some client's credentials is
        /// not a way to learn who every other application's users are.
        /// </summary>
        public List<string> IntrospectionClients { get; set; } = new();
        public bool EnableDeviceFlow { get; set; } = true;
        public bool EnablePushedAuthorizationRequests { get; set; } = true;

        /// <summary>
        /// Agent-to-agent (A2A) tokens: an access token addressed to one named client, obtained
        /// with <c>client_credentials</c> + <c>audience</c> (the agent as itself) or by token
        /// exchange (RFC 8693, the agent on behalf of a user). On by default and inert until a
        /// client lists its callers (<see cref="ArkClient.a2a_callers"/>): with no list, every
        /// such request is refused. Off, the token endpoint behaves exactly as it did before the
        /// feature existed. See A2A.md.
        /// </summary>
        public bool EnableA2A { get; set; } = true;
        /// <summary>
        /// The longest an A2A token lives, in seconds. Short on purpose: it is requested per
        /// conversation between two agents and cannot be refreshed, only asked for again. The
        /// calling client's own access token lifetime applies when that is shorter, and a token
        /// issued on behalf of a user never outlives the token it was exchanged for.
        /// </summary>
        public int A2ATokenLifetimeSeconds { get; set; } = 300;
        /// <summary>How many agents may hand a user on, one to the next, before the chain is refused.</summary>
        public int A2AMaxDelegationDepth { get; set; } = 4;
        /// <summary>Refuse plain /authorize requests that did not arrive via PAR.</summary>
        public bool RequirePushedAuthorizationRequests { get; set; } = false;

        /// <summary>
        /// How a sign-in is answered when neither the request nor the client's registration says.
        /// Empty or <c>query</c>: in the callback URL, the default of the code flow. <c>form_post</c>:
        /// in the body of a POST, for a server whose applications sit behind a firewall that refuses
        /// <c>iss=https://…</c> in a query string (the Ark.WayMaker asks: Protocol &amp; security,
        /// Sign-in answer). It is a default and refuses nothing: a request that names a mode gets
        /// that mode, and a client's own registration (console: Sign-in answer) comes first. It
        /// reaches only an application that can read a form post: one with a secret or a key, at an
        /// http(s) redirect URI. Any other value reads as empty. See <see cref="ArkResponseModes.ServerDefault"/>.
        /// </summary>
        public string DefaultResponseMode { get; set; } = "";

        /// <summary>
        /// Let <c>/oauth/{tenant}/v1/token</c> redeem the codes of a client that has a secret. Off: that
        /// endpoint authenticates no client, so there it would stand for nothing. On only while an
        /// application registered with a secret is still on the v1 flow.
        /// </summary>
        public bool AllowConfidentialClientsAtV1Token { get; set; } = false;

        public int DeviceCodeLifetimeSeconds { get; set; } = 600;
        public int DevicePollIntervalSeconds { get; set; } = 5;
        public int ParLifetimeSeconds { get; set; } = 90;
        public int SessionLifetimeMinutes { get; set; } = 480;

        /// <summary>How often expired codes, tokens, sessions and PAR requests are deleted. 0 turns it off.</summary>
        public int CleanupIntervalMinutes { get; set; } = 60;

        /// <summary>
        /// Days the audit trail (<c>audit_trace</c>) is kept; older rows are deleted by the same
        /// timer as expired grants. 0, the default, keeps everything — nothing is deleted from an
        /// audit trail unless someone asked for that. With <c>EnableLogTrace</c> on, a busy server
        /// writes several rows per sign-in, so a deployment that leaves trace on should set this.
        /// </summary>
        public int AuditRetentionDays { get; set; } = 0;

        /// <summary>
        /// Seconds this instance may answer from its own copy of a tenant, client, scope or signing
        /// key before reading it again (see <see cref="ArkIdpCache"/>). A change made through this
        /// instance applies at once; this bounds how long a change made through <i>another</i>
        /// instance takes to reach this one. 0 reads the database on every request.
        /// </summary>
        public int ReferenceCacheSeconds { get; set; } = 30;

        /// <summary>
        /// Seconds a client secret that verified is remembered, so a confidential client does not
        /// pay a full PBKDF2 on every token request (see <see cref="ArkSecretVerifier"/>). Only a
        /// correct secret is remembered, and replacing the secret retires the entry. 0 verifies
        /// the hash every time.
        /// </summary>
        public int ClientSecretCacheSeconds { get; set; } = 300;

        /// <summary>
        /// How many password hashes may run at once; further sign-ins wait their turn without
        /// holding a thread (see <see cref="ArkHashGate"/>). 0, the default, is half the number
        /// of cores, which keeps a sign-in storm from starving the requests of people who are
        /// already signed in. Raise it to sign people in faster at their expense; one hash takes
        /// roughly 40 ms of one core, so each slot is worth some 25 sign-ins a second.
        /// </summary>
        public int MaxConcurrentPasswordHashes { get; set; } = 0;

        /// <summary>
        /// The longest a sign-in may wait for a hashing slot before it is answered "the server is
        /// busy, try again" (HTTP 503 at the token endpoint). 0, the default, never refuses: a
        /// sign-in waits its turn however long that is, as it always has. Set it — 20 is
        /// reasonable — to shed load during an attack or a storm rather than let the queue grow.
        /// </summary>
        public int MaxPasswordHashWaitSeconds { get; set; } = 0;

        /// <summary>Lock an account after this many consecutive failed sign-ins. 0 disables lockout.</summary>
        public int MaxFailedSignIns { get; set; } = 10;
        public int LockoutMinutes { get; set; } = 15;

        /// <summary>Show the consent screen even for first-party clients that did not ask for it.</summary>
        public bool AlwaysRequireConsent { get; set; } = false;

        /// <summary>
        /// POST a signed logout token to every client that took part in a session that is ending
        /// (OIDC Back-Channel Logout 1.0). Only clients with a <c>backchannel_logout_uri</c>
        /// registered are contacted, so turning this on notifies nobody until a client asks to be
        /// notified.
        /// </summary>
        public bool EnableBackChannelLogout { get; set; } = true;

        /// <summary>
        /// How long to wait for one client's logout endpoint. Delivery is attempted to every
        /// client in parallel and a failure is logged rather than raised — a client that is down
        /// must not be able to stop the user signing out.
        /// </summary>
        public int BackChannelLogoutTimeoutSeconds { get; set; } = 5;

        /// <summary>Lifetime of a logout token. Short: it is delivered immediately or not at all.</summary>
        public int LogoutTokenLifetimeSeconds { get; set; } = 120;

        /// <summary>
        /// End every session that belongs to the same browser, not only the one the session
        /// cookie names.
        ///
        /// This is what makes signing out mean what people expect it to mean on a shared machine.
        /// The session cookie holds a single sid, so a second person signing in replaces it and
        /// leaves the first session live in the database — with its refresh tokens, and with the
        /// first person still signed in at every application they had opened. Signing out then
        /// ends the newer session and silently leaves the older one running.
        ///
        /// Turn it off only where separate sessions in one browser are deliberate and are meant
        /// to survive each other's logout.
        /// </summary>
        public bool SignOutAllBrowserSessions { get; set; } = true;

        /// <summary>
        /// Whether <see cref="SignOutAllBrowserSessions"/> crosses tenant boundaries.
        ///
        /// The browser cookie is one per deployment, not one per tenant, so by default signing
        /// out really does sign out everybody signed in on that browser — which is the point on a
        /// shared machine. Set this false where one browser is expected to hold sessions in
        /// several tenants at once and signing out of one should leave the others alone.
        /// </summary>
        public bool SignOutAcrossTenants { get; set; } = true;

        /// <summary>
        /// Browser origins allowed to call the token, userinfo, discovery and JWKS endpoints with
        /// fetch/XHR — the origins of your single-page applications, e.g.
        /// <c>https://localhost:7255</c>.
        ///
        /// Empty by default, which means no cross-origin call succeeds. A SPA redeems its
        /// authorization code from the browser, so without its origin listed here the exchange
        /// fails in the browser's CORS preflight and never reaches the server. Server-side clients
        /// (the authorization code flow through a web application, client_credentials) do not go
        /// through a browser and need nothing here.
        ///
        /// List exact origins — scheme, host and port. There is no wildcard: the endpoints below
        /// hand out tokens, and an origin list is the only thing keeping any page on the internet
        /// from asking for one.
        /// </summary>
        public List<string> CorsOrigins { get; set; } = new();
    }

    /// <summary>
    /// The CORS policy applied to the endpoints a browser-based client has to reach directly.
    ///
    /// Applied per endpoint with <c>[EnableCors(ArkCors.PolicyName)]</c> rather than globally, so
    /// the interactive pages (sign-in, consent, admin console) stay same-origin only.
    /// </summary>
    public static class ArkCors
    {
        public const string PolicyName = "ark-oidc-browser";
    }

    /// <summary>
    /// Builds every protocol URL for a tenant from a single base, and defines the issuer.
    ///
    /// The issuer is <c>{baseUrl}/{tenant_id}</c> and discovery lives at
    /// <c>{issuer}/.well-known/openid-configuration</c>. That relationship is what lets a stock
    /// OIDC client — ASP.NET Core, Okta's SDKs, Postman, anything — point at the issuer and
    /// configure itself, and it is why the issuer is derived here rather than stored per tenant.
    /// (<see cref="ArkTenant.issuer"/> keeps its legacy value for the v1 compatibility endpoints.)
    /// </summary>
    public class ArkOidcEndpoints
    {
        public string BaseUrl { get; }
        public string TenantId { get; }

        public ArkOidcEndpoints(string baseUrl, string tenantId)
        {
            BaseUrl = baseUrl.TrimEnd('/');
            TenantId = tenantId;
        }

        public string Issuer => $"{BaseUrl}/{TenantId}";

        public string Authorization => $"{Issuer}/oauth2/authorize";
        public string Token => $"{Issuer}/oauth2/token";
        public string UserInfo => $"{Issuer}/oauth2/userinfo";
        public string Jwks => $"{Issuer}/.well-known/jwks.json";
        public string Introspection => $"{Issuer}/oauth2/introspect";
        public string Revocation => $"{Issuer}/oauth2/revoke";
        public string EndSession => $"{Issuer}/oauth2/logout";
        public string DeviceAuthorization => $"{Issuer}/oauth2/device_authorization";
        public string DeviceVerification => $"{Issuer}/oauth2/device";
        public string PushedAuthorizationRequest => $"{Issuer}/oauth2/par";
        public string Registration => $"{Issuer}/oauth2/register";
        public string Discovery => $"{Issuer}/.well-known/openid-configuration";

        /// <summary>
        /// Resolves the public base URL. Prefers the configured BaseUrl so that a server behind a
        /// proxy or load balancer advertises the address clients actually reach, rather than the
        /// internal host from the request.
        /// </summary>
        public static ArkOidcEndpoints For(HttpRequest request, ArkAuthServerConfig config, string tenantId)
        {
            string baseUrl;
            if (!string.IsNullOrWhiteSpace(config.BaseUrl))
            {
                baseUrl = PublicRoot(config);
            }
            else
            {
                baseUrl = $"{request.Scheme}://{request.Host}";
                var pathBase = request.PathBase.HasValue ? request.PathBase.Value!.Trim('/') : "";
                if (!string.IsNullOrEmpty(pathBase)) baseUrl = $"{baseUrl}/{pathBase}";
                else if (!string.IsNullOrWhiteSpace(config.BasePath)) baseUrl = $"{baseUrl}/{config.BasePath!.Trim('/')}";
            }
            return new ArkOidcEndpoints(baseUrl, tenantId);
        }

        /// <summary>
        /// The same endpoints, built without an <see cref="HttpRequest"/> to read.
        ///
        /// For work that has no request to derive a host from — background jobs, and the
        /// provisioning API, whose response carries the issuer and setup URL a caller is expected
        /// to store. Requires <c>BaseUrl</c> to be configured, since there is nothing else to
        /// fall back to.
        /// </summary>
        public static ArkOidcEndpoints For(ArkAuthServerConfig config, string tenantId)
        {
            var root = PublicRoot(config);
            if (string.IsNullOrWhiteSpace(root))
                throw new ApplicationException(
                    "'ark_oauth_server:BaseUrl' is not configured, so the issuer URL cannot be built outside a request.");
            return new ArkOidcEndpoints(root, tenantId);
        }

        /// <summary>
        /// The externally reachable root of the application — <c>BaseUrl</c> with <c>BasePath</c>
        /// appended when it is not already part of it.
        ///
        /// Everything the server hands out or registers has to be built from this one value.
        /// Composing some URLs from BaseUrl alone and others from BaseUrl + BasePath is how the
        /// admin console ended up registered at <c>/signin-oidc</c> while the client actually
        /// called back to <c>/auth/signin-oidc</c>, which the authorization endpoint then rejected
        /// as an unregistered redirect_uri.
        /// </summary>
        public static string PublicRoot(ArkAuthServerConfig config)
        {
            var baseUrl = (config.BaseUrl ?? "").TrimEnd('/');
            if (string.IsNullOrWhiteSpace(config.BasePath)) return baseUrl;

            var basePath = config.BasePath!.Trim('/');
            if (basePath.Length == 0) return baseUrl;

            return baseUrl.EndsWith($"/{basePath}", StringComparison.OrdinalIgnoreCase)
                ? baseUrl
                : $"{baseUrl}/{basePath}";
        }
    }
}
