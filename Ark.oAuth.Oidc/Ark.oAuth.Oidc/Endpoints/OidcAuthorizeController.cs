using System.Security.Cryptography;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ViewFeatures;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Primitives;
using Ark.oAuth.Oidc.Protocol;

namespace Ark.oAuth.Oidc.Endpoints
{
    /// <summary>
    /// The authorization endpoint (RFC 6749 §3.1, OIDC Core §3.1.2).
    ///
    /// The ordering of checks here is deliberate and load-bearing. Until the client and
    /// redirect_uri are both known-good, an error is rendered as a page; only afterwards is it
    /// safe to send errors back to the redirect_uri, because redirecting to an unvalidated URI
    /// is itself an open redirect.
    /// </summary>
    [Route("{tenant_id}/oauth2")]
    public class OidcAuthorizeController : ArkOidcControllerBase
    {
        private readonly ArkGrantStore _grants;
        private readonly ArkClaimsService _claims;
        private readonly ArkBackChannelLogout _backchannel;
        private readonly DataAccess _da;

        public const string SessionCookie = "ark_idp_sid";

        /// <summary>
        /// Identifies the browser rather than the sign-in. Long-lived and re-used across sessions,
        /// so every session created in this user agent can be found again — see
        /// <see cref="ArkSession.browser_id"/>. Carries no identity of its own: it is a random
        /// value that means nothing without the session rows that point at it.
        /// </summary>
        public const string BrowserCookie = "ark_idp_bid";

        public OidcAuthorizeController(ArkDataContext ctx, IConfiguration config,
            ArkGrantStore grants, ArkClaimsService claims, ArkBackChannelLogout backchannel, DataAccess da)
            : base(ctx, config)
        {
            _grants = grants;
            _claims = claims;
            _backchannel = backchannel;
            _da = da;
        }

        [HttpGet("authorize")]
        public Task<IActionResult> AuthorizeGet([FromRoute] string tenant_id) => Handle(tenant_id, null, ownForm: false);

        /// <summary>
        /// Two kinds of POST arrive here. An application may send the authorization request itself
        /// as a form (OIDC Core §3.1.2.1: the provider MUST accept POST as well as GET); and this
        /// server's own sign-in, consent and deny forms post back to the same URL, marked by
        /// <c>ark_action</c>.
        ///
        /// Only the second kind is checked for the anti-forgery token, here rather than with
        /// <c>[ValidateAntiForgeryToken]</c>: the attribute refused every POST that lacked the
        /// token, so an application's POSTed request got an empty 400 before it was read. One with
        /// <c>ark_action</c> that fails the check is refused exactly as the attribute refused it.
        /// A POST without <c>ark_action</c> is an authorization request and is handled like a GET:
        /// nothing in it is read as a username, a password or a consent.
        /// </summary>
        [HttpPost("authorize")]
        [IgnoreAntiforgeryToken] // checked by hand below, for this server's own forms only
        public async Task<IActionResult> AuthorizePost([FromRoute] string tenant_id)
        {
            var form = Request.HasFormContentType ? await Request.ReadFormAsync() : null;
            var ownForm = !string.IsNullOrEmpty(form?["ark_action"].ToString());
            if (ownForm)
            {
                var antiforgery = HttpContext.RequestServices.GetRequiredService<IAntiforgery>();
                try
                {
                    await antiforgery.ValidateRequestAsync(HttpContext);
                }
                catch (AntiforgeryValidationException)
                {
                    return new AntiforgeryValidationFailedResult();
                }
            }
            return await Handle(tenant_id, form, ownForm);
        }

        // -----------------------------------------------------------------

        /// <param name="tenantId">The tenant from the route.</param>
        /// <param name="form">The posted form: an authorization request, or one of this server's own forms.</param>
        /// <param name="ownForm">
        /// True only for this server's own sign-in, consent or deny form, after its anti-forgery
        /// token passed. Nothing else may act on <c>ark_action</c>.
        /// </param>
        private async Task<IActionResult> Handle(string tenantId, IFormCollection? form, bool ownForm)
        {
            NoStore();
            FrameAncestorsSelf();
            ArkTenant tenant;
            try
            {
                tenant = await ResolveTenantAsync(tenantId);
            }
            catch (OAuthException ex)
            {
                return ErrorPage(ex.Error, ex.ErrorDescription, null, null);
            }

            var ep = Endpoints(tenant.tenant_id);
            var p = await ReadParametersAsync(form);

            // An authorization request that arrived as a POST body. The sign-in and consent forms
            // post back to the page's own URL, so that URL has to carry the request: written out as
            // a query string, it is the URL a GET of the same request would have had. RFC 8707
            // resource values may repeat, so all of them are kept, here and below.
            var postedRequest = form != null && !ownForm;
            var requestResource = Request.Query["resource"];
            if (postedRequest)
            {
                var carried = new List<KeyValuePair<string, StringValues>>(Request.Query);
                foreach (var kv in form!)
                    if (!Request.Query.ContainsKey(kv.Key)) carried.Add(kv);
                _actionUrl = $"{Request.PathBase}{Request.Path}{QueryString.Create(carried)}";
                if (requestResource.Count == 0) requestResource = form!["resource"];
            }

            // --- phase 1: identify the client. Errors cannot be redirected yet. ---
            var brand = await BuildBrandAsync(null);
            var clientId = p.GetValueOrDefault("client_id");
            if (string.IsNullOrWhiteSpace(clientId))
                return ErrorPage(OAuthErrorCodes.InvalidRequest, "client_id is required.", brand, tenant);

            var client = await FindClientAsync(tenant, clientId);
            if (client == null)
                return ErrorPage(OAuthErrorCodes.InvalidRequest, "unknown client_id.", brand, tenant);
            if (!client.is_active) client = await FreshClientAsync(client); // reactivated elsewhere a moment ago?
            if (!client.is_active)
                // Named, and phrased for the person in front of the screen rather than for the
                // developer reading a log. There is nothing they can retype to get past this, so
                // the page has to say what happened and who can undo it.
                return ErrorPage(OAuthErrorCodes.UnauthorizedClient,
                    $"{(string.IsNullOrWhiteSpace(client.display) ? client.client_id : client.display)} has been deactivated, " +
                    "so it is not accepting sign-ins at the moment. Please contact your administrator.",
                    brand, tenant);

            brand = await BuildBrandAsync(client);

            // --- phase 2: pushed authorization request, if used ---
            var requestUri = p.GetValueOrDefault("request_uri");
            if (!string.IsNullOrEmpty(requestUri))
            {
                if (!Options.EnablePushedAuthorizationRequests)
                    return ErrorPage(OAuthErrorCodes.RequestNotSupported, "pushed authorization requests are not enabled.", brand, tenant);
                try
                {
                    // Read without spending it: this handler re-enters with the same request_uri
                    // for the sign-in and consent posts. It is marked used once the request
                    // reaches a terminal outcome, below.
                    var pushed = await _grants.ReadParRequestAsync(requestUri!, client);
                    // PAR parameters replace the query entirely (RFC 9126 §4)
                    pushed["client_id"] = client.client_id;
                    p = pushed;
                }
                catch (OAuthException ex)
                {
                    return ErrorPage(ex.Error, ex.ErrorDescription, brand, tenant);
                }
            }
            else if (Options.RequirePushedAuthorizationRequests || client.require_par)
            {
                return ErrorPage(OAuthErrorCodes.InvalidRequest,
                    "this client must use pushed authorization requests.", brand, tenant);
            }

            // --- phase 3: validate redirect_uri before any error may be redirected ---
            var redirectUri = p.GetValueOrDefault("redirect_uri");
            var registered = client.EffectiveRedirectUris;
            if (string.IsNullOrWhiteSpace(redirectUri))
            {
                if (registered.Count == 1) redirectUri = registered[0];
                else return ErrorPage(OAuthErrorCodes.InvalidRequest,
                    "redirect_uri is required because this client has several registered.", brand, tenant);
            }
            if (!RedirectUriValidator.Matches(registered, redirectUri!))
            {
                // A redirect URI registered through another instance in the last few seconds.
                client = await FreshClientAsync(client);
                registered = client.EffectiveRedirectUris;
            }
            if (!RedirectUriValidator.Matches(registered, redirectUri!))
                return ErrorPage(OAuthErrorCodes.InvalidRequest,
                    "redirect_uri does not match a registered value for this client.", brand, tenant);

            // --- from here on, errors go back to the client ---
            var state = p.GetValueOrDefault("state");
            // The mode the request names; failing that the one the client is registered for
            // (console: Sign-in answer); failing that this server's default, where the operator
            // set one and the application can read it (Oidc:DefaultResponseMode); failing that
            // the default of the code flow, query. Only a registration refuses anything.
            var requestedMode = p.GetValueOrDefault("response_mode");
            var registeredMode = ArkResponseModes.Registered(client);
            var unnamedMode = registeredMode
                ?? ArkResponseModes.ServerDefault(Options.DefaultResponseMode, client, redirectUri)
                ?? ArkResponseModes.Query;
            var responseMode = string.IsNullOrEmpty(requestedMode) ? unnamedMode : requestedMode;
            if (!ArkResponseModes.IsKnown(responseMode))
            {
                await _grants.MarkParConsumedAsync(requestUri!);
                return Fail(redirectUri!, unnamedMode, OAuthErrorCodes.InvalidRequest, "unsupported response_mode.", state, ep);
            }
            if (registeredMode != null && responseMode != registeredMode)
            {
                // A registration changed through another instance in the last few seconds.
                client = await FreshClientAsync(client);
                registeredMode = ArkResponseModes.Registered(client);
            }
            if (registeredMode != null && responseMode != registeredMode)
            {
                // Refused, never answered in the mode asked for: the operator registered the other
                // one because this one does not arrive (a firewall in front of the application that
                // takes iss=https://… in a query string for an attack). The refusal itself goes back
                // in the registered mode, so that it does arrive, and names both.
                if (!ownForm)
                    _da.Log("authorize_response_mode_refused", tenant.tenant_id,
                        $"response_mode {responseMode} refused: {client.client_id} is registered for {registeredMode}",
                        $"client: {client.client_id}", "warn");
                await _grants.MarkParConsumedAsync(requestUri!);
                return Fail(redirectUri!, registeredMode, OAuthErrorCodes.InvalidRequest,
                    $"this client is registered for response_mode {registeredMode}; the request asked for {responseMode}. " +
                    "Remove the response mode from the application's settings, or change the client's Sign-in answer.", state, ep);
            }

            try
            {
                // OIDC Core §3.1.2.6. Request objects are not supported, and discovery says so
                // (request_parameter_supported: false), but the parameter used to be ignored: the
                // request then ran on its plain parameters, whatever the object said. It is refused
                // instead, from here, where the client and the redirect URI are known good. A
                // pushed request's parameters are read the same way. PAR's own request_uri is not a
                // request object and is handled above. Ark.oAuth.Oidc's clients never send one.
                if (!string.IsNullOrEmpty(p.GetValueOrDefault("request")))
                {
                    var ignore = ServerConfig.Compat?.IgnoreRequestObject == true;
                    // Once per request, on arrival, not again on its own sign-in and consent posts.
                    // The client only: the object is the application's, and may carry anything.
                    if (!ownForm)
                        _da.Log(ignore ? "authorize_request_object_ignored" : "authorize_request_object_refused",
                            tenant.tenant_id,
                            ignore ? "request object ignored (Compat:IgnoreRequestObject)" : "request object refused: request_not_supported",
                            $"client: {client.client_id}", "warn");
                    if (!ignore)
                    {
                        // The object is not processed, but the refusal goes back the way the request
                        // asked: OIDC Core §6.1 needs only response_type and client_id outside the
                        // object, so response_mode and state may be inside it alone (the conformance
                        // suite's form_post test sends them so). Read unverified, for this answer only,
                        // and only where the plain parameters say nothing. The redirect URI is the one
                        // validated above from the plain parameters, and response_mode is one of the
                        // three this server knows, so the object can say no more than a plain
                        // parameter could.
                        var (innerMode, innerState) = PeekRequestObject(p.GetValueOrDefault("request"));
                        if (string.IsNullOrEmpty(p.GetValueOrDefault("response_mode")) && innerMode is "query" or "fragment" or "form_post")
                            responseMode = innerMode;
                        if (string.IsNullOrEmpty(state) && !string.IsNullOrEmpty(innerState))
                            state = innerState;
                        throw new OAuthException(OAuthErrorCodes.RequestNotSupported,
                            "request objects (the request parameter) are not supported; send the parameters themselves, or push them (PAR).");
                    }
                }

                var responseType = p.GetValueOrDefault("response_type");
                if (string.IsNullOrWhiteSpace(responseType))
                    throw OAuthException.InvalidRequest("response_type is required.");
                if (responseType!.Trim() != "code")
                    throw new OAuthException(OAuthErrorCodes.UnsupportedResponseType,
                        "only the authorization code flow (response_type=code) is supported; implicit and hybrid flows are removed in OAuth 2.1.");

                if (!client.EffectiveGrantTypes.Contains("authorization_code", StringComparer.OrdinalIgnoreCase))
                    client = await FreshClientAsync(client);
                if (!client.EffectiveGrantTypes.Contains("authorization_code", StringComparer.OrdinalIgnoreCase))
                    throw OAuthException.UnauthorizedClient("this client is not registered for the authorization_code grant.");

                // PKCE (RFC 7636). Mandatory for public clients and for any client configured to require it.
                var codeChallenge = p.GetValueOrDefault("code_challenge");
                var codeChallengeMethod = p.GetValueOrDefault("code_challenge_method");
                if (client.require_pkce || client.IsPublicClient)
                {
                    if (string.IsNullOrWhiteSpace(codeChallenge))
                        throw OAuthException.InvalidRequest("code_challenge is required (PKCE).");
                    if (string.IsNullOrWhiteSpace(codeChallengeMethod))
                        codeChallengeMethod = "S256";
                    if (!string.Equals(codeChallengeMethod, "S256", StringComparison.OrdinalIgnoreCase))
                        throw OAuthException.InvalidRequest("code_challenge_method must be S256.");
                }

                var scopes = await _claims.ResolveScopesAsync(p.GetValueOrDefault("scope"), client);
                // RFC 8707. Read off the query as well as the parameters, which keep only the first
                // of several values: a second one must not go unnoticed. Not off the query of a pushed
                // request, whose parameters replace it entirely (RFC 9126 §4).
                var resource = await InteractiveResourceAsync(tenant, ep, client,
                    (string.IsNullOrEmpty(requestUri) ? requestResource : default).Append(p.GetValueOrDefault("resource")));
                var prompt = (p.GetValueOrDefault("prompt") ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries);
                var nonce = p.GetValueOrDefault("nonce");

                // Only this server's own forms act, and only after their anti-forgery check.
                var action = ownForm ? form!["ark_action"].ToString() : null;

                // --- authentication ---
                var session = await _grants.GetSessionByCookieAsync(Request.Cookies[SessionCookie]);
                if (session != null && !string.Equals(session.tenant_id, tenant.tenant_id, StringComparison.OrdinalIgnoreCase))
                    session = null;

                // prompt=login and max_age ask for a fresh sign-in when the request arrives. The
                // consent form posts back to the same URL, both still in it, so applied to that
                // answer they dropped the session the sign-in had just made, and the person went
                // round sign-in and consent for ever (every account switch, with require_consent).
                // They are skipped only for an Allow or Deny that carries the proof the consent page
                // was given when it was drawn straight after a sign-in in this same request
                // (FreshSignInProof): bound to that session and to this request's URL, and short-
                // lived. Without it, a person at the browser could change the sign-in form's
                // ark_action to "consent" and be issued a code on the session that was there before,
                // which matters where the browser cannot drop prompt=login itself (PAR's request_uri).
                // Never skipped for the sign-in form, whose credentials must replace the session.
                var answeringConsent = action is "consent" or "deny";
                var freshAnswer = answeringConsent && session != null
                                  && IsFreshSignInProof(form![FreshSignInField].ToString(), session);
                if (!freshAnswer)
                {
                    // max_age forces re-authentication once the existing session is too old
                    if (session != null && int.TryParse(p.GetValueOrDefault("max_age"), out var maxAge) && maxAge >= 0)
                    {
                        if ((DateTime.UtcNow - session.auth_time).TotalSeconds > maxAge) session = null;
                    }
                    if (prompt.Contains("login")) session = null;
                }

                // A session outlives the switch that created it. Deactivating a user revokes their
                // sessions, so this is only reached when the flag was flipped straight in the
                // database — but without it, a browser that already holds the cookie would keep
                // being issued codes for an account that is switched off, which is the one thing
                // the switch is for.
                if (session != null)
                {
                    var holder = await _claims.FindUserAsync(session.subject);
                    if (holder != null && !holder.is_active)
                    {
                        var dropped = await _grants.RevokeSessionsAsync(new[] { session.session_id });
                        // The applications this session had opened are still showing the user as
                        // signed in. Dropping the session here without telling them is what leaves
                        // a deactivated account working everywhere except the sign-in page.
                        await _backchannel.NotifyAsync(dropped, tid => Endpoints(tid).Issuer, "user_deactivated");
                        var inactive = new ArkAccountInactiveException(ArkActivationLevel.User, holder.name ?? holder.email);
                        _da.Log("signin_inactive", tenant.tenant_id, "session dropped: user deactivated",
                            $"user: {session.subject}, client: {client.client_id}", "warn");
                        Webhooks.ArkWebhookEvents.Raise(HttpContext, tenant.tenant_id, Webhooks.ArkWebhookEvents.UserSignInRefused,
                            new { user = session.subject, client_id = client.client_id, reason = "user_deactivated", ip = Webhooks.ArkWebhookEvents.Ip(HttpContext) }, session.subject);
                        return LoginPage(brand, client, inactive.FriendlyMessage, session.subject, tenant);
                    }
                }

                // Single sign-on answers for the browser, not for the client. The password prompt
                // refuses an account with no access mapping to this client (ValidateUserCreds), but
                // a session created at another client used to skip that check entirely — so this
                // client was issued a code, and a token, for a user it was never granted. In the
                // operator tenant that turned any account's session into the admin console's.
                // Such a session is set aside here, which draws the sign-in form so the person can
                // sign in as somebody who does have access.
                string? signedInWithoutAccess = null;
                if (session != null && !await _claims.HasClientAccessAsync(session.subject, tenant.tenant_id, client))
                {
                    _da.Log("signin_no_access", tenant.tenant_id, "session not used: no access mapping for client",
                        $"user: {session.subject}, client: {client.client_id}", "warn");
                    Webhooks.ArkWebhookEvents.Raise(HttpContext, tenant.tenant_id, Webhooks.ArkWebhookEvents.UserSignInRefused,
                        new { user = session.subject, client_id = client.client_id, reason = "no_access", ip = Webhooks.ArkWebhookEvents.Ip(HttpContext) }, session.subject);
                    if (prompt.Contains("none"))
                        throw new OAuthException(OAuthErrorCodes.LoginRequired,
                            "the signed-in user does not have access to this client.");
                    signedInWithoutAccess = session.subject;
                    session = null;
                }

                var signedInNow = false;
                if (session == null)
                {
                    if (prompt.Contains("none"))
                        throw new OAuthException(OAuthErrorCodes.LoginRequired, "the user is not signed in.");

                    if (action == "signin")
                    {
                        var username = form?["username"].ToString() ?? "";
                        var password = form?["password"].ToString() ?? "";
                        var signIn = await TrySignInAsync(tenant, client, username, password, EnsureBrowserId());
                        if (signIn.error != null)
                            return LoginPage(brand, client, signIn.error, username, tenant);
                        session = signIn.session!;
                        AppendSessionCookie(session!);
                        signedInNow = true;
                    }
                    else if (signedInWithoutAccess != null)
                    {
                        var clientName = string.IsNullOrWhiteSpace(client.display) ? client.client_id : client.display;
                        return LoginPage(brand, client,
                            $"You are signed in as {signedInWithoutAccess}, who does not have access to {clientName}. " +
                            "Sign in with an account that does.", null, tenant);
                    }
                    else
                    {
                        return LoginPage(brand, client, null, p.GetValueOrDefault("login_hint"), tenant);
                    }
                }

                // Deny is an answer whether or not consent turned out to be needed: a consent page
                // that went stale (consent given meanwhile in another tab) must not issue a code.
                if (action == "deny")
                    throw new OAuthException(OAuthErrorCodes.AccessDenied, "the user denied the request.");

                // --- consent ---
                var needsConsent = client.require_consent || Options.AlwaysRequireConsent || prompt.Contains("consent");
                var stored = await _grants.GetConsentAsync(tenant.tenant_id, client.client_id, session!.subject);
                var alreadyGranted = stored?.scopes ?? new List<string>();
                var missing = scopes.Where(s => !alreadyGranted.Contains(s, StringComparer.OrdinalIgnoreCase)).ToList();

                if (needsConsent || missing.Count > 0)
                {
                    if (prompt.Contains("none"))
                        throw new OAuthException(OAuthErrorCodes.ConsentRequired, "user consent is required.");

                    if (action == "consent")
                    {
                        var granted = form?["scope"].ToArray().Where(s => !string.IsNullOrEmpty(s)).Select(s => s!).ToList()
                                      ?? new List<string>();
                        // protocol scopes are not user-deselectable
                        foreach (var s in scopes.Where(IsProtocolScope))
                            if (!granted.Contains(s, StringComparer.OrdinalIgnoreCase)) granted.Add(s);

                        var denied = scopes.Where(s => !granted.Contains(s, StringComparer.OrdinalIgnoreCase)).ToList();
                        if (granted.Count == 0)
                            throw new OAuthException(OAuthErrorCodes.AccessDenied, "the user denied the request.");

                        // Only what was asked for is recorded: the form is the browser's to edit,
                        // and a scope added there would otherwise be stored as consented to.
                        scopes = scopes.Where(s => granted.Contains(s, StringComparer.OrdinalIgnoreCase)).ToList();
                        if (scopes.Count == 0)
                            throw new OAuthException(OAuthErrorCodes.AccessDenied, "the user denied the request.");
                        await _grants.SaveConsentAsync(tenant.tenant_id, client.client_id, session.subject, scopes);
                    }
                    else
                    {
                        return await ConsentPageAsync(brand, client, session.subject, scopes, tenant,
                            signedInNow ? FreshSignInProof(session) : null);
                    }
                }

                // --- issue the code ---
                var code = await _grants.CreateAuthCodeAsync(client, tenant.tenant_id, session.subject,
                    redirectUri!, scopes, codeChallenge, codeChallengeMethod, nonce, session.session_id, session.auth_time, resource);

                // From here the client is logged in under this session, so it has to be told when
                // the session ends. Recorded at the code rather than at the token exchange: a code
                // that is never redeemed costs one row, whereas a client missed here is a client
                // that silently keeps its own session alive after logout.
                await _grants.TrackSessionClientAsync(tenant.tenant_id, session.session_id, client.client_id, session.subject);

                var response = new Dictionary<string, string> { ["code"] = code };
                if (!string.IsNullOrEmpty(state)) response["state"] = state!;
                response["iss"] = ep.Issuer; // RFC 9207 mix-up defence

                _da.Log("authorize", $"{tenant.tenant_id}/oauth2/authorize",
                    $"code issued for {client.client_id}", $"sub: {session.subject}, scopes: {string.Join(" ", scopes)}");

                // the request is finished, so the request_uri may not drive another one
                await _grants.MarkParConsumedAsync(requestUri!);
                return Respond(redirectUri!, responseMode!, response);
            }
            catch (OAuthException ex)
            {
                await _grants.MarkParConsumedAsync(requestUri!);
                return Fail(redirectUri!, responseMode!, ex.Error, ex.ErrorDescription, state, ep);
            }
            catch (Exception ex)
            {
                _da.LogError(ex, "authorize", Request.Path, ex.Message);
                await _grants.MarkParConsumedAsync(requestUri!);
                return Fail(redirectUri!, responseMode!, OAuthErrorCodes.ServerError,
                    "the authorization server encountered an unexpected condition.", state, ep);
            }
        }

        // -----------------------------------------------------------------
        // sign-in
        // -----------------------------------------------------------------

        private async Task<(ArkSession? session, string? error)> TrySignInAsync(
            ArkTenant tenant, ArkClient client, string username, string password, string browserId)
        {
            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
                return (null, "Enter your username and password.");
            // No account has these. What is typed here is counted, logged and raised as an event, so
            // it is not taken at any length.
            if (username.Length > DataAccess.MaxLoginLength || password.Length > DataAccess.MaxPasswordLength)
                return (null, "That username and password combination was not recognised.");

            var opt = Options;
            (ArkSession? session, string? error) LockedOut()
            {
                _da.Log("signin_lockout", tenant.tenant_id, "sign-in blocked by lockout", $"user: {username}", "warn");
                Webhooks.ArkWebhookEvents.Raise(HttpContext, tenant.tenant_id, Webhooks.ArkWebhookEvents.UserLockedOut,
                    new { user = username, client_id = client.client_id, lockout_minutes = opt.LockoutMinutes, ip = Webhooks.ArkWebhookEvents.Ip(HttpContext) }, username);
                return (null, $"Too many failed attempts. Try again in {opt.LockoutMinutes} minutes.");
            }
            if (opt.MaxFailedSignIns > 0)
            {
                var status = await _da.GetAuthStatus(username);
                if (status != null && status.retry_count >= opt.MaxFailedSignIns
                    && (DateTime.UtcNow - status.at).TotalMinutes < opt.LockoutMinutes)
                    return LockedOut();
            }

            try
            {
                var user = await _da.ValidateUserCreds(username, password, client.client_id, tenant.tenant_id);
                if (user.reset_mode ?? false)
                    return (null, "This account needs its password set. Check your email for the activation link.");

                var session = await _grants.CreateSessionAsync(
                    tenant.tenant_id, user.email, opt.SessionLifetimeMinutes, browserId);
                _da.Log("signin", tenant.tenant_id, "sign-in succeeded", $"user: {username}, client: {client.client_id}");
                Webhooks.ArkWebhookEvents.Raise(HttpContext, tenant.tenant_id, Webhooks.ArkWebhookEvents.UserSignedIn,
                    new { user = user.email, name = user.name, client_id = client.client_id, session_id = session.session_id, ip = Webhooks.ArkWebhookEvents.Ip(HttpContext) }, user.email);
                return (session, null);
            }
            catch (ArkAccountInactiveException ex)
            {
                // The one failure that is told apart from the others. It is only ever reached
                // after the password has been verified — see DataAccess.ValidateUserCreds — so
                // naming the reason tells nobody anything they could not already establish, and
                // it saves the user retyping credentials that are in fact correct.
                _da.Log("signin_inactive", tenant.tenant_id, $"sign-in refused: {ex.Level} deactivated",
                    $"user: {username}, client: {client.client_id}", "warn");
                Webhooks.ArkWebhookEvents.Raise(HttpContext, tenant.tenant_id, Webhooks.ArkWebhookEvents.UserSignInRefused,
                    new { user = username, client_id = client.client_id, reason = $"{ex.Level}_deactivated".ToLowerInvariant(), ip = Webhooks.ArkWebhookEvents.Ip(HttpContext) }, username);
                return (null, ex.FriendlyMessage);
            }
            catch (ArkAccountLockedException)
            {
                // Locked by other attempts at this account while this one waited its turn.
                return LockedOut();
            }
            catch (ArkBusyException ex)
            {
                // Nothing was verified, so this is neither a failed attempt nor a reason to retype.
                _da.Log("signin_busy", tenant.tenant_id, "sign-in not attempted: password hashing queue full", $"user: {username}", "warn");
                return (null, ex.Message);
            }
            catch (Exception ex)
            {
                _da.Log("signin_failed", tenant.tenant_id, "sign-in failed", $"user: {username}, reason: {ex.Message}", "warn");
                Webhooks.ArkWebhookEvents.Raise(HttpContext, tenant.tenant_id, Webhooks.ArkWebhookEvents.UserSignInFailed,
                    new { user = username, client_id = client.client_id, detail = ex.Message, ip = Webhooks.ArkWebhookEvents.Ip(HttpContext) }, username);
                // one message for every failure mode, so the page cannot be used to enumerate accounts
                return (null, "That username and password combination was not recognised.");
            }
        }

        /// <summary>
        /// Reads the browser id, minting and setting one when this user agent has not been here
        /// before. Called at sign-in, so a browser that only ever gets redirected away is not
        /// given a cookie it has no use for.
        ///
        /// The cookie deliberately outlives any single session — it is what a later sign-out uses
        /// to find every session created here, including ones whose sid the session cookie has
        /// long since overwritten.
        /// </summary>
        private string EnsureBrowserId()
        {
            var existing = Request.Cookies[BrowserCookie];
            if (!string.IsNullOrWhiteSpace(existing)) return existing!;
            // The request cookie collection is read-only, so a value minted here would be
            // unreadable for the rest of this request; hold it instead.
            if (!string.IsNullOrEmpty(_mintedBrowserId)) return _mintedBrowserId!;

            var browserId = ArkCrypto.RandomToken(16);
            Response.Cookies.Append(BrowserCookie, browserId, new CookieOptions
            {
                HttpOnly = true,
                Secure = ArkIdpConsole.SecureCookies(Request, ServerConfig),
                SameSite = SameSiteMode.Lax,
                Expires = DateTimeOffset.UtcNow.AddYears(1),
                Path = string.IsNullOrEmpty(Request.PathBase) ? "/" : Request.PathBase.Value!
            });
            _mintedBrowserId = browserId;
            return browserId;
        }

        private string? _mintedBrowserId;

        private void AppendSessionCookie(ArkSession session)
        {
            // The secret, not session_id: the id is the sid every token carries.
            Response.Cookies.Append(SessionCookie, session.cookie_value
                ?? throw new InvalidOperationException("only a session just created carries its cookie value."), new CookieOptions
            {
                HttpOnly = true,
                Secure = ArkIdpConsole.SecureCookies(Request, ServerConfig),
                SameSite = SameSiteMode.Lax, // Lax still arrives on the top-level redirect from the client
                Expires = new DateTimeOffset(session.expires_at, TimeSpan.Zero),
                Path = string.IsNullOrEmpty(Request.PathBase) ? "/" : Request.PathBase.Value!
            });
        }

        // -----------------------------------------------------------------
        // responses
        // -----------------------------------------------------------------

        private IActionResult Respond(string redirectUri, string responseMode, Dictionary<string, string> values)
        {
            // Registration now refuses these, but a row written before it did is still in the
            // database. The form_post page writes the URI as its form action, which for a
            // javascript: value is script running on this origin — so it is checked at the point
            // of use too, and form_post goes to web URLs only.
            if (RedirectUriValidator.CarriesScript(redirectUri)
                || (responseMode == "form_post" && !RedirectUriValidator.IsWebUrl(redirectUri)))
                return ErrorPage(OAuthErrorCodes.InvalidRequest,
                    "the registered redirect_uri cannot be used for this response.", null, null);

            if (responseMode == "form_post")
                return View("~/Views/Oidc/FormPost.cshtml", new FormPostModel { RedirectUri = redirectUri, Fields = values });

            var query = string.Join("&", values.Select(kv => $"{Uri.EscapeDataString(kv.Key)}={Uri.EscapeDataString(kv.Value)}"));
            if (responseMode == "fragment")
                return Redirect($"{redirectUri}#{query}");

            var separator = redirectUri.Contains('?') ? "&" : "?";
            return Redirect($"{redirectUri}{separator}{query}");
        }

        private IActionResult Fail(string? redirectUri, string responseMode, string error, string? description, string? state, ArkOidcEndpoints ep)
        {
            if (string.IsNullOrEmpty(redirectUri))
                return ErrorPage(error, description, null, null);

            var values = new Dictionary<string, string> { ["error"] = error };
            if (!string.IsNullOrEmpty(description)) values["error_description"] = description!;
            if (!string.IsNullOrEmpty(state)) values["state"] = state!;
            values["iss"] = ep.Issuer;
            return Respond(redirectUri, responseMode, values);
        }

        // -----------------------------------------------------------------
        // pages
        // -----------------------------------------------------------------

        private IActionResult LoginPage(OidcBrandModel brand, ArkClient client, string? error, string? username, ArkTenant tenant)
        {
            Response.StatusCode = error == null ? 200 : 400;
            var reset = ServerConfig.EmailConfig?.activation_link;
            return View("~/Views/Oidc/Login.cshtml", new LoginPageModel
            {
                Brand = brand,
                ClientDisplay = string.IsNullOrWhiteSpace(client.display) ? client.client_id : client.display,
                ActionUrl = CurrentUrl(),
                Error = error,
                Username = username,
                PasswordResetUrl = string.IsNullOrEmpty(reset) ? null : null
            });
        }

        private async Task<IActionResult> ConsentPageAsync(OidcBrandModel brand, ArkClient client, string subject, List<string> scopes, ArkTenant tenant,
            string? freshSignIn)
        {
            var catalogue = await ArkIdpCache.ScopesAsync(Ctx);
            var models = scopes.Select(s =>
            {
                var known = catalogue.FirstOrDefault(c => string.Equals(c.name, s, StringComparison.OrdinalIgnoreCase));
                return new ConsentScopeModel
                {
                    Name = s,
                    Display = known?.display ?? s,
                    Description = known?.description,
                    Required = IsProtocolScope(s)
                };
            }).ToList();

            return View("~/Views/Oidc/Consent.cshtml", new ConsentPageModel
            {
                Brand = brand,
                ClientDisplay = string.IsNullOrWhiteSpace(client.display) ? client.client_id : client.display,
                // drawn as a link, so web URLs only
                ClientUri = RedirectUriValidator.IsWebUrl(client.client_uri) ? client.client_uri : null,
                Subject = subject,
                ActionUrl = CurrentUrl(),
                FreshSignIn = freshSignIn,
                Scopes = models
            });
        }

        private const string FreshSignInField = "ark_fresh";
        private const string FreshSignInPurpose = "Ark.oAuth.Oidc.Authorize.FreshSignIn.v1";
        private static readonly TimeSpan FreshSignInLifetime = TimeSpan.FromMinutes(10);

        private ITimeLimitedDataProtector FreshSignInProtector() =>
            HttpContext.RequestServices.GetRequiredService<IDataProtectionProvider>()
                .CreateProtector(FreshSignInPurpose).ToTimeLimitedDataProtector();

        /// <summary>
        /// Proof, for the consent form drawn straight after a sign-in in this request, that its
        /// answer belongs to that sign-in: the new session and the URL the form posts to (which
        /// carries the request, or its single-use request_uri), protected and valid for ten
        /// minutes. Only such an answer may skip prompt=login and max_age.
        /// </summary>
        private string FreshSignInProof(ArkSession session) =>
            FreshSignInProtector().Protect($"{session.session_id}\n{CurrentUrl()}", FreshSignInLifetime);

        private bool IsFreshSignInProof(string? proof, ArkSession session)
        {
            if (string.IsNullOrEmpty(proof) || proof.Length > 4096) return false;
            try
            {
                return string.Equals(FreshSignInProtector().Unprotect(proof), $"{session.session_id}\n{CurrentUrl()}", StringComparison.Ordinal);
            }
            catch (CryptographicException) { return false; }
            catch (FormatException) { return false; }
        }

        private IActionResult ErrorPage(string error, string? description, OidcBrandModel? brand, ArkTenant? tenant)
        {
            Response.StatusCode = 400;
            return View("~/Views/Oidc/Error.cshtml", new OidcErrorPageModel
            {
                Brand = brand ?? new OidcBrandModel { HostName = ServerConfig.EmailConfig?.host_company_display ?? "Identity Provider" },
                Error = error,
                Description = description
            });
        }

        /// <summary>
        /// <c>response_mode</c> and <c>state</c> from a request object's claims, read without
        /// verifying anything, or nulls. Only a compact JWS (three parts, an unsigned one included)
        /// is read; an encrypted object (five parts), anything larger than a request object has
        /// any business being, or anything that does not parse gives nulls. For delivering the
        /// <c>request_not_supported</c> refusal and nothing else.
        /// </summary>
        internal static (string? responseMode, string? state) PeekRequestObject(string? requestObject)
        {
            if (string.IsNullOrEmpty(requestObject) || requestObject.Length > 16 * 1024) return (null, null);
            var parts = requestObject.Split('.');
            if (parts.Length != 3) return (null, null);
            try
            {
                using var doc = System.Text.Json.JsonDocument.Parse(Microsoft.IdentityModel.Tokens.Base64UrlEncoder.DecodeBytes(parts[1]));
                if (doc.RootElement.ValueKind != System.Text.Json.JsonValueKind.Object) return (null, null);
                string? Text(string name) =>
                    doc.RootElement.TryGetProperty(name, out var v) && v.ValueKind == System.Text.Json.JsonValueKind.String ? v.GetString() : null;
                var state = Text("state");
                return (Text("response_mode"), state is { Length: <= 2048 } ? state : null);
            }
            catch
            {
                return (null, null);
            }
        }

        private static bool IsProtocolScope(string scope) =>
            string.Equals(scope, "openid", StringComparison.OrdinalIgnoreCase);

        /// <summary>
        /// Where the sign-in and consent forms post: this URL, query included, so the post resumes
        /// the same request. For a request that arrived as a POST body, the URL it would have had
        /// as a GET (see <see cref="Handle"/>).
        /// </summary>
        private string CurrentUrl() =>
            _actionUrl ?? $"{Request.PathBase}{Request.Path}{Request.QueryString}";

        private string? _actionUrl;

        private async Task<Dictionary<string, string>> ReadParametersAsync(IFormCollection? form)
        {
            await Task.CompletedTask;
            var result = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var kv in Request.Query)
                if (kv.Value.Count > 0 && kv.Value[0] != null) result[kv.Key] = kv.Value[0]!;
            // a form value wins only where the query did not carry the parameter
            if (form != null)
                foreach (var kv in form)
                    if (!result.ContainsKey(kv.Key) && kv.Value.Count > 0 && kv.Value[0] != null) result[kv.Key] = kv.Value[0]!;
            return result;
        }

        private async Task<OidcBrandModel> BuildBrandAsync(ArkClient? client)
        {
            await Task.CompletedTask;
            var cfg = ServerConfig.EmailConfig;
            return new OidcBrandModel
            {
                HostLogo = cfg?.host_logo,
                // A logo registered against the client wins; the configured one is the fallback
                // for every client that has not uploaded its own.
                ClientLogo = string.IsNullOrWhiteSpace(client?.client_logo) ? cfg?.client_logo : client!.client_logo,
                HostName = cfg?.host_company_display ?? cfg?.host_company_name ?? "Identity Provider",
                ClientName = client == null
                    ? null
                    : new[] { client.client_name, client.display, client.name, client.client_id }
                        .FirstOrDefault(v => !string.IsNullOrWhiteSpace(v)),
                PrivacyUrl = cfg?.privacy_policy_url,
                TermsUrl = cfg?.terms_url
            };
        }
    }
}
