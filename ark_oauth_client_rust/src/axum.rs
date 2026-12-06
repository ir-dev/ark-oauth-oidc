//! The axum integration (feature `axum`): what `flask.py` is to the Python core, and the cookie and
//! OpenID Connect handlers are to the .NET client.
//!
//! One layer serves the library's paths — read from the **live** settings on every request, so an
//! Identity provider screen can change them without a restart — and leaves every other request to
//! the application, with an [`ArkRequest`] in its extensions:
//!
//! | Path (default) | What it does |
//! |---|---|
//! | `login_path` (`/login`) | Starts a sign-in: `?returnTo=/somewhere` |
//! | `callback_path` (`/signin-oidc`) | The authorization response, by GET or by POST: `state`, `iss`, PKCE, ID token, the access gate |
//! | `signed_out_callback_path` (`/signout-callback-oidc`) | Back from the provider's logout |
//! | `logout_path` (`/logout`) | Signs out here and at the provider |
//! | `account_switch.access_denied_path` (`/ark/no-access`) | The built-in access-denied page |
//! | `account_switch.switch_user_path` (`/ark/switch-user`) | POST: sign in as a different user (`prompt=login`) |
//! | `account_switch.sign_out_path` (`/ark/sign-out`) | POST: sign out completely |
//!
//! Never add a route of your own at one of these paths: the layer answers first. An empty
//! `login_path` or `logout_path` turns that endpoint off.
//!
//! The tokens live in a [`SessionStore`] (memory by default); the browser holds a signed session id
//! (`ark_auth`) and, while a sign-in is under way, an encrypted correlation cookie scoped to the
//! callback path that carries `state`, `nonce` and the PKCE verifier. Every cookie is `HttpOnly`
//! and `SameSite=Lax`, and `Secure` unless the request reached a loopback host over plain http —
//! so a scripted browser against `http://127.0.0.1` keeps its correlation cookie.
//!
//! The callback reads the answer from the query string of a GET or from the form body of a POST
//! (`response_mode=form_post`), whatever the settings say, so the provider's operator can change
//! the mode for this client without the application being redeployed. A form post comes from the
//! provider's page, a cross-site POST that no `SameSite=Lax` cookie rides on, so the first one is
//! answered with a small page that posts the same values again from this origin
//! ([`ArkFormPostRelay`]); the correlation cookie comes with that one. The cookies are not loosened.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use ::axum::Router;
use ::axum::body::Body;
use ::axum::extract::{FromRequestParts, OptionalFromRequestParts, Request};
use ::axum::response::{IntoResponse, Response};
use http::request::Parts;
use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::sync::{Mutex, OnceCell};
use tower_layer::Layer;
use tower_service::Service;

use crate::access::endpoints::{
    check_same_origin, is_cross_site, parse_query, read_cookies, read_field,
};
use crate::access::{
    ArkAccessDeniedPage, ArkAccessDeniedReasons, ArkAccessDeniedState, ArkAccessGate,
    ArkChallengeProperties, ArkClientEvents, ArkDeniedAccount, ArkFormPostRelay, ArkItems,
    ArkRequestInfo, ArkSignOutPage, local_or_default,
};
use crate::auth_config::ArkAuthConfig;
use crate::client::{
    ArkOAuthClient, ArkShared, AuthorizationRequest, AuthorizationUrlOptions, EndSessionOptions,
    RefreshOptions,
};
use crate::config::is_loopback_host;
use crate::crypto::{fixed_time_equal, now_unix, protect, sha256, unprotect};
use crate::errors::{ArkError, ArkResult};
use crate::flows::{ArkClientCredentials, ArkRegistration};
use crate::http::ArkHttp;
use crate::probe::{ArkSetupModel, ArkSetupProbe};
use crate::session::{
    MemorySessionStore, SessionStore, create_session_id, sign_session_id, unsign_session_id,
};
use crate::settings::{ArkSettingsSource, SharedSettings, shared_settings};
use crate::tokens::TokenSet;
pub use crate::user::ArkUser;

/// What an integration needs next to the layer, re-exported so one `use` covers it.
pub mod prelude {
    pub use super::{ArkAxum, ArkAxumOptions, ArkRequest, CookieSecure, add_ark_oidc_client};
    pub use crate::access::{ArkChallengeProperties, ArkClientEvents, ArkDeniedAccount};
    pub use crate::auth_config::ArkAuthConfig;
    pub use crate::settings::ArkLiveSettings;
    pub use crate::user::ArkUser;
}

const CORRELATION_PURPOSE: &str = "Ark.oAuth.Client.Correlation.v1";
const CORRELATION_PREFIX: &str = "ark_correlation.";
const SIGNOUT_PURPOSE: &str = "Ark.oAuth.Client.SignOut.v1";
const SIGNOUT_COOKIE: &str = "ark_signout";
/// A sign-in that is under way is kept for ten minutes, as in the Python and Node ports.
const TRANSACTION_TTL_SECONDS: i64 = 600;
/// The most that is read of a posted form, the callback's included.
const FORM_LIMIT: usize = 64 * 1024;

/// When the cookies this integration writes carry `Secure`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CookieSecure {
    /// `Secure` unless the request reached a loopback host over plain http. The .NET client marks
    /// its correlation cookies `Secure` even on `http://localhost`; some scripted browsers then
    /// drop them and every sign-in fails with "correlation failed". Every non-loopback host is
    /// always `Secure` — the provider accepts plain-http redirect URIs only for loopback anyway.
    #[default]
    Auto,
    /// Always `Secure`.
    Always,
    /// Never `Secure` — only for a plain-http host that is not loopback, in development.
    Never,
}

/// What the integration needs beyond the `ark_oauth_client` section: the static, process-wide
/// parts. Everything that can change at runtime lives in the [`ArkAuthConfig`] the settings source
/// returns.
#[derive(Clone)]
pub struct ArkAxumOptions {
    /// Signs the session cookie and seals the correlation and denial cookies. At least 16
    /// characters, the same on every instance, never in a tracked file.
    pub secret: String,
    /// `on_evaluate_access` / `on_access_denied`.
    pub events: ArkClientEvents,
    /// Where sessions live. Memory by default: one process, lost on restart. Supply a shared store
    /// for more than one instance.
    pub store: Option<Arc<dyn SessionStore>>,
    pub cookie_secure: CookieSecure,
    /// How long a session lasts; defaults to `expire_mins` from the settings (480 minutes).
    pub session_ttl: Option<Duration>,
    /// Refresh this long before the access token expires (the .NET client's two minutes).
    pub refresh_leeway: Duration,
    /// Merge UserInfo claims about the same subject into the user, as the .NET handler does
    /// (`GetClaimsFromUserInfoEndpoint`). A failure is not fatal.
    pub fetch_user_info: bool,
    /// The query parameter `login_path` reads the return target from.
    pub return_to_param: String,
    /// Where a sign-in lands with no return target.
    pub default_return_to: String,
    /// Read `X-Forwarded-Proto` / `X-Forwarded-Host` to build this app's origin (the redirect URI
    /// and the same-origin checks). On by default: behind Azure App Service and most proxies the
    /// request reaches the app over plain http.
    pub trust_proxy: bool,
    /// An HTTP client of the application's own. Turn redirects off on it.
    pub http_client: Option<reqwest::Client>,
}

impl std::fmt::Debug for ArkAxumOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArkAxumOptions")
            .field("secret", &"••••")
            .field("events", &self.events)
            .field("cookie_secure", &self.cookie_secure)
            .field("session_ttl", &self.session_ttl)
            .field("trust_proxy", &self.trust_proxy)
            .finish_non_exhaustive()
    }
}

impl Default for ArkAxumOptions {
    fn default() -> Self {
        Self {
            secret: String::new(),
            events: ArkClientEvents::default(),
            store: None,
            cookie_secure: CookieSecure::Auto,
            session_ttl: None,
            refresh_leeway: Duration::from_secs(120),
            fetch_user_info: true,
            return_to_param: "returnTo".into(),
            default_return_to: "/".into(),
            trust_proxy: true,
            http_client: None,
        }
    }
}

impl ArkAxumOptions {
    /// The defaults, with the one value that has none.
    pub fn with_secret(secret: impl Into<String>) -> Self {
        Self {
            secret: secret.into(),
            ..Self::default()
        }
    }
}

/// A signed-in session as the store holds it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ArkSession {
    /// The authority and client the session was made under. A session from before a settings
    /// change to either is not this application's any more and is dropped.
    pub authority: String,
    pub client_id: String,
    pub tokens: TokenSet,
    /// The ID token's claims, plus UserInfo's.
    pub user: Map<String, Value>,
    pub ark_claims: Vec<String>,
    pub sub: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl ArkSession {
    pub fn to_user(&self) -> ArkUser {
        ArkUser::new(
            self.user.clone(),
            self.ark_claims.clone(),
            self.tokens.scopes(),
        )
    }
}

struct Inner {
    settings: SharedSettings,
    events: ArkClientEvents,
    secret: Vec<u8>,
    store: Arc<dyn SessionStore>,
    shared: Arc<ArkShared>,
    cookie_secure: CookieSecure,
    session_ttl: Option<Duration>,
    refresh_leeway: i64,
    fetch_user_info: bool,
    return_to_param: String,
    default_return_to: String,
    trust_proxy: bool,
    client: std::sync::Mutex<Option<(Arc<ArkAuthConfig>, ArkOAuthClient)>>,
    refresh_locks: std::sync::Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

/// Interactive sign-in for an axum application. Create one, keep it, and add
/// [`layer`](Self::layer) to the router. Cheap to clone.
#[derive(Clone)]
pub struct ArkAxum {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for ArkAxum {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArkAxum")
            .field("events", &self.inner.events)
            .finish_non_exhaustive()
    }
}

/// The request as the integration sees it: what it builds URLs, cookies and hook contexts from.
#[derive(Debug, Clone)]
struct RequestCtx {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    cookies: Arc<HashMap<String, String>>,
    origin: String,
    secure: bool,
}

impl RequestCtx {
    fn info(&self) -> ArkRequestInfo {
        ArkRequestInfo {
            method: self.method.clone(),
            uri: self.uri.clone(),
            headers: self.headers.clone(),
        }
    }

    fn query(&self) -> HashMap<String, String> {
        parse_query(self.uri.query().unwrap_or(""))
    }

    fn path_and_query(&self) -> String {
        self.uri
            .path_and_query()
            .map(|p| p.as_str().to_string())
            .unwrap_or_else(|| "/".into())
    }

    fn wants_html(&self) -> bool {
        self.headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.contains("text/html"))
    }
}

fn same_path(path: &str, configured: &str) -> bool {
    let configured = configured.trim();
    !configured.is_empty()
        && path
            .trim_end_matches('/')
            .eq_ignore_ascii_case(configured.trim_end_matches('/'))
        && (path.len() > 1 || configured == "/")
}

fn first_header(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn cookie_header(
    name: &str,
    value: &str,
    path: &str,
    max_age: i64,
    secure: bool,
    domain: Option<&str>,
) -> HeaderValue {
    let mut cookie = format!("{name}={value}; Path={path}; HttpOnly; SameSite=Lax");
    if max_age <= 0 {
        cookie.push_str("; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT");
    } else {
        cookie.push_str(&format!("; Max-Age={max_age}"));
    }
    if secure {
        cookie.push_str("; Secure");
    }
    if let Some(domain) = domain {
        cookie.push_str(&format!("; Domain={domain}"));
    }
    HeaderValue::from_str(&cookie).unwrap_or_else(|_| HeaderValue::from_static(""))
}

fn found(location: &str) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::FOUND;
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn plain(status: StatusCode, message: &str) -> Response {
    let mut response = (status, message.to_string()).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

fn html(status: StatusCode, body: String) -> Response {
    let mut response = (status, body).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

/// The relay page, with the headers it is safe under: nothing may cache it or frame it, it sends
/// no referrer, and the one script it may run is the one its policy names by hash.
fn relay(page: String) -> Response {
    let mut response = (StatusCode::OK, page).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(policy) = HeaderValue::from_str(ArkFormPostRelay::csp()) {
        headers.insert(header::CONTENT_SECURITY_POLICY, policy);
    }
    response
}

fn bearer_challenge(status: StatusCode, error: &str, description: &str) -> Response {
    let body = serde_json::json!({"error": error, "error_description": description}).to_string();
    let mut response = (status, body).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let challenge = format!(
        "Bearer error=\"{error}\", error_description=\"{}\"",
        description.replace('"', "'")
    );
    if let Ok(value) = HeaderValue::from_str(&challenge) {
        headers.insert(header::WWW_AUTHENTICATE, value);
    }
    response
}

fn with_cookies(mut response: Response, cookies: Vec<HeaderValue>) -> Response {
    for cookie in cookies {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    response
}

fn encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

fn correlation_cookie_name(state: &str) -> String {
    let digest = crate::crypto::base64url_encode(sha256(state));
    format!("{CORRELATION_PREFIX}{}", &digest[..16])
}

impl ArkAxum {
    /// Builds the integration over a settings source the application owns.
    pub fn new(settings: impl ArkSettingsSource, options: ArkAxumOptions) -> ArkResult<Self> {
        if options.secret.chars().count() < 16 {
            return Err(ArkError::Config(
                "ark_oauth_client: a session secret of at least 16 characters is required. It signs \
                 the session cookie; pass ArkAxumOptions::with_secret(...) from the environment, and \
                 use the same value on every instance."
                    .into(),
            ));
        }
        let http = match &options.http_client {
            Some(client) => ArkHttp::from_client(client.clone()),
            None => ArkHttp::default(),
        };
        Ok(Self {
            inner: Arc::new(Inner {
                settings: shared_settings(settings),
                events: options.events,
                secret: options.secret.into_bytes(),
                store: options
                    .store
                    .unwrap_or_else(|| Arc::new(MemorySessionStore::new())),
                shared: Arc::new(ArkShared::new(http)),
                cookie_secure: options.cookie_secure,
                session_ttl: options.session_ttl,
                refresh_leeway: options.refresh_leeway.as_secs() as i64,
                fetch_user_info: options.fetch_user_info,
                return_to_param: options.return_to_param,
                default_return_to: options.default_return_to,
                trust_proxy: options.trust_proxy,
                client: std::sync::Mutex::new(None),
                refresh_locks: std::sync::Mutex::new(HashMap::new()),
            }),
        })
    }

    /// The layer that serves the library's paths and puts an [`ArkRequest`] on every other
    /// request. Add it with `Router::layer`, outermost of the authentication layers.
    pub fn layer(&self) -> ArkLayer {
        ArkLayer { ark: self.clone() }
    }

    /// A guard for a route (`route_layer`): signed in, holding every one of these Ark claims and
    /// scopes. An unauthenticated browser is sent to `login_path`; an API call gets 401. A signed-in
    /// user missing a claim gets the access-denied page (browser) or 403 (API).
    pub fn require_auth<C, S>(&self, claims: C, scopes: S) -> ArkGuardLayer
    where
        C: IntoIterator,
        C::Item: Into<String>,
        S: IntoIterator,
        S::Item: Into<String>,
    {
        ArkGuardLayer {
            claims: Arc::new(claims.into_iter().map(Into::into).collect()),
            scopes: Arc::new(scopes.into_iter().map(Into::into).collect()),
        }
    }

    /// [`require_auth`](Self::require_auth) on Ark authorization claims — the thing to authorise on.
    pub fn require_claims<C>(&self, claims: C) -> ArkGuardLayer
    where
        C: IntoIterator,
        C::Item: Into<String>,
    {
        self.require_auth(claims, Vec::<String>::new())
    }

    /// [`require_auth`](Self::require_auth) on scopes.
    pub fn require_scopes<S>(&self, scopes: S) -> ArkGuardLayer
    where
        S: IntoIterator,
        S::Item: Into<String>,
    {
        self.require_auth(Vec::<String>::new(), scopes)
    }

    /// The `ark_oauth_client` section as it is right now.
    pub fn settings(&self) -> Arc<ArkAuthConfig> {
        self.inner.settings.current()
    }

    pub fn events(&self) -> &ArkClientEvents {
        &self.inner.events
    }

    pub fn store(&self) -> &Arc<dyn SessionStore> {
        &self.inner.store
    }

    /// The protocol client for the current settings. Rebuilt when the settings change; the caches
    /// underneath are shared, so nothing is fetched again that did not change.
    pub fn client(&self) -> ArkResult<ArkOAuthClient> {
        self.client_for(&self.settings())
    }

    /// The client credentials grant over the same live settings and HTTP client.
    pub fn client_credentials(&self) -> ArkClientCredentials {
        ArkClientCredentials::with_http(
            self.inner.settings.clone(),
            self.inner.shared.http().clone(),
        )
    }

    /// Dynamic registration over the same live settings and HTTP client.
    pub fn registration(&self) -> ArkRegistration {
        ArkRegistration::with_http(
            self.inner.settings.clone(),
            self.inner.shared.http().clone(),
        )
    }

    /// Discovery diagnostics over the same live settings and HTTP client.
    pub fn probe(&self) -> ArkSetupProbe {
        ArkSetupProbe::with_http(
            self.inner.settings.clone(),
            self.inner.shared.http().clone(),
        )
    }

    fn client_for(&self, cfg: &Arc<ArkAuthConfig>) -> ArkResult<ArkOAuthClient> {
        if let Ok(slot) = self.inner.client.lock() {
            if let Some((built_for, client)) = slot.as_ref() {
                if Arc::ptr_eq(built_for, cfg) || **built_for == **cfg {
                    return Ok(client.clone());
                }
            }
        }
        let client = ArkOAuthClient::with_shared(cfg.to_options(), self.inner.shared.clone())?;
        if let Ok(mut slot) = self.inner.client.lock() {
            *slot = Some((cfg.clone(), client.clone()));
        }
        Ok(client)
    }

    fn session_ttl(&self, cfg: &ArkAuthConfig) -> i64 {
        self.inner
            .session_ttl
            .map(|d| d.as_secs() as i64)
            .unwrap_or_else(|| cfg.expire_mins.max(1) * 60)
            .max(60)
    }

    fn context(&self, method: &Method, uri: &Uri, headers: &HeaderMap) -> RequestCtx {
        let inner = &self.inner;
        let proto = inner
            .trust_proxy
            .then(|| first_header(headers, "x-forwarded-proto"))
            .flatten()
            .or_else(|| uri.scheme_str().map(str::to_string))
            .unwrap_or_else(|| "http".into())
            .to_ascii_lowercase();
        let host = inner
            .trust_proxy
            .then(|| first_header(headers, "x-forwarded-host"))
            .flatten()
            .or_else(|| first_header(headers, "host"))
            .or_else(|| uri.authority().map(|a| a.to_string()))
            .unwrap_or_else(|| "localhost".into());
        let secure = match inner.cookie_secure {
            CookieSecure::Always => true,
            CookieSecure::Never => false,
            CookieSecure::Auto => proto == "https" || !is_loopback_host(&host),
        };
        RequestCtx {
            method: method.clone(),
            uri: uri.clone(),
            headers: headers.clone(),
            cookies: Arc::new(read_cookies(headers)),
            origin: format!("{proto}://{host}"),
            secure,
        }
    }

    fn redirect_uri(&self, cfg: &ArkAuthConfig, ctx: &RequestCtx) -> String {
        cfg.redirect_uri
            .as_deref()
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("{}{}", ctx.origin, cfg.resolve_callback_path()))
    }

    /// Where the provider sends the browser back after its logout: the signed-out callback, on the
    /// configured redirect URI's origin when there is one.
    fn post_logout_redirect_uri(&self, cfg: &ArkAuthConfig, ctx: &RequestCtx) -> String {
        let origin = cfg
            .redirect_uri
            .as_deref()
            .and_then(|r| url::Url::parse(r.trim()).ok())
            .map(|u| u.origin().ascii_serialization())
            .unwrap_or_else(|| ctx.origin.clone());
        format!("{origin}{}", cfg.resolve_signed_out_callback_path())
    }

    // ---------------------------------------------------------------------------------------------
    // the layer
    // ---------------------------------------------------------------------------------------------

    async fn handle<S>(&self, mut request: Request, mut inner: S) -> Response
    where
        S: Service<Request, Error = Infallible> + Send,
        S::Response: IntoResponse,
        S::Future: Send,
    {
        let cfg = self.settings();
        let ctx = self.context(request.method(), request.uri(), request.headers());
        let path = request.uri().path().to_string();
        let switch = &cfg.account_switch;

        // The account endpoints first: they must answer even when everything else refuses to.
        if switch.enabled && switch.auto_register_endpoints {
            if same_path(&path, &switch.switch_user_path) {
                return self.serve_switch_user(&cfg, &ctx, request).await;
            }
            if same_path(&path, &switch.sign_out_path) {
                if !switch.allow_full_sign_out {
                    return plain(StatusCode::NOT_FOUND, "Not Found");
                }
                return self.serve_sign_out(&cfg, &ctx, request).await;
            }
            if switch.serve_default_page && same_path(&path, &switch.access_denied_path) {
                return self.render_access_denied(&cfg, &ctx).await;
            }
        }
        if same_path(&path, &cfg.resolve_callback_path()) {
            return self.serve_callback(&cfg, &ctx, request).await;
        }
        if same_path(&path, &cfg.resolve_signed_out_callback_path()) {
            return self.signed_out_callback(&cfg, &ctx);
        }
        if same_path(&path, &cfg.login_path) && ctx.method == Method::GET {
            let query = ctx.query();
            let props = ArkChallengeProperties {
                redirect_uri: query.get(&self.inner.return_to_param).cloned(),
                login_hint: query.get("login_hint").cloned(),
                ..ArkChallengeProperties::default()
            };
            return self.challenge_response(&cfg, &ctx, props, Vec::new()).await;
        }
        if same_path(&path, &cfg.logout_path) {
            return self.serve_logout(&cfg, &ctx).await;
        }

        let state = ArkRequestState {
            ark: self.clone(),
            cfg,
            ctx: Arc::new(ctx),
            session: Arc::new(OnceCell::new()),
            pending_cookies: Arc::new(std::sync::Mutex::new(Vec::new())),
        };
        request.extensions_mut().insert(state.clone());
        let response = match inner.call(request).await {
            Ok(response) => response.into_response(),
            Err(never) => match never {},
        };
        let pending = state
            .pending_cookies
            .lock()
            .map(|mut p| std::mem::take(&mut *p))
            .unwrap_or_default();
        with_cookies(response, pending)
    }

    // ---------------------------------------------------------------------------------------------
    // sign-in
    // ---------------------------------------------------------------------------------------------

    /// The redirect to the provider, with the correlation cookie that ties the answer to this
    /// browser.
    async fn challenge_response(
        &self,
        cfg: &Arc<ArkAuthConfig>,
        ctx: &RequestCtx,
        props: ArkChallengeProperties,
        cookies: Vec<HeaderValue>,
    ) -> Response {
        let client = match self.client_for(cfg) {
            Ok(client) => client,
            Err(error) => return self.fail(cfg, &error, cookies),
        };
        let return_to = local_or_default(
            props.redirect_uri.as_deref(),
            Some(&self.inner.default_return_to),
        );
        let transaction = match client
            .create_authorization_url(AuthorizationUrlOptions {
                redirect_uri: Some(self.redirect_uri(cfg, ctx)),
                prompt: props.prompt.filter(|p| !p.trim().is_empty()),
                login_hint: props.login_hint.filter(|h| !h.trim().is_empty()),
                max_age: props.max_age,
                return_to: Some(return_to),
                ..AuthorizationUrlOptions::default()
            })
            .await
        {
            Ok(transaction) => transaction,
            Err(error) => return self.fail(cfg, &error, cookies),
        };
        // The authorize URL is not needed to finish the sign-in; leaving it out keeps the cookie
        // well under a browser's per-cookie limit.
        let kept = AuthorizationRequest {
            url: String::new(),
            ..transaction.clone()
        };
        let sealed = match serde_json::to_value(&kept) {
            Ok(Value::Object(map)) => protect(&self.inner.secret, CORRELATION_PURPOSE, &map),
            _ => String::new(),
        };
        let mut cookies = cookies;
        cookies.push(cookie_header(
            &correlation_cookie_name(&transaction.state),
            &sealed,
            &cfg.resolve_callback_path(),
            TRANSACTION_TTL_SECONDS,
            ctx.secure,
            None,
        ));
        with_cookies(found(&transaction.url), cookies)
    }

    /// The authorization response, however it arrives: in the query string of a GET, or in the
    /// form body of a POST (`response_mode=form_post`). Which one is the provider's to say, since
    /// its operator can register a mode for this client, so neither is refused on account of the
    /// settings here. Every check that follows is the same for both.
    async fn serve_callback(
        &self,
        cfg: &Arc<ArkAuthConfig>,
        ctx: &RequestCtx,
        request: Request,
    ) -> Response {
        let posted = ctx.method == Method::POST;
        let params = if posted {
            Self::read_form(request).await
        } else {
            ctx.query()
        };
        self.complete_login(cfg, ctx, params, posted).await
    }

    async fn complete_login(
        &self,
        cfg: &Arc<ArkAuthConfig>,
        ctx: &RequestCtx,
        params: HashMap<String, String>,
        posted: bool,
    ) -> Response {
        let callback_path = cfg.resolve_callback_path();
        let Some(state) = params.get("state").filter(|s| !s.is_empty()).cloned() else {
            let error = match params.get("error") {
                Some(error) => ArkError::oauth(
                    error,
                    params.get("error_description").cloned().unwrap_or_default(),
                ),
                None => ArkError::Callback("the authorization response carried no `state`.".into()),
            };
            return self.fail(cfg, &error, Vec::new());
        };
        let cookie_name = correlation_cookie_name(&state);

        // A form post from the provider's page is a cross-site POST, and the browser left this
        // sign-in's correlation cookie (SameSite=Lax) behind. Answer with the page that posts the
        // same values again from this origin; the cookie comes with that one. Once only: a body
        // that says it was relayed is never relayed again, so a browser that really has no
        // cookie gets the ordinary failure below rather than a loop. So does a request that
        // carries the cookie but not a transaction that opens, and a body too long to relay.
        if posted
            && !params.contains_key(ArkFormPostRelay::MARKER)
            && !ctx.cookies.contains_key(&cookie_name)
        {
            if let Some(page) = ArkFormPostRelay::build(&callback_path, &params) {
                return relay(page);
            }
        }
        let spent = cookie_header(&cookie_name, "", &callback_path, 0, ctx.secure, None);

        // No transaction means the response cannot be tied to a sign-in this browser started: an
        // expired sign-in, a cookie the browser dropped, or a forged callback.
        let transaction = ctx
            .cookies
            .get(&cookie_name)
            .and_then(|v| {
                unprotect(
                    &self.inner.secret,
                    CORRELATION_PURPOSE,
                    v,
                    TRANSACTION_TTL_SECONDS,
                )
            })
            .and_then(|map| {
                serde_json::from_value::<AuthorizationRequest>(Value::Object(map)).ok()
            });
        let Some(transaction) = transaction else {
            return self.fail(
                cfg,
                &ArkError::Callback(
                    "this sign-in could not be matched to a request from this browser. It may have \
                     expired — start again."
                        .into(),
                ),
                vec![spent],
            );
        };

        let client = match self.client_for(cfg) {
            Ok(client) => client,
            Err(error) => return self.fail(cfg, &error, vec![spent]),
        };
        let tokens = match client
            .handle_callback(&params, &transaction, Some(&transaction.redirect_uri))
            .await
        {
            Ok(tokens) => tokens,
            Err(error) => return self.fail(cfg, &error, vec![spent]),
        };

        let ark_claims = tokens.ark_claims();
        let mut claims = tokens.claims.clone().unwrap_or_default();
        let openid_granted = tokens.scope.is_none() || tokens.has_scope(&["openid"]);
        if self.inner.fetch_user_info && openid_granted {
            if let Some(access_token) = tokens.access_token.as_deref() {
                match client.user_info(access_token).await {
                    // OIDC Core §5.3.2: claims about anybody but the ID token's subject are not used.
                    Ok(info) if info.get("sub") == claims.get("sub") => {
                        for (name, value) in info {
                            claims.entry(name).or_insert(value);
                        }
                    }
                    Ok(_) => tracing::warn!(
                        "userinfo answered for another subject; its claims were not used"
                    ),
                    Err(error) => tracing::debug!(
                        "userinfo lookup failed; continuing with the ID token's claims: {error}"
                    ),
                }
            }
        }
        let scopes = if tokens.scope.is_some() {
            tokens.scopes()
        } else {
            transaction
                .scope
                .split(' ')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        };
        let user = ArkUser::new(claims.clone(), ark_claims.clone(), scopes);

        // The last point before the session cookie is written. Refusing here rather than at the
        // first protected page is the whole difference: the browser never ends up holding a
        // session for an account that cannot use this application.
        let items = ArkItems::default();
        if ArkAccessGate::is_active(&cfg.account_switch, &self.inner.events) {
            let allowed = ArkAccessGate::allowed(
                &cfg.account_switch,
                &self.inner.events,
                Some(user.clone()),
                &ark_claims,
                Some(tokens.clone()),
                true,
                ctx.info(),
                items.clone(),
            )
            .await;
            if !allowed {
                self.revoke_quietly(&client, &tokens).await;
                return self
                    .deny(
                        cfg,
                        ctx,
                        ArkAccessDeniedReasons::NO_APP_ACCESS,
                        Some(&user),
                        &ark_claims,
                        transaction.return_to.clone(),
                        items,
                        vec![spent],
                    )
                    .await;
            }
        }

        // A fresh session id at the moment privileges change, so an id planted before sign-in is
        // not the one that ends up authenticated (session fixation).
        if let Some(previous) = self.session_id_from(cfg, ctx) {
            self.inner.store.destroy(&previous).await;
        }
        let now = now_unix();
        let session = ArkSession {
            authority: cfg.resolve_authority(),
            client_id: cfg.client_id.clone(),
            sub: tokens.subject(),
            tokens,
            user: claims,
            ark_claims,
            created_at: now,
            updated_at: now,
        };
        let id = create_session_id();
        let ttl = self.session_ttl(cfg);
        self.inner
            .store
            .set(
                &id,
                serde_json::to_value(&session).unwrap_or(Value::Null),
                Duration::from_secs(ttl as u64),
            )
            .await;

        let mut cookies = vec![
            spent,
            cookie_header(
                &cfg.resolve_cookie_name(),
                &sign_session_id(&id, &self.inner.secret),
                "/",
                ttl,
                ctx.secure,
                cfg.resolve_cookie_domain().as_deref(),
            ),
        ];
        if ctx.cookies.contains_key(crate::access::state::COOKIE_NAME) {
            cookies.push(cookie_header(
                crate::access::state::COOKIE_NAME,
                "",
                "/",
                0,
                ctx.secure,
                None,
            ));
        }
        let target = local_or_default(
            transaction.return_to.as_deref(),
            Some(&self.inner.default_return_to),
        );
        with_cookies(found(&target), cookies)
    }

    /// A failed callback lands somewhere useful rather than on a raw error page: the
    /// `auth_error_path` with `?auth_error=…`, as the .NET client does.
    fn fail(&self, cfg: &ArkAuthConfig, error: &ArkError, cookies: Vec<HeaderValue>) -> Response {
        tracing::warn!("ark sign-in failed: {error}");
        // One more line when the failure is a known issue: its id leads to the cause and the fix
        // (`ark_oauth_client::support::skill`). Nothing about the response changes.
        if let Some(known) = error.support() {
            tracing::warn!("{}", crate::support::hint_line(&known));
        }
        let path = cfg.resolve_auth_error_path();
        let separator = if path.contains('?') { '&' } else { '?' };
        with_cookies(
            found(&format!(
                "{path}{separator}auth_error={}",
                encode(&error.to_string())
            )),
            cookies,
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn deny(
        &self,
        cfg: &ArkAuthConfig,
        ctx: &RequestCtx,
        reason: &str,
        principal: Option<&ArkUser>,
        ark_claims: &[String],
        return_url: Option<String>,
        items: ArkItems,
        cookies: Vec<HeaderValue>,
    ) -> Response {
        let mut denied = ArkAccessGate::describe(
            reason,
            principal,
            ark_claims,
            return_url.clone(),
            ctx.info(),
            items,
        );
        if let Some(handler) = &self.inner.events.on_access_denied {
            denied = handler(denied).await;
        }
        if denied.handled {
            let response = match denied.response.take() {
                Some(response) => response.map(Body::from),
                None => plain(StatusCode::FORBIDDEN, "Forbidden"),
            };
            return with_cookies(response, cookies);
        }

        let mut cookies = cookies;
        cookies.push(cookie_header(
            crate::access::state::COOKIE_NAME,
            &ArkAccessDeniedState::protect(&self.inner.secret, &ArkAccessGate::to_account(&denied)),
            "/",
            crate::access::state::MAX_AGE_SECONDS,
            ctx.secure,
            None,
        ));
        let mut response = found(&ArkAccessGate::denied_url(
            &cfg.account_switch,
            return_url.as_deref(),
        ));
        for (name, value) in denied.response_headers.iter() {
            response.headers_mut().append(name.clone(), value.clone());
        }
        with_cookies(response, cookies)
    }

    // ---------------------------------------------------------------------------------------------
    // sessions
    // ---------------------------------------------------------------------------------------------

    fn session_id_from(&self, cfg: &ArkAuthConfig, ctx: &RequestCtx) -> Option<String> {
        ctx.cookies
            .get(&cfg.resolve_cookie_name())
            .and_then(|signed| unsign_session_id(signed, &self.inner.secret))
    }

    fn drop_session_cookie(&self, cfg: &ArkAuthConfig, ctx: &RequestCtx) -> HeaderValue {
        cookie_header(
            &cfg.resolve_cookie_name(),
            "",
            "/",
            0,
            ctx.secure,
            cfg.resolve_cookie_domain().as_deref(),
        )
    }

    /// The session behind the request's cookie, refreshed when its access token is about to
    /// expire. `None` with a cookie to clear when it has ended.
    async fn load_session(
        &self,
        cfg: &Arc<ArkAuthConfig>,
        ctx: &RequestCtx,
        refresh: bool,
        pending: &std::sync::Mutex<Vec<HeaderValue>>,
    ) -> Option<(String, ArkSession)> {
        let id = self.session_id_from(cfg, ctx)?;
        let signed_out = |pending: &std::sync::Mutex<Vec<HeaderValue>>| {
            if let Ok(mut p) = pending.lock() {
                p.push(self.drop_session_cookie(cfg, ctx));
            }
        };
        let Some(value) = self.inner.store.get(&id).await else {
            signed_out(pending);
            return None;
        };
        let Ok(session) = serde_json::from_value::<ArkSession>(value) else {
            self.inner.store.destroy(&id).await;
            signed_out(pending);
            return None;
        };
        // Settings changed under it: a session made for another authority or client is not this
        // application's any more.
        if session.authority != cfg.resolve_authority() || session.client_id != cfg.client_id {
            self.inner.store.destroy(&id).await;
            signed_out(pending);
            return None;
        }
        if !refresh
            || !session.tokens.expired(self.inner.refresh_leeway)
            || session.tokens.refresh_token.is_none()
        {
            return Some((id, session));
        }
        match self.refresh_session(cfg, ctx, &id).await {
            Some(fresh) => Some((id, fresh)),
            None => {
                signed_out(pending);
                None
            }
        }
    }

    /// One refresh per session at a time. With rotation on, two requests presenting the same
    /// refresh token is read by the server as theft, and the whole family is revoked.
    async fn refresh_session(
        &self,
        cfg: &Arc<ArkAuthConfig>,
        ctx: &RequestCtx,
        id: &str,
    ) -> Option<ArkSession> {
        let lock = self
            .inner
            .refresh_locks
            .lock()
            .ok()?
            .entry(id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone();
        let outcome = {
            let _held = lock.lock().await;
            self.refresh_locked(cfg, ctx, id).await
        };
        if let Ok(mut locks) = self.inner.refresh_locks.lock() {
            if Arc::strong_count(&lock) <= 2 {
                locks.remove(id);
            }
        }
        outcome
    }

    async fn refresh_locked(
        &self,
        cfg: &Arc<ArkAuthConfig>,
        ctx: &RequestCtx,
        id: &str,
    ) -> Option<ArkSession> {
        // The store is the source of truth: another request may have refreshed, or signed out,
        // while this one waited.
        let current: ArkSession = serde_json::from_value(self.inner.store.get(id).await?).ok()?;
        let Some(refresh_token) = current.tokens.refresh_token.clone() else {
            return Some(current);
        };
        if !current.tokens.expired(self.inner.refresh_leeway) {
            return Some(current);
        }
        let Ok(client) = self.client_for(cfg) else {
            return Some(current);
        };
        let mut refreshed = match client
            .refresh(
                &refresh_token,
                RefreshOptions {
                    subject: current.sub.clone(),
                    ..RefreshOptions::default()
                },
            )
            .await
        {
            Ok(refreshed) => refreshed,
            // invalid_grant: spent, revoked, or its session ended at the provider. Nothing to retry.
            Err(error) if error.oauth_error() == Some("invalid_grant") => {
                self.inner.store.destroy(id).await;
                return None;
            }
            // The provider answered and the answer cannot be trusted, which no retry changes.
            Err(ArkError::Token { message, .. }) => {
                tracing::warn!(
                    "a refreshed token set was refused; the session was ended: {message}"
                );
                self.revoke_quietly(&client, &current.tokens).await;
                self.inner.store.destroy(id).await;
                return None;
            }
            // A transient failure must not sign the user out; the next request retries.
            Err(error) => {
                tracing::debug!("token refresh failed; the next request retries: {error}");
                return Some(current);
            }
        };

        let mut user = current.user.clone();
        if let Some(claims) = &refreshed.claims {
            for (name, value) in claims {
                user.insert(name.clone(), value.clone());
            }
        }
        // Not reissued by every provider; the last one still serves as id_token_hint at sign-out.
        if refreshed.id_token.is_none() {
            refreshed.id_token = current.tokens.id_token.clone();
        }
        if refreshed.claims.is_none() {
            refreshed.claims = current.tokens.claims.clone();
        }
        let ark_claims = refreshed.ark_claims();

        // Asked again with the claims just issued: an account that lost its access must not keep
        // the session it already had for as long as it could be refreshed.
        if ArkAccessGate::is_active(&cfg.account_switch, &self.inner.events) {
            let principal = ArkUser::new(user.clone(), ark_claims.clone(), refreshed.scopes());
            let allowed = ArkAccessGate::allowed(
                &cfg.account_switch,
                &self.inner.events,
                Some(principal),
                &ark_claims,
                Some(refreshed.clone()),
                false,
                ctx.info(),
                ArkItems::default(),
            )
            .await;
            if !allowed {
                self.revoke_quietly(&client, &refreshed).await;
                self.inner.store.destroy(id).await;
                return None;
            }
        }

        // Signed out while the provider was answering: writing now would undo it.
        if self.inner.store.get(id).await.is_none() {
            self.revoke_quietly(&client, &refreshed).await;
            return None;
        }
        let fresh = ArkSession {
            tokens: refreshed,
            user,
            ark_claims,
            updated_at: now_unix(),
            ..current
        };
        self.inner
            .store
            .set(
                id,
                serde_json::to_value(&fresh).unwrap_or(Value::Null),
                Duration::from_secs(self.session_ttl(cfg) as u64),
            )
            .await;
        Some(fresh)
    }

    /// Revokes a session's refresh token at the provider, best effort: a provider that is down must
    /// not prevent a local sign-out.
    async fn revoke_quietly(&self, client: &ArkOAuthClient, tokens: &TokenSet) {
        if let Some(refresh_token) = tokens.refresh_token.as_deref() {
            if let Err(error) = client.revoke(refresh_token, Some("refresh_token")).await {
                tracing::debug!("refresh token revocation failed: {error}");
            }
        }
    }

    /// Ends this application's session: revoked, gone from the store, cookie cleared.
    async fn end_local_session(
        &self,
        cfg: &Arc<ArkAuthConfig>,
        ctx: &RequestCtx,
    ) -> (Option<ArkSession>, HeaderValue) {
        let mut ended = None;
        if let Some(id) = self.session_id_from(cfg, ctx) {
            if let Some(session) = self
                .inner
                .store
                .get(&id)
                .await
                .and_then(|v| serde_json::from_value::<ArkSession>(v).ok())
            {
                if let Ok(client) = self.client_for(cfg) {
                    self.revoke_quietly(&client, &session.tokens).await;
                }
                ended = Some(session);
            }
            self.inner.store.destroy(&id).await;
        }
        (ended, self.drop_session_cookie(cfg, ctx))
    }

    // ---------------------------------------------------------------------------------------------
    // sign-out and account switching
    // ---------------------------------------------------------------------------------------------

    /// RP-initiated logout: this application's session and the provider's.
    async fn sign_out_everywhere(
        &self,
        cfg: &Arc<ArkAuthConfig>,
        ctx: &RequestCtx,
        return_url: Option<&str>,
    ) -> Response {
        let target = local_or_default(return_url, Some(&cfg.account_switch.home_path));
        let (ended, drop) = self.end_local_session(cfg, ctx).await;
        let mut cookies = vec![drop];
        if ctx.cookies.contains_key(crate::access::state::COOKIE_NAME) {
            cookies.push(cookie_header(
                crate::access::state::COOKIE_NAME,
                "",
                "/",
                0,
                ctx.secure,
                None,
            ));
        }
        let Ok(client) = self.client_for(cfg) else {
            return with_cookies(found(&target), cookies);
        };
        let state = crate::pkce::create_state();
        match client
            .end_session_url(EndSessionOptions {
                id_token_hint: ended.and_then(|s| s.tokens.id_token),
                post_logout_redirect_uri: Some(self.post_logout_redirect_uri(cfg, ctx)),
                state: Some(state.clone()),
                client_id: None,
            })
            .await
        {
            Ok(url) => {
                let mut payload = Map::new();
                payload.insert("state".into(), Value::from(state));
                payload.insert("return_to".into(), Value::from(target));
                cookies.push(cookie_header(
                    SIGNOUT_COOKIE,
                    &protect(&self.inner.secret, SIGNOUT_PURPOSE, &payload),
                    &cfg.resolve_signed_out_callback_path(),
                    TRANSACTION_TTL_SECONDS,
                    ctx.secure,
                    None,
                ));
                with_cookies(found(&url), cookies)
            }
            // A tenant with no end_session_endpoint still gets a clean local sign-out.
            Err(error) => {
                tracing::debug!("no provider sign-out URL; signing out locally only: {error}");
                with_cookies(found(&target), cookies)
            }
        }
    }

    /// Back from the provider's logout: to where the sign-out asked to go, when the `state` it
    /// carries is the one this browser sent; to `signed_out_redirect_uri` otherwise.
    fn signed_out_callback(&self, cfg: &ArkAuthConfig, ctx: &RequestCtx) -> Response {
        let query = ctx.query();
        let fallback = cfg.resolve_signed_out_redirect_uri();
        let stored = ctx.cookies.get(SIGNOUT_COOKIE).and_then(|v| {
            unprotect(
                &self.inner.secret,
                SIGNOUT_PURPOSE,
                v,
                TRANSACTION_TTL_SECONDS,
            )
        });
        let target = match (stored, query.get("state")) {
            (Some(stored), Some(state))
                if stored
                    .get("state")
                    .and_then(Value::as_str)
                    .is_some_and(|s| fixed_time_equal(s, state)) =>
            {
                local_or_default(
                    stored.get("return_to").and_then(Value::as_str),
                    Some(&fallback),
                )
            }
            _ => fallback,
        };
        with_cookies(
            found(&target),
            vec![cookie_header(
                SIGNOUT_COOKIE,
                "",
                &cfg.resolve_signed_out_callback_path(),
                0,
                ctx.secure,
                None,
            )],
        )
    }

    /// Ends this application's session only, leaving the provider session intact.
    async fn sign_out_locally(
        &self,
        cfg: &Arc<ArkAuthConfig>,
        ctx: &RequestCtx,
        return_url: Option<&str>,
    ) -> Response {
        let (_, drop) = self.end_local_session(cfg, ctx).await;
        let mut cookies = vec![drop];
        if ctx.cookies.contains_key(crate::access::state::COOKIE_NAME) {
            cookies.push(cookie_header(
                crate::access::state::COOKIE_NAME,
                "",
                "/",
                0,
                ctx.secure,
                None,
            ));
        }
        with_cookies(
            found(&local_or_default(
                return_url,
                Some(&cfg.account_switch.home_path),
            )),
            cookies,
        )
    }

    /// Abandons the account this application is signed in as and asks the provider for the sign-in
    /// form (`prompt=login`), so the person at the keyboard can enter their own credentials. The
    /// local session is dropped first: a user who abandons the sign-in at the provider must not
    /// come back to a browser still holding the previous person's session.
    async fn switch_user(
        &self,
        cfg: &Arc<ArkAuthConfig>,
        ctx: &RequestCtx,
        return_url: Option<&str>,
        login_hint: Option<&str>,
    ) -> Response {
        let options = &cfg.account_switch;
        let target = local_or_default(return_url, Some(&options.home_path));
        if options.end_provider_session_on_switch {
            // Ends the provider session as well, which signs the previous user out of every
            // application they had open; the next protected page draws the sign-in form.
            return self.sign_out_everywhere(cfg, ctx, Some(&target)).await;
        }
        let (_, drop) = self.end_local_session(cfg, ctx).await;
        let mut cookies = vec![drop];
        if ctx.cookies.contains_key(crate::access::state::COOKIE_NAME) {
            cookies.push(cookie_header(
                crate::access::state::COOKIE_NAME,
                "",
                "/",
                0,
                ctx.secure,
                None,
            ));
        }
        let props =
            ArkChallengeProperties::switch_user(Some(&target), login_hint, Some(&options.prompt));
        self.challenge_response(cfg, ctx, props, cookies).await
    }

    async fn read_form(request: Request) -> HashMap<String, String> {
        let is_form = request
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|c| c.starts_with("application/x-www-form-urlencoded"));
        if !is_form {
            return HashMap::new();
        }
        match ::axum::body::to_bytes(request.into_body(), FORM_LIMIT).await {
            Ok(bytes) => url::form_urlencoded::parse(&bytes).into_owned().collect(),
            Err(_) => HashMap::new(),
        }
    }

    fn refuse(check: crate::access::endpoints::SameOriginCheck) -> Response {
        let status = StatusCode::from_u16(check.status).unwrap_or(StatusCode::BAD_REQUEST);
        let mut response = plain(status, check.message);
        if check.status == 405 {
            response
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("POST"));
        }
        response
    }

    async fn serve_switch_user(
        &self,
        cfg: &Arc<ArkAuthConfig>,
        ctx: &RequestCtx,
        request: Request,
    ) -> Response {
        let check = check_same_origin(&ctx.method, &ctx.headers, &ctx.origin);
        if !check.ok {
            return Self::refuse(check);
        }
        let form = Self::read_form(request).await;
        let query = ctx.query();
        let return_url = read_field(&form, &query, "returnUrl");
        let login_hint = read_field(&form, &query, "login_hint");
        self.switch_user(cfg, ctx, return_url.as_deref(), login_hint.as_deref())
            .await
    }

    async fn serve_sign_out(
        &self,
        cfg: &Arc<ArkAuthConfig>,
        ctx: &RequestCtx,
        request: Request,
    ) -> Response {
        let check = check_same_origin(&ctx.method, &ctx.headers, &ctx.origin);
        if !check.ok {
            return Self::refuse(check);
        }
        let form = Self::read_form(request).await;
        let return_url = read_field(&form, &ctx.query(), "returnUrl");
        self.sign_out_everywhere(cfg, ctx, return_url.as_deref())
            .await
    }

    /// Signs out from a link, a typed address or a form on this site. A request another site
    /// started is asked about first: taken at its word it would end the provider's session for
    /// every other application too, because somebody followed a link.
    async fn serve_logout(&self, cfg: &Arc<ArkAuthConfig>, ctx: &RequestCtx) -> Response {
        if is_cross_site(&ctx.headers, &ctx.origin) {
            if ctx.method == Method::POST {
                return plain(StatusCode::BAD_REQUEST, "cross-site request rejected.");
            }
            let mut response = html(
                StatusCode::OK,
                ArkSignOutPage::build(
                    &cfg.account_switch,
                    Some(&cfg.app_display_name()),
                    &cfg.logout_path,
                ),
            );
            let headers = response.headers_mut();
            headers.insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(ArkSignOutPage::CSP),
            );
            headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
            return response;
        }
        let query = ctx.query();
        let return_to = query.get(&self.inner.return_to_param).map(String::as_str);
        let target = local_or_default(return_to, Some(&cfg.resolve_signed_out_redirect_uri()));
        self.sign_out_everywhere(cfg, ctx, Some(&target)).await
    }

    async fn render_access_denied(&self, cfg: &Arc<ArkAuthConfig>, ctx: &RequestCtx) -> Response {
        let denied = self.denied_account_from(ctx);
        let (mut email, mut name) = (
            denied.as_ref().and_then(|d| d.email.clone()),
            denied.as_ref().and_then(|d| d.name.clone()),
        );
        if email.is_none() && name.is_none() {
            // Arrived from a 403 rather than from a refused callback, so there is a session to read
            // the account off.
            let pending = std::sync::Mutex::new(Vec::new());
            if let Some((_, session)) = self.load_session(cfg, ctx, false, &pending).await {
                let user = session.to_user();
                email = user.find_first(&["email", "preferred_username"]);
                name = user.name();
            }
        }
        let options = &cfg.account_switch;
        let account = if options.show_signed_in_account {
            email.or(name)
        } else {
            None
        };
        let query = ctx.query();
        let return_url = local_or_default(
            query
                .get("returnUrl")
                .map(String::as_str)
                .filter(|r| !r.is_empty())
                .or(denied.as_ref().and_then(|d| d.return_url.as_deref())),
            Some(&options.home_path),
        );
        let body = ArkAccessDeniedPage::build(
            options,
            Some(&cfg.app_display_name()),
            account.as_deref(),
            &return_url,
        );
        let mut cookies = Vec::new();
        if ctx.cookies.contains_key(crate::access::state::COOKIE_NAME) {
            // Spent on read: a stale cookie must not name the wrong account on a later visit.
            cookies.push(cookie_header(
                crate::access::state::COOKIE_NAME,
                "",
                "/",
                0,
                ctx.secure,
                None,
            ));
        }
        with_cookies(html(StatusCode::FORBIDDEN, body), cookies)
    }

    fn denied_account_from(&self, ctx: &RequestCtx) -> Option<ArkDeniedAccount> {
        ctx.cookies
            .get(crate::access::state::COOKIE_NAME)
            .and_then(|v| ArkAccessDeniedState::unprotect(&self.inner.secret, v))
    }

    fn unauthenticated(&self, cfg: &ArkAuthConfig, ctx: &RequestCtx) -> Response {
        if ctx.method == Method::GET && ctx.wants_html() && !cfg.login_path.trim().is_empty() {
            return found(&format!(
                "{}?{}={}",
                cfg.login_path,
                self.inner.return_to_param,
                encode(&ctx.path_and_query())
            ));
        }
        bearer_challenge(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "authentication is required.",
        )
    }
}

// =================================================================================================
// the per-request handle
// =================================================================================================

#[derive(Clone)]
struct ArkRequestState {
    ark: ArkAxum,
    cfg: Arc<ArkAuthConfig>,
    ctx: Arc<RequestCtx>,
    session: Arc<OnceCell<Option<(String, ArkSession)>>>,
    pending_cookies: Arc<std::sync::Mutex<Vec<HeaderValue>>>,
}

impl ArkRequestState {
    async fn session(&self) -> Option<ArkSession> {
        self.session
            .get_or_init(|| async {
                self.ark
                    .load_session(&self.cfg, &self.ctx, true, &self.pending_cookies)
                    .await
            })
            .await
            .as_ref()
            .map(|(_, session)| session.clone())
    }
}

/// The current request, as the Ark layer sees it — Python's `current_ark`. An extractor: take it as
/// a handler argument. Every method that ends or starts a sign-in returns the response to send,
/// cookies included; add your own headers to it if you like.
#[derive(Clone)]
pub struct ArkRequest {
    state: ArkRequestState,
}

impl std::fmt::Debug for ArkRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArkRequest")
            .field("origin", &self.state.ctx.origin)
            .finish_non_exhaustive()
    }
}

impl ArkRequest {
    /// The integration.
    pub fn ark(&self) -> &ArkAxum {
        &self.state.ark
    }

    /// The settings this request is being served with — one snapshot for the whole request.
    pub fn settings(&self) -> Arc<ArkAuthConfig> {
        self.state.cfg.clone()
    }

    /// The protocol client for this request's settings.
    pub fn client(&self) -> ArkResult<ArkOAuthClient> {
        self.state.ark.client_for(&self.state.cfg)
    }

    /// This application's origin as the browser sees it (forwarded headers honoured).
    pub fn origin(&self) -> &str {
        &self.state.ctx.origin
    }

    /// The exact redirect URI a sign-in from this request sends. Register it byte for byte.
    pub fn redirect_uri(&self) -> String {
        self.state
            .ark
            .redirect_uri(&self.state.cfg, &self.state.ctx)
    }

    /// The exact post-logout redirect URI a sign-out from this request sends. Register it too.
    pub fn post_logout_redirect_uri(&self) -> String {
        self.state
            .ark
            .post_logout_redirect_uri(&self.state.cfg, &self.state.ctx)
    }

    /// The signed-in user, after a silent refresh if the access token was about to expire.
    pub async fn user(&self) -> Option<ArkUser> {
        self.state.session().await.map(|s| s.to_user())
    }

    pub async fn is_authenticated(&self) -> bool {
        self.state.session().await.is_some()
    }

    /// The session's tokens, refreshed if needed. Read the access token per request; never cache
    /// it — the integration refreshes it underneath you.
    pub async fn tokens(&self) -> Option<TokenSet> {
        self.state.session().await.map(|s| s.tokens)
    }

    pub async fn access_token(&self) -> Option<String> {
        self.tokens().await.and_then(|t| t.access_token)
    }

    pub async fn id_token(&self) -> Option<String> {
        self.tokens().await.and_then(|t| t.id_token)
    }

    pub async fn refresh_token(&self) -> Option<String> {
        self.tokens().await.and_then(|t| t.refresh_token)
    }

    /// `Bearer <access token>` for a downstream call, or `None` when nobody is signed in.
    pub async fn authorization_header(&self) -> Option<String> {
        self.tokens()
            .await
            .filter(|t| t.access_token.is_some())
            .map(|t| t.authorization_header())
    }

    /// Starts a sign-in — the .NET `Challenge(properties, ArkOidcClient.OidcScheme)`. The provider
    /// sends the browser back to the callback, which validates everything, runs the access gate
    /// and, when it passes, writes the session and redirects to `props.redirect_uri`.
    pub async fn challenge(&self, props: ArkChallengeProperties) -> Response {
        self.state
            .ark
            .challenge_response(&self.state.cfg, &self.state.ctx, props, Vec::new())
            .await
    }

    /// Abandons the current account and challenges with `prompt=login` — `ArkSwitchUserAsync`.
    pub async fn switch_user(
        &self,
        return_url: Option<&str>,
        login_hint: Option<&str>,
    ) -> Response {
        self.state
            .ark
            .switch_user(&self.state.cfg, &self.state.ctx, return_url, login_hint)
            .await
    }

    /// RP-initiated logout of this application's session and the provider's —
    /// `ArkSignOutEverywhereAsync`.
    pub async fn sign_out_everywhere(&self, return_url: Option<&str>) -> Response {
        self.state
            .ark
            .sign_out_everywhere(&self.state.cfg, &self.state.ctx, return_url)
            .await
    }

    /// Ends this application's session only — `ArkSignOutLocallyAsync`.
    pub async fn sign_out_locally(&self, return_url: Option<&str>) -> Response {
        self.state
            .ark
            .sign_out_locally(&self.state.cfg, &self.state.ctx, return_url)
            .await
    }

    /// What the last denial was about, for a host rendering its own access-denied page —
    /// `HttpContext.ArkDeniedAccount()`. `None` when the user did not arrive from one.
    pub fn denied_account(&self) -> Option<ArkDeniedAccount> {
        self.state.ark.denied_account_from(&self.state.ctx)
    }

    /// The response an unauthenticated request gets: the login path for a browser, 401 for an API.
    pub fn unauthenticated(&self) -> Response {
        self.state
            .ark
            .unauthenticated(&self.state.cfg, &self.state.ctx)
    }

    /// The setup diagnostics for this request's origin.
    pub async fn setup_model(&self) -> ArkSetupModel {
        let user = self.user().await;
        self.state
            .ark
            .probe()
            .probe(
                &self.state.ctx.origin,
                user.is_some(),
                user.and_then(|u| u.name().or_else(|| u.email())),
            )
            .await
    }
}

fn missing_layer() -> Response {
    plain(
        StatusCode::INTERNAL_SERVER_ERROR,
        "the Ark layer is not installed: add .layer(ark.layer()) to the router.",
    )
}

impl<S> FromRequestParts<S> for ArkRequest
where
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<ArkRequestState>()
            .cloned()
            .map(|state| ArkRequest { state })
            .ok_or_else(missing_layer)
    }
}

impl<S> FromRequestParts<S> for ArkUser
where
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let ark = <ArkRequest as FromRequestParts<S>>::from_request_parts(parts, state).await?;
        match ark.user().await {
            Some(user) => Ok(user),
            None => Err(ark.unauthenticated()),
        }
    }
}

impl<S> OptionalFromRequestParts<S> for ArkUser
where
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &S,
    ) -> Result<Option<Self>, Self::Rejection> {
        let ark = <ArkRequest as FromRequestParts<S>>::from_request_parts(parts, state).await?;
        Ok(ark.user().await)
    }
}

// =================================================================================================
// tower plumbing
// =================================================================================================

/// The Ark layer. See [`ArkAxum::layer`].
#[derive(Clone, Debug)]
pub struct ArkLayer {
    ark: ArkAxum,
}

impl<S> Layer<S> for ArkLayer {
    type Service = ArkService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ArkService {
            inner,
            ark: self.ark.clone(),
        }
    }
}

/// The service [`ArkLayer`] wraps around the application.
#[derive(Clone, Debug)]
pub struct ArkService<S> {
    inner: S,
    ark: ArkAxum,
}

type BoxResponseFuture = Pin<Box<dyn Future<Output = Result<Response, Infallible>> + Send>>;

impl<S> Service<Request> for ArkService<S>
where
    S: Service<Request, Error = Infallible> + Clone + Send + 'static,
    S::Response: IntoResponse,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = Infallible;
    type Future = BoxResponseFuture;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request) -> Self::Future {
        // The clone that was polled ready is the one that is called.
        let clone = self.inner.clone();
        let inner = std::mem::replace(&mut self.inner, clone);
        let ark = self.ark.clone();
        Box::pin(async move { Ok(ark.handle(request, inner).await) })
    }
}

/// A claim / scope guard. See [`ArkAxum::require_auth`].
#[derive(Clone, Debug)]
pub struct ArkGuardLayer {
    claims: Arc<Vec<String>>,
    scopes: Arc<Vec<String>>,
}

impl<S> Layer<S> for ArkGuardLayer {
    type Service = ArkGuardService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ArkGuardService {
            inner,
            claims: self.claims.clone(),
            scopes: self.scopes.clone(),
        }
    }
}

/// The service [`ArkGuardLayer`] wraps around a route.
#[derive(Clone, Debug)]
pub struct ArkGuardService<S> {
    inner: S,
    claims: Arc<Vec<String>>,
    scopes: Arc<Vec<String>>,
}

impl<S> Service<Request> for ArkGuardService<S>
where
    S: Service<Request, Error = Infallible> + Clone + Send + 'static,
    S::Response: IntoResponse,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = Infallible;
    type Future = BoxResponseFuture;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request) -> Self::Future {
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let (claims, scopes) = (self.claims.clone(), self.scopes.clone());
        Box::pin(async move {
            let Some(state) = request.extensions().get::<ArkRequestState>().cloned() else {
                return Ok(missing_layer());
            };
            let Some(session) = state.session().await else {
                return Ok(state.ark.unauthenticated(&state.cfg, &state.ctx));
            };
            let user = session.to_user();
            let missing_claims: Vec<&str> = claims
                .iter()
                .map(String::as_str)
                .filter(|c| !user.ark_claims.iter().any(|h| h == c))
                .collect();
            let missing_scopes: Vec<&str> = scopes
                .iter()
                .map(String::as_str)
                .filter(|s| !user.scopes.iter().any(|h| h == s))
                .collect();
            if missing_claims.is_empty() && missing_scopes.is_empty() {
                return match inner.call(request).await {
                    Ok(response) => Ok(response.into_response()),
                    Err(never) => match never {},
                };
            }
            if state.ctx.wants_html() && state.cfg.account_switch.enabled {
                let response = state
                    .ark
                    .deny(
                        &state.cfg,
                        &state.ctx,
                        ArkAccessDeniedReasons::FORBIDDEN,
                        Some(&user),
                        &user.ark_claims,
                        Some(state.ctx.path_and_query()),
                        ArkItems::default(),
                        Vec::new(),
                    )
                    .await;
                return Ok(response);
            }
            let mut parts = Vec::new();
            if !missing_claims.is_empty() {
                parts.push(format!("missing claim(s): {}", missing_claims.join(", ")));
            }
            if !missing_scopes.is_empty() {
                parts.push(format!("missing scope(s): {}", missing_scopes.join(", ")));
            }
            Ok(bearer_challenge(
                StatusCode::FORBIDDEN,
                "insufficient_scope",
                &parts.join("; "),
            ))
        })
    }
}

/// The whole integration in one call, as `add_ark_oidc_client(app, config)` is in Python: builds
/// the [`ArkAxum`], layers it onto the router, and hands both back. Keep the `ArkAxum` for its
/// guards, its client and its flows.
pub fn add_ark_oidc_client<S>(
    router: Router<S>,
    settings: impl ArkSettingsSource,
    options: ArkAxumOptions,
) -> ArkResult<(Router<S>, ArkAxum)>
where
    S: Clone + Send + Sync + 'static,
{
    let ark = ArkAxum::new(settings, options)?;
    Ok((router.layer(ark.layer()), ark))
}
