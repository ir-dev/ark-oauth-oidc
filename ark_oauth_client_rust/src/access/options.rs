//! Account switching, and the page a user lands on when they are signed in as somebody who cannot
//! use this application.
//!
//! The problem it solves is a shared browser. Single sign-on is a browser-wide session: once one
//! person signs in to client-a, the identity provider's session cookie answers for every other
//! tab. When a second person opens client-b, the authorize request is satisfied silently by the
//! first person's session, client-b receives a perfectly valid token for an account that has no
//! mapping to client-b, and the second person is shown "you do not have access to this
//! application" for an account that is not even theirs. Nothing on that page helps, because the
//! sign-in link goes back to the same silent session and returns the same answer.
//!
//! Breaking that loop needs two things, and both live here:
//!
//! * A dead end that is honest about whose session it is, with a button rather than a link,
//!   because the way out is an action.
//! * A challenge that says `prompt=login`, the one parameter the provider must honour by ignoring
//!   the existing session and drawing the sign-in form (OIDC Core §3.1.2.1).
//!
//! Everything is opt-in and overridable, and the hooks ([`ArkClientEvents`]) let a host decide
//! entitlement from its own database and render its own page.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::tokens::TokenSet;
use crate::user::ArkUser;

/// A boxed, sendable future: what the hooks return.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A response a hook writes itself, framework-neutral. The axum integration sends it as it is.
pub type ArkResponse = http::Response<String>;

fn default_true() -> bool {
    true
}
fn default_access_denied_path() -> String {
    "/ark/no-access".into()
}
fn default_switch_user_path() -> String {
    "/ark/switch-user".into()
}
fn default_sign_out_path() -> String {
    "/ark/sign-out".into()
}
fn default_prompt() -> String {
    "login".into()
}
fn default_home_path() -> String {
    "/".into()
}

/// Paths, wording and behaviour for the shared-browser case — the .NET `AccountSwitch` section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ArkAccountSwitchOptions {
    /// Serve the endpoints below. Off leaves the methods on `ArkRequest` usable from your own
    /// handlers.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Serve the endpoints from the Ark layer without a route of your own.
    #[serde(default = "default_true")]
    pub auto_register_endpoints: bool,

    /// Refuse the sign-in when the provider issues no `ark_claims` for this client.
    ///
    /// Left off (the default, so an upgrade changes no behaviour) the wrong account is signed in
    /// and every protected page answers 403. Turned on, the callback is stopped before the session
    /// cookie is written — the wrong person never gets a session here at all — and the user is sent
    /// to [`access_denied_path`](Self::access_denied_path) where they can switch accounts. It is
    /// asked again with each token refresh, so an account that loses its access loses its session.
    pub require_ark_claims: bool,

    /// Narrow the check further: the user must carry at least one of these claim values. Empty
    /// means any `ark_claims` value will do. Ignored unless `require_ark_claims` is set. Ark puts
    /// the whole access-mapping list in `ark_claims`, identity names included, so set this
    /// whenever `require_ark_claims` is on.
    pub required_claims: Vec<String>,

    /// Where a denied user lands. Point it at your own page to take the UI over.
    #[serde(default = "default_access_denied_path")]
    pub access_denied_path: String,

    /// Accepts the POST that abandons the current account and asks for the sign-in form.
    #[serde(default = "default_switch_user_path")]
    pub switch_user_path: String,

    /// Accepts the POST that ends this application's session and the provider's.
    #[serde(default = "default_sign_out_path")]
    pub sign_out_path: String,

    /// Render the built-in access-denied page at `access_denied_path`. Set false when that path is
    /// one of your own routes — the library then leaves the request alone.
    #[serde(default = "default_true")]
    pub serve_default_page: bool,

    /// Name of this application as the user knows it. Defaults to the client id.
    pub app_display_name: Option<String>,

    /// Show which account is currently signed in on the built-in page.
    #[serde(default = "default_true")]
    pub show_signed_in_account: bool,

    /// Offer "sign out completely" alongside "sign in as a different user".
    #[serde(default = "default_true")]
    pub allow_full_sign_out: bool,

    /// Make switching a full RP-initiated logout instead of a re-prompt.
    ///
    /// Off (the default) the switch is local: this application drops its session and challenges
    /// with `prompt=login`, so the person at the keyboard signs in as themselves while the other
    /// applications the previous user has open are left alone. On, the provider session is ended
    /// too — correct for a kiosk or a shared terminal, heavy-handed for a laptop.
    pub end_provider_session_on_switch: bool,

    /// Sent as the `prompt` parameter when switching. `login` is the one every provider honours.
    #[serde(default = "default_prompt")]
    pub prompt: String,

    /// Where "back to safety" goes, and the fallback for an absent or non-local return URL.
    #[serde(default = "default_home_path")]
    pub home_path: String,

    /// Optional "who can give me access" link on the page.
    pub support_url: Option<String>,

    /// Optional support address on the page.
    pub support_email: Option<String>,
}

impl Default for ArkAccountSwitchOptions {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_register_endpoints: true,
            require_ark_claims: false,
            required_claims: Vec::new(),
            access_denied_path: default_access_denied_path(),
            switch_user_path: default_switch_user_path(),
            sign_out_path: default_sign_out_path(),
            serve_default_page: true,
            app_display_name: None,
            show_signed_in_account: true,
            allow_full_sign_out: true,
            end_provider_session_on_switch: false,
            prompt: default_prompt(),
            home_path: default_home_path(),
            support_url: None,
            support_email: None,
        }
    }
}

/// Why a user was sent to the access-denied page.
#[derive(Debug, Clone, Copy, Default)]
pub struct ArkAccessDeniedReasons;

impl ArkAccessDeniedReasons {
    /// The provider authenticated them, but they hold no access to this client.
    pub const NO_APP_ACCESS: &'static str = "no_app_access";
    /// They are signed in here, but a claim guard refused the page they asked for.
    pub const FORBIDDEN: &'static str = "forbidden";
}

/// The account that was refused, as recorded when the denial happened. Field names match the .NET
/// class (`subject`, `email`, `name`, `reason`, `return_url`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArkDeniedAccount {
    pub subject: Option<String>,
    pub email: Option<String>,
    pub name: Option<String>,
    pub reason: Option<String>,
    pub return_url: Option<String>,
}

/// What the request a hook runs in looked like. The .NET hooks get the whole `HttpContext`; these
/// are the parts a hook reads.
#[derive(Debug, Clone, Default)]
pub struct ArkRequestInfo {
    pub method: http::Method,
    pub uri: http::Uri,
    pub headers: http::HeaderMap,
}

impl ArkRequestInfo {
    /// A request cookie by name.
    pub fn cookie(&self, name: &str) -> Option<String> {
        crate::access::endpoints::read_cookie(&self.headers, name)
    }
}

/// Values one hook leaves for the next within the same request — what kaira-kg keeps in
/// `HttpContext.Items` to carry its refusal wording from the evaluation to the denial.
#[derive(Debug, Clone, Default)]
pub struct ArkItems(Arc<Mutex<HashMap<String, String>>>);

impl ArkItems {
    pub fn set(&self, key: impl Into<String>, value: impl Into<String>) {
        if let Ok(mut items) = self.0.lock() {
            items.insert(key.into(), value.into());
        }
    }

    pub fn get(&self, key: &str) -> Option<String> {
        self.0.lock().ok().and_then(|items| items.get(key).cloned())
    }
}

/// The decision the library is about to make about a completed sign-in (or a refresh).
#[derive(Debug, Clone)]
pub struct ArkAccessEvaluationContext {
    /// Who the provider authenticated. `None` only when the sign-in produced no identity.
    pub principal: Option<ArkUser>,
    /// The authorization claims the provider issued for this client.
    pub ark_claims: Vec<String>,
    /// What the configured rules concluded, before your handler ran.
    pub allowed_by_configuration: bool,
    /// The token set, for a rule that needs the access token itself.
    pub tokens: Option<TokenSet>,
    /// `true` at the callback, `false` when asked again on a token refresh.
    pub at_sign_in: bool,
    pub request: ArkRequestInfo,
    pub items: ArkItems,
}

/// What the library knows about a denial. Handed to [`ArkClientEvents::on_access_denied`], which
/// hands it back: set `handled` and `response` to send your own answer, or add headers (a cookie
/// of your own) to the library's redirect with `response_headers`.
#[derive(Debug, Clone)]
pub struct ArkAccessDeniedContext {
    /// One of [`ArkAccessDeniedReasons`].
    pub reason: String,
    pub subject: Option<String>,
    pub email: Option<String>,
    pub name: Option<String>,
    /// The authorization claims the provider did issue — empty in the usual case.
    pub ark_claims: Vec<String>,
    /// Where the user was trying to go: for a refused sign-in, the return target of the challenge.
    pub return_url: Option<String>,
    pub request: ArkRequestInfo,
    pub items: ArkItems,
    /// Set to keep the library from redirecting — `response` is sent instead.
    pub handled: bool,
    pub response: Option<ArkResponse>,
    /// Added to the library's redirect when not `handled`.
    pub response_headers: http::HeaderMap,
}

/// The entitlement hook: return `true` to let the sign-in complete.
pub type ArkEvaluateAccessHandler =
    Arc<dyn Fn(ArkAccessEvaluationContext) -> BoxFuture<'static, bool> + Send + Sync>;

/// The denial hook: gets the context and gives it back, changed as it likes.
pub type ArkAccessDeniedHandler =
    Arc<dyn Fn(ArkAccessDeniedContext) -> BoxFuture<'static, ArkAccessDeniedContext> + Send + Sync>;

/// Hooks for hosts that need more than configuration. All are optional — the .NET
/// `ArkClientEvents`.
#[derive(Clone, Default)]
pub struct ArkClientEvents {
    /// Decide entitlement yourself — a group claim, a licence lookup, a row in your own database.
    /// Replaces `require_ark_claims`, which it is told the answer of
    /// (`allowed_by_configuration`). Asked at the callback, before any session cookie is written,
    /// and again each time the session's tokens are refreshed; there, `false` ends the session.
    pub on_evaluate_access: Option<ArkEvaluateAccessHandler>,

    /// Called before the user is redirected to the access-denied page. Log it, raise a
    /// request-access ticket, or write your own response.
    pub on_access_denied: Option<ArkAccessDeniedHandler>,
}

impl std::fmt::Debug for ArkClientEvents {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArkClientEvents")
            .field("on_evaluate_access", &self.on_evaluate_access.is_some())
            .field("on_access_denied", &self.on_access_denied.is_some())
            .finish()
    }
}

impl ArkClientEvents {
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`on_evaluate_access`](Self::on_evaluate_access) from an async closure.
    pub fn on_evaluate_access<F, Fut>(mut self, handler: F) -> Self
    where
        F: Fn(ArkAccessEvaluationContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = bool> + Send + 'static,
    {
        self.on_evaluate_access = Some(Arc::new(move |ctx| Box::pin(handler(ctx))));
        self
    }

    /// Sets [`on_access_denied`](Self::on_access_denied) from an async closure.
    pub fn on_access_denied<F, Fut>(mut self, handler: F) -> Self
    where
        F: Fn(ArkAccessDeniedContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ArkAccessDeniedContext> + Send + 'static,
    {
        self.on_access_denied = Some(Arc::new(move |ctx| Box::pin(handler(ctx))));
        self
    }
}

/// The authorization-request parameters a challenge carries — the .NET `AuthenticationProperties`
/// with the `ark:prompt` / `ark:login_hint` / `ark:max_age` items.
///
/// Without `prompt=login` the provider answers the challenge from the session it already has, and
/// the wrong person is signed in again.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArkChallengeProperties {
    /// Where to land after the sign-in: a local path. The .NET `RedirectUri`.
    pub redirect_uri: Option<String>,
    pub prompt: Option<String>,
    pub login_hint: Option<String>,
    pub max_age: Option<i64>,
}

impl ArkChallengeProperties {
    pub const PROMPT_ITEM: &'static str = "ark:prompt";
    pub const LOGIN_HINT_ITEM: &'static str = "ark:login_hint";
    pub const MAX_AGE_ITEM: &'static str = "ark:max_age";

    /// An ordinary challenge that returns to `redirect_uri`.
    pub fn new(redirect_uri: impl Into<String>) -> Self {
        Self {
            redirect_uri: Some(redirect_uri.into()),
            ..Self::default()
        }
    }

    /// A challenge that refuses to be answered by the existing session: `prompt=login` makes the
    /// provider draw the sign-in form even though its cookie is still valid.
    pub fn switch_user(
        return_url: Option<&str>,
        login_hint: Option<&str>,
        prompt: Option<&str>,
    ) -> Self {
        Self {
            redirect_uri: Some(return_url.unwrap_or("/").to_string()),
            prompt: Some(
                prompt
                    .filter(|p| !p.trim().is_empty())
                    .unwrap_or("login")
                    .to_string(),
            ),
            login_hint: login_hint
                .filter(|h| !h.trim().is_empty())
                .map(str::to_string),
            max_age: None,
        }
    }

    /// Asks the provider for its account picker. Providers without one fall back to the sign-in
    /// form.
    pub fn select_account(return_url: Option<&str>) -> Self {
        Self::switch_user(return_url, None, Some("select_account"))
    }

    pub fn with_ark_prompt(mut self, prompt: impl Into<String>) -> Self {
        self.prompt = Some(prompt.into());
        self
    }

    pub fn with_ark_login_hint(mut self, login_hint: impl Into<String>) -> Self {
        self.login_hint = Some(login_hint.into());
        self
    }

    /// Adds `max_age`. Zero is a second way of saying "authenticate again now", useful against a
    /// provider that ignores `prompt`. The ID token's `auth_time` is then checked against it.
    pub fn with_ark_max_age(mut self, seconds: i64) -> Self {
        self.max_age = Some(seconds);
        self
    }
}
