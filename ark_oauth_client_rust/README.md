# ark-oauth-client (Rust)

The OAuth 2.1 / OpenID Connect client for **Rust** applications talking to an
[ARK Identity Server](../README.md) — the Rust sibling of the
[`Ark.oAuth.Client`](../Ark.oAuth.Oidc/Ark.oAuth.Client) NuGet package, the
[Python](../ark_oauth_client_py) and the [Node](../ark_oauth_client_nodejs) clients. All four carry
the **same version number** and the same names wherever the language allows, so an integration
written in one translates almost line for line into another.

There is one URL to configure — the issuer, `{BaseUrl}/{TenantId}`. Endpoints, signing keys and
capabilities are read from the provider's discovery document, so the application does not have to be
redeployed when a key rotates or an endpoint moves.

```bash
cargo add ark-oauth-client --features axum     # drop the feature for a CLI, a worker or another framework
```

The core has no web framework in it; the `axum` feature (axum 0.8, tokio) adds the sign-in,
callback, sign-out and account-switch endpoints, the `ArkRequest` / `ArkUser` extractors and the
claim guards. HTTP is `reqwest` with rustls, and every signature, digest and cipher is `ring`.

---

## Contents

- [Quick start](#quick-start)
- [What it implements](#what-it-implements)
- [Configuration: two settings](#configuration-two-settings)
- [Live settings](#live-settings)
- [The axum integration](#the-axum-integration)
- [When the application's own session is authoritative (the kaira-kg flow)](#when-the-applications-own-session-is-authoritative-the-kaira-kg-flow)
- [Account switching on a shared browser](#account-switching-on-a-shared-browser)
- [Sessions and cookies](#sessions-and-cookies)
- [The non-browser flows](#the-non-browser-flows)
- [Using the client directly](#using-the-client-directly)
- [Checking the setup](#checking-the-setup)
- [Errors](#errors)
- [Four things that cost real time](#four-things-that-cost-real-time)
- [Coming from the .NET or Python package](#coming-from-the-net-or-python-package)
- [Development](#development)

---

## Quick start

```rust
use ark_oauth_client::axum::{ArkAxum, ArkAxumOptions, ArkUser};
use ark_oauth_client::{ArkAuthConfig, ArkLiveSettings};
use axum::{Router, routing::get};

let settings = ArkLiveSettings::new(ArkAuthConfig::new(
    "https://idp.example.com/my_idp",   // {BaseUrl}/{TenantId}
    "my-app",
));
let ark = ArkAxum::new(settings.clone(), ArkAxumOptions::with_secret(std::env::var("ARK_SESSION_SECRET")?))?;

let app = Router::new()
    .route("/", get(|user: Option<ArkUser>| async move {
        match user {
            Some(user) => format!("Hello {}", user.name().unwrap_or_default()),
            None => r#"<a href="/login">Sign in</a>"#.to_string(),
        }
    }))
    .route("/billing", get(|| async { "billing" })
        .route_layer(ark.require_claims(["billing.admin"])))   // Ark claims, not scopes
    .layer(ark.layer());
```

That is the whole integration. `/login`, `/signin-oidc`, `/signout-callback-oidc` and `/logout` are
served by the layer, along with the account-switch endpoints. Authorization code + PKCE, `state`,
`nonce`, `iss`, `at_hash`, JWKS rotation, silent token refresh and sign-out are handled underneath.
A confidential client sets `client_secret` in the settings — from the environment or the
application's secret store, never from a tracked file.

---

## What it implements

| Specification | What the client does |
|---|---|
| OpenID Connect Discovery 1.0 | Reads and caches `/.well-known/openid-configuration` per authority; refuses a document whose `issuer` is not the configured authority |
| RFC 8414 metadata | Falls back to the `oauth-authorization-server` spelling on a 404 |
| Authorization code (RFC 6749) | The only interactive flow; implicit and hybrid are gone in OAuth 2.1 |
| PKCE (RFC 7636) | Always sent, `S256` only, verifier from the OS CSPRNG |
| OpenID Connect Core 1.0 | ID token verification: signature, `iss`, `aud`, `azp`, `exp`, `nbf`, `iat` (60 s skew), `nonce`, `at_hash`, `c_hash`, `auth_time`/`max_age` |
| RFC 7517 JWKS | Cached, refetched on an unseen `kid`, rate-limited, with a negative cache — a two-phase key rotation needs no restart |
| RFC 9207 `iss` | Checked on every authorization response; a missing one is refused when the provider advertises it |
| RFC 9068 access tokens | `typ: at+jwt` enforced when an API verifies a token, so an ID token cannot stand in for one |
| Refresh (RFC 6749 §6) | Rotation-aware, one refresh per session at a time, a new ID token about another subject refused, the access gate asked again |
| Client credentials | `ArkClientCredentials` (cached per authority, client, credential and scope) and `ArkOAuthClient::client_credentials` |
| Revocation (RFC 7009) | Called on sign-out, on a switch and on a refused sign-in, so the refresh-token family really ends |
| RP-Initiated Logout 1.0 | `id_token_hint`, `post_logout_redirect_uri` (the signed-out callback) and `state`, checked on the way back |
| Dynamic registration (RFC 7591/7592) | Register, read and delete — what the Ark server serves |
| Client authentication | `client_secret_post` (the default with a secret, as the .NET handler sends), `client_secret_basic`, `none` |

Ark's per-user-per-client authorization claims (`ark_claims` in the access token) are surfaced as
`ArkUser::ark_claims`, and are what `require_claims` checks.

---

## Configuration: two settings

Only two are ever required: the **authority** (the issuer, `{BaseUrl}/{TenantId}`) and the
**client id**. Everything else has the default every port shares.

`ArkAuthConfig` is the .NET `ark_oauth_client` section, field for field in snake_case.
`ArkAuthConfig::from_mapping` binds an existing `appsettings.json` unchanged — `Authority`,
`authority` and `auth_server_url`/`AuthServerUrl` + `TenantId` all work, and keys this crate does not
know land in `extra` for the application to read.

```rust
let section: serde_json::Value = serde_json::from_str(&std::fs::read_to_string("appsettings.json")?)?;
let config = ark_oauth_client::ArkAuthConfig::from_mapping(&section)?;   // the whole file or the section
```

| Setting | Default | |
|---|---|---|
| `authority` | — | Or `auth_server_url` + `tenant_id`, joined |
| `client_id` | — | |
| `client_secret` | none | Confidential clients only; environment or secret store |
| `token_endpoint_auth_method` | `client_secret_post` with a secret, else `none` | Must be what the client is registered for |
| `scopes` | `openid profile email offline_access` | A whitelist on the client record |
| `callback_path` / `signed_out_callback_path` | `/signin-oidc` / `/signout-callback-oidc` | Register both, byte for byte |
| `redirect_uri` | `{origin}{callback_path}` | An absolute override, e.g. behind a proxy that rewrites the host |
| `signed_out_redirect_uri` | `/` | Where a sign-out lands with no target of its own |
| `auth_error_path` | `/` | A failed callback lands here with `?auth_error=…` |
| `login_path` / `logout_path` | `/login` / `/logout` | Empty turns the endpoint off |
| `cookie_name` / `domain` | `ark_auth` / host-only | |
| `expire_mins` | 480 | Session lifetime |
| `require_https_metadata` | true | Only ever false for a plain-http provider in development; loopback is always allowed |
| `account_switch` | see below | The .NET `AccountSwitch` section |

The session secret is not part of the section: it is `ArkAxumOptions::secret` (16+ characters, the
same on every instance).

---

## Live settings

Nothing is captured at startup. The integration, `ArkClientCredentials`, `ArkRegistration` and
`ArkSetupProbe` ask an `ArkSettingsSource` for the current section on **every** use. That is what an
Identity provider screen needs: change the authority, the client id, the client secret or the
machine credential, and the next request uses them — no restart, no re-binding of a handler.

```rust
let settings = ArkLiveSettings::new(placeholder_config());   // valid placeholders while SSO is not set up
let ark = ArkAxum::new(settings.clone(), options)?;
// ... later, when the operator saves the screen:
settings.update(|c| {
    c.authority = Some("https://idp.example.com/ams".into());
    c.client_id = "kg-laptop".into();
    c.client_secret = Some(secret_from_the_registration);
});
```

`ArkSettingsSource` is implemented for `ArkLiveSettings`, `Arc<ArcSwap<ArkAuthConfig>>`, a fixed
`ArkAuthConfig`, and `ArkSettingsFn(|| …)` around a closure that projects the application's own
options type. Ordinary requests never touch the provider, so placeholders cost nothing until somebody
starts a sign-in. A session made under one authority or client id is dropped when either changes.

---

## The axum integration

`ark.layer()` serves these paths — read from the live settings, so they can change too — and puts an
`ArkRequest` on every other request:

| Path (default) | |
|---|---|
| `login_path` (`/login`) | Starts a sign-in: `/login?returnTo=/somewhere` |
| `callback_path` (`/signin-oidc`) | The authorization response: `state`, `iss`, code + PKCE, ID token, the access gate, the session |
| `signed_out_callback_path` (`/signout-callback-oidc`) | Back from the provider's logout |
| `logout_path` (`/logout`) | Signs out here and at the provider; a cross-site request gets a confirmation page |
| `account_switch.access_denied_path` (`/ark/no-access`) | The built-in access-denied page |
| `account_switch.switch_user_path` (`/ark/switch-user`) | POST, same origin: sign in as a different user |
| `account_switch.sign_out_path` (`/ark/sign-out`) | POST, same origin: sign out completely |

**Never add a route of your own at one of these paths** — the layer answers first.

`ArkRequest` is Python's `current_ark`. Take it as a handler argument:

| | |
|---|---|
| `user().await` / `is_authenticated().await` | The signed-in `ArkUser`, after a silent refresh when the access token was about to expire |
| `access_token().await`, `id_token()`, `refresh_token()`, `authorization_header()` | Read per request, never cache: the integration refreshes underneath you |
| `challenge(ArkChallengeProperties).await` | Starts a sign-in — `Challenge(props, ArkOidcClient.OidcScheme)` |
| `switch_user(return_url, login_hint).await` | `ArkSwitchUserAsync` |
| `sign_out_everywhere(return_url).await` / `sign_out_locally(...)` | `ArkSignOutEverywhereAsync` / `ArkSignOutLocallyAsync` |
| `denied_account()` | `HttpContext.ArkDeniedAccount()` |
| `redirect_uri()`, `post_logout_redirect_uri()`, `setup_model().await` | What to register, and the diagnostics |

The methods that start or end a sign-in return the `Response` to send, cookies included; append your
own headers to it if you need to.

`ArkUser` is also an extractor: a browser with nobody signed in is sent to `login_path?returnTo=…`,
an API call gets 401 with an RFC 6750 challenge. Take `Option<ArkUser>` for a page that works either
way. `ark.require_claims([...])`, `ark.require_scopes([...])` and `ark.require_auth(claims, scopes)`
are route layers; a signed-in user missing a claim gets the access-denied page (browser) or 403
`insufficient_scope` (API).

`add_ark_oidc_client(router, settings, options)` does `ArkAxum::new` and `.layer(...)` in one call
and hands both back, as the Python function of the same name does.

---

## When the application's own session is authoritative (the kaira-kg flow)

Many Ark applications keep their own cookie and use SSO only to learn *who* someone is. The
membership, the tenant and the role live in the application's database. The flow is natural here:

```rust
use ark_oauth_client::axum::{ArkAxum, ArkAxumOptions, ArkRequest};
use ark_oauth_client::{ArkChallengeProperties, ArkClientEvents, ArkLiveSettings};

// 1. Live settings, and the entitlement rule from the app's own database.
let settings = ArkLiveSettings::new(idp_settings_from_disk());     // AccessDeniedPath = /Auth/Login, ServeDefaultPage = false
let events = ArkClientEvents::new()
    .on_evaluate_access({
        let db = db.clone();
        move |ctx| {
            let db = db.clone();
            async move {
                let Some(user) = ctx.principal else { return false };
                match db.resolve_membership(user.subject(), user.preferred_username()).await {
                    Ok(_) => true,
                    Err(refusal) => { ctx.items.set("refusal", refusal); false }   // read again below
                }
            }
        }
    })
    .on_access_denied(|mut ctx| async move {
        // Leave the library's redirect alone; add the app's own wording as a cookie of its own.
        let message = ctx.items.get("refusal").unwrap_or_default();
        ctx.response_headers.append(axum::http::header::SET_COOKIE, flash_cookie(&message));
        ctx
    });
let ark = ArkAxum::new(settings.clone(), ArkAxumOptions { events, ..ArkAxumOptions::with_secret(secret) })?;

// 2. /Auth/ExternalLogin: enter SSO deliberately, coming back to the app's own callback action.
async fn external_login(ark: ArkRequest, Query(q): Query<Next>) -> Response {
    ark.challenge(ArkChallengeProperties::new(format!("/Auth/ExternalCallback?returnUrl={}", enc(&q.next)))).await
}

// 3. The library handles /signin-oidc: state, nonce, PKCE, the ID token, then the evaluate hook.
//    A refusal is taken there, before any session cookie is written, and lands on
//    AccessDeniedPath?returnUrl=… with the refused account in the ark_denied cookie.

// 4. /Auth/ExternalCallback: the validated principal, then the app's own cookie.
async fn external_callback(ark: ArkRequest, Query(q): Query<Next>) -> Response {
    let Some(user) = ark.user().await else { return Redirect::to("/Auth/Login").into_response() };
    sign_in_with_own_cookie(&user, &q.next).await        // sub, preferred_username, email, name, ark_claims
}

// 5. "Sign in as a different user" after a refusal: prompt=login, back through the callback.
async fn switch_account(ark: ArkRequest) -> Response {
    let leaving = ark.denied_account();                  // who was refused, for the audit trail
    ark.switch_user(Some("/Auth/ExternalCallback?fresh=1"), None).await
}

// 6. Logout: the app's own cookie, then both Ark sessions (id_token_hint at the provider).
async fn logout(ark: ArkRequest) -> Response {
    with_own_cookie_cleared(ark.sign_out_everywhere(Some("/Auth/Login")).await)
}
```

The Ark session stays beside the application's own cookie: it carries the `id_token` handed back as
`id_token_hint` at sign-out, and nothing authorises on it.

Registering the app itself (RFC 7591) with the machine credential, and keeping what the provider
returns once:

```rust
let machine = ark.client_credentials()
    .get_token(&machine_client_id, &machine_secret, &["client.register"], None).await;   // or an InitialAccessToken
let result = ark.registration().register(&serde_json::json!({
    "client_id": "kg-laptop",                         // {prefix}-{suffix}; Ark 2.1+ honours it
    "client_name": "KG-RAG (kg-laptop)",
    "redirect_uris": [ark_request.redirect_uri()],
    "post_logout_redirect_uris": [ark_request.post_logout_redirect_uri()],
    "grant_types": ["authorization_code", "refresh_token"],
    "token_endpoint_auth_method": "client_secret_post",
    "scope": "openid profile email offline_access",
}), machine.access_token.as_deref(), None).await;
// result.client_secret and result.registration_access_token are shown ONCE: persist them, then
// settings.update(...) — and delete the superseded registration with ark.registration().delete(...).
```

---

## Account switching on a shared browser

Single sign-on is a property of the browser. Once one person signs in to any client, the provider's
session answers every other client's authorize request silently, so the next person at the keyboard
is signed in as the previous one and every page answers "no access" — with no way out, because the
sign-in link returns to the same session.

The fix ships **off by default**, as in every port:

```rust
config.account_switch.require_ark_claims = true;
config.account_switch.required_claims = vec!["billing.admin".into()];   // always set this with require_ark_claims
config.account_switch.app_display_name = Some("Billing".into());
```

With it on (or with an `on_evaluate_access` hook), the entitlement check moves to the callback: no
session is written for an account that cannot use the application, and the built-in page names the
account and offers **Sign in as a different user** (`prompt=login`) and **Sign out completely**. It
is asked again on every token refresh, so an account that loses its access loses its session.

`ArkAccountSwitchOptions` is the .NET `AccountSwitch` section: `enabled`, `auto_register_endpoints`,
`require_ark_claims`, `required_claims`, `access_denied_path`, `switch_user_path`, `sign_out_path`,
`serve_default_page`, `app_display_name`, `show_signed_in_account`, `allow_full_sign_out`,
`end_provider_session_on_switch` (a full RP logout on switch — right for a kiosk), `prompt`,
`home_path`, `support_url`, `support_email`. Point `access_denied_path` at your own page with
`serve_default_page = false` to take the UI over; `ArkRequest::denied_account()` gives it the same
information and the two POST endpoints keep working.

---

## Sessions and cookies

The browser never holds a token. It holds:

| Cookie | What | Lifetime |
|---|---|---|
| `ark_auth` | A signed session id; the tokens are in the `SessionStore` | `expire_mins` |
| `ark_correlation.<hash>` | `state`, `nonce`, the PKCE verifier and the return target, AES-256-GCM sealed, `Path={callback_path}` | 10 minutes, spent at the callback |
| `ark_denied` | The refused account, sealed, for the access-denied page | 5 minutes, spent on read |
| `ark_signout` | The sign-out `state` and return target, sealed, `Path={signed_out_callback_path}` | 10 minutes |

All are `HttpOnly; SameSite=Lax`. They are `Secure` unless the request reached a **loopback** host
over plain http (`CookieSecure::Auto`): the .NET client marks its correlation cookies `Secure` even
on `http://localhost`, and a scripted browser then drops them and every sign-in fails to correlate.
Every other host is always `Secure`. `CookieSecure::Always` / `Never` override it.

The default `MemorySessionStore` is one process, lost on restart. For more than one instance pass
`ArkAxumOptions::store` — anything implementing the four async methods of `SessionStore`
(`get`, `set`, `destroy`, `touch`) over JSON values, e.g. Redis or a database table. Refreshes of one
session are serialised within a process; across instances with rotation on, use sticky sessions, as
in the other ports.

---

## The non-browser flows

`ArkClientCredentials` and `ArkRegistration` are the .NET classes of the same names. Both read the
authority from the live settings on every call (or take one per call), refuse plain http off
loopback, check the discovery issuer before sending a secret, and never return `Err`: the outcome,
success or failure, is in the result with the redacted request and the raw response.

```rust
let credentials = ArkClientCredentials::new(settings.clone());
let token = credentials.get_token("ams_machine", &secret, &["client.register"], None).await;   // cached
let fresh = credentials.request_token("ams_machine", &secret, &["client.register"], None).await; // not cached: a "Test" button
if !token.succeeded() { eprintln!("{:?}: {:?}", token.error, token.error_description); }

let registration = ArkRegistration::new(settings.clone());
let created = registration.register(&metadata, token.access_token.as_deref(), None).await;
let read    = registration.read("kg-laptop", &registration_access_token, None).await;
let deleted = registration.delete("kg-laptop", &registration_access_token, None).await;
```

Like the .NET class, `ArkClientCredentials` authenticates with `client_secret_post`. For a client
registered another way, use `ArkOAuthClient::client_credentials`, which applies the configured method.

---

## Using the client directly

`ArkOAuthClient` is the whole protocol without a web framework — for a CLI, a worker, or another
framework's handlers:

```rust
let client = ArkOAuthClient::new(ArkOptions {
    authority: "https://idp.example.com/my_idp".into(),
    client_id: "my-app".into(),
    client_secret: std::env::var("ARK_CLIENT_SECRET").ok(),
    redirect_uri: Some("https://app.example.com/signin-oidc".into()),
    ..Default::default()
})?;

// 1. Starting a sign-in: store `tx` server-side (or sealed); send the browser to tx.url.
let tx = client.create_authorization_url(AuthorizationUrlOptions::default()).await?;
// 2. On the callback: state, iss, code + PKCE, ID token (nonce, at_hash, c_hash) — all checked.
let tokens = client.handle_callback(&ArkOAuthClient::read_callback_params(&callback_url), &tx, None).await?;
// Later:
let tokens = client.refresh(tokens.refresh_token.as_deref().unwrap(), RefreshOptions::default()).await?;
let url = client.end_session_url(EndSessionOptions { id_token_hint: tokens.id_token.clone(), ..Default::default() }).await?;
```

Also: `client_credentials`, `user_info`, `revoke`, `verify_id_token`, `verify_access_token` (for an
API: `at+jwt`, the published audience, scopes and `ark_claims`), `register_client` /
`read_registration` / `delete_registration`, and `check_setup`.

---

## Checking the setup

```rust
let report = client.check_setup(Some("https://app.example.com")).await;   // JSON: problems[], signing keys, provider
let model = ark_request.setup_model().await;                             // ArkSetupModel, the .NET shape
```

Both report an issuer mismatch, a scope the tenant does not publish, a missing `S256`, and the exact
redirect URIs to register.

---

## Errors

Every fallible core call returns `ArkResult<T>` = `Result<T, ArkError>`:

| Variant | Meaning |
|---|---|
| `ArkError::Config` | Misconfigured — caught at construction wherever possible |
| `ArkError::OAuth` | The server refused (`error`, `error_description`, `status`, `endpoint`); `err.oauth_error()` is the RFC 6749 code |
| `ArkError::Token` | A token failed validation; `err.claim()` names the claim. Never retry |
| `ArkError::Callback` | The authorization response cannot be tied to a request this client started (CSRF or mix-up) |
| `ArkError::Network` | Nothing came back |

In the axum integration a failed callback redirects to `auth_error_path?auth_error=<message>`, as the
.NET client does.

---

## Four things that cost real time

These apply in every language, and are behind most "it just says the password is wrong":

1. **Register the user against the client.** Ark maps users to clients explicitly. With no mapping,
   sign-in fails with something that reads exactly like a wrong password.
2. **Redirect URIs are matched byte for byte, and both must be registered**: the sign-in callback
   (`{origin}/signin-oidc`) and the sign-out callback (`{origin}/signout-callback-oidc`). Scheme,
   host, port and path; no wildcards. `ArkRequest::redirect_uri()` and `post_logout_redirect_uri()`
   print exactly what is sent.
3. **Scopes on a client record are a whitelist.** An unregistered scope is rejected, not dropped.
   `offline_access` is what produces a refresh token.
4. **On a shared browser, SSO signs the next person in as the previous one**, with no way off the
   resulting "no access" page. Turn on `account_switch.require_ark_claims` (with `required_claims`)
   or an `on_evaluate_access` hook; the switch with `prompt=login` ships with it.

---

## Coming from the .NET or Python package

| .NET | Python | Rust |
|---|---|---|
| `AddArkOidcClient(configuration, o => …)` | `add_ark_oidc_client(app, config)` | `ArkAxum::new(settings, options)` + `.layer(ark.layer())`, or `add_ark_oidc_client(router, settings, options)` |
| `ark_oauth_client` section / `ArkAuthConfig` | `ArkAuthConfig.from_mapping` | `ArkAuthConfig::from_mapping` |
| `IOptionsMonitor` + `LiveArkOidcOptionsSetup` | — | `ArkSettingsSource` / `ArkLiveSettings` |
| `o.Events.OnEvaluateAccess` / `OnAccessDenied` | `events.on_evaluate_access` / `on_access_denied` | `ArkClientEvents::on_evaluate_access` / `on_access_denied` |
| `Challenge(props, ArkOidcClient.OidcScheme)` | `auth.login(...)` | `ArkRequest::challenge(props)` |
| `HttpContext.ArkSwitchUserAsync(returnUrl)` | `ark_switch_user(return_url)` | `ArkRequest::switch_user(return_url, login_hint)` |
| `HttpContext.ArkSignOutEverywhereAsync(...)` | `ark_sign_out_everywhere(...)` | `ArkRequest::sign_out_everywhere(...)` |
| `HttpContext.ArkDeniedAccount()` | `ark_denied_account()` | `ArkRequest::denied_account()` |
| `[Authorize(Roles = "billing.admin")]` | `@auth.require_claims("billing.admin")` | `.route_layer(ark.require_claims(["billing.admin"]))` |
| `HttpContext.GetArkAccessTokenAsync()` | `current_ark.access_token()` | `ArkRequest::access_token().await` |
| `ArkClientCredentials.GetTokenAsync` / `RequestTokenAsync` | `get_token` / `request_token` | `get_token` / `request_token` |
| `ArkRegistration.RegisterAsync` / `ReadAsync` / `DeleteAsync` | `register` / `read` / `delete` | `register` / `read` / `delete` |
| `ArkSetupProbe.ProbeAsync` | `auth.setup_model()` | `ArkRequest::setup_model()` / `ArkSetupProbe::probe` |

Where this port differs on purpose:

- **Tokens live in a server-side store**, as in the Python and Node ports, not in an encrypted
  cookie as in .NET. The browser holds a signed session id.
- **Cookies are not `Secure` on plain-http loopback**, so local development and scripted browsers
  work; everywhere else they are.
- **`/signout-callback-oidc` validates the `state`** it sends to the provider and otherwise lands on
  `signed_out_redirect_uri`, as .NET does; Python's Flask integration returns to `/` instead.
- **The refresh token is revoked** on sign-out, on a switch and on a refused sign-in (Python and Node
  do; .NET drops the cookie and ends the provider session).
- Not yet ported: `private_key_jwt` (refused at construction), PAR, the device grant, introspection,
  token exchange and the agent-to-agent helpers, back-channel logout, `response_mode=form_post`,
  and an RFC 7592 update (the Ark server does not serve one either).

---

## Development

```bash
cargo test --all-features                       # unit tests, the fake provider, the axum flow, the doctest
cargo clippy --all-features --all-targets -- -D warnings
cargo fmt --check
```

The tests run fully offline against a fake Ark provider (`tests/common/mod.rs`) on `127.0.0.1`,
which signs with RSA keys generated in the test and mirrors the real server's wire behaviour:
discovery, a rotating JWKS, `iss` on the authorization response, `at+jwt` access tokens with
`ark_claims`, `at_hash`/`c_hash`, refresh rotation with replay detection, scopes as a whitelist,
redirect URIs byte for byte, and registration behind a `client.register` token. Never point the
tests at a real IdP.

Releases: [`cargo_deploy.txt`](cargo_deploy.txt). The version is changed with
`scripts/version.sh set` / `stamp`, never by hand: it keeps all the ports on one number.

## Licence

MIT — see [LICENSE](LICENSE).
