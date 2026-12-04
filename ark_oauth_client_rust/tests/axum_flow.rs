//! The axum integration end to end: an app in-process, a browser with a cookie jar, and the fake
//! provider on 127.0.0.1. The kaira-kg flow is the model: the app keeps its own session, enters SSO
//! deliberately from `/Auth/ExternalLogin`, decides access from its own data in the evaluate hook,
//! and signs in with its own cookie once the library hands it the validated principal.

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ark_oauth_client::axum::{ArkAxum, ArkAxumOptions, ArkRequest, add_ark_oidc_client};
use ark_oauth_client::{
    ArkAuthConfig, ArkChallengeProperties, ArkClientEvents, ArkDeniedAccount, ArkLiveSettings,
    ArkUser,
};
use axum::Router;
use axum::extract::Query;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use common::*;

struct TestApp {
    browser: Browser,
    ark: ArkAxum,
    settings: ArkLiveSettings,
}

fn config(idp: &FakeIdp) -> ArkAuthConfig {
    let mut config = ArkAuthConfig::new(idp.issuer.clone(), CLIENT_ID);
    config.client_secret = Some(CLIENT_SECRET.into());
    config.auth_error_path = Some("/Auth/Login".into());
    config
}

async fn me(user: ArkUser) -> Response {
    axum::Json(serde_json::json!({
        "name": user.name(),
        "email": user.email(),
        "username": user.preferred_username(),
        "department": user.claim("department"),
        "ark_claims": user.ark_claims,
    }))
    .into_response()
}

async fn maybe(user: Option<ArkUser>) -> String {
    user.and_then(|u| u.name())
        .unwrap_or_else(|| "nobody".into())
}

/// kaira-kg's `/Auth/ExternalLogin`: SSO is entered deliberately, and comes back to the app's own
/// callback action.
async fn external_login(ark: ArkRequest, Query(q): Query<HashMap<String, String>>) -> Response {
    let next = q.get("returnUrl").cloned().unwrap_or_else(|| "/".into());
    let encoded: String = url::form_urlencoded::byte_serialize(next.as_bytes()).collect();
    ark.challenge(ArkChallengeProperties::new(format!(
        "/Auth/ExternalCallback?returnUrl={encoded}"
    )))
    .await
}

/// kaira-kg's `/Auth/ExternalCallback`: the library has validated everything and run the gate; the
/// app reads the principal and signs in with its own cookie.
async fn external_callback(ark: ArkRequest, Query(q): Query<HashMap<String, String>>) -> Response {
    let Some(user) = ark.user().await else {
        return Redirect::to("/Auth/Login").into_response();
    };
    let next = q.get("returnUrl").cloned().unwrap_or_else(|| "/".into());
    let mut response = Redirect::to(&next).into_response();
    response.headers_mut().append(
        header::SET_COOKIE,
        format!(
            "app_session={}; Path=/; HttpOnly; SameSite=Lax",
            user.preferred_username().unwrap_or_default()
        )
        .parse()
        .unwrap(),
    );
    response
}

/// kaira-kg's `SwitchAccount`: who is being left comes from the library's denial record, then the
/// library's own switch with `prompt=login`, back through the app's callback with `fresh=1`.
async fn switch_account(ark: ArkRequest) -> Response {
    let denied: Option<ArkDeniedAccount> = ark.denied_account();
    let mut response = ark
        .switch_user(Some("/Auth/ExternalCallback?fresh=1"), None)
        .await;
    let leaving = denied
        .and_then(|d| d.email)
        .unwrap_or_else(|| "unknown".into());
    response
        .headers_mut()
        .insert("x-leaving", leaving.parse().unwrap());
    response
}

/// kaira-kg's `Logout`: the app's own cookie, then both Ark schemes.
async fn logout(ark: ArkRequest) -> Response {
    let mut response = ark.sign_out_everywhere(Some("/Auth/Login")).await;
    response.headers_mut().append(
        header::SET_COOKIE,
        "app_session=; Path=/; Max-Age=0".parse().unwrap(),
    );
    response
}

async fn token(ark: ArkRequest) -> String {
    ark.access_token().await.unwrap_or_else(|| "none".into())
}

fn build(
    idp: &FakeIdp,
    configure: impl FnOnce(&mut ArkAuthConfig),
    events: ArkClientEvents,
) -> TestApp {
    let mut cfg = config(idp);
    configure(&mut cfg);
    let settings = ArkLiveSettings::new(cfg);
    let ark = ArkAxum::new(
        settings.clone(),
        ArkAxumOptions {
            events,
            ..ArkAxumOptions::with_secret(SESSION_SECRET)
        },
    )
    .unwrap();
    let app = Router::new()
        .route("/", get(|| async { "home" }))
        .route("/me", get(me))
        .route(
            "/claims",
            get(|user: ArkUser| async move { axum::Json(user.claims) }),
        )
        .route("/maybe", get(maybe))
        .route("/token", get(token))
        .route(
            "/billing",
            get(|| async { "billing" }).route_layer(ark.require_claims(["billing.admin"])),
        )
        .route(
            "/payroll",
            get(|| async { "payroll" }).route_layer(ark.require_claims(["payroll.admin"])),
        )
        .route(
            "/Auth/Login",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                format!(
                    "login page {}",
                    q.get("auth_error").cloned().unwrap_or_default()
                )
            }),
        )
        .route("/Auth/ExternalLogin", get(external_login))
        .route("/Auth/ExternalCallback", get(external_callback))
        .route("/Auth/SwitchAccount", post(switch_account))
        .route("/Auth/Logout", post(logout))
        .layer(ark.layer());
    TestApp {
        browser: Browser::new(app),
        ark,
        settings,
    }
}

fn param(url: &str, name: &str) -> Option<String> {
    let query = url.split_once('?').map(|(_, q)| q).unwrap_or("");
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.to_string())
}

#[tokio::test]
async fn sign_in_through_the_login_path_and_read_the_user() {
    let idp = FakeIdp::start().await;
    let mut t = build(&idp, |_| {}, ArkClientEvents::new());

    let challenge = t.browser.get("/login?returnTo=/me").await;
    assert_eq!(challenge.status, StatusCode::FOUND);
    assert!(
        challenge
            .location()
            .starts_with(&format!("{}/oauth2/authorize?", idp.issuer))
    );
    let correlation = challenge
        .cookie("ark_correlation.")
        .expect("a correlation cookie");
    assert!(correlation.contains("Path=/signin-oidc"), "{correlation}");
    assert!(correlation.contains("HttpOnly") && correlation.contains("SameSite=Lax"));
    // On loopback over plain http the cookie is not Secure, so a scripted browser keeps it.
    assert!(!correlation.contains("Secure"), "{correlation}");
    assert_eq!(
        param(&challenge.location(), "redirect_uri").as_deref(),
        Some("http://127.0.0.1:3000/signin-oidc")
    );

    let landed = t.browser.through_provider(&idp, &challenge).await;
    assert_eq!(landed.status, StatusCode::FOUND, "{}", landed.body);
    assert_eq!(landed.location(), "/me");
    let session = landed.cookie("ark_auth=").expect("a session cookie");
    assert!(session.contains("HttpOnly") && !session.contains("Secure"));
    assert!(
        landed
            .set_cookies()
            .iter()
            .any(|c| c.starts_with("ark_correlation.") && c.contains("Max-Age=0")),
        "the correlation cookie is spent"
    );

    let page = t.browser.get("/me").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let body: serde_json::Value = serde_json::from_str(&page.body).unwrap();
    assert_eq!(body["name"], "Alice Example");
    assert_eq!(body["username"], "alice");
    assert_eq!(
        body["department"], "finance",
        "UserInfo claims are merged, as the .NET handler does"
    );
    assert_eq!(
        body["ark_claims"],
        serde_json::json!(["alice", "billing.admin"])
    );
    assert_eq!(t.browser.get("/maybe").await.body, "Alice Example");
}

#[tokio::test]
async fn cookies_are_secure_behind_https_on_a_real_host() {
    let idp = FakeIdp::start().await;
    let mut t = build(&idp, |_| {}, ArkClientEvents::new());
    t.browser.host = "app.example.com".into();
    t.browser.forwarded_proto = Some("https".into());

    let challenge = t.browser.get("/login").await;
    assert!(
        challenge
            .cookie("ark_correlation.")
            .unwrap()
            .contains("Secure")
    );
    assert_eq!(
        param(&challenge.location(), "redirect_uri").as_deref(),
        Some("https://app.example.com/signin-oidc"),
        "built from X-Forwarded-Proto, as behind Azure App Service"
    );
    let landed = t.browser.through_provider(&idp, &challenge).await;
    assert_eq!(landed.location(), "/");
    assert!(landed.cookie("ark_auth=").unwrap().contains("Secure"));
}

#[tokio::test]
async fn a_forged_state_or_a_lost_correlation_cookie_lands_on_the_auth_error_path() {
    let idp = FakeIdp::start().await;
    let mut t = build(&idp, |_| {}, ArkClientEvents::new());

    let challenge = t.browser.get("/login").await;
    let callback = idp.authorize(&challenge.location()).await;
    let forged = callback.replace(
        &format!("state={}", param(&callback, "state").unwrap()),
        "state=forged",
    );
    let page = t
        .browser
        .get(forged.strip_prefix("http://127.0.0.1:3000").unwrap())
        .await;
    assert_eq!(page.status, StatusCode::FOUND);
    assert!(
        page.location().starts_with("/Auth/Login?auth_error="),
        "{}",
        page.location()
    );
    assert!(page.cookie("ark_auth=").is_none());

    // The real callback, with the correlation cookie gone: nothing ties it to this browser.
    t.browser.jar.clear();
    let page = t
        .browser
        .get(callback.strip_prefix("http://127.0.0.1:3000").unwrap())
        .await;
    assert!(
        param(&page.location(), "auth_error")
            .unwrap()
            .contains("could not be matched")
    );
    assert!(
        idp.with(|s| s.token_requests.is_empty()),
        "no code was redeemed"
    );
}

#[tokio::test]
async fn the_kaira_flow_hands_the_principal_to_the_app() {
    let idp = FakeIdp::start().await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let events = ArkClientEvents::new().on_evaluate_access({
        let seen = seen.clone();
        move |ctx| {
            let seen = seen.clone();
            async move {
                let user = ctx.principal.as_ref().and_then(|p| p.preferred_username());
                seen.lock().unwrap().push((user.clone(), ctx.at_sign_in));
                // The app's own rule: a membership row in its own database.
                user.as_deref() == Some("alice")
            }
        }
    });
    let mut t = build(
        &idp,
        |c| {
            c.account_switch.access_denied_path = "/Auth/Login".into();
            c.account_switch.serve_default_page = false;
        },
        events,
    );

    let challenge = t.browser.get("/Auth/ExternalLogin?returnUrl=/dash").await;
    let landed = t.browser.through_provider(&idp, &challenge).await;
    assert_eq!(
        landed.location(),
        "/Auth/ExternalCallback?returnUrl=%2Fdash"
    );
    assert!(landed.cookie("ark_auth=").is_some());
    let signed_in = t.browser.get(&landed.location()).await;
    assert_eq!(signed_in.location(), "/dash");
    assert!(signed_in.cookie("app_session=alice").is_some());
    assert_eq!(
        *seen.lock().unwrap(),
        vec![(Some("alice".to_string()), true)]
    );
}

#[tokio::test]
async fn a_refusal_writes_no_session_and_the_switch_asks_for_the_sign_in_form() {
    let idp = FakeIdp::start().await;
    let denied_seen = Arc::new(Mutex::new(Vec::new()));
    let events = ArkClientEvents::new()
        .on_evaluate_access(|ctx| async move {
            ctx.items
                .set("refusal", "You have not been added to any client yet.");
            false
        })
        .on_access_denied({
            let denied_seen = denied_seen.clone();
            move |mut ctx| {
                let denied_seen = denied_seen.clone();
                async move {
                    denied_seen.lock().unwrap().push((
                        ctx.reason.clone(),
                        ctx.email.clone(),
                        ctx.return_url.clone(),
                    ));
                    // kaira-kg keeps its own wording for its sign-in screen, in a cookie of its own.
                    let message = ctx.items.get("refusal").unwrap_or_default();
                    let encoded: String =
                        url::form_urlencoded::byte_serialize(message.as_bytes()).collect();
                    ctx.response_headers.append(
                        header::SET_COOKIE,
                        format!("idp_error={encoded}; Path=/").parse().unwrap(),
                    );
                    ctx
                }
            }
        });
    let mut t = build(
        &idp,
        |c| {
            c.account_switch.require_ark_claims = true;
            c.account_switch.access_denied_path = "/Auth/Login".into();
            c.account_switch.serve_default_page = false;
        },
        events,
    );

    let challenge = t.browser.get("/Auth/ExternalLogin?returnUrl=/dash").await;
    let refused = t.browser.through_provider(&idp, &challenge).await;
    assert_eq!(refused.status, StatusCode::FOUND);
    assert_eq!(
        refused.location(),
        "/Auth/Login?returnUrl=%2FAuth%2FExternalCallback%3FreturnUrl%3D%252Fdash"
    );
    assert!(
        refused.cookie("ark_auth=").is_none(),
        "no session for a refused account"
    );
    assert!(
        refused
            .cookie("ark_denied=")
            .unwrap()
            .contains("Max-Age=300")
    );
    assert!(
        refused
            .cookie("idp_error=You+have+not+been+added")
            .is_some()
    );
    assert_eq!(
        *denied_seen.lock().unwrap(),
        vec![(
            "no_app_access".to_string(),
            Some("alice@example.com".to_string()),
            Some("/Auth/ExternalCallback?returnUrl=%2Fdash".to_string())
        )]
    );
    assert_eq!(
        idp.with(|s| s.revoked.len()),
        1,
        "the refused session's refresh token is revoked"
    );
    assert_eq!(t.browser.get("/maybe").await.body, "nobody");

    let switched = t
        .browser
        .post_form(
            "/Auth/SwitchAccount",
            &[],
            &[("origin", "http://127.0.0.1:3000")],
        )
        .await;
    assert_eq!(switched.headers["x-leaving"], "alice@example.com");
    assert_eq!(switched.status, StatusCode::FOUND);
    assert_eq!(
        param(&switched.location(), "prompt").as_deref(),
        Some("login")
    );
    assert!(
        switched
            .set_cookies()
            .iter()
            .any(|c| c.starts_with("ark_denied=") && c.contains("Max-Age=0"))
    );
}

#[tokio::test]
async fn the_built_in_page_names_the_account_and_its_buttons_work() {
    let idp = FakeIdp::start().await;
    let mut t = build(
        &idp,
        |c| {
            c.account_switch.require_ark_claims = true;
            c.account_switch.required_claims = vec!["payroll.admin".into()];
            c.account_switch.app_display_name = Some("Payroll".into());
        },
        ArkClientEvents::new(),
    );

    let refused = t.browser.sign_in(&idp, "/login?returnTo=/payroll").await;
    assert_eq!(refused.location(), "/ark/no-access?returnUrl=%2Fpayroll");
    let page = t.browser.get(&refused.location()).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    assert!(
        page.body
            .contains("You are signed in as <strong>alice@example.com</strong>")
    );
    assert!(page.body.contains("You do not have access to Payroll"));
    assert!(page.body.contains("action=\"/ark/switch-user\""));
    assert!(page.body.contains("name=\"returnUrl\" value=\"/payroll\""));
    assert!(page.body.contains(&format!(
        "ark-oauth-client (Rust) {}",
        ark_oauth_client::VERSION
    )));
    assert_eq!(page.headers[header::CACHE_CONTROL], "no-store, no-cache");

    assert_eq!(
        t.browser.get("/ark/switch-user").await.status,
        StatusCode::METHOD_NOT_ALLOWED
    );
    let cross = t
        .browser
        .post_form(
            "/ark/switch-user",
            &[("returnUrl", "/payroll")],
            &[("origin", "https://evil.example")],
        )
        .await;
    assert_eq!(cross.status, StatusCode::BAD_REQUEST);

    let switched = t
        .browser
        .post_form(
            "/ark/switch-user",
            &[("returnUrl", "/payroll"), ("login_hint", "bob")],
            &[("sec-fetch-site", "same-origin")],
        )
        .await;
    assert_eq!(switched.status, StatusCode::FOUND);
    let sent = idp.authorize(&switched.location()).await;
    assert!(sent.contains("/signin-oidc?"));
    let authorize = idp.last_authorize();
    assert_eq!(authorize["prompt"], "login");
    assert_eq!(authorize["login_hint"], "bob");
}

#[tokio::test]
async fn ending_the_provider_session_on_switch_is_a_full_logout() {
    let idp = FakeIdp::start().await;
    let mut t = build(
        &idp,
        |c| c.account_switch.end_provider_session_on_switch = true,
        ArkClientEvents::new(),
    );
    t.browser.sign_in(&idp, "/login").await;
    assert_eq!(t.browser.get("/maybe").await.body, "Alice Example");

    let switched = t
        .browser
        .post_form("/ark/switch-user", &[("returnUrl", "/billing")], &[])
        .await;
    assert!(
        switched
            .location()
            .starts_with(&format!("{}/oauth2/logout?", idp.issuer))
    );
    assert!(param(&switched.location(), "id_token_hint").is_some());
    assert_eq!(t.browser.get("/maybe").await.body, "nobody");
}

#[tokio::test]
async fn the_guard_redirects_browsers_and_answers_apis() {
    let idp = FakeIdp::start().await;
    let mut t = build(&idp, |_| {}, ArkClientEvents::new());

    let anonymous = t.browser.get("/billing").await;
    assert_eq!(anonymous.location(), "/login?returnTo=%2Fbilling");
    let api = t.browser.get_json("/billing").await;
    assert_eq!(api.status, StatusCode::UNAUTHORIZED);
    assert!(
        api.headers[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .contains("invalid_token")
    );

    let landed = t.browser.sign_in(&idp, &anonymous.location()).await;
    assert_eq!(landed.location(), "/billing");
    assert_eq!(t.browser.get("/billing").await.body, "billing");

    let forbidden = t.browser.get("/payroll").await;
    assert_eq!(forbidden.location(), "/ark/no-access?returnUrl=%2Fpayroll");
    let forbidden_api = t.browser.get_json("/payroll").await;
    assert_eq!(forbidden_api.status, StatusCode::FORBIDDEN);
    assert!(
        forbidden_api.headers[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .contains("insufficient_scope")
    );
}

#[tokio::test]
async fn signing_out_ends_both_sessions_and_comes_back_through_the_callback() {
    let idp = FakeIdp::start().await;
    let mut t = build(&idp, |_| {}, ArkClientEvents::new());
    t.browser.sign_in(&idp, "/login").await;

    let out = t
        .browser
        .post_form("/Auth/Logout", &[], &[("origin", "http://127.0.0.1:3000")])
        .await;
    let location = out.location();
    assert!(location.starts_with(&format!("{}/oauth2/logout?", idp.issuer)));
    assert!(
        param(&location, "id_token_hint").is_some(),
        "the provider is told whose session"
    );
    assert_eq!(
        param(&location, "post_logout_redirect_uri").as_deref(),
        Some("http://127.0.0.1:3000/signout-callback-oidc")
    );
    assert!(out.cookie("app_session=").is_some());
    assert_eq!(
        idp.with(|s| s.revoked.len()),
        1,
        "the refresh token family is revoked"
    );
    assert_eq!(t.browser.get("/maybe").await.body, "nobody");

    let back = idp.authorize(&location).await;
    let landed = t
        .browser
        .get(back.strip_prefix("http://127.0.0.1:3000").unwrap())
        .await;
    assert_eq!(landed.location(), "/Auth/Login");

    // A signed-out callback whose state is not this browser's goes to signed_out_redirect_uri.
    let stray = t.browser.get("/signout-callback-oidc?state=forged").await;
    assert_eq!(stray.location(), "/");
}

#[tokio::test]
async fn the_logout_path_sends_the_hint_and_the_provider_returns_with_its_state() {
    let idp = FakeIdp::start().await;
    let mut t = build(&idp, |_| {}, ArkClientEvents::new());
    t.browser.sign_in(&idp, "/login").await;

    let out = t.browser.get("/logout?returnTo=/Auth/Login").await;
    let location = out.location();
    assert!(location.starts_with(&format!("{}/oauth2/logout?", idp.issuer)));
    assert_eq!(param(&location, "client_id").as_deref(), Some(CLIENT_ID));
    assert!(param(&location, "id_token_hint").is_some());
    let state = param(&location, "state").expect("a state to check on the way back");

    // The stub verifies the hint, so this is a straight redirect: no confirmation page.
    let (status, back, body) = idp.visit(&location).await;
    assert_eq!(status, 302, "{body}");
    let back = back.unwrap();
    assert_eq!(
        back,
        format!("http://127.0.0.1:3000/signout-callback-oidc?state={state}")
    );
    let landed = t
        .browser
        .get(back.strip_prefix("http://127.0.0.1:3000").unwrap())
        .await;
    assert_eq!(landed.location(), "/Auth/Login");
    assert_eq!(t.browser.get("/maybe").await.body, "nobody");
}

#[tokio::test]
async fn a_logout_with_no_session_left_sends_only_the_client_id_and_is_asked_about() {
    let idp = FakeIdp::start().await;
    let mut before = build(&idp, |_| {}, ArkClientEvents::new());
    before.browser.sign_in(&idp, "/login").await;

    // The app restarts: the default memory store is gone, the browser keeps its cookie and the
    // provider its session. Nothing holds an ID token to send as the hint.
    let mut t = build(&idp, |_| {}, ArkClientEvents::new());
    t.browser.jar = before.browser.jar.clone();
    assert_eq!(t.browser.get("/maybe").await.body, "nobody");

    let out = t.browser.get("/logout").await;
    let location = out.location();
    assert!(location.starts_with(&format!("{}/oauth2/logout?", idp.issuer)));
    assert_eq!(param(&location, "client_id").as_deref(), Some(CLIENT_ID));
    assert_eq!(param(&location, "id_token_hint"), None);
    assert_eq!(
        param(&location, "post_logout_redirect_uri").as_deref(),
        Some("http://127.0.0.1:3000/signout-callback-oidc")
    );
    let (status, back, body) = idp.visit(&location).await;
    assert_eq!(status, 200);
    assert_eq!(back, None);
    assert!(body.contains("<h1>Sign out?</h1>"), "{body}");
}

#[tokio::test]
async fn a_numeric_updated_at_reaches_the_user_as_a_number() {
    let idp = FakeIdp::start().await;
    let mut t = build(&idp, |_| {}, ArkClientEvents::new());
    t.browser.sign_in(&idp, "/login").await;

    let page = t.browser.get("/claims").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let claims: serde_json::Value = serde_json::from_str(&page.body).unwrap();
    assert!(claims["updated_at"].is_i64(), "{}", claims["updated_at"]);
    assert_eq!(claims["updated_at"], serde_json::json!(UPDATED_AT));
    assert_eq!(claims["department"], "finance", "UserInfo was merged too");
}

#[tokio::test]
async fn a_logout_another_site_started_is_asked_about_first() {
    let idp = FakeIdp::start().await;
    let mut t = build(&idp, |_| {}, ArkClientEvents::new());
    t.browser.sign_in(&idp, "/login").await;

    let request = axum::http::Request::builder()
        .uri("/logout")
        .header(header::HOST, APP_HOST)
        .header("sec-fetch-site", "cross-site")
        .header(
            header::COOKIE,
            format!("ark_auth={}", t.browser.jar["ark_auth"]),
        )
        .body(axum::body::Body::empty())
        .unwrap();
    let page = t.browser.request(request).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Sign out of web-app?"));
    assert!(
        page.headers[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("default-src 'none'")
    );
    assert_eq!(
        t.browser.get("/maybe").await.body,
        "Alice Example",
        "still signed in"
    );

    let same_site = t.browser.get("/logout").await;
    assert!(same_site.location().contains("/oauth2/logout?"));
}

#[tokio::test]
async fn live_settings_take_effect_on_the_next_request_without_a_restart() {
    let idp = FakeIdp::start().await;
    // kaira-kg keeps syntactically valid placeholders while SSO is not set up.
    let mut t = build(
        &idp,
        |c| {
            c.authority = Some("https://idp.invalid/placeholder".into());
            c.client_id = "kg-placeholder".into();
            c.client_secret = None;
        },
        ArkClientEvents::new(),
    );
    assert_eq!(
        t.browser.get("/").await.body,
        "home",
        "ordinary requests never touch the provider"
    );
    assert_eq!(t.browser.get("/maybe").await.body, "nobody");
    let failed = t.browser.get("/login").await;
    assert!(failed.location().starts_with("/Auth/Login?auth_error="));

    // The Identity provider screen saves: the next request uses the new values.
    t.settings.set(config(&idp));
    let landed = t.browser.sign_in(&idp, "/login?returnTo=/me").await;
    assert_eq!(landed.location(), "/me");
    assert_eq!(idp.last_authorize()["client_id"], CLIENT_ID);

    // Re-registered under another client id: the old session belongs to a client that is no longer
    // this app's, and the next sign-in asks for the new one.
    t.settings.update(|c| {
        c.client_id = "second-app".into();
        c.client_secret = Some("test-second-secret".into());
    });
    assert_eq!(t.browser.get("/maybe").await.body, "nobody");
    let landed = t.browser.sign_in(&idp, "/login?returnTo=/me").await;
    assert_eq!(landed.location(), "/me", "{}", landed.location());
    assert_eq!(idp.last_authorize()["client_id"], "second-app");
    assert_eq!(t.ark.settings().client_id, "second-app");
    assert_eq!(t.ark.client().unwrap().config().client_id, "second-app");
}

#[tokio::test]
async fn an_expiring_access_token_is_refreshed_and_the_gate_asks_again() {
    let idp = FakeIdp::start().await;
    // Inside the two-minute refresh window from the start.
    idp.with(|s| s.access_token_lifetime = 30);
    let refuse = Arc::new(AtomicBool::new(false));
    let asked = Arc::new(Mutex::new(Vec::new()));
    let events = ArkClientEvents::new().on_evaluate_access({
        let (refuse, asked) = (refuse.clone(), asked.clone());
        move |ctx| {
            let (refuse, asked) = (refuse.clone(), asked.clone());
            async move {
                asked.lock().unwrap().push(ctx.at_sign_in);
                !refuse.load(Ordering::SeqCst)
            }
        }
    });
    let mut t = build(&idp, |_| {}, events);
    t.browser.sign_in(&idp, "/login").await;

    let first = t.browser.get("/token").await.body;
    let second = t.browser.get("/token").await.body;
    assert_ne!(first, "none");
    assert_ne!(first, second, "each request inside the window refreshes");
    let grants: Vec<String> = idp.with(|s| {
        s.token_requests
            .iter()
            .map(|f| f["grant_type"].clone())
            .collect()
    });
    assert_eq!(
        grants,
        vec!["authorization_code", "refresh_token", "refresh_token"]
    );
    assert_eq!(*asked.lock().unwrap(), vec![true, false, false]);

    // Access taken away: the next refresh ends the session and clears its cookie.
    refuse.store(true, Ordering::SeqCst);
    let ended = t.browser.get("/me").await;
    assert_eq!(ended.location(), "/login?returnTo=%2Fme");
    assert!(
        ended
            .set_cookies()
            .iter()
            .any(|c| c.starts_with("ark_auth=") && c.contains("Max-Age=0"))
    );
}

#[tokio::test]
async fn the_one_call_setup_and_a_missing_layer() {
    let idp = FakeIdp::start().await;
    let router = Router::new().route("/me", get(me));
    let (router, ark) = add_ark_oidc_client(
        router,
        config(&idp),
        ArkAxumOptions::with_secret(SESSION_SECRET),
    )
    .unwrap();
    let mut browser = Browser::new(router);
    let landed = browser.sign_in(&idp, "/login?returnTo=/me").await;
    assert_eq!(landed.location(), "/me");
    assert_eq!(browser.get("/me").await.status, StatusCode::OK);
    assert!(
        ark.client_credentials()
            .request_token(MACHINE_ID, MACHINE_SECRET, &[], None)
            .await
            .succeeded()
    );

    let mut bare = Browser::new(Router::new().route("/me", get(me)));
    let page = bare.get("/me").await;
    assert_eq!(page.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(page.body.contains("add .layer(ark.layer())"));

    assert!(ArkAxum::new(config(&idp), ArkAxumOptions::with_secret("short")).is_err());
}
