//! The one line the axum integration logs beside a sign-in failure the support lexicon knows.
//!
//! Alone in its own test binary on purpose. `tracing` remembers, per log statement, whether
//! anybody is listening, and decides it on whichever thread reaches the statement first; beside
//! other tests running on other threads this one's listener would sometimes be asked too late.

mod common;

use ark_oauth_client::axum::{ArkAxum, ArkAxumOptions};
use ark_oauth_client::{ArkAuthConfig, ArkLiveSettings};
use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use common::*;

fn auth_error(page: &Page) -> String {
    assert_eq!(page.status, StatusCode::FOUND, "{}", page.body);
    let location = page.location();
    let query = location.split_once('?').map(|(_, q)| q).unwrap_or("");
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == "auth_error")
        .map(|(_, value)| value.to_string())
        .unwrap_or_else(|| panic!("no auth_error in {location}"))
}

fn hints(logs: &LogCapture) -> Vec<String> {
    logs.at(tracing::Level::WARN)
        .into_iter()
        .filter(|line| line.starts_with("ark-support:"))
        .collect()
}

#[tokio::test]
async fn a_failure_the_lexicon_knows_is_logged_with_its_skill_and_nothing_else_changes() {
    let logs = LogCapture::start();
    let idp = FakeIdp::start().await;
    // The operator registered form_post for the client; the application asks for query by name.
    idp.with(|s| s.clients.get_mut(CLIENT_ID).unwrap().response_mode = Some("form_post".into()));
    let mut config = ArkAuthConfig::new(idp.issuer.clone(), CLIENT_ID);
    config.client_secret = Some(CLIENT_SECRET.into());
    config.response_mode = Some("query".into());
    let ark = ArkAxum::new(
        ArkLiveSettings::new(config),
        ArkAxumOptions::with_secret(SESSION_SECRET),
    )
    .unwrap();
    let mut browser = Browser::new(
        Router::new()
            .route("/", get(|| async { "home" }))
            .layer(ark.layer()),
    );

    // A failure the lexicon has nothing to say about: reported as ever, and no hint.
    let page = browser.get("/signin-oidc?state=unknown").await;
    let unknown = auth_error(&page);
    assert!(unknown.contains("could not be matched"), "{unknown}");
    assert!(
        logs.at(tracing::Level::WARN)
            .contains(&format!("ark sign-in failed: {unknown}"))
    );
    assert_eq!(hints(&logs), Vec::<String>::new());

    // The provider refuses the mode asked for, in the mode it is registered for.
    let challenge = browser.get("/login").await;
    let (_, fields) = idp.authorize_form_post(&challenge.location()).await;
    let fields: Vec<(&str, &str)> = fields
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let page = browser.post_form("/signin-oidc", &fields, &[]).await;
    let message = auth_error(&page);
    assert!(
        message.starts_with("invalid_request: this client is registered for response_mode"),
        "{message}"
    );
    assert!(page.location().starts_with("/?auth_error="));

    // What the lexicon says about that text, asked the way the integration asks it.
    let known = ark_oauth_client::diagnose(&message, None, Some("rust"), Some(1))
        .matches
        .into_iter()
        .next()
        .expect("the lexicon knows this refusal");
    assert_eq!(known.confidence, "high");
    assert!(
        logs.at(tracing::Level::WARN)
            .contains(&format!("ark sign-in failed: {message}")),
        "the failure is logged as it always was"
    );
    assert_eq!(
        hints(&logs),
        vec![format!("ark-support: {}: {}.", known.id, known.title)]
    );
}
