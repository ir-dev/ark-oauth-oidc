//! The flows that need no browser — `ArkClientCredentials` and `ArkRegistration`, the .NET classes
//! kaira-kg's Identity provider screen is built on — and the setup probe.

mod common;

use ark_oauth_client::{
    ArkAuthConfig, ArkClientCredentials, ArkLiveSettings, ArkRegistration, ArkSetupProbe,
};
use common::*;
use serde_json::json;

fn settings(idp: &FakeIdp) -> ArkLiveSettings {
    ArkLiveSettings::new(ArkAuthConfig::new(idp.issuer.clone(), "kg-placeholder"))
}

#[tokio::test]
async fn client_credentials_are_cached_per_credential_and_redact_the_secret() {
    let idp = FakeIdp::start().await;
    let credentials = ArkClientCredentials::new(settings(&idp));

    let token = credentials
        .get_token(MACHINE_ID, MACHINE_SECRET, &["client.register"], None)
        .await;
    assert!(token.succeeded(), "{:?}", token);
    assert_eq!(token.status_code, 200);
    assert!(token.token_endpoint.ends_with("/oauth2/token"));
    assert!(
        token
            .request_form
            .iter()
            .any(|(k, v)| k == "client_secret" && v == "••••••••"),
        "the secret is never shown"
    );
    assert!(
        token
            .access_token_payload()
            .unwrap()
            .contains("client.register")
    );

    let again = credentials
        .get_token(MACHINE_ID, MACHINE_SECRET, &["client.register"], None)
        .await;
    assert_eq!(again.access_token, token.access_token);
    assert_eq!(
        idp.with(|s| s.token_requests.len()),
        1,
        "served from the cache"
    );

    // The credential is part of the cache key: a wrong secret is not handed the token another
    // caller earned.
    let wrong = credentials
        .get_token(MACHINE_ID, "not-the-secret", &["client.register"], None)
        .await;
    assert!(!wrong.succeeded());
    assert_eq!(wrong.error.as_deref(), Some("invalid_client"));
    assert_eq!(wrong.status_code, 401);
}

#[tokio::test]
async fn request_token_reports_refusals_in_full() {
    let idp = FakeIdp::start().await;
    let credentials = ArkClientCredentials::new(settings(&idp));

    let scope = credentials
        .request_token(MACHINE_ID, MACHINE_SECRET, &["admin.everything"], None)
        .await;
    assert_eq!(scope.error.as_deref(), Some("invalid_scope"));
    assert!(scope.raw_response.unwrap().contains("invalid_scope"));

    let not_allowed = credentials
        .request_token(CLIENT_ID, CLIENT_SECRET, &[], None)
        .await;
    assert_eq!(not_allowed.error.as_deref(), Some("unauthorized_client"));

    let empty = credentials.request_token(MACHINE_ID, "", &[], None).await;
    assert_eq!(empty.error.as_deref(), Some("invalid_client"));

    // A plain-http authority that is not loopback never receives the secret.
    let remote = ArkClientCredentials::new(ArkAuthConfig::new("http://idp.example.com/t", "x"));
    let refused = remote
        .request_token(MACHINE_ID, MACHINE_SECRET, &[], None)
        .await;
    assert_eq!(refused.error.as_deref(), Some("request_failed"));
    assert!(refused.error_description.unwrap().contains("plain http"));
}

#[tokio::test]
async fn the_live_authority_is_read_on_every_call() {
    let first = FakeIdp::start().await;
    let second = FakeIdp::start().await;
    let live = settings(&first);
    let credentials = ArkClientCredentials::new(live.clone());

    let a = credentials
        .request_token(MACHINE_ID, MACHINE_SECRET, &["reports.read"], None)
        .await;
    assert!(a.succeeded());
    live.update(|c| c.authority = Some(second.issuer.clone()));
    let b = credentials
        .request_token(MACHINE_ID, MACHINE_SECRET, &["reports.read"], None)
        .await;
    assert!(b.succeeded());
    assert!(b.token_endpoint.starts_with(&second.issuer));
    assert_eq!(second.with(|s| s.token_requests.len()), 1);
}

#[tokio::test]
async fn registration_with_a_machine_token_registers_reads_and_deletes() {
    let idp = FakeIdp::start().await;
    let live = settings(&idp);
    let credentials = ArkClientCredentials::new(live.clone());
    let registration = ArkRegistration::new(live.clone());

    // kaira-kg's IdpAppRegistration: the machine client's token, scope client.register, then
    // RFC 7591 with a requested {prefix}-{suffix} client_id.
    let machine = credentials
        .get_token(MACHINE_ID, MACHINE_SECRET, &["client.register"], None)
        .await;
    let metadata = json!({
        "client_id": "kg-laptop",
        "client_name": "KG-RAG (kg-laptop)",
        "application_type": "web",
        "redirect_uris": ["http://127.0.0.1:3000/signin-oidc"],
        "post_logout_redirect_uris": ["http://127.0.0.1:3000/signout-callback-oidc"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "client_secret_post",
        "scope": "openid profile email offline_access",
    });
    let result = registration
        .register(&metadata, machine.access_token.as_deref(), None)
        .await;
    assert!(result.succeeded(), "{:?}", result);
    assert_eq!(result.status_code, 201);
    assert_eq!(result.client_id.as_deref(), Some("kg-laptop"));
    assert_eq!(result.client_name.as_deref(), Some("KG-RAG (kg-laptop)"));
    let secret = result
        .client_secret
        .clone()
        .expect("a confidential client gets a secret");
    let rat = result
        .registration_access_token
        .clone()
        .expect("shown once, returned to the app to keep");
    assert!(
        result
            .registration_client_uri
            .unwrap()
            .ends_with("/register/kg-laptop")
    );
    assert!(result.request_body.unwrap().contains("kg-laptop"));

    // The new client works at once: the app swaps it into the live settings.
    live.update(|c| {
        c.client_id = "kg-laptop".into();
        c.client_secret = Some(secret.clone());
    });

    let read = registration.read("kg-laptop", &rat, None).await;
    assert!(read.succeeded(), "{:?}", read);
    assert_eq!(read.client_id.as_deref(), Some("kg-laptop"));

    // Registering again under the same id is refused, as Ark refuses a taken client_id.
    let again = registration
        .register(&metadata, machine.access_token.as_deref(), None)
        .await;
    assert!(!again.succeeded());
    assert_eq!(again.status_code, 409);

    let refused = registration.read("kg-laptop", "not-the-token", None).await;
    assert_eq!(refused.error.as_deref(), Some("invalid_token"));

    let deleted = registration.delete("kg-laptop", &rat, None).await;
    assert!(deleted.succeeded(), "{:?}", deleted);
    assert_eq!(deleted.status_code, 204);
    assert!(idp.with(|s| !s.clients.contains_key("kg-laptop")));
}

#[tokio::test]
async fn registration_needs_the_register_scope_and_an_enabled_endpoint() {
    let idp = FakeIdp::start().await;
    let live = settings(&idp);
    let registration = ArkRegistration::new(live.clone());
    let metadata =
        json!({"client_name": "x", "redirect_uris": ["http://127.0.0.1:3000/signin-oidc"]});

    let anonymous = registration.register(&metadata, None, None).await;
    assert_eq!(anonymous.error.as_deref(), Some("invalid_client"));

    let token = ArkClientCredentials::new(live.clone())
        .request_token(MACHINE_ID, MACHINE_SECRET, &["reports.read"], None)
        .await;
    let narrow = registration
        .register(&metadata, token.access_token.as_deref(), None)
        .await;
    assert_eq!(narrow.error.as_deref(), Some("insufficient_scope"));
    assert_eq!(narrow.status_code, 403);

    idp.with(|s| s.registration_enabled = false);
    let disabled = registration.register(&metadata, None, None).await;
    assert_eq!(
        disabled.error.as_deref(),
        Some("registration_not_supported")
    );
}

#[tokio::test]
async fn the_probe_pairs_configuration_with_discovery() {
    let idp = FakeIdp::start().await;
    let mut config = ArkAuthConfig::new(idp.issuer.clone(), CLIENT_ID);
    config.scopes = Some(vec!["openid".into(), "not.published".into()]);
    let probe = ArkSetupProbe::new(config);
    let model = probe.probe("http://127.0.0.1:3000/", false, None).await;
    assert!(model.discovery_ok, "{:?}", model.discovery_error);
    assert!(!model.issuer_mismatch);
    assert_eq!(model.redirect_uri, "http://127.0.0.1:3000/signin-oidc");
    assert_eq!(
        model.post_logout_redirect_uri,
        "http://127.0.0.1:3000/signout-callback-oidc"
    );
    assert_eq!(model.unsupported_scopes, vec!["not.published"]);
    assert!(model.registration_endpoint.is_some());
    // No mode named: the client's registration at the provider settles it, and nothing is flagged.
    assert_eq!(model.response_mode, "provider decides");
    assert!(!model.response_mode_unsupported);

    let mut asking = ArkAuthConfig::new(idp.issuer.clone(), CLIENT_ID);
    asking.response_mode = Some("form_post".into());
    let model = ArkSetupProbe::new(asking.clone())
        .probe("http://127.0.0.1:3000", false, None)
        .await;
    assert_eq!(model.response_mode, "form_post");
    assert!(!model.response_mode_unsupported);
    idp.with(|s| s.response_modes_supported = vec!["query".into()]);
    let model = ArkSetupProbe::new(asking)
        .probe("http://127.0.0.1:3000", false, None)
        .await;
    assert!(model.response_mode_unsupported);

    let wrong = ArkSetupProbe::new(ArkAuthConfig::new(format!("{}/", idp.base), CLIENT_ID));
    let model = wrong.probe("http://127.0.0.1:3000", false, None).await;
    assert!(!model.discovery_ok);

    let unset = ArkSetupProbe::new(ArkAuthConfig::default());
    let model = unset.probe("http://127.0.0.1:3000", false, None).await;
    assert_eq!(
        model.discovery_error.as_deref(),
        Some("ark_oauth_client:Authority is not set.")
    );
}
