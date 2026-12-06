//! The protocol client against the fake provider: the authorization code flow and every check it
//! makes, key rotation, refresh, logout and the API side.

mod common;

use std::collections::HashMap;
use std::time::Duration;

use ark_oauth_client::{
    AccessTokenChecks, ArkError, ArkOAuthClient, ArkOptions, AuthorizationUrlOptions,
    ClientCredentialsOptions, EndSessionOptions, RefreshOptions,
};
use common::*;
use serde_json::json;

const REDIRECT: &str = "http://127.0.0.1:3000/signin-oidc";

fn client(idp: &FakeIdp) -> ArkOAuthClient {
    ArkOAuthClient::new(ArkOptions {
        authority: idp.issuer.clone(),
        client_id: CLIENT_ID.into(),
        client_secret: Some(CLIENT_SECRET.into()),
        redirect_uri: Some(REDIRECT.into()),
        jwks_min_refresh_interval: Duration::ZERO,
        ..Default::default()
    })
    .unwrap()
}

/// Starts a sign-in, lets the provider answer, and returns the transaction and the callback query.
async fn authorize(
    idp: &FakeIdp,
    client: &ArkOAuthClient,
) -> (
    ark_oauth_client::AuthorizationRequest,
    HashMap<String, String>,
) {
    let tx = client
        .create_authorization_url(AuthorizationUrlOptions::default())
        .await
        .unwrap();
    let callback = idp.authorize(&tx.url).await;
    (tx, ArkOAuthClient::read_callback_params(&callback))
}

#[tokio::test]
async fn the_code_flow_validates_and_returns_the_user() {
    let idp = FakeIdp::start().await;
    let client = client(&idp);
    let (tx, params) = authorize(&idp, &client).await;

    let sent = idp.last_authorize();
    assert_eq!(sent["response_type"], "code");
    assert_eq!(sent["code_challenge_method"], "S256");
    assert_eq!(sent["scope"], "openid profile email offline_access");
    assert_eq!(sent["state"], tx.state);
    assert_eq!(sent.get("nonce"), tx.nonce.as_ref());
    assert_eq!(sent["redirect_uri"], REDIRECT);

    let tokens = client.handle_callback(&params, &tx, None).await.unwrap();
    let claims = tokens.claims.clone().unwrap();
    assert_eq!(claims["sub"], "alice-sub");
    assert_eq!(claims["email"], "alice@example.com");
    assert_eq!(tokens.ark_claims(), vec!["alice", "billing.admin"]);
    assert!(tokens.refresh_token.is_some());
    assert!(!tokens.expired(60));
    // client_secret_post by default: the secret travels in the form, as the .NET handler sends it.
    let form = idp.with(|s| s.token_requests.last().cloned().unwrap());
    assert_eq!(form["client_secret"], CLIENT_SECRET);
}

#[tokio::test]
async fn a_state_that_does_not_match_is_refused_before_anything_is_redeemed() {
    let idp = FakeIdp::start().await;
    let client = client(&idp);
    let (tx, mut params) = authorize(&idp, &client).await;
    params.insert("state".into(), "forged".into());
    let error = client
        .handle_callback(&params, &tx, None)
        .await
        .unwrap_err();
    assert!(matches!(error, ArkError::Callback(_)), "{error}");
    assert!(
        idp.with(|s| s.token_requests.is_empty()),
        "nothing may be redeemed"
    );

    params.remove("state");
    assert!(matches!(
        client
            .handle_callback(&params, &tx, None)
            .await
            .unwrap_err(),
        ArkError::Callback(_)
    ));
}

#[tokio::test]
async fn a_nonce_that_does_not_match_is_refused() {
    let idp = FakeIdp::start().await;
    idp.with(|s| s.tamper.nonce = Some("someone-elses-nonce".into()));
    let client = client(&idp);
    let (tx, params) = authorize(&idp, &client).await;
    let error = client
        .handle_callback(&params, &tx, None)
        .await
        .unwrap_err();
    assert_eq!(error.claim(), Some("nonce"), "{error}");
}

#[tokio::test]
async fn an_id_token_for_another_audience_is_refused() {
    let idp = FakeIdp::start().await;
    idp.with(|s| s.tamper.id_token_audience = Some("another-app".into()));
    let client = client(&idp);
    let (tx, params) = authorize(&idp, &client).await;
    let error = client
        .handle_callback(&params, &tx, None)
        .await
        .unwrap_err();
    assert_eq!(error.claim(), Some("aud"), "{error}");
}

#[tokio::test]
async fn an_expired_id_token_is_refused_beyond_the_clock_skew() {
    let idp = FakeIdp::start().await;
    idp.with(|s| s.tamper.id_token_exp_offset = Some(-120));
    let client = client(&idp);
    let (tx, params) = authorize(&idp, &client).await;
    let error = client
        .handle_callback(&params, &tx, None)
        .await
        .unwrap_err();
    assert_eq!(error.claim(), Some("exp"), "{error}");

    // Thirty seconds past exp is inside the minute of skew every port allows.
    idp.with(|s| s.tamper.id_token_exp_offset = Some(-30));
    let (tx, params) = authorize(&idp, &client).await;
    assert!(client.handle_callback(&params, &tx, None).await.is_ok());
}

#[tokio::test]
async fn the_iss_parameter_and_the_id_token_issuer_are_checked() {
    let idp = FakeIdp::start().await;
    let client = client(&idp);

    idp.with(|s| s.tamper.iss_param = Some("https://evil.example/t".into()));
    let (tx, params) = authorize(&idp, &client).await;
    assert!(matches!(
        client
            .handle_callback(&params, &tx, None)
            .await
            .unwrap_err(),
        ArkError::Callback(_)
    ));

    // The provider advertises RFC 9207, so a response without `iss` is as suspect as a wrong one.
    idp.with(|s| {
        s.tamper.iss_param = None;
        s.tamper.omit_iss_param = true;
    });
    let (tx, params) = authorize(&idp, &client).await;
    assert!(matches!(
        client
            .handle_callback(&params, &tx, None)
            .await
            .unwrap_err(),
        ArkError::Callback(_)
    ));

    idp.with(|s| {
        s.tamper.omit_iss_param = false;
        s.tamper.id_token_issuer = Some("https://evil.example/t".into());
    });
    let (tx, params) = authorize(&idp, &client).await;
    assert_eq!(
        client
            .handle_callback(&params, &tx, None)
            .await
            .unwrap_err()
            .claim(),
        Some("iss")
    );
}

#[tokio::test]
async fn a_substituted_access_token_fails_at_hash() {
    let idp = FakeIdp::start().await;
    idp.with(|s| s.tamper.at_hash = Some("AAAAAAAAAAAAAAAAAAAAAA".into()));
    let client = client(&idp);
    let (tx, params) = authorize(&idp, &client).await;
    assert_eq!(
        client
            .handle_callback(&params, &tx, None)
            .await
            .unwrap_err()
            .claim(),
        Some("at_hash")
    );
}

#[tokio::test]
async fn an_error_response_is_surfaced_with_its_code() {
    let idp = FakeIdp::start().await;
    let client = client(&idp);
    let tx = client
        .create_authorization_url(AuthorizationUrlOptions {
            scopes: Some(vec!["openid".into(), "not-registered".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    let callback = idp.authorize(&tx.url).await;
    let params = ArkOAuthClient::read_callback_params(&callback);
    let error = client
        .handle_callback(&params, &tx, None)
        .await
        .unwrap_err();
    // Scopes on a client record are a whitelist: an unregistered one is refused, not dropped.
    assert_eq!(error.oauth_error(), Some("invalid_scope"), "{error}");
}

#[tokio::test]
async fn a_rotated_key_is_picked_up_without_a_restart() {
    let idp = FakeIdp::start().await;
    let client = client(&idp);
    let (tx, params) = authorize(&idp, &client).await;
    client.handle_callback(&params, &tx, None).await.unwrap();
    let fetches = idp.with(|s| s.jwks_fetches);
    assert_eq!(fetches, 1);

    // The provider rotates: a new kid signs, the old one stays published.
    idp.rotate_key(1, "key-2");
    let (tx, params) = authorize(&idp, &client).await;
    let tokens = client.handle_callback(&params, &tx, None).await.unwrap();
    assert_eq!(tokens.claims.unwrap()["sub"], "alice-sub");
    assert_eq!(
        idp.with(|s| s.jwks_fetches),
        2,
        "an unseen kid earns exactly one refetch"
    );

    // A kid nobody publishes is refused, and asking again does not hammer the JWKS endpoint.
    let stranger = idp.sign_with_unpublished(2, "key-unknown");
    let forged = sign(
        &stranger,
        "at+jwt",
        &json!({"iss": idp.issuer, "sub": "x", "aud": "test_idp_api", "iat": now(), "exp": now() + 60}),
    );
    for _ in 0..3 {
        let error = client
            .verify_access_token(&forged, AccessTokenChecks::default())
            .await
            .unwrap_err();
        assert_eq!(error.claim(), Some("kid"), "{error}");
    }
    assert_eq!(
        idp.with(|s| s.jwks_fetches),
        3,
        "the same unknown kid is refetched once"
    );
}

#[tokio::test]
async fn refresh_rotates_and_a_replay_is_refused() {
    let idp = FakeIdp::start().await;
    let client = client(&idp);
    let (tx, params) = authorize(&idp, &client).await;
    let tokens = client.handle_callback(&params, &tx, None).await.unwrap();
    let first = tokens.refresh_token.clone().unwrap();

    let refreshed = client
        .refresh(
            &first,
            RefreshOptions {
                subject: Some("alice-sub".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_ne!(refreshed.refresh_token.as_deref(), Some(first.as_str()));
    assert!(
        refreshed.claims.is_some(),
        "the reissued ID token is validated"
    );

    let error = client
        .refresh(&first, RefreshOptions::default())
        .await
        .unwrap_err();
    assert_eq!(error.oauth_error(), Some("invalid_grant"));

    // A refreshed ID token about somebody else is refused.
    let (tx, params) = authorize(&idp, &client).await;
    let tokens = client.handle_callback(&params, &tx, None).await.unwrap();
    let error = client
        .refresh(
            tokens.refresh_token.as_deref().unwrap(),
            RefreshOptions {
                subject: Some("mallory".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(error.claim(), Some("sub"));
}

#[tokio::test]
async fn with_rotation_off_the_refresh_token_is_kept() {
    let idp = FakeIdp::start().await;
    idp.with(|s| s.rotate_refresh_tokens = false);
    let client = client(&idp);
    let (tx, params) = authorize(&idp, &client).await;
    let tokens = client.handle_callback(&params, &tx, None).await.unwrap();
    let refresh = tokens.refresh_token.unwrap();
    let refreshed = client
        .refresh(&refresh, RefreshOptions::default())
        .await
        .unwrap();
    assert_eq!(refreshed.refresh_token.as_deref(), Some(refresh.as_str()));
}

#[tokio::test]
async fn the_end_session_url_carries_the_hint_and_both_redirects() {
    let idp = FakeIdp::start().await;
    let client = client(&idp);
    let url = client
        .end_session_url(EndSessionOptions {
            id_token_hint: Some("the-id-token".into()),
            post_logout_redirect_uri: Some("http://127.0.0.1:3000/signout-callback-oidc".into()),
            state: Some("s1".into()),
            client_id: None,
        })
        .await
        .unwrap();
    let params = ArkOAuthClient::read_callback_params(&url);
    assert!(url.starts_with(&format!("{}/oauth2/logout?", idp.issuer)));
    assert_eq!(params["client_id"], CLIENT_ID);
    assert_eq!(params["id_token_hint"], "the-id-token");
    assert_eq!(
        params["post_logout_redirect_uri"],
        "http://127.0.0.1:3000/signout-callback-oidc"
    );
    assert_eq!(params["state"], "s1");
}

const SIGNED_OUT: &str = "http://127.0.0.1:3000/signout-callback-oidc";

async fn logout_url(client: &ArkOAuthClient, hint: Option<String>) -> String {
    client
        .end_session_url(EndSessionOptions {
            id_token_hint: hint,
            post_logout_redirect_uri: Some(SIGNED_OUT.into()),
            state: Some("s1".into()),
            client_id: None,
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn logout_with_the_id_token_as_hint_returns_straight_to_the_registered_address() {
    let idp = FakeIdp::start().await;
    let client = client(&idp);
    let (tx, params) = authorize(&idp, &client).await;
    let tokens = client.handle_callback(&params, &tx, None).await.unwrap();
    let id_token = tokens.id_token.clone().unwrap();

    let url = logout_url(&client, Some(id_token.clone())).await;
    let sent = ArkOAuthClient::read_callback_params(&url);
    assert_eq!(sent["id_token_hint"], id_token);
    assert_eq!(sent["client_id"], CLIENT_ID);
    let (status, location, _) = idp.visit(&url).await;
    assert_eq!(status, 302, "a genuine hint needs no confirmation");
    assert_eq!(
        location.as_deref(),
        Some(&*format!("{SIGNED_OUT}?state=s1"))
    );

    // A session outlives its ID token; an expired hint is still a genuine one.
    let expired = sign(
        &idp.active_key(),
        "JWT",
        &json!({"iss": idp.issuer, "sub": "alice-sub", "aud": CLIENT_ID,
                "iat": now() - 7200, "exp": now() - 3600}),
    );
    let (status, location, _) = idp.visit(&logout_url(&client, Some(expired)).await).await;
    assert_eq!(status, 302);
    assert_eq!(
        location.as_deref(),
        Some(&*format!("{SIGNED_OUT}?state=s1"))
    );
}

#[tokio::test]
async fn logout_without_a_hint_carries_the_client_id_and_is_asked_about() {
    let idp = FakeIdp::start().await;
    let client = client(&idp);
    let url = logout_url(&client, None).await;
    let sent = ArkOAuthClient::read_callback_params(&url);
    assert_eq!(sent["client_id"], CLIENT_ID);
    assert!(!sent.contains_key("id_token_hint"));
    assert_eq!(sent["post_logout_redirect_uri"], SIGNED_OUT);

    let (status, location, body) = idp.visit(&url).await;
    assert_eq!(status, 200);
    assert_eq!(location, None, "never a redirect without the user's say");
    assert!(body.contains("<h1>Sign out?</h1>"), "{body}");
}

#[tokio::test]
async fn a_logout_that_cannot_be_verified_is_a_400_page_never_a_redirect() {
    let idp = FakeIdp::start().await;
    let client = client(&idp);
    let (tx, params) = authorize(&idp, &client).await;
    let id_token = client
        .handle_callback(&params, &tx, None)
        .await
        .unwrap()
        .id_token
        .unwrap();
    let refused = |(status, location, body): (u16, Option<String>, String), code: &str| {
        assert_eq!(status, 400, "{body}");
        assert_eq!(location, None);
        assert!(body.contains(&format!("<code>{code}</code>")), "{body}");
    };

    // What a key rotation leaves an application holding: a hint signed by a retired key.
    let retired = sign(
        &idp.sign_with_unpublished(1, "retired"),
        "JWT",
        &json!({"iss": idp.issuer, "sub": "alice-sub", "aud": CLIENT_ID,
                "iat": now(), "exp": now() + 300}),
    );
    refused(
        idp.visit(&logout_url(&client, Some(retired)).await).await,
        "invalid_id_token_hint",
    );
    // This application's hint, sent in another client's name.
    let other = client
        .end_session_url(EndSessionOptions {
            id_token_hint: Some(id_token.clone()),
            post_logout_redirect_uri: Some(SIGNED_OUT.into()),
            state: None,
            client_id: Some("second-app".into()),
        })
        .await
        .unwrap();
    refused(idp.visit(&other).await, "id_token_hint_client_mismatch");
    // A genuine hint, but a return address nobody registered.
    let unregistered = client
        .end_session_url(EndSessionOptions {
            id_token_hint: Some(id_token),
            post_logout_redirect_uri: Some("http://127.0.0.1:3000/elsewhere".into()),
            state: None,
            client_id: None,
        })
        .await
        .unwrap();
    refused(
        idp.visit(&unregistered).await,
        "post_logout_redirect_uri_not_registered",
    );
    // A return address with neither a hint nor a client_id (this client always sends client_id).
    let bare = format!(
        "{}/oauth2/logout?post_logout_redirect_uri={}",
        idp.issuer,
        url::form_urlencoded::byte_serialize(SIGNED_OUT.as_bytes()).collect::<String>()
    );
    refused(idp.visit(&bare).await, "client_id_required");
}

#[tokio::test]
async fn a_numeric_updated_at_survives_validation_userinfo_and_refresh() {
    let idp = FakeIdp::start().await;
    let client = client(&idp);
    let (tx, params) = authorize(&idp, &client).await;
    let tokens = client.handle_callback(&params, &tx, None).await.unwrap();
    let claims = tokens.claims.clone().unwrap();
    assert!(claims["updated_at"].is_i64(), "{:?}", claims["updated_at"]);
    assert_eq!(claims["updated_at"], json!(UPDATED_AT));

    let info = client
        .user_info(tokens.access_token.as_deref().unwrap())
        .await
        .unwrap();
    assert_eq!(info["updated_at"].as_i64(), Some(UPDATED_AT));
    assert_eq!(info["department"], "finance");

    let refreshed = client
        .refresh(
            tokens.refresh_token.as_deref().unwrap(),
            RefreshOptions {
                subject: Some("alice-sub".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(refreshed.claims.unwrap()["updated_at"], json!(UPDATED_AT));
}

#[tokio::test]
async fn access_tokens_are_verified_for_type_audience_and_claims() {
    let idp = FakeIdp::start().await;
    let client = client(&idp);
    let token = idp.issue_access_token(CLIENT_ID, "openid reports.read", json!({}));
    let payload = client
        .verify_access_token(
            &token,
            AccessTokenChecks {
                scopes: vec!["reports.read".into()],
                ark_claims: vec!["billing.admin".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(payload["sub"], "alice-sub");

    let missing = client
        .verify_access_token(
            &token,
            AccessTokenChecks {
                ark_claims: vec!["payroll.admin".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(missing.oauth_error(), Some("insufficient_scope"));

    // A token addressed to one agent is not an ordinary access token of this tenant.
    let for_agent = idp.issue_access_token(CLIENT_ID, "openid", json!({"aud": "some-agent"}));
    assert_eq!(
        client
            .verify_access_token(&for_agent, AccessTokenChecks::default())
            .await
            .unwrap_err()
            .claim(),
        Some("aud")
    );

    // An ID token presented as an access token fails the RFC 9068 type check.
    let id_like = sign(
        &idp.active_key(),
        "JWT",
        &json!({"iss": idp.issuer, "sub": "x", "aud": "test_idp_api", "iat": now(), "exp": now() + 60}),
    );
    assert_eq!(
        client
            .verify_access_token(&id_like, AccessTokenChecks::default())
            .await
            .unwrap_err()
            .claim(),
        Some("typ")
    );
}

#[tokio::test]
async fn client_credentials_from_the_protocol_client_are_cached() {
    let idp = FakeIdp::start().await;
    let machine = ArkOAuthClient::new(ArkOptions {
        authority: idp.issuer.clone(),
        client_id: MACHINE_ID.into(),
        client_secret: Some(MACHINE_SECRET.into()),
        ..Default::default()
    })
    .unwrap();
    let options = ClientCredentialsOptions {
        scopes: vec!["client.register".into()],
        ..Default::default()
    };
    let first = machine.client_credentials(options.clone()).await.unwrap();
    let second = machine.client_credentials(options).await.unwrap();
    assert_eq!(first.access_token, second.access_token);
    assert_eq!(idp.with(|s| s.token_requests.len()), 1);

    let public = ArkOAuthClient::new(ArkOptions {
        authority: idp.issuer.clone(),
        client_id: "spa".into(),
        ..Default::default()
    })
    .unwrap();
    assert!(matches!(
        public
            .client_credentials(ClientCredentialsOptions::default())
            .await
            .unwrap_err(),
        ArkError::Config(_)
    ));
}

#[tokio::test]
async fn an_issuer_mismatch_in_discovery_is_a_configuration_error() {
    let idp = FakeIdp::start().await;
    let wrong = ArkOAuthClient::new(ArkOptions {
        // The base URL without the tenant: the most common mistake there is.
        authority: format!("{}/test_idp/../test_idp", idp.base),
        client_id: CLIENT_ID.into(),
        ..Default::default()
    })
    .unwrap();
    let error = wrong.metadata().await.unwrap_err();
    assert!(matches!(error, ArkError::Config(_)), "{error}");

    let missing_tenant = ArkOAuthClient::new(ArkOptions {
        authority: idp.base.clone(),
        client_id: CLIENT_ID.into(),
        ..Default::default()
    })
    .unwrap();
    assert!(missing_tenant.metadata().await.is_err());
}

#[tokio::test]
async fn check_setup_reports_a_scope_the_tenant_does_not_publish() {
    let idp = FakeIdp::start().await;
    let client = ArkOAuthClient::new(ArkOptions {
        authority: idp.issuer.clone(),
        client_id: CLIENT_ID.into(),
        scopes: vec!["openid".into(), "made.up".into()],
        ..Default::default()
    })
    .unwrap();
    let report = client.check_setup(Some("http://127.0.0.1:3000")).await;
    assert_eq!(report["discovery_ok"], true);
    assert_eq!(report["redirect_uri"], "http://127.0.0.1:3000/signin-oidc");
    let problems = report["problems"].as_array().unwrap();
    assert!(
        problems
            .iter()
            .any(|p| p.as_str().unwrap().contains("made.up"))
    );
    assert_eq!(report["signing_keys"][0]["kid"], "key-1");
}

// -------------------------------------------------------------------------------------------------
// the response mode
// -------------------------------------------------------------------------------------------------

fn client_asking_for(idp: &FakeIdp, response_mode: &str) -> ArkOAuthClient {
    ArkOAuthClient::new(ArkOptions {
        authority: idp.issuer.clone(),
        client_id: CLIENT_ID.into(),
        client_secret: Some(CLIENT_SECRET.into()),
        redirect_uri: Some(REDIRECT.into()),
        response_mode: response_mode.into(),
        ..Default::default()
    })
    .unwrap()
}

fn register_mode(idp: &FakeIdp, mode: &str) {
    idp.with(|s| s.clients.get_mut(CLIENT_ID).unwrap().response_mode = Some(mode.into()));
}

#[tokio::test]
async fn no_response_mode_is_sent_by_default_and_an_explicit_one_is() {
    let idp = FakeIdp::start().await;

    // The default names none, so the provider's registration for the client decides.
    let (tx, _) = authorize(&idp, &client(&idp)).await;
    assert!(!tx.url.contains("response_mode"), "{}", tx.url);
    assert!(!idp.last_authorize().contains_key("response_mode"));

    for mode in ["query", "form_post"] {
        let tx = client_asking_for(&idp, mode)
            .create_authorization_url(AuthorizationUrlOptions::default())
            .await
            .unwrap();
        idp.visit(&tx.url).await;
        assert_eq!(idp.last_authorize()["response_mode"], mode);
    }

    // The setting is the one way to name a mode: an extra parameter cannot slip one in, with
    // the setting empty or set.
    let extra: std::collections::BTreeMap<String, String> =
        [("response_mode".to_string(), "fragment".to_string())].into();
    let tx = client(&idp)
        .create_authorization_url(AuthorizationUrlOptions {
            extra: extra.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!tx.url.contains("response_mode"), "{}", tx.url);
    let tx = client_asking_for(&idp, "query")
        .create_authorization_url(AuthorizationUrlOptions {
            extra,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(tx.url.contains("response_mode=query"), "{}", tx.url);
    assert!(!tx.url.contains("fragment"), "{}", tx.url);

    // Anything this client could not receive is refused when it is built.
    for mode in ["fragment", "web_message"] {
        let error = ArkOAuthClient::new(ArkOptions {
            authority: idp.issuer.clone(),
            client_id: CLIENT_ID.into(),
            response_mode: mode.into(),
            ..Default::default()
        })
        .unwrap_err();
        assert!(matches!(error, ArkError::Config(_)), "{error}");
        assert!(
            error
                .to_string()
                .starts_with(&format!("ark_oauth_client: 'response_mode' is '{mode}'; ")),
            "{error}"
        );
    }
}

#[tokio::test]
async fn the_mode_registered_for_the_client_answers_a_request_that_names_none() {
    let idp = FakeIdp::start().await;
    register_mode(&idp, "form_post");
    let client = client(&idp);
    let tx = client
        .create_authorization_url(AuthorizationUrlOptions::default())
        .await
        .unwrap();

    // The provider's page posts the answer; the same checks apply to it however it arrived.
    let (action, fields) = idp.authorize_form_post(&tx.url).await;
    assert_eq!(action, REDIRECT);
    let params: HashMap<String, String> = fields.into_iter().collect();
    assert_eq!(params["state"], tx.state);
    assert_eq!(params["iss"], idp.issuer);
    let tokens = client.handle_callback(&params, &tx, None).await.unwrap();
    assert_eq!(tokens.subject().as_deref(), Some("alice-sub"));

    // Registered for query, the same request is answered in the query string, as it always was.
    register_mode(&idp, "query");
    let (tx, params) = authorize(&idp, &client).await;
    assert!(client.handle_callback(&params, &tx, None).await.is_ok());
}

#[tokio::test]
async fn a_mode_other_than_the_registered_one_is_refused_and_the_error_names_the_known_issue() {
    let idp = FakeIdp::start().await;
    register_mode(&idp, "form_post");
    let client = client_asking_for(&idp, "query");
    let tx = client
        .create_authorization_url(AuthorizationUrlOptions::default())
        .await
        .unwrap();
    // Refused in the registered mode, never answered in the one asked for.
    let (_, fields) = idp.authorize_form_post(&tx.url).await;
    let params: HashMap<String, String> = fields.into_iter().collect();
    assert!(!params.contains_key("code"));
    let error = client
        .handle_callback(&params, &tx, None)
        .await
        .unwrap_err();

    // The error is what it always was: the provider's code and its description, word for word.
    assert_eq!(error.oauth_error(), Some("invalid_request"), "{error}");
    assert!(
        error.to_string().starts_with(
            "invalid_request: this client is registered for response_mode form_post; the request \
             asked for query."
        ),
        "{error}"
    );
    // And beside it, what the support lexicon knows about that text.
    let known = error.support().expect("the lexicon knows this refusal");
    assert_eq!(known.id, "response-mode-not-allowed-for-client");
    assert_eq!(known.confidence, "high");
    assert!(!known.fix.is_empty());
    assert_eq!(
        ark_oauth_client::support::hint_line(&known),
        format!("ark-support: {}: {}.", known.id, known.title)
    );

    // Registered the other way round, the refusal comes back in the query string.
    register_mode(&idp, "query");
    let client = client_asking_for(&idp, "form_post");
    let tx = client
        .create_authorization_url(AuthorizationUrlOptions::default())
        .await
        .unwrap();
    let callback = idp.authorize(&tx.url).await;
    let error = client
        .handle_callback(&ArkOAuthClient::read_callback_params(&callback), &tx, None)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("registered for response_mode query; the request asked for form_post"),
        "{error}"
    );
    assert!(error.support().is_some());

    // Most failures are not a known issue, and say so by saying nothing.
    let mismatch = client
        .handle_callback(
            &HashMap::from([("state".to_string(), "not-ours".to_string())]),
            &tx,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(mismatch, ArkError::Callback(_)), "{mismatch}");
    assert_eq!(mismatch.support(), None);
}

#[tokio::test]
async fn check_setup_shows_the_response_mode_and_flags_one_the_provider_does_not_list() {
    let idp = FakeIdp::start().await;
    let has_mode_problem = |report: &serde_json::Value| {
        report["problems"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p.as_str().unwrap().contains("response_mode"))
    };

    let report = client(&idp).check_setup(None).await;
    assert_eq!(report["response_mode"], "provider decides");
    assert!(!has_mode_problem(&report), "{report}");

    let asking = client_asking_for(&idp, "form_post");
    let report = asking.check_setup(None).await;
    assert_eq!(report["response_mode"], "form_post");
    assert!(!has_mode_problem(&report), "{report}");

    // A provider that lists its modes and not this one. Raised only because one was asked for.
    idp.with(|s| s.response_modes_supported = vec!["query".into()]);
    let report = asking.check_setup(None).await;
    assert!(
        report["problems"].as_array().unwrap().iter().any(|p| {
            p.as_str()
                .unwrap()
                .starts_with("The provider does not support response_mode 'form_post'")
        }),
        "{report}"
    );
    let report = client(&idp).check_setup(None).await;
    assert_eq!(report["response_mode"], "provider decides");
    assert!(!has_mode_problem(&report), "{report}");
}
