//! A stand-in for the Ark identity server on 127.0.0.1, close enough on the wire to test a client
//! against — the Rust counterpart of `ark_oauth_client_py/tests/stub_idp.py`.
//!
//! It mirrors what `Ark.oAuth.Oidc` does: the paths under `/{tenant}/oauth2/…`, RS256 with a `kid`
//! and two published keys across a rotation, `at+jwt` access tokens carrying `ark_claims`, ID tokens
//! with `at_hash`/`c_hash`, `iss` on the authorization response (RFC 9207), refresh-token rotation
//! where replaying a retired token revokes the family, scopes as a whitelist, redirect URIs matched
//! byte for byte, RFC 7591/7592 registration behind a `client.register` token, `updated_at` as epoch
//! seconds, and RP-initiated logout that redirects only on a verified `id_token_hint` and a
//! registered return address (no hint: the confirmation page; anything unverifiable: a 400 page).
//! A client may be registered for a response mode (the console's "Sign-in answer"): it applies when
//! the request names none, a request that names another is refused in the registered mode, and
//! `form_post` is answered with the page that posts the values to the redirect URI.
//! The keys are generated in the test; nothing ever leaves the machine.

#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http_body_util::BodyExt;
use ring::digest;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use rsa::pkcs8::EncodePrivateKey;
use rsa::traits::PublicKeyParts;
use serde_json::{Map, Value, json};
use tower::ServiceExt;

pub const TENANT: &str = "test_idp";
pub const CLIENT_ID: &str = "web-app";
pub const CLIENT_SECRET: &str = "test-client-secret";
pub const MACHINE_ID: &str = "test_idp_machine";
pub const MACHINE_SECRET: &str = "test-machine-secret";
pub const SESSION_SECRET: &str = "test-session-secret-not-real";
pub const APP_HOST: &str = "127.0.0.1:3000";
/// The user's `updated_at`, as the provider sends it: epoch seconds.
pub const UPDATED_AT: i64 = 1_764_806_400;

/// The response modes the provider knows, as the server lists them in discovery.
pub const RESPONSE_MODES: [&str; 3] = ["query", "fragment", "form_post"];

/// One RSA key: the PKCS#8 DER to sign with, and the public JWK the provider publishes.
#[derive(Clone)]
pub struct TestKey {
    pub kid: String,
    pub pkcs8: Arc<Vec<u8>>,
    pub jwk: Value,
}

/// A generated key: PKCS#8 DER, modulus, exponent.
type KeyMaterial = (Vec<u8>, Vec<u8>, Vec<u8>);

/// Generating a 2048-bit key costs real time, so each test binary makes three and shares them.
fn key_pool() -> &'static Vec<KeyMaterial> {
    static POOL: OnceLock<Vec<KeyMaterial>> = OnceLock::new();
    POOL.get_or_init(|| {
        let mut rng = rand::thread_rng();
        (0..3)
            .map(|_| {
                let key = rsa::RsaPrivateKey::new(&mut rng, 2048).expect("generate a test RSA key");
                let der = key.to_pkcs8_der().expect("pkcs8").as_bytes().to_vec();
                (der, key.n().to_bytes_be(), key.e().to_bytes_be())
            })
            .collect()
    })
}

pub fn test_key(index: usize, kid: &str) -> TestKey {
    let (der, n, e) = &key_pool()[index % 3];
    TestKey {
        kid: kid.to_string(),
        pkcs8: Arc::new(der.clone()),
        jwk: json!({
            "kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
            "n": URL_SAFE_NO_PAD.encode(n), "e": URL_SAFE_NO_PAD.encode(e),
        }),
    }
}

pub fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Signs a compact JWS with RS256.
pub fn sign(key: &TestKey, typ: &str, payload: &Value) -> String {
    let header = json!({"alg": "RS256", "typ": typ, "kid": key.kid});
    let input = format!("{}.{}", b64(header.to_string()), b64(payload.to_string()));
    let pair = RsaKeyPair::from_pkcs8(&key.pkcs8).expect("pkcs8 key pair");
    let mut signature = vec![0u8; pair.public().modulus_len()];
    pair.sign(
        &RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        input.as_bytes(),
        &mut signature,
    )
    .expect("sign");
    format!("{input}.{}", b64(signature))
}

pub fn half_hash(value: &str) -> String {
    let d = digest::digest(&digest::SHA256, value.as_bytes());
    b64(&d.as_ref()[..16])
}

/// A client the provider knows.
#[derive(Clone, Debug)]
pub struct ClientRecord {
    pub secret: Option<String>,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
    pub grant_types: Vec<String>,
    /// The mode the operator registered for this client; `None`: the application decides.
    pub response_mode: Option<String>,
}

/// Ways to make the provider misbehave, one test at a time.
#[derive(Clone, Debug, Default)]
pub struct Tamper {
    pub nonce: Option<String>,
    pub id_token_audience: Option<String>,
    pub id_token_exp_offset: Option<i64>,
    pub iss_param: Option<String>,
    pub omit_iss_param: bool,
    pub at_hash: Option<String>,
    pub id_token_issuer: Option<String>,
}

#[derive(Debug, Clone)]
struct CodeRecord {
    client_id: String,
    redirect_uri: String,
    nonce: Option<String>,
    challenge: String,
    scope: String,
}

#[derive(Debug, Clone)]
struct RefreshRecord {
    client_id: String,
    scope: String,
    family: String,
    used: bool,
}

#[derive(Debug, Clone)]
pub struct Registration {
    pub client_id: String,
    pub access_token: String,
    pub metadata: Value,
}

pub struct IdpInner {
    pub issuer: String,
    pub keys: Vec<TestKey>,
    pub active_kid: String,
    pub clients: HashMap<String, ClientRecord>,
    codes: HashMap<String, CodeRecord>,
    refresh_tokens: HashMap<String, RefreshRecord>,
    revoked_families: Vec<String>,
    pub access_tokens: HashMap<String, (String, String)>,
    pub user: Map<String, Value>,
    pub ark_claims: Vec<String>,
    pub access_token_lifetime: i64,
    pub tamper: Tamper,
    pub authorize_requests: Vec<HashMap<String, String>>,
    pub token_requests: Vec<HashMap<String, String>>,
    pub end_session_requests: Vec<HashMap<String, String>>,
    pub revoked: Vec<String>,
    pub registrations: HashMap<String, Registration>,
    pub registration_enabled: bool,
    pub jwks_fetches: usize,
    pub discovery_fetches: usize,
    pub rotate_refresh_tokens: bool,
    /// What discovery lists as `response_modes_supported`.
    pub response_modes_supported: Vec<String>,
}

#[derive(Clone)]
pub struct FakeIdp {
    pub base: String,
    pub issuer: String,
    pub state: Arc<Mutex<IdpInner>>,
}

fn default_clients(app_hosts: &[&str]) -> HashMap<String, ClientRecord> {
    let mut redirects = Vec::new();
    let mut logouts = Vec::new();
    for host in app_hosts {
        redirects.push(format!("{host}/signin-oidc"));
        logouts.push(format!("{host}/signout-callback-oidc"));
    }
    let scopes: Vec<String> = ["openid", "profile", "email", "offline_access"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let mut clients = HashMap::new();
    clients.insert(
        CLIENT_ID.to_string(),
        ClientRecord {
            secret: Some(CLIENT_SECRET.into()),
            redirect_uris: redirects.clone(),
            post_logout_redirect_uris: logouts.clone(),
            scopes: scopes.clone(),
            grant_types: vec!["authorization_code".into(), "refresh_token".into()],
            response_mode: None,
        },
    );
    clients.insert(
        "second-app".to_string(),
        ClientRecord {
            secret: Some("test-second-secret".into()),
            redirect_uris: redirects,
            post_logout_redirect_uris: logouts,
            scopes,
            grant_types: vec!["authorization_code".into(), "refresh_token".into()],
            response_mode: None,
        },
    );
    clients.insert(
        MACHINE_ID.to_string(),
        ClientRecord {
            secret: Some(MACHINE_SECRET.into()),
            redirect_uris: vec![],
            post_logout_redirect_uris: vec![],
            scopes: vec!["client.register".into(), "reports.read".into()],
            grant_types: vec!["client_credentials".into()],
            response_mode: None,
        },
    );
    clients
}

impl FakeIdp {
    /// Starts the provider on an ephemeral 127.0.0.1 port.
    pub async fn start() -> Self {
        Self::start_on("127.0.0.1:0").await
    }

    /// Starts the provider on an address of the caller's choosing, for a check with a real browser.
    pub async fn start_on(address: &str) -> Self {
        let listener = tokio::net::TcpListener::bind(address).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let base = format!("http://127.0.0.1:{port}");
        let issuer = format!("{base}/{TENANT}");
        let key = test_key(0, "key-1");
        let mut user = Map::new();
        user.insert("sub".into(), json!("alice-sub"));
        user.insert("name".into(), json!("Alice Example"));
        user.insert("email".into(), json!("alice@example.com"));
        user.insert("preferred_username".into(), json!("alice"));
        user.insert("email_verified".into(), json!(true));
        // Epoch seconds, a JSON number, in the ID token and UserInfo alike (OIDC Core §5.1).
        user.insert("updated_at".into(), json!(UPDATED_AT));
        let state = Arc::new(Mutex::new(IdpInner {
            issuer: issuer.clone(),
            active_kid: key.kid.clone(),
            keys: vec![key],
            clients: default_clients(&[&format!("http://{APP_HOST}"), "https://app.example.com"]),
            codes: HashMap::new(),
            refresh_tokens: HashMap::new(),
            revoked_families: Vec::new(),
            access_tokens: HashMap::new(),
            user,
            ark_claims: vec!["alice".into(), "billing.admin".into()],
            access_token_lifetime: 3600,
            tamper: Tamper::default(),
            authorize_requests: Vec::new(),
            token_requests: Vec::new(),
            end_session_requests: Vec::new(),
            revoked: Vec::new(),
            registrations: HashMap::new(),
            registration_enabled: true,
            jwks_fetches: 0,
            discovery_fetches: 0,
            rotate_refresh_tokens: true,
            response_modes_supported: RESPONSE_MODES.iter().map(|m| m.to_string()).collect(),
        }));

        let tenant = format!("/{TENANT}");
        let app = Router::new()
            .route(
                &format!("{tenant}/.well-known/openid-configuration"),
                get(discovery),
            )
            .route(&format!("{tenant}/.well-known/jwks.json"), get(jwks))
            .route(&format!("{tenant}/oauth2/authorize"), get(authorize))
            .route(&format!("{tenant}/oauth2/token"), post(token))
            .route(&format!("{tenant}/oauth2/userinfo"), get(userinfo))
            .route(&format!("{tenant}/oauth2/revoke"), post(revoke))
            .route(&format!("{tenant}/oauth2/logout"), get(end_session))
            .route(&format!("{tenant}/oauth2/register"), post(register))
            .route(
                &format!("{tenant}/oauth2/register/{{client_id}}"),
                get(read_registration).delete(delete_registration),
            )
            .with_state(state.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self {
            base,
            issuer,
            state,
        }
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut IdpInner) -> R) -> R {
        f(&mut self.state.lock().unwrap())
    }

    /// Publishes a new key and signs with it from now on; the old one stays published.
    pub fn rotate_key(&self, index: usize, kid: &str) {
        self.with(|s| {
            s.keys.push(test_key(index, kid));
            s.active_kid = kid.to_string();
        });
    }

    /// Signs with a key that is not published at all.
    pub fn sign_with_unpublished(&self, index: usize, kid: &str) -> TestKey {
        test_key(index, kid)
    }

    pub fn active_key(&self) -> TestKey {
        self.with(|s| {
            s.keys
                .iter()
                .find(|k| k.kid == s.active_kid)
                .cloned()
                .unwrap()
        })
    }

    /// An access token the provider would issue, for tests of the API side.
    pub fn issue_access_token(&self, client_id: &str, scope: &str, extra: Value) -> String {
        let key = self.active_key();
        let issuer = self.issuer.clone();
        let mut payload = json!({
            "iss": issuer, "sub": "alice-sub", "aud": format!("{TENANT}_api"), "client_id": client_id,
            "scope": scope, "ark_claims": ["alice", "billing.admin"], "iat": now(), "exp": now() + 600,
            "jti": uuid(),
        });
        if let (Some(target), Some(extra)) = (payload.as_object_mut(), extra.as_object()) {
            for (k, v) in extra {
                target.insert(k.clone(), v.clone());
            }
        }
        sign(&key, "at+jwt", &payload)
    }

    /// The authorization step a browser would take: GET the authorize URL, return where the
    /// provider redirects (the callback URL with `code`, `state` and `iss`).
    pub async fn authorize(&self, url: &str) -> String {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let response = client.get(url).send().await.unwrap();
        assert_eq!(
            response.status(),
            302,
            "the provider refused the authorize request"
        );
        response.headers()["location"].to_str().unwrap().to_string()
    }

    /// A browser's GET of a provider URL, redirects not followed: status, `Location`, body.
    pub async fn visit(&self, url: &str) -> (u16, Option<String>, String) {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let response = client.get(url).send().await.unwrap();
        let status = response.status().as_u16();
        let location = response
            .headers()
            .get("location")
            .map(|v| v.to_str().unwrap().to_string());
        (status, location, response.text().await.unwrap())
    }

    /// The authorization step when the answer is a form post: GET the authorize URL and return
    /// what the provider's page would make the browser POST — where to, and the fields.
    pub async fn authorize_form_post(&self, url: &str) -> (String, Vec<(String, String)>) {
        let (status, _, body) = self.visit(url).await;
        assert_eq!(status, 200, "expected the form-post page, got: {body}");
        parse_form(&body)
    }

    pub fn last_authorize(&self) -> HashMap<String, String> {
        self.with(|s| s.authorize_requests.last().cloned().unwrap_or_default())
    }
}

fn uuid() -> String {
    let mut bytes = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).unwrap();
    b64(bytes)
}

type Shared = Arc<Mutex<IdpInner>>;

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    (
        status,
        Json(json!({"error": error, "error_description": description})),
    )
        .into_response()
}

async fn discovery(State(state): State<Shared>) -> Response {
    let mut s = state.lock().unwrap();
    s.discovery_fetches += 1;
    let i = s.issuer.clone();
    let mut doc = json!({
        "issuer": i,
        "authorization_endpoint": format!("{i}/oauth2/authorize"),
        "token_endpoint": format!("{i}/oauth2/token"),
        "userinfo_endpoint": format!("{i}/oauth2/userinfo"),
        "jwks_uri": format!("{i}/.well-known/jwks.json"),
        "end_session_endpoint": format!("{i}/oauth2/logout"),
        "revocation_endpoint": format!("{i}/oauth2/revoke"),
        "scopes_supported": ["openid", "profile", "email", "offline_access", "client.register", "reports.read"],
        "response_types_supported": ["code"],
        "response_modes_supported": s.response_modes_supported,
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "authorization_response_iss_parameter_supported": true,
        "ark_access_token_audience": format!("{TENANT}_api"),
    });
    if s.registration_enabled {
        doc["registration_endpoint"] = json!(format!("{i}/oauth2/register"));
    }
    Json(doc).into_response()
}

async fn jwks(State(state): State<Shared>) -> Response {
    let mut s = state.lock().unwrap();
    s.jwks_fetches += 1;
    let keys: Vec<Value> = s.keys.iter().map(|k| k.jwk.clone()).collect();
    Json(json!({ "keys": keys })).into_response()
}

fn redirect_with(target: &str, params: &[(&str, &str)]) -> Response {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params.iter())
        .finish();
    let separator = if target.contains('?') { '&' } else { '?' };
    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, format!("{target}{separator}{query}"))
        .body(Body::empty())
        .unwrap()
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

fn html_unescape(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#x27;", "'")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

/// Reads a page holding one form: its `action`, and each hidden input's name and value, in order.
/// Enough for the provider's form-post page and for the application's relay page.
pub fn parse_form(body: &str) -> (String, Vec<(String, String)>) {
    let attribute = |tag: &str, name: &str| -> Option<String> {
        let start = tag.find(&format!("{name}=\""))? + name.len() + 2;
        let end = tag[start..].find('"')? + start;
        Some(html_unescape(&tag[start..end]))
    };
    let form = body
        .split("<form")
        .nth(1)
        .unwrap_or_else(|| panic!("no form in: {body}"));
    let action = attribute(form.split('>').next().unwrap(), "action").expect("a form action");
    let fields = form
        .split("<input")
        .skip(1)
        .map(|rest| rest.split('>').next().unwrap())
        .filter_map(|tag| Some((attribute(tag, "name")?, attribute(tag, "value")?)))
        .collect();
    (action, fields)
}

/// The answer to an authorization request in the mode it is owed in: a redirect carrying the values
/// in the query string (or the fragment), or, for `form_post`, the page that posts them to the
/// redirect URI — one hidden input each, self-submitting, as the server's own page is.
fn respond(target: &str, mode: &str, params: &[(&str, &str)]) -> Response {
    match mode {
        "form_post" => {
            let inputs: String = params
                .iter()
                .map(|(name, value)| {
                    format!(
                        "<input type=\"hidden\" name=\"{}\" value=\"{}\" />",
                        html_escape(name),
                        html_escape(value)
                    )
                })
                .collect();
            axum::response::Html(format!(
                "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\" />\
                 <title>Signing you in…</title></head>\
                 <body onload=\"document.forms[0].submit()\"><p>Signing you in…</p>\
                 <form method=\"post\" action=\"{}\">{inputs}\
                 <noscript><button type=\"submit\">Continue</button></noscript></form>\
                 </body></html>",
                html_escape(target)
            ))
            .into_response()
        }
        "fragment" => {
            let query = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(params.iter())
                .finish();
            Response::builder()
                .status(StatusCode::FOUND)
                .header(header::LOCATION, format!("{target}#{query}"))
                .body(Body::empty())
                .unwrap()
        }
        _ => redirect_with(target, params),
    }
}

async fn authorize(
    State(state): State<Shared>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let mut s = state.lock().unwrap();
    s.authorize_requests.push(q.clone());
    let Some(client) = s
        .clients
        .get(q.get("client_id").map(String::as_str).unwrap_or(""))
        .cloned()
    else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_client", "unknown client");
    };
    let redirect_uri = q.get("redirect_uri").cloned().unwrap_or_default();
    // Byte for byte, no wildcards.
    if !client.redirect_uris.contains(&redirect_uri) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri is not registered",
        );
    }
    let state_param = q.get("state").cloned().unwrap_or_default();
    let issuer = s.issuer.clone();
    // The mode the request names; failing that the one the client is registered for; failing that
    // query. From here on every answer, a refusal included, goes back to the client in a mode.
    let requested = q.get("response_mode").filter(|m| !m.is_empty()).cloned();
    let registered = client.response_mode.clone();
    let mode = requested
        .or_else(|| registered.clone())
        .unwrap_or_else(|| "query".into());
    let fallback = registered.clone().unwrap_or_else(|| "query".into());
    if !RESPONSE_MODES.contains(&mode.as_str()) {
        return respond(
            &redirect_uri,
            &fallback,
            &[
                ("error", "invalid_request"),
                ("error_description", "unsupported response_mode."),
                ("state", &state_param),
                ("iss", &issuer),
            ],
        );
    }
    if let Some(registered) = registered.filter(|r| *r != mode) {
        // Refused, never answered in the mode asked for: the operator registered the other one
        // because this one does not arrive. The refusal goes back in the registered mode.
        return respond(
            &redirect_uri,
            &registered,
            &[
                ("error", "invalid_request"),
                (
                    "error_description",
                    &format!(
                        "this client is registered for response_mode {registered}; the request \
                         asked for {mode}. Remove the response mode from the application's \
                         settings, or change the client's Sign-in answer."
                    ),
                ),
                ("state", &state_param),
                ("iss", &issuer),
            ],
        );
    }
    if q.get("response_type").map(String::as_str) != Some("code")
        || q.get("code_challenge_method").map(String::as_str) != Some("S256")
    {
        return respond(
            &redirect_uri,
            &mode,
            &[
                ("error", "invalid_request"),
                ("state", &state_param),
                ("iss", &issuer),
            ],
        );
    }
    let scope = q.get("scope").cloned().unwrap_or_default();
    // A whitelist: an unregistered scope is refused, not dropped.
    if scope
        .split(' ')
        .any(|sc| !client.scopes.iter().any(|c| c == sc))
    {
        return respond(
            &redirect_uri,
            &mode,
            &[
                ("error", "invalid_scope"),
                ("state", &state_param),
                ("iss", &issuer),
            ],
        );
    }
    let code = uuid();
    s.codes.insert(
        code.clone(),
        CodeRecord {
            client_id: q["client_id"].clone(),
            redirect_uri: redirect_uri.clone(),
            nonce: q.get("nonce").cloned(),
            challenge: q.get("code_challenge").cloned().unwrap_or_default(),
            scope,
        },
    );
    let iss = s.tamper.iss_param.clone().unwrap_or(issuer);
    if s.tamper.omit_iss_param {
        respond(
            &redirect_uri,
            &mode,
            &[("code", &code), ("state", &state_param)],
        )
    } else {
        respond(
            &redirect_uri,
            &mode,
            &[("code", &code), ("state", &state_param), ("iss", &iss)],
        )
    }
}

/// Client authentication: Basic or client_secret_post, never both.
fn authenticate(
    s: &IdpInner,
    headers: &HeaderMap,
    form: &HashMap<String, String>,
) -> Result<String, Response> {
    let basic = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic "))
        .and_then(|v| STANDARD.decode(v).ok())
        .and_then(|v| String::from_utf8(v).ok())
        .and_then(|pair| {
            pair.split_once(':').map(|(a, b)| {
                (
                    url::form_urlencoded::parse(format!("a={a}").as_bytes())
                        .next()
                        .unwrap()
                        .1
                        .to_string(),
                    url::form_urlencoded::parse(format!("b={b}").as_bytes())
                        .next()
                        .unwrap()
                        .1
                        .to_string(),
                )
            })
        });
    let posted = form.get("client_secret").cloned();
    if basic.is_some() && posted.is_some() {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "more than one client credential",
        ));
    }
    let (id, secret) = match basic {
        Some((id, secret)) => (id, Some(secret)),
        None => (form.get("client_id").cloned().unwrap_or_default(), posted),
    };
    let Some(client) = s.clients.get(&id) else {
        return Err(oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "unknown client",
        ));
    };
    if client.secret != secret {
        return Err(oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "client authentication failed",
        ));
    }
    Ok(id)
}

fn issue(
    s: &mut IdpInner,
    client_id: &str,
    scope: &str,
    nonce: Option<String>,
    code: Option<&str>,
    family: Option<String>,
) -> Value {
    let key = s
        .keys
        .iter()
        .find(|k| k.kid == s.active_kid)
        .cloned()
        .unwrap();
    let issued = now();
    let access_payload = json!({
        "iss": s.issuer, "sub": s.user["sub"], "aud": format!("{TENANT}_api"), "client_id": client_id,
        "scope": scope, "ark_claims": s.ark_claims, "iat": issued, "exp": issued + s.access_token_lifetime,
        "jti": uuid(),
    });
    let access_token = sign(&key, "at+jwt", &access_payload);
    s.access_tokens.insert(
        access_token.clone(),
        (client_id.to_string(), scope.to_string()),
    );
    let mut response = json!({
        "access_token": access_token, "token_type": "Bearer", "expires_in": s.access_token_lifetime,
        "scope": scope,
    });
    if scope.split(' ').any(|x| x == "openid") {
        let tamper = s.tamper.clone();
        let mut id_payload = json!({
            "iss": tamper.id_token_issuer.clone().unwrap_or_else(|| s.issuer.clone()),
            "sub": s.user["sub"],
            "aud": tamper.id_token_audience.clone().unwrap_or_else(|| client_id.to_string()),
            "azp": client_id, "iat": issued,
            "exp": issued + tamper.id_token_exp_offset.unwrap_or(300),
            "auth_time": issued,
            "at_hash": tamper.at_hash.clone().unwrap_or_else(|| half_hash(&access_token)),
        });
        for (k, v) in s.user.iter() {
            if k != "sub" {
                id_payload[k] = v.clone();
            }
        }
        if let Some(nonce) = tamper.nonce.clone().or(nonce) {
            id_payload["nonce"] = json!(nonce);
        }
        if let Some(code) = code {
            id_payload["c_hash"] = json!(half_hash(code));
        }
        response["id_token"] = json!(sign(&key, "JWT", &id_payload));
    }
    if scope.split(' ').any(|x| x == "offline_access") {
        let refresh = uuid();
        s.refresh_tokens.insert(
            refresh.clone(),
            RefreshRecord {
                client_id: client_id.to_string(),
                scope: scope.to_string(),
                family: family.unwrap_or_else(uuid),
                used: false,
            },
        );
        response["refresh_token"] = json!(refresh);
    }
    response
}

async fn token(
    State(state): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let mut s = state.lock().unwrap();
    s.token_requests.push(form.clone());
    let client_id = match authenticate(&s, &headers, &form) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let client = s.clients[&client_id].clone();
    match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            let Some(record) = s
                .codes
                .remove(form.get("code").map(String::as_str).unwrap_or(""))
            else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "unknown or used code",
                );
            };
            if record.client_id != client_id
                || Some(&record.redirect_uri) != form.get("redirect_uri")
            {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "code was issued to another client or redirect_uri",
                );
            }
            let verifier = form.get("code_verifier").cloned().unwrap_or_default();
            let challenge = b64(digest::digest(&digest::SHA256, verifier.as_bytes()));
            if challenge != record.challenge {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "PKCE verification failed",
                );
            }
            let code = form["code"].clone();
            Json(issue(
                &mut s,
                &client_id,
                &record.scope,
                record.nonce,
                Some(&code),
                None,
            ))
            .into_response()
        }
        Some("refresh_token") => {
            let presented = form.get("refresh_token").cloned().unwrap_or_default();
            let Some(record) = s.refresh_tokens.get(&presented).cloned() else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "unknown refresh token",
                );
            };
            if record.used || s.revoked_families.contains(&record.family) {
                // A second presentation is read as theft: the whole family goes.
                let family = record.family.clone();
                s.revoked_families.push(family);
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "refresh token replayed",
                );
            }
            if record.client_id != client_id {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "issued to another client",
                );
            }
            let mut response = issue(
                &mut s,
                &client_id,
                &record.scope,
                None,
                None,
                Some(record.family.clone()),
            );
            if s.rotate_refresh_tokens {
                s.refresh_tokens.get_mut(&presented).unwrap().used = true;
            } else if let Some(object) = response.as_object_mut() {
                object.remove("refresh_token");
            }
            Json(response).into_response()
        }
        Some("client_credentials") => {
            if !client.grant_types.iter().any(|g| g == "client_credentials") {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "unauthorized_client",
                    "client_credentials not allowed",
                );
            }
            let scope = form.get("scope").cloned().unwrap_or_default();
            if scope
                .split(' ')
                .filter(|x| !x.is_empty())
                .any(|x| !client.scopes.iter().any(|c| c == x))
            {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_scope",
                    "scope not allowed",
                );
            }
            let key = s
                .keys
                .iter()
                .find(|k| k.kid == s.active_kid)
                .cloned()
                .unwrap();
            let payload = json!({
                "iss": s.issuer, "sub": client_id, "aud": format!("{TENANT}_api"), "client_id": client_id,
                "scope": scope, "iat": now(), "exp": now() + 3600, "jti": uuid(),
            });
            let access_token = sign(&key, "at+jwt", &payload);
            s.access_tokens
                .insert(access_token.clone(), (client_id.clone(), scope.clone()));
            Json(json!({"access_token": access_token, "token_type": "Bearer", "expires_in": 3600, "scope": scope}))
                .into_response()
        }
        _ => oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "grant not supported",
        ),
    }
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_string)
}

async fn userinfo(State(state): State<Shared>, headers: HeaderMap) -> Response {
    let s = state.lock().unwrap();
    match bearer(&headers) {
        Some(token) if s.access_tokens.contains_key(&token) => {
            let mut user = s.user.clone();
            user.insert("department".into(), json!("finance"));
            Json(Value::Object(user)).into_response()
        }
        _ => oauth_error(StatusCode::UNAUTHORIZED, "invalid_token", "no token"),
    }
}

async fn revoke(
    State(state): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let mut s = state.lock().unwrap();
    if let Err(response) = authenticate(&s, &headers, &form) {
        return response;
    }
    let token = form.get("token").cloned().unwrap_or_default();
    if let Some(record) = s.refresh_tokens.get(&token).cloned() {
        s.revoked_families.push(record.family);
    }
    s.revoked.push(token);
    StatusCode::OK.into_response()
}

/// The `aud` of an ID token this provider signed (any published key, this issuer), or `None` when
/// it does not verify. Its age is not checked: the server accepts an expired hint.
fn verify_id_token_hint(s: &IdpInner, token: &str) -> Option<Vec<String>> {
    let parts: Vec<&str> = token.split('.').collect();
    let [header, payload, signature] = parts.as_slice() else {
        return None;
    };
    let decode = |part: &str| URL_SAFE_NO_PAD.decode(part).ok();
    let header: Value = serde_json::from_slice(&decode(header)?).ok()?;
    let key = s.keys.iter().find(|k| header["kid"] == json!(k.kid))?;
    let n = decode(key.jwk["n"].as_str()?)?;
    let e = decode(key.jwk["e"].as_str()?)?;
    ring::signature::RsaPublicKeyComponents { n: &n, e: &e }
        .verify(
            &ring::signature::RSA_PKCS1_2048_8192_SHA256,
            format!("{}.{payload}", parts[0]).as_bytes(),
            &decode(signature)?,
        )
        .ok()?;
    let claims: Value = serde_json::from_slice(&decode(payload)?).ok()?;
    if claims["iss"] != json!(s.issuer) {
        return None;
    }
    match &claims["aud"] {
        Value::String(aud) => Some(vec![aud.clone()]),
        Value::Array(list) => Some(
            list.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
        ),
        _ => None,
    }
}

fn logout_page(status: StatusCode, body: String) -> Response {
    (status, axum::response::Html(body)).into_response()
}

/// L1 / L3: a request that cannot be verified — a 400 page with a Sign out button, never a redirect.
fn logout_refused(code: &str) -> Response {
    logout_page(
        StatusCode::BAD_REQUEST,
        format!(
            "<h1>We couldn't verify that sign-out request</h1>\
             <form method=\"post\"><input type=\"hidden\" name=\"ark_action\" value=\"logout\" />\
             <button type=\"submit\">Sign out</button></form>\
             <p>Error code <code>{code}</code></p>"
        ),
    )
}

/// RP-initiated logout as the server answers it (Release A), for what a client can observe. The
/// stub behaves as if the browser always held a live provider session.
async fn end_session(
    State(state): State<Shared>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let mut s = state.lock().unwrap();
    s.end_session_requests.push(q.clone());
    let param = |name: &str| q.get(name).filter(|v| !v.is_empty()).cloned();
    let target = param("post_logout_redirect_uri");
    let mut client_id = param("client_id");
    match param("id_token_hint") {
        // A genuine hint, whatever its age, stands in for the user's confirmation — but only for
        // the client it was issued to.
        Some(hint) => match verify_id_token_hint(&s, &hint) {
            None => return logout_refused("invalid_id_token_hint"),
            Some(aud) => match &client_id {
                None => client_id = aud.first().cloned(),
                Some(id) if aud.contains(id) => {}
                Some(_) => return logout_refused("id_token_hint_client_mismatch"),
            },
        },
        // A return address with nobody to check it against.
        None if client_id.is_none() && target.is_some() => {
            return logout_refused("client_id_required");
        }
        // Without a hint the request could have come from any page: the user is asked first.
        None => {
            return logout_page(
                StatusCode::OK,
                "<h1>Sign out?</h1><form method=\"post\">\
                 <input type=\"hidden\" name=\"ark_action\" value=\"logout\" />\
                 <button type=\"submit\">Sign out</button></form>"
                    .into(),
            );
        }
    }
    let Some(target) = target else {
        return logout_page(StatusCode::OK, "<h1>You're signed out</h1>".into());
    };
    let registered = client_id
        .and_then(|id| s.clients.get(&id))
        .is_some_and(|c| c.post_logout_redirect_uris.contains(&target));
    if !registered {
        // L2: signed out, but only to a registered address is anybody sent back.
        return logout_page(
            StatusCode::BAD_REQUEST,
            "<h1>You're signed out</h1><p>This sign-out return address is not registered.</p>\
             <p>Error code <code>post_logout_redirect_uri_not_registered</code></p>"
                .into(),
        );
    }
    match param("state") {
        Some(state_param) => redirect_with(&target, &[("state", &state_param)]),
        None => (StatusCode::FOUND, [(header::LOCATION, target)]).into_response(),
    }
}

async fn register(
    State(state): State<Shared>,
    headers: HeaderMap,
    Json(metadata): Json<Value>,
) -> Response {
    let mut s = state.lock().unwrap();
    if !s.registration_enabled {
        return oauth_error(
            StatusCode::FORBIDDEN,
            "registration_not_supported",
            "disabled",
        );
    }
    let Some(token) = bearer(&headers) else {
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "an initial access token is required to register a client.",
        );
    };
    match s.access_tokens.get(&token) {
        Some((_, scope)) if scope.split(' ').any(|x| x == "client.register") => {}
        Some(_) => {
            return oauth_error(
                StatusCode::FORBIDDEN,
                "insufficient_scope",
                "the initial access token needs the 'client.register' scope.",
            );
        }
        None => {
            return oauth_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "the initial access token is invalid.",
            );
        }
    }
    let client_id = metadata
        .get("client_id")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| format!("c_{}", &uuid()[..12]));
    if s.clients.contains_key(&client_id) {
        return oauth_error(
            StatusCode::CONFLICT,
            "invalid_client_metadata",
            "a client with that client_id already exists.",
        );
    }
    let method = metadata
        .get("token_endpoint_auth_method")
        .and_then(Value::as_str)
        .unwrap_or("client_secret_basic")
        .to_string();
    let secret = (method != "none").then(uuid);
    let access_token = uuid();
    let list = |name: &str| -> Vec<String> {
        metadata
            .get(name)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };
    s.clients.insert(
        client_id.clone(),
        ClientRecord {
            secret: secret.clone(),
            redirect_uris: list("redirect_uris"),
            post_logout_redirect_uris: list("post_logout_redirect_uris"),
            scopes: metadata
                .get("scope")
                .and_then(Value::as_str)
                .unwrap_or("openid")
                .split(' ')
                .map(str::to_string)
                .collect(),
            grant_types: list("grant_types"),
            response_mode: None,
        },
    );
    s.registrations.insert(
        client_id.clone(),
        Registration {
            client_id: client_id.clone(),
            access_token: access_token.clone(),
            metadata: metadata.clone(),
        },
    );
    let mut body = metadata.clone();
    body["client_id"] = json!(client_id);
    body["registration_access_token"] = json!(access_token);
    body["registration_client_uri"] = json!(format!("{}/oauth2/register/{client_id}", s.issuer));
    if let Some(secret) = secret {
        body["client_secret"] = json!(secret);
        body["client_secret_expires_at"] = json!(0);
    }
    (StatusCode::CREATED, Json(body)).into_response()
}

async fn read_registration(
    State(state): State<Shared>,
    Path(client_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let s = state.lock().unwrap();
    match s.registrations.get(&client_id) {
        Some(r) if bearer(&headers).as_deref() == Some(r.access_token.as_str()) => {
            let mut body = r.metadata.clone();
            body["client_id"] = json!(client_id);
            Json(body).into_response()
        }
        _ => oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "registration access token refused",
        ),
    }
}

async fn delete_registration(
    State(state): State<Shared>,
    Path(client_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let mut s = state.lock().unwrap();
    match s.registrations.get(&client_id).cloned() {
        Some(r) if bearer(&headers).as_deref() == Some(r.access_token.as_str()) => {
            s.registrations.remove(&client_id);
            s.clients.remove(&client_id);
            StatusCode::NO_CONTENT.into_response()
        }
        _ => oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "registration access token refused",
        ),
    }
}

// =================================================================================================
// a browser for the axum tests
// =================================================================================================

/// A browser with a cookie jar, driving an axum app in-process and the fake provider over HTTP.
pub struct Browser {
    pub app: Router,
    pub jar: HashMap<String, String>,
    pub host: String,
    pub forwarded_proto: Option<String>,
    /// Every `Set-Cookie` the app has sent, as it was sent.
    pub set_cookies: Vec<String>,
}

pub struct Page {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: String,
}

impl Page {
    pub fn location(&self) -> String {
        self.headers
            .get(header::LOCATION)
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_default()
    }

    pub fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect()
    }

    pub fn cookie(&self, prefix: &str) -> Option<String> {
        self.set_cookies()
            .into_iter()
            .find(|c| c.starts_with(prefix))
    }
}

impl Browser {
    pub fn new(app: Router) -> Self {
        Self {
            app,
            jar: HashMap::new(),
            host: APP_HOST.into(),
            forwarded_proto: None,
            set_cookies: Vec::new(),
        }
    }

    pub fn origin(&self) -> String {
        format!(
            "{}://{}",
            self.forwarded_proto.as_deref().unwrap_or("http"),
            self.host
        )
    }

    fn cookie_header(&self) -> String {
        self.jar
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    pub async fn request(&mut self, request: Request<Body>) -> Page {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        for value in headers.get_all(header::SET_COOKIE) {
            let text = value.to_str().unwrap().to_string();
            self.set_cookies.push(text.clone());
            let first = text.split(';').next().unwrap();
            let (name, value) = first.split_once('=').unwrap();
            if value.is_empty() || text.contains("Max-Age=0") {
                self.jar.remove(name);
            } else {
                self.jar.insert(name.to_string(), value.to_string());
            }
        }
        let body = response.into_body().collect().await.unwrap().to_bytes();
        Page {
            status,
            headers,
            body: String::from_utf8_lossy(&body).to_string(),
        }
    }

    fn builder(&self, method: &str, path: &str) -> axum::http::request::Builder {
        self.builder_accepting(method, path, "text/html")
    }

    fn builder_accepting(
        &self,
        method: &str,
        path: &str,
        accept: &str,
    ) -> axum::http::request::Builder {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, &self.host)
            .header(header::ACCEPT, accept);
        if !self.jar.is_empty() {
            builder = builder.header(header::COOKIE, self.cookie_header());
        }
        if let Some(proto) = &self.forwarded_proto {
            builder = builder.header("x-forwarded-proto", proto);
        }
        builder
    }

    pub async fn get(&mut self, path: &str) -> Page {
        let request = self.builder("GET", path).body(Body::empty()).unwrap();
        self.request(request).await
    }

    pub async fn get_json(&mut self, path: &str) -> Page {
        let request = self
            .builder_accepting("GET", path, "application/json")
            .body(Body::empty())
            .unwrap();
        self.request(request).await
    }

    pub async fn post_form(
        &mut self,
        path: &str,
        form: &[(&str, &str)],
        headers: &[(&str, &str)],
    ) -> Page {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form.iter())
            .finish();
        let mut builder = self
            .builder("POST", path)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let request = builder.body(Body::from(body)).unwrap();
        self.request(request).await
    }

    /// A POST another site's page makes the browser send, as the provider's form-post page does:
    /// every cookie this application set is `SameSite=Lax`, so none of them goes with it.
    pub async fn post_form_cross_site(&mut self, path: &str, form: &[(&str, &str)]) -> Page {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form.iter())
            .finish();
        let mut builder = Request::builder()
            .method("POST")
            .uri(path)
            .header(header::HOST, &self.host)
            .header(header::ACCEPT, "text/html")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("sec-fetch-site", "cross-site");
        if let Some(proto) = &self.forwarded_proto {
            builder = builder.header("x-forwarded-proto", proto);
        }
        let request = builder.body(Body::from(body)).unwrap();
        self.request(request).await
    }

    /// Follows the app's challenge through the provider and back: returns the callback page.
    pub async fn through_provider(&mut self, idp: &FakeIdp, challenge: &Page) -> Page {
        assert_eq!(
            challenge.status,
            StatusCode::FOUND,
            "expected a challenge, got {}",
            challenge.body
        );
        let callback = idp.authorize(&challenge.location()).await;
        let origin = self.origin();
        let path = callback
            .strip_prefix(&origin)
            .unwrap_or_else(|| {
                panic!("the provider sent the browser to {callback}, not to {origin}")
            })
            .to_string();
        self.get(&path).await
    }

    /// The whole sign-in from `start` (a challenge URL on the app) to the page it lands on.
    pub async fn sign_in(&mut self, idp: &FakeIdp, start: &str) -> Page {
        let challenge = self.get(start).await;
        self.through_provider(idp, &challenge).await
    }
}

// =================================================================================================
// what the library logged
// =================================================================================================

/// Collects what is logged on this thread while it lives: the level and the message of each event.
/// A `#[tokio::test]` runs on one thread, so this sees everything the app under test logs.
pub struct LogCapture {
    lines: Arc<Mutex<Vec<(tracing::Level, String)>>>,
    _guard: tracing::subscriber::DefaultGuard,
}

impl LogCapture {
    pub fn start() -> Self {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let guard = tracing::subscriber::set_default(Collector(lines.clone()));
        Self {
            lines,
            _guard: guard,
        }
    }

    /// The messages logged so far at one level.
    pub fn at(&self, level: tracing::Level) -> Vec<String> {
        self.lines
            .lock()
            .unwrap()
            .iter()
            .filter(|(l, _)| *l == level)
            .map(|(_, message)| message.clone())
            .collect()
    }
}

struct Collector(Arc<Mutex<Vec<(tracing::Level, String)>>>);

struct Message(String);

impl tracing::field::Visit for Message {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

impl tracing::Subscriber for Collector {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut message = Message(String::new());
        event.record(&mut message);
        self.0
            .lock()
            .unwrap()
            .push((*event.metadata().level(), message.0));
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}
