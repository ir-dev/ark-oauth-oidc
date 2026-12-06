//! The Ark OAuth 2.1 / OpenID Connect client.
//!
//! One value per configuration, holding the configuration and a handle on the shared caches (the
//! discovery documents, the JWKS, the service tokens). It is stateless with respect to users: a
//! sign-in produces an [`AuthorizationRequest`] the caller stores (`state`, `nonce`, the PKCE
//! verifier), and a [`TokenSet`] the caller stores. That is what makes it safe to share across every
//! request, and what lets the session live wherever the application keeps sessions.
//!
//! For an axum application the `axum` feature drives all of this — the transaction, the session,
//! the silent refresh. Use this type directly for CLIs, workers, other frameworks, and every flow
//! without a browser.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::sync::Mutex;

use crate::config::{ArkConfig, ArkOptions, normalize_config};
use crate::crypto::{base64url_encode, fixed_time_equal, now_unix, sha256};
use crate::discovery::{ArkProviderMetadata, MetadataResolver};
use crate::errors::{ArkError, ArkOAuthError, ArkResult};
use crate::http::ArkHttp;
use crate::jwks::JwksCache;
use crate::jwt::{ClaimChecks, VerifyOptions, verify_jwt};
use crate::pkce::{create_nonce, create_pkce_pair, create_state};
use crate::tokens::TokenSet;

/// A form body as name/value pairs.
type Form = Vec<(String, String)>;
/// `client_id` and `client_secret` for an `Authorization: Basic` header.
type BasicCredentials = (String, String);

/// The URL to send the browser to, and the transaction that has to survive until it comes back.
///
/// `state`, `nonce` and `code_verifier` are the entire security of the flow. Store them somewhere
/// the user cannot read or edit — a server-side session, an encrypted cookie — and pass the same
/// value to [`ArkOAuthClient::handle_callback`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationRequest {
    pub url: String,
    pub state: String,
    pub code_verifier: String,
    pub redirect_uri: String,
    pub nonce: Option<String>,
    pub scope: String,
    pub max_age: Option<i64>,
    pub created_at: i64,
    /// Where the application wants to land after the sign-in.
    pub return_to: Option<String>,
}

/// The optional parts of an authorization request.
#[derive(Debug, Clone, Default)]
pub struct AuthorizationUrlOptions {
    pub redirect_uri: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub prompt: Option<String>,
    pub login_hint: Option<String>,
    pub max_age: Option<i64>,
    pub acr_values: Option<String>,
    pub return_to: Option<String>,
    /// Added to the request; never replaces what the flow's security rests on.
    pub extra: BTreeMap<String, String>,
}

/// The optional parts of a refresh.
#[derive(Debug, Clone, Default)]
pub struct RefreshOptions {
    /// Narrow the scope (RFC 6749 §6); never widen it.
    pub scopes: Option<Vec<String>>,
    /// Who the session belongs to. A new ID token about anybody else is refused.
    pub subject: Option<String>,
}

/// The optional parts of a client credentials request.
#[derive(Debug, Clone)]
pub struct ClientCredentialsOptions {
    pub scopes: Vec<String>,
    /// Another client's credentials instead of this one's (authenticated with Basic when this
    /// client is public).
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    /// Skip the cache.
    pub force: bool,
    pub renew_before_seconds: i64,
}

impl Default for ClientCredentialsOptions {
    fn default() -> Self {
        Self {
            scopes: Vec::new(),
            client_id: None,
            client_secret: None,
            force: false,
            renew_before_seconds: 60,
        }
    }
}

/// The optional parts of an RP-initiated logout URL.
#[derive(Debug, Clone, Default)]
pub struct EndSessionOptions {
    pub id_token_hint: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub state: Option<String>,
    pub client_id: Option<String>,
}

/// What an ID token is checked against beyond the provider's keys, issuer and audience.
#[derive(Debug, Clone, Default)]
pub struct IdTokenChecks {
    pub nonce: Option<String>,
    pub access_token: Option<String>,
    pub code: Option<String>,
    pub max_age: Option<i64>,
    pub subject: Option<String>,
}

/// What an access token presented to an API must carry.
#[derive(Debug, Clone)]
pub struct AccessTokenChecks {
    pub audience: Option<String>,
    pub scopes: Vec<String>,
    pub ark_claims: Vec<String>,
    pub require_type_header: bool,
}

impl Default for AccessTokenChecks {
    fn default() -> Self {
        Self {
            audience: None,
            scopes: Vec::new(),
            ark_claims: Vec::new(),
            require_type_header: true,
        }
    }
}

/// The caches every client made with the same [`ArkShared`] shares: one HTTP client, one discovery
/// cache keyed by authority, one JWKS cache per `jwks_uri`, and the service tokens. The axum
/// integration keeps one and builds a client per settings snapshot on top of it, so a live settings
/// change costs no re-fetch of anything that did not change.
#[derive(Debug)]
pub struct ArkShared {
    http: ArkHttp,
    metadata: MetadataResolver,
    jwks: Mutex<HashMap<String, Arc<JwksCache>>>,
    service_tokens: Mutex<HashMap<String, TokenSet>>,
    jwks_ttl: Duration,
    jwks_cooldown: Duration,
}

impl ArkShared {
    pub fn new(http: ArkHttp) -> Self {
        Self::with_ttls(
            http,
            Duration::from_secs(300),
            Duration::from_secs(300),
            Duration::from_secs(10),
        )
    }

    pub fn with_ttls(
        http: ArkHttp,
        metadata_ttl: Duration,
        jwks_ttl: Duration,
        jwks_cooldown: Duration,
    ) -> Self {
        Self {
            metadata: MetadataResolver::new(http.clone(), metadata_ttl),
            http,
            jwks: Mutex::new(HashMap::new()),
            service_tokens: Mutex::new(HashMap::new()),
            jwks_ttl,
            jwks_cooldown,
        }
    }

    pub fn http(&self) -> &ArkHttp {
        &self.http
    }

    pub fn metadata_resolver(&self) -> &MetadataResolver {
        &self.metadata
    }
}

/// The protocol client. Cheap to clone; share it.
#[derive(Debug, Clone)]
pub struct ArkOAuthClient {
    config: Arc<ArkConfig>,
    shared: Arc<ArkShared>,
}

impl ArkOAuthClient {
    /// Validates the options and builds a client with caches of its own.
    pub fn new(options: ArkOptions) -> ArkResult<Self> {
        let http = match &options.http_client {
            Some(client) => ArkHttp::from_client(client.clone()),
            None => ArkHttp::new(options.timeout),
        };
        let shared = Arc::new(ArkShared::with_ttls(
            http,
            options.metadata_ttl,
            options.jwks_ttl,
            options.jwks_min_refresh_interval,
        ));
        Self::with_shared(options, shared)
    }

    /// Validates the options and builds a client over caches that already exist.
    pub fn with_shared(options: ArkOptions, shared: Arc<ArkShared>) -> ArkResult<Self> {
        Ok(Self {
            config: Arc::new(normalize_config(&options)?),
            shared,
        })
    }

    pub fn config(&self) -> &ArkConfig {
        &self.config
    }

    pub fn authority(&self) -> &str {
        &self.config.authority
    }

    pub fn shared(&self) -> &Arc<ArkShared> {
        &self.shared
    }

    /// The provider's discovery document, cached. Every endpoint below is read from it.
    pub async fn metadata(&self) -> ArkResult<Arc<ArkProviderMetadata>> {
        self.shared
            .metadata
            .get(&self.config.authority, false)
            .await
    }

    /// The discovery document, fetched again.
    pub async fn metadata_force(&self) -> ArkResult<Arc<ArkProviderMetadata>> {
        self.shared.metadata.get(&self.config.authority, true).await
    }

    /// The provider's published signing keys, cached and refreshed across key rotation.
    pub async fn jwks(&self) -> ArkResult<Arc<JwksCache>> {
        let metadata = self.metadata().await?;
        let uri = metadata.require("jwks_uri", &metadata.jwks_uri)?;
        let mut caches = self.shared.jwks.lock().await;
        Ok(caches
            .entry(uri.clone())
            .or_insert_with(|| {
                Arc::new(JwksCache::new(
                    uri,
                    self.shared.http.clone(),
                    self.shared.jwks_ttl,
                    self.shared.jwks_cooldown,
                ))
            })
            .clone())
    }

    // =============================================================================================
    // Interactive sign-in: authorization code + PKCE
    // =============================================================================================

    /// Starts a sign-in: builds the URL to send the browser to, and returns the transaction.
    pub async fn create_authorization_url(
        &self,
        options: AuthorizationUrlOptions,
    ) -> ArkResult<AuthorizationRequest> {
        let config = &self.config;
        let metadata = self.metadata().await?;
        let redirect_uri = options
            .redirect_uri
            .clone()
            .or_else(|| config.redirect_uri.clone())
            .ok_or_else(|| {
                ArkError::config(
                    "ark_oauth_client: no 'redirect_uri' is configured, and none was passed to \
                     create_authorization_url().",
                )
            })?;

        let scopes = options
            .scopes
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| config.scopes.clone());
        let scope = scopes.join(" ");
        let pkce = create_pkce_pair();
        let state = options.state.clone().unwrap_or_else(create_state);
        let nonce = options
            .nonce
            .clone()
            .or_else(|| scopes.iter().any(|s| s == "openid").then(create_nonce));

        // Extra parameters go in first so they can add to the request but never replace what the
        // flow's security rests on.
        let mut params: BTreeMap<String, String> = config.extra_authorization_params.clone();
        params.extend(options.extra.clone());
        params.insert("response_type".into(), "code".into());
        params.insert("client_id".into(), config.client_id.clone());
        params.insert("redirect_uri".into(), redirect_uri.clone());
        params.insert("scope".into(), scope.clone());
        params.insert("state".into(), state.clone());
        params.insert("code_challenge".into(), pkce.code_challenge.clone());
        params.insert(
            "code_challenge_method".into(),
            pkce.code_challenge_method.clone(),
        );
        // Named only when the application asked for one. Left out, the provider uses the mode
        // registered for the client, which is what lets an operator change it without this
        // application being redeployed. The setting is the one way to name a mode: an extra
        // parameter cannot, because it is not checked against what the callback can receive.
        if config.response_mode.is_empty() {
            params.remove("response_mode");
        } else {
            params.insert("response_mode".into(), config.response_mode.clone());
        }
        match &nonce {
            Some(nonce) => {
                params.insert("nonce".into(), nonce.clone());
            }
            None => {
                params.remove("nonce");
            }
        }
        for (name, value) in [
            (
                "prompt",
                options.prompt.clone().or_else(|| config.prompt.clone()),
            ),
            ("login_hint", options.login_hint.clone()),
            ("max_age", options.max_age.map(|m| m.to_string())),
            (
                "acr_values",
                options
                    .acr_values
                    .clone()
                    .or_else(|| config.acr_values.clone()),
            ),
        ] {
            if let Some(value) = value.filter(|v| !v.is_empty()) {
                params.insert(name.into(), value);
            }
        }

        let endpoint =
            metadata.require("authorization_endpoint", &metadata.authorization_endpoint)?;
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params.iter().filter(|(_, v)| !v.is_empty()))
            .finish();
        let separator = if endpoint.contains('?') { '&' } else { '?' };

        Ok(AuthorizationRequest {
            url: format!("{endpoint}{separator}{query}"),
            state,
            code_verifier: pkce.code_verifier,
            redirect_uri,
            nonce,
            scope,
            max_age: options.max_age,
            created_at: now_unix(),
            return_to: options.return_to,
        })
    }

    /// Reads the authorization response out of a full URL or a query string.
    pub fn read_callback_params(source: &str) -> HashMap<String, String> {
        let query = match source.find('?') {
            Some(index) => &source[index + 1..],
            None => source.trim_start_matches(['?', '#']),
        };
        let query = query.split('#').next().unwrap_or("");
        url::form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect()
    }

    /// Completes a sign-in: checks the response against the transaction, redeems the code, and
    /// validates the ID token.
    ///
    /// In this order: an error response is surfaced as an error rather than as a missing code;
    /// `state` is compared in constant time, so a response that belongs to no request of ours is
    /// refused before anything is redeemed; `iss` is checked (RFC 9207); the code is exchanged with
    /// the PKCE verifier only this process holds; and the ID token is verified against the
    /// provider's keys, its `nonce`, and its `at_hash`/`c_hash`.
    pub async fn handle_callback(
        &self,
        params: &HashMap<String, String>,
        transaction: &AuthorizationRequest,
        redirect_uri: Option<&str>,
    ) -> ArkResult<TokenSet> {
        let metadata = self.metadata().await?;
        if transaction.state.is_empty() || transaction.code_verifier.is_empty() {
            return Err(ArkError::callback(
                "no sign-in transaction was supplied. The state, nonce and PKCE verifier from \
                 create_authorization_url() must be stored when the sign-in starts and passed back \
                 here.",
            ));
        }
        let get = |name: &str| {
            params
                .get(name)
                .map(String::as_str)
                .filter(|v| !v.is_empty())
        };

        if let Some(error) = get("error") {
            let mut oauth = ArkOAuthError::new(error, get("error_description").map(str::to_string));
            oauth.error_uri = get("error_uri").map(str::to_string);
            oauth.endpoint = metadata.authorization_endpoint.clone();
            return Err(oauth.into());
        }

        let state = get("state")
            .ok_or_else(|| ArkError::callback("the authorization response carried no `state`."))?;
        if !fixed_time_equal(state, &transaction.state) {
            return Err(ArkError::callback(
                "the authorization response `state` does not match the request. Treat this as a \
                 CSRF attempt.",
            ));
        }

        // RFC 9207. When the provider advertises `iss`, a response without one is as suspect as a
        // wrong one, because stripping the parameter is how a mix-up attack hides.
        let iss = get("iss");
        if iss.is_some() || metadata.authorization_response_iss_parameter_supported {
            let Some(iss) = iss else {
                return Err(ArkError::callback(
                    "the provider advertises `iss` in authorization responses but this one has none.",
                ));
            };
            if Some(iss) != metadata.issuer.as_deref() {
                return Err(ArkError::callback(format!(
                    "the authorization response came from '{iss}', not from '{}'.",
                    metadata.issuer.as_deref().unwrap_or("")
                )));
            }
        }

        let code = get("code")
            .ok_or_else(|| ArkError::callback("the authorization response carried no `code`."))?;

        let redirect = redirect_uri
            .map(str::to_string)
            .filter(|r| !r.is_empty())
            .or_else(|| Some(transaction.redirect_uri.clone()).filter(|r| !r.is_empty()))
            .or_else(|| self.config.redirect_uri.clone())
            .unwrap_or_default();
        self.exchange_code(
            code,
            &transaction.code_verifier,
            &redirect,
            transaction.nonce.as_deref(),
            transaction.max_age,
        )
        .await
    }

    /// The bare `authorization_code` exchange, for callers doing their own callback handling.
    pub async fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
        redirect_uri: &str,
        nonce: Option<&str>,
        max_age: Option<i64>,
    ) -> ArkResult<TokenSet> {
        let metadata = self.metadata().await?;
        let endpoint = metadata.require("token_endpoint", &metadata.token_endpoint)?;
        let response = self
            .token_request(
                &endpoint,
                vec![
                    ("grant_type".into(), "authorization_code".into()),
                    ("code".into(), code.into()),
                    ("redirect_uri".into(), redirect_uri.into()),
                    ("code_verifier".into(), code_verifier.into()),
                ],
                None,
                None,
            )
            .await?;
        self.to_token_set(&response, nonce, Some(code), max_age, None)
            .await
    }

    /// Exchanges a refresh token for a new access token.
    ///
    /// Rotation is on by default on this server: the response carries a new refresh token and the
    /// one presented is retired. Store what comes back. Presenting a retired token is treated as
    /// theft and revokes the whole family. With rotation off the server sends none, and the one
    /// presented is kept in the result.
    pub async fn refresh(
        &self,
        refresh_token: &str,
        options: RefreshOptions,
    ) -> ArkResult<TokenSet> {
        if refresh_token.is_empty() {
            return Err(ArkError::config("refresh() needs a refresh token."));
        }
        let metadata = self.metadata().await?;
        let endpoint = metadata.require("token_endpoint", &metadata.token_endpoint)?;
        let mut form: Vec<(String, String)> = vec![
            ("grant_type".into(), "refresh_token".into()),
            ("refresh_token".into(), refresh_token.into()),
        ];
        if let Some(scopes) = options.scopes.filter(|s| !s.is_empty()) {
            form.push(("scope".into(), scopes.join(" ")));
        }
        let mut response = self.token_request(&endpoint, form, None, None).await?;
        // RFC 6749 §6: a response without a refresh token leaves the one just presented valid.
        if response
            .get("refresh_token")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            if let Some(object) = response.as_object_mut() {
                object.insert("refresh_token".into(), Value::from(refresh_token));
            }
        }
        self.to_token_set(&response, None, None, None, options.subject.as_deref())
            .await
    }

    /// The client credentials grant — the service authenticating as itself, with no user.
    ///
    /// Tokens are cached per authority, client, credential and scope until shortly before they
    /// expire: a service that asks for a fresh token on every outbound call rate-limits itself
    /// against its own identity provider.
    pub async fn client_credentials(
        &self,
        options: ClientCredentialsOptions,
    ) -> ArkResult<TokenSet> {
        if !self.config.is_confidential() && options.client_secret.is_none() {
            return Err(ArkError::config(
                "the client_credentials grant requires client authentication; a public client \
                 cannot use it. Register a confidential client for service-to-service calls.",
            ));
        }
        let identifier = options
            .client_id
            .clone()
            .unwrap_or_else(|| self.config.client_id.clone());
        let scope = options.scopes.join(" ");
        // The credential is part of the key: without it a caller presenting the right client_id
        // with a wrong secret was handed the token another caller earned. Hashed, so the cache
        // holds no secret.
        let credential = base64url_encode(sha256(
            options
                .client_secret
                .as_deref()
                .or(self.config.client_secret.as_deref())
                .unwrap_or(""),
        ));
        let key = format!(
            "{}|{identifier}|{credential}|{scope}",
            self.config.authority
        );

        if !options.force {
            if let Some(cached) = self.shared.service_tokens.lock().await.get(&key) {
                if !cached.expired(options.renew_before_seconds) {
                    return Ok(cached.clone());
                }
            }
        }

        let metadata = self.metadata().await?;
        let endpoint = metadata.require("token_endpoint", &metadata.token_endpoint)?;
        let mut form: Vec<(String, String)> =
            vec![("grant_type".into(), "client_credentials".into())];
        if !scope.is_empty() {
            form.push(("scope".into(), scope));
        }
        let response = self
            .token_request(
                &endpoint,
                form,
                Some(identifier.as_str()),
                options.client_secret.as_deref(),
            )
            .await?;
        let tokens = TokenSet::from_response(&response, None);
        let mut cache = self.shared.service_tokens.lock().await;
        if cache.len() > 512 {
            cache.retain(|_, t| !t.expired(0));
        }
        cache.insert(key, tokens.clone());
        Ok(tokens)
    }

    // =============================================================================================
    // Using and inspecting tokens
    // =============================================================================================

    /// The UserInfo endpoint (OIDC Core §5.3).
    pub async fn user_info(&self, access_token: &str) -> ArkResult<Map<String, Value>> {
        if access_token.is_empty() {
            return Err(ArkError::config("user_info() needs an access token."));
        }
        let metadata = self.metadata().await?;
        let endpoint = metadata.require("userinfo_endpoint", &metadata.userinfo_endpoint)?;
        let value = self
            .shared
            .http
            .get_json(&endpoint, Some(access_token))
            .await?;
        Ok(value.as_object().cloned().unwrap_or_default())
    }

    /// Token revocation (RFC 7009). Revoking a refresh token takes down its whole rotation family,
    /// so this is the call that really ends a session's access. An unknown token is a success.
    pub async fn revoke(&self, token: &str, token_type_hint: Option<&str>) -> ArkResult<bool> {
        let metadata = self.metadata().await?;
        let endpoint = metadata.require("revocation_endpoint", &metadata.revocation_endpoint)?;
        let mut form: Vec<(String, String)> = vec![("token".into(), token.into())];
        if let Some(hint) = token_type_hint.filter(|h| !h.is_empty()) {
            form.push(("token_type_hint".into(), hint.into()));
        }
        let (form, basic) = self.client_authentication(form, None, None);
        let response = self
            .shared
            .http
            .send_form(
                &endpoint,
                &form,
                basic.as_ref().map(|(a, b)| (a.as_str(), b.as_str())),
            )
            .await?;
        if response.is_success() {
            Ok(true)
        } else {
            Err(ArkOAuthError::from_response(response.status, response.body, Some(endpoint)).into())
        }
    }

    /// The RP-initiated logout URL.
    ///
    /// `id_token_hint` is what lets the provider know which session to end and which client asked;
    /// without it the `post_logout_redirect_uri` cannot be matched against a registration.
    pub async fn end_session_url(&self, options: EndSessionOptions) -> ArkResult<String> {
        let metadata = self.metadata().await?;
        let endpoint = metadata.require("end_session_endpoint", &metadata.end_session_endpoint)?;
        let mut params: Vec<(String, String)> = vec![(
            "client_id".into(),
            options
                .client_id
                .unwrap_or_else(|| self.config.client_id.clone()),
        )];
        if let Some(hint) = options.id_token_hint.filter(|h| !h.is_empty()) {
            params.push(("id_token_hint".into(), hint));
        }
        if let Some(target) = options
            .post_logout_redirect_uri
            .or_else(|| self.config.post_logout_redirect_uri.clone())
            .filter(|t| !t.is_empty())
        {
            params.push(("post_logout_redirect_uri".into(), target));
        }
        if let Some(state) = options.state.filter(|s| !s.is_empty()) {
            params.push(("state".into(), state));
        }
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params)
            .finish();
        let separator = if endpoint.contains('?') { '&' } else { '?' };
        Ok(format!("{endpoint}{separator}{query}"))
    }

    /// Verifies an ID token against the provider's keys and the values from the sign-in.
    pub async fn verify_id_token(
        &self,
        id_token: &str,
        checks: IdTokenChecks,
    ) -> ArkResult<Map<String, Value>> {
        let metadata = self.metadata().await?;
        let issuer = metadata.require("issuer", &metadata.issuer)?;
        let jwks = self.jwks().await?;
        verify_jwt(
            id_token,
            &jwks,
            &VerifyOptions {
                claims: ClaimChecks {
                    issuer: Some(issuer),
                    audience: Some(self.config.client_id.clone()),
                    subject: checks.subject,
                    nonce: checks.nonce,
                    max_age_seconds: checks.max_age,
                    clock_tolerance_seconds: self.config.clock_tolerance_seconds,
                    require_exp: true,
                    require_iat: true,
                    now: None,
                },
                typ: None,
                algorithms: self.config.id_token_signing_algorithms.clone(),
                access_token: checks.access_token,
                code: checks.code,
                require_token_hashes: self.config.require_token_hashes,
            },
        )
        .await
    }

    /// Verifies an access token this server issued — the resource-server side.
    ///
    /// Local verification against the cached JWKS, so protecting an API costs no network call per
    /// request. With no `audience` given or configured, the one the provider publishes for this
    /// tenant's ordinary access tokens (`ark_access_token_audience`) is expected: a token addressed
    /// to an agent or an MCP endpoint is for that agent or endpoint alone.
    pub async fn verify_access_token(
        &self,
        token: &str,
        checks: AccessTokenChecks,
    ) -> ArkResult<Map<String, Value>> {
        let metadata = self.metadata().await?;
        let issuer = metadata.require("issuer", &metadata.issuer)?;
        let expected = checks
            .audience
            .clone()
            .or_else(|| self.config.audience.clone())
            .or_else(|| metadata.ark_access_token_audience.clone());
        let jwks = self.jwks().await?;
        let payload = verify_jwt(
            token,
            &jwks,
            &VerifyOptions {
                claims: ClaimChecks {
                    issuer: Some(issuer),
                    audience: expected.clone(),
                    clock_tolerance_seconds: self.config.clock_tolerance_seconds,
                    require_iat: true,
                    ..ClaimChecks::default()
                },
                typ: checks.require_type_header.then(|| "at+jwt".to_string()),
                ..VerifyOptions::default()
            },
        )
        .await?;
        if expected.is_none() && payload.get("act").is_some_and(|a| !a.is_null()) {
            return Err(ArkError::token(
                "the token was issued to an agent (it carries `act`) and this API was given no \
                 audience to check it against. Set `audience`.",
                Some("act"),
            ));
        }

        let granted: Vec<&str> = payload
            .get("scope")
            .and_then(Value::as_str)
            .unwrap_or("")
            .split(' ')
            .filter(|s| !s.is_empty())
            .collect();
        let missing: Vec<&str> = checks
            .scopes
            .iter()
            .map(String::as_str)
            .filter(|s| !granted.contains(s))
            .collect();
        if !missing.is_empty() {
            return Err(ArkOAuthError::new(
                "insufficient_scope",
                Some(format!(
                    "the token is missing the scope(s): {}.",
                    missing.join(", ")
                )),
            )
            .with_status(403)
            .into());
        }
        let held = crate::diagnostics::ArkClaimReader::read_ark_claims(Some(token));
        let missing: Vec<&str> = checks
            .ark_claims
            .iter()
            .map(String::as_str)
            .filter(|c| !held.iter().any(|h| h == c))
            .collect();
        if !missing.is_empty() {
            return Err(ArkOAuthError::new(
                "insufficient_scope",
                Some(format!(
                    "the token is missing the authorization claim(s): {}.",
                    missing.join(", ")
                )),
            )
            .with_status(403)
            .into());
        }
        Ok(payload)
    }

    // =============================================================================================
    // Dynamic client registration (RFC 7591 / 7592)
    // =============================================================================================

    /// Registers a client. Off by default on the server; when on it wants an initial access token
    /// carrying the `client.register` scope — which itself comes from the client credentials grant.
    /// The response carries `client_secret` and `registration_access_token` exactly once.
    pub async fn register_client(
        &self,
        client_metadata: &Value,
        initial_access_token: Option<&str>,
    ) -> ArkResult<Map<String, Value>> {
        let metadata = self.metadata().await?;
        let endpoint = metadata.registration_endpoint.clone().ok_or_else(|| {
            ArkError::oauth(
                "registration_not_supported",
                "this tenant does not serve dynamic client registration.",
            )
        })?;
        let response = self
            .shared
            .http
            .send(
                Method::POST,
                &endpoint,
                Some(client_metadata),
                initial_access_token,
                None,
            )
            .await?;
        Self::registration_answer(response, &endpoint)
    }

    /// Reads a registration back (RFC 7592 §2.1) with its registration access token.
    pub async fn read_registration(
        &self,
        client_id: &str,
        registration_access_token: &str,
    ) -> ArkResult<Map<String, Value>> {
        let endpoint = self.registration_client_uri(client_id).await?;
        let response = self
            .shared
            .http
            .send(
                Method::GET,
                &endpoint,
                None,
                Some(registration_access_token),
                None,
            )
            .await?;
        Self::registration_answer(response, &endpoint)
    }

    /// Deletes a registration (RFC 7592 §2.3).
    pub async fn delete_registration(
        &self,
        client_id: &str,
        registration_access_token: &str,
    ) -> ArkResult<bool> {
        let endpoint = self.registration_client_uri(client_id).await?;
        let response = self
            .shared
            .http
            .send(
                Method::DELETE,
                &endpoint,
                None,
                Some(registration_access_token),
                None,
            )
            .await?;
        if response.is_success() {
            Ok(true)
        } else {
            Err(ArkOAuthError::from_response(response.status, response.body, Some(endpoint)).into())
        }
    }

    async fn registration_client_uri(&self, client_id: &str) -> ArkResult<String> {
        let metadata = self.metadata().await?;
        let endpoint = metadata.registration_endpoint.clone().ok_or_else(|| {
            ArkError::oauth(
                "registration_not_supported",
                "this tenant does not serve dynamic client registration.",
            )
        })?;
        let encoded: String = url::form_urlencoded::byte_serialize(client_id.as_bytes()).collect();
        Ok(format!("{}/{encoded}", endpoint.trim_end_matches('/')))
    }

    fn registration_answer(
        response: crate::http::HttpResponse,
        endpoint: &str,
    ) -> ArkResult<Map<String, Value>> {
        if !response.is_success() {
            return Err(ArkOAuthError::from_response(
                response.status,
                response.body,
                Some(endpoint.to_string()),
            )
            .into());
        }
        Ok(response
            .body
            .and_then(|b| b.as_object().cloned())
            .unwrap_or_default())
    }

    // =============================================================================================
    // Diagnostics
    // =============================================================================================

    /// Pairs this client's configuration with the provider's live metadata and reports what does
    /// not line up — for a health endpoint or a CI check. `ArkSetupProbe` is the fuller,
    /// renderable version.
    pub async fn check_setup(&self, origin: Option<&str>) -> Value {
        let config = &self.config;
        let redirect_uri = config
            .redirect_uri
            .clone()
            .or_else(|| origin.map(|o| format!("{}/signin-oidc", o.trim_end_matches('/'))));
        let mut problems: Vec<String> = Vec::new();
        let mut report = serde_json::json!({
            "authority": config.authority,
            "client_id": config.client_id,
            "is_confidential": config.is_confidential(),
            "token_endpoint_auth_method": config.token_endpoint_auth_method,
            "scopes": config.scopes,
            "redirect_uri": redirect_uri,
            "response_mode": config.response_mode_label(),
            "discovery_url": config.discovery_url(),
            "discovery_ok": false,
            "discovery_error": Value::Null,
            "provider": Value::Null,
            "signing_keys": [],
            "problems": [],
        });

        let metadata = match self.metadata_force().await {
            Ok(metadata) => metadata,
            Err(error) => {
                report["discovery_error"] = Value::from(error.to_string());
                problems.push(format!(
                    "The provider's discovery document could not be read: {error}"
                ));
                report["problems"] = Value::from(problems);
                return report;
            }
        };
        report["discovery_ok"] = Value::from(true);
        report["provider"] = metadata.raw.clone();

        match self.jwks().await {
            Ok(jwks) => match jwks.keys(true).await {
                Ok(keys) => {
                    report["signing_keys"] = Value::from(
                        keys.iter()
                            .map(|k| serde_json::json!({"kid": k.kid, "kty": k.kty, "alg": k.alg, "use": k.use_}))
                            .collect::<Vec<_>>(),
                    );
                }
                Err(error) => problems.push(format!(
                    "The provider's signing keys could not be read: {error}"
                )),
            },
            Err(error) => problems.push(format!(
                "The provider's signing keys could not be read: {error}"
            )),
        }

        if !metadata.scopes_supported.is_empty() {
            let unknown: Vec<&str> = config
                .scopes
                .iter()
                .map(String::as_str)
                .filter(|s| !metadata.scopes_supported.iter().any(|m| m == s))
                .collect();
            if !unknown.is_empty() {
                problems.push(format!(
                    "The tenant does not publish the scope(s) {}. A scope this client is not \
                     registered for is rejected outright, not dropped.",
                    unknown.join(", ")
                ));
            }
        }
        if !metadata
            .code_challenge_methods_supported
            .iter()
            .any(|m| m == "S256")
        {
            problems.push(
                "The tenant does not advertise the S256 PKCE method, which this client always sends."
                    .into(),
            );
        }
        // Only when one was asked for: with none named the provider picks a mode it supports.
        let modes = &metadata.response_modes_supported;
        if !config.response_mode.is_empty()
            && !modes.is_empty()
            && !modes.contains(&config.response_mode)
        {
            problems.push(format!(
                "The provider does not support response_mode '{}' (it lists {}).",
                config.response_mode,
                modes.join(", ")
            ));
        }
        let methods = &metadata.token_endpoint_auth_methods_supported;
        if !methods.is_empty() && !methods.contains(&config.token_endpoint_auth_method) {
            problems.push(format!(
                "This client authenticates with '{}', which the tenant does not list ({}).",
                config.token_endpoint_auth_method,
                methods.join(", ")
            ));
        }
        if report["redirect_uri"].is_null() {
            problems.push(
                "No redirect_uri is configured, so an interactive sign-in cannot be started."
                    .into(),
            );
        }
        report["problems"] = Value::from(problems);
        report
    }

    // =============================================================================================
    // internals
    // =============================================================================================

    /// POSTs to the token endpoint with whatever client authentication this client is registered
    /// for.
    async fn token_request(
        &self,
        endpoint: &str,
        form: Vec<(String, String)>,
        client_id: Option<&str>,
        client_secret: Option<&str>,
    ) -> ArkResult<Value> {
        let (form, basic) = self.client_authentication(form, client_id, client_secret);
        self.shared
            .http
            .post_form(
                endpoint,
                &form,
                basic.as_ref().map(|(a, b)| (a.as_str(), b.as_str())),
            )
            .await
    }

    /// Applies the client's registered authentication method. RFC 6749 §2.3 forbids presenting
    /// more than one set of credentials, so exactly one branch contributes one. `client_id` in the
    /// body is not a credential and always goes along.
    fn client_authentication(
        &self,
        mut form: Vec<(String, String)>,
        client_id: Option<&str>,
        client_secret: Option<&str>,
    ) -> (Form, Option<BasicCredentials>) {
        let identifier = client_id
            .map(str::to_string)
            .unwrap_or_else(|| self.config.client_id.clone());
        let secret = client_secret
            .map(str::to_string)
            .or_else(|| self.config.client_secret.clone())
            .unwrap_or_default();
        let method = if client_secret.is_some() && self.config.token_endpoint_auth_method == "none"
        {
            "client_secret_basic"
        } else {
            self.config.token_endpoint_auth_method.as_str()
        };
        form.push(("client_id".into(), identifier.clone()));
        match method {
            "client_secret_basic" => (form, Some((identifier, secret))),
            "client_secret_post" => {
                form.push(("client_secret".into(), secret));
                (form, None)
            }
            _ => (form, None),
        }
    }

    /// Turns a token response into a [`TokenSet`], validating the ID token when there is one.
    async fn to_token_set(
        &self,
        response: &Value,
        nonce: Option<&str>,
        code: Option<&str>,
        max_age: Option<i64>,
        subject: Option<&str>,
    ) -> ArkResult<TokenSet> {
        let id_token = response
            .get("id_token")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty());
        let claims = match id_token {
            Some(id_token) => Some(
                self.verify_id_token(
                    id_token,
                    IdTokenChecks {
                        nonce: nonce.map(str::to_string),
                        access_token: response
                            .get("access_token")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        code: code.map(str::to_string),
                        max_age,
                        subject: subject.map(str::to_string),
                    },
                )
                .await?,
            ),
            None => {
                let granted_openid = response
                    .get("scope")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .split(' ')
                    .any(|s| s == "openid");
                if nonce.is_some() && granted_openid {
                    // openid was granted but nothing came back to prove who signed in.
                    return Err(ArkError::token(
                        "the token response contains no id_token, although the openid scope was \
                         granted.",
                        Some("id_token"),
                    ));
                }
                None
            }
        };
        Ok(TokenSet::from_response(response, claims))
    }
}

impl ArkHttp {
    /// POSTs a form and reports the answer whatever its status (revocation answers 200 with no
    /// body).
    pub(crate) async fn send_form(
        &self,
        url: &str,
        form: &[(String, String)],
        basic: Option<(&str, &str)>,
    ) -> ArkResult<crate::http::HttpResponse> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form.iter())
            .finish();
        let mut request = self
            .client()
            .post(url)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body);
        if let Some((id, secret)) = basic {
            request = request.header(
                reqwest::header::AUTHORIZATION,
                crate::http::basic_auth_header(id, secret),
            );
        }
        let response = request.send().await.map_err(|e| {
            ArkError::Network(format!(
                "the request to {} failed: {e}",
                crate::errors::strip_query(url)
            ))
        })?;
        let status = response.status().as_u16();
        let text = response.text().await.unwrap_or_default();
        let body = serde_json::from_str::<Value>(&text).ok();
        Ok(crate::http::HttpResponse { status, text, body })
    }
}

/// Convenience factory, for callers who prefer a function to a constructor.
pub fn create_ark_client(options: ArkOptions) -> ArkResult<ArkOAuthClient> {
    ArkOAuthClient::new(options)
}
