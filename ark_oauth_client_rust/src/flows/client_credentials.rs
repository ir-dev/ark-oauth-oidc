//! The client credentials grant (RFC 6749 §4.4) — a service authenticating as itself. The .NET
//! `ArkClientCredentials`.
//!
//! There is no user in this flow and no browser: the client sends its own credentials to the token
//! endpoint and gets back an access token that says nothing about a person. Use it for scheduled
//! jobs, service-to-service calls and the machine credential that authorises registration; never
//! to act on behalf of a signed-in user.
//!
//! Like the .NET class it authenticates with `client_secret_post`, and the server matches the
//! *registered* method exactly. For a client registered another way, use
//! [`crate::ArkOAuthClient::client_credentials`], which applies the configured method.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use serde::Serialize;
use serde_json::Value;

use crate::crypto::{base64url_encode, now_unix, sha256};
use crate::diagnostics::{ArkJson, ArkJwt};
use crate::http::ArkHttp;
use crate::probe::ArkSetupProbe;
use crate::settings::{ArkSettingsSource, SharedSettings};

const REDACTED: &str = "••••••••";

/// The outcome of a token request, success or failure, with enough to diagnose it.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ArkTokenResult {
    pub token_endpoint: String,
    pub status_code: u16,
    pub access_token: Option<String>,
    pub token_type: Option<String>,
    pub scope: Option<String>,
    pub expires_in: i64,
    /// Unix seconds.
    pub expires_at: i64,
    pub error: Option<String>,
    pub error_description: Option<String>,
    /// The posted form, with the secret redacted.
    pub request_form: Vec<(String, String)>,
    pub raw_response: Option<String>,
}

impl ArkTokenResult {
    pub fn succeeded(&self) -> bool {
        self.access_token.as_deref().is_some_and(|t| !t.is_empty()) && self.error.is_none()
    }

    /// The token's payload, decoded for display only.
    pub fn access_token_payload(&self) -> Option<String> {
        ArkJwt::decode_payload(self.access_token.as_deref())
    }

    fn failed(error: &str, description: impl Into<String>) -> Self {
        Self {
            error: Some(error.into()),
            error_description: Some(description.into()),
            ..Self::default()
        }
    }
}

/// Cached per authority, client, credential and scope — process-wide, as the .NET static cache is.
fn cache() -> &'static Mutex<HashMap<String, ArkTokenResult>> {
    static CACHE: OnceLock<Mutex<HashMap<String, ArkTokenResult>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

const RENEW_BEFORE_SECONDS: i64 = 60;

/// Performs the grant, with a cache so a service does not re-request a token per call.
#[derive(Clone, Debug)]
pub struct ArkClientCredentials {
    probe: ArkSetupProbe,
}

impl ArkClientCredentials {
    /// Over live settings: the authority is read on every call.
    pub fn new(settings: impl ArkSettingsSource) -> Self {
        Self::with_probe(ArkSetupProbe::new(settings))
    }

    pub fn with_probe(probe: ArkSetupProbe) -> Self {
        Self { probe }
    }

    pub fn with_http(settings: SharedSettings, http: ArkHttp) -> Self {
        Self::with_probe(ArkSetupProbe::with_http(settings, http))
    }

    /// Returns a cached token when one is still valid, and requests a new one otherwise. What
    /// production code should call.
    pub async fn get_token(
        &self,
        client_id: &str,
        client_secret: &str,
        scopes: &[&str],
        authority: Option<&str>,
    ) -> ArkTokenResult {
        let scope = scopes.join(" ");
        // The credential is part of the key, as in the Node port: otherwise a wrong secret was
        // answered from the cache with a token the provider would have refused it. Hashed.
        let credential = base64url_encode(sha256(client_secret));
        let authority_key = authority
            .map(str::to_string)
            .unwrap_or_else(|| self.probe.settings().resolve_authority());
        let key = format!("{authority_key}|{client_id}|{credential}|{scope}");

        if let Some(cached) = cache().lock().ok().and_then(|c| c.get(&key).cloned()) {
            if cached.succeeded() && cached.expires_at - now_unix() > RENEW_BEFORE_SECONDS {
                return cached;
            }
        }
        let result = self
            .request_token(client_id, client_secret, scopes, authority)
            .await;
        if result.succeeded() {
            if let Ok(mut c) = cache().lock() {
                c.insert(key, result.clone());
            }
        }
        result
    }

    /// Performs the grant, bypassing the cache, and reports the exchange in full — request form,
    /// HTTP status and response body — so a failure can be read rather than guessed at. Never
    /// fails: a failure is in `error`.
    pub async fn request_token(
        &self,
        client_id: &str,
        client_secret: &str,
        scopes: &[&str],
        authority: Option<&str>,
    ) -> ArkTokenResult {
        if client_id.trim().is_empty() || client_secret.trim().is_empty() {
            return ArkTokenResult::failed(
                "invalid_client",
                "the client_credentials grant needs a client_id and a client_secret.",
            );
        }
        let metadata = match self.probe.read_trusted_metadata(authority).await {
            Ok(metadata) => metadata,
            Err(error) => return ArkTokenResult::failed("request_failed", error.to_string()),
        };
        let Some(endpoint) = metadata.token_endpoint.clone() else {
            return ArkTokenResult::failed(
                "server_error",
                "the provider's discovery document has no token_endpoint.",
            );
        };

        let mut form: Vec<(String, String)> = vec![
            ("grant_type".into(), "client_credentials".into()),
            // client_secret_post rather than Basic: easier to read in a trace, and what the .NET
            // and Python classes send.
            ("client_id".into(), client_id.into()),
            ("client_secret".into(), client_secret.into()),
        ];
        let scope = scopes.join(" ");
        if !scope.trim().is_empty() {
            form.push(("scope".into(), scope));
        }
        let mut result = ArkTokenResult {
            token_endpoint: endpoint.clone(),
            request_form: form
                .iter()
                .map(|(k, v)| {
                    let shown = if k == "client_secret" {
                        REDACTED.into()
                    } else {
                        v.clone()
                    };
                    (k.clone(), shown)
                })
                .collect(),
            ..ArkTokenResult::default()
        };

        let response = match self.probe.http().send_form(&endpoint, &form, None).await {
            Ok(response) => response,
            Err(error) => {
                result.error = Some("request_failed".into());
                result.error_description = Some(error.to_string());
                return result;
            }
        };
        result.status_code = response.status;
        result.raw_response = Some(ArkJson::prettify(&response.text));
        let text = |name: &str| {
            response
                .body
                .as_ref()
                .and_then(|b| b.get(name))
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        if !response.is_success() {
            result.error = Some(text("error").unwrap_or_else(|| "invalid_request".into()));
            result.error_description = text("error_description");
            return result;
        }
        result.access_token = text("access_token");
        result.token_type = text("token_type");
        result.scope = text("scope");
        let lifetime = response
            .body
            .as_ref()
            .and_then(|b| b.get("expires_in"))
            .and_then(Value::as_i64)
            .unwrap_or(3600);
        result.expires_in = lifetime;
        result.expires_at = now_unix() + lifetime;
        if result.access_token.is_none() {
            result.error = Some("server_error".into());
            result.error_description =
                Some("the token endpoint answered without an access_token.".into());
        }
        result
    }

    /// Clears the cache — for a screen that wants to show a live exchange.
    pub fn clear_cache() {
        if let Ok(mut c) = cache().lock() {
            c.clear();
        }
    }
}
