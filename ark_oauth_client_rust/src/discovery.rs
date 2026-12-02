//! The discovery document (OpenID Connect Discovery 1.0 / RFC 8414).
//!
//! There is one URL to configure — the issuer — and every endpoint this client uses comes from
//! here. That is what lets the provider move an endpoint, rotate a key or start advertising a grant
//! without every application redeploying.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::sync::{Mutex, RwLock};

use crate::errors::{ArkError, ArkOAuthError, ArkResult};
use crate::http::ArkHttp;

/// The provider's metadata, read leniently: a member of an unexpected type reads as absent rather
/// than failing the whole document. `raw` keeps everything, extensions included.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ArkProviderMetadata {
    pub issuer: Option<String>,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub userinfo_endpoint: Option<String>,
    pub end_session_endpoint: Option<String>,
    pub jwks_uri: Option<String>,
    pub registration_endpoint: Option<String>,
    pub device_authorization_endpoint: Option<String>,
    pub pushed_authorization_request_endpoint: Option<String>,
    pub introspection_endpoint: Option<String>,
    pub revocation_endpoint: Option<String>,
    pub scopes_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    pub response_types_supported: Vec<String>,
    pub response_modes_supported: Vec<String>,
    pub code_challenge_methods_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub claims_supported: Vec<String>,
    pub id_token_signing_alg_values_supported: Vec<String>,
    /// RFC 9207: the provider puts `iss` on every authorization response.
    pub authorization_response_iss_parameter_supported: bool,
    pub require_pushed_authorization_requests: bool,
    /// What an ordinary access token of this tenant is addressed to (Ark 2.4+).
    pub ark_access_token_audience: Option<String>,
    pub raw: Value,
}

impl ArkProviderMetadata {
    /// Reads a parsed document.
    pub fn from_value(raw: Value) -> Self {
        let text = |name: &str| {
            raw.get(name)
                .and_then(Value::as_str)
                .map(str::to_string)
                .filter(|s| !s.is_empty())
        };
        let list = |name: &str| -> Vec<String> {
            raw.get(name)
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        let flag = |name: &str| raw.get(name).and_then(Value::as_bool).unwrap_or(false);
        Self {
            issuer: text("issuer"),
            authorization_endpoint: text("authorization_endpoint"),
            token_endpoint: text("token_endpoint"),
            userinfo_endpoint: text("userinfo_endpoint"),
            end_session_endpoint: text("end_session_endpoint"),
            jwks_uri: text("jwks_uri"),
            registration_endpoint: text("registration_endpoint"),
            device_authorization_endpoint: text("device_authorization_endpoint"),
            pushed_authorization_request_endpoint: text("pushed_authorization_request_endpoint"),
            introspection_endpoint: text("introspection_endpoint"),
            revocation_endpoint: text("revocation_endpoint"),
            scopes_supported: list("scopes_supported"),
            grant_types_supported: list("grant_types_supported"),
            response_types_supported: list("response_types_supported"),
            response_modes_supported: list("response_modes_supported"),
            code_challenge_methods_supported: list("code_challenge_methods_supported"),
            token_endpoint_auth_methods_supported: list("token_endpoint_auth_methods_supported"),
            claims_supported: list("claims_supported"),
            id_token_signing_alg_values_supported: list("id_token_signing_alg_values_supported"),
            authorization_response_iss_parameter_supported: flag(
                "authorization_response_iss_parameter_supported",
            ),
            require_pushed_authorization_requests: flag("require_pushed_authorization_requests"),
            ark_access_token_audience: text("ark_access_token_audience"),
            raw,
        }
    }

    /// An endpoint the flow cannot do without, or a `server_error` naming it.
    pub fn require(&self, name: &str, value: &Option<String>) -> ArkResult<String> {
        value.clone().ok_or_else(|| {
            ArkError::oauth(
                "server_error",
                format!("the provider's metadata has no '{name}'."),
            )
        })
    }
}

/// Both spellings of the metadata URL: OIDC appends the well-known path, RFC 8414 inserts it.
pub fn discovery_urls(authority: &str) -> (String, String) {
    let base = authority.trim_end_matches('/');
    let fallback = match url::Url::parse(base) {
        Ok(url) => {
            let path = url.path().trim_end_matches('/').to_string();
            let origin = url.origin().ascii_serialization();
            format!("{origin}/.well-known/oauth-authorization-server{path}")
        }
        Err(_) => format!("{base}/.well-known/oauth-authorization-server"),
    };
    (format!("{base}/.well-known/openid-configuration"), fallback)
}

/// OIDC Discovery §4.3: the issuer in the document must equal the one used to look it up.
///
/// A mismatch means the URL is not the authority it claims to be — the shape of a mix-up attack,
/// and much more often a stray `/auth` or a missing tenant id in configuration. Compared without
/// regard to case, as the .NET client does; tokens are then checked against the document's issuer
/// exactly.
pub fn check_issuer(metadata: &ArkProviderMetadata, authority: &str, url: &str) -> ArkResult<()> {
    let Some(issuer) = metadata.issuer.as_deref() else {
        return Err(ArkOAuthError::new(
            "server_error",
            Some(format!("{url} returned a document with no 'issuer'.")),
        )
        .with_endpoint(url)
        .into());
    };
    if !issuer
        .trim_end_matches('/')
        .eq_ignore_ascii_case(authority.trim_end_matches('/'))
    {
        return Err(ArkError::config(format!(
            "the provider at {url} identifies itself as '{issuer}', but this client is configured \
             for '{authority}'. Set `authority` to exactly the issuer value — for Ark that is the \
             base URL and the tenant id joined."
        )));
    }
    Ok(())
}

/// Fetches one discovery document, falling back to the RFC 8414 spelling on a 404, and checks its
/// issuer.
pub async fn fetch_metadata(http: &ArkHttp, authority: &str) -> ArkResult<ArkProviderMetadata> {
    let (primary, fallback) = discovery_urls(authority);
    let document = match http.get_json(&primary, None).await {
        Ok(document) => document,
        Err(ArkError::OAuth(error)) if error.status == 404 => {
            http.get_json(&fallback, None).await?
        }
        Err(error) => return Err(error),
    };
    let metadata = ArkProviderMetadata::from_value(document);
    check_issuer(&metadata, authority, &primary)?;
    Ok(metadata)
}

/// Fetches and caches provider metadata, one entry per authority.
///
/// Shared through the client, so an application makes one discovery request per TTL no matter how
/// many sign-ins it serves — and, with live settings, keeps a separate entry for each authority it
/// has been pointed at.
#[derive(Debug)]
pub struct MetadataResolver {
    ttl: Duration,
    http: ArkHttp,
    cache: RwLock<HashMap<String, (Arc<ArkProviderMetadata>, Instant)>>,
    fetching: Mutex<()>,
}

impl MetadataResolver {
    pub fn new(http: ArkHttp, ttl: Duration) -> Self {
        Self {
            ttl,
            http,
            cache: RwLock::new(HashMap::new()),
            fetching: Mutex::new(()),
        }
    }

    pub async fn get(&self, authority: &str, force: bool) -> ArkResult<Arc<ArkProviderMetadata>> {
        let key = authority.trim_end_matches('/').to_string();
        if key.is_empty() {
            return Err(ArkError::config(
                "no authority was given; set `authority` to the issuer URL of your Ark tenant.",
            ));
        }
        if !force {
            if let Some(hit) = self.fresh(&key).await {
                return Ok(hit);
            }
        }
        let _guard = self.fetching.lock().await;
        if !force {
            // Another task may have fetched while this one waited.
            if let Some(hit) = self.fresh(&key).await {
                return Ok(hit);
            }
        }
        // A failed lookup is not cached, or one restart during a provider outage would wedge the
        // application for the whole TTL.
        let metadata = Arc::new(fetch_metadata(&self.http, &key).await?);
        self.cache
            .write()
            .await
            .insert(key, (metadata.clone(), Instant::now()));
        Ok(metadata)
    }

    async fn fresh(&self, key: &str) -> Option<Arc<ArkProviderMetadata>> {
        let cache = self.cache.read().await;
        cache
            .get(key)
            .filter(|(_, at)| at.elapsed() <= self.ttl)
            .map(|(metadata, _)| metadata.clone())
    }

    pub async fn clear(&self) {
        self.cache.write().await.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_metadata_spellings() {
        let (oidc, rfc8414) = discovery_urls("https://idp.example.com/base/my_idp/");
        assert_eq!(
            oidc,
            "https://idp.example.com/base/my_idp/.well-known/openid-configuration"
        );
        assert_eq!(
            rfc8414,
            "https://idp.example.com/.well-known/oauth-authorization-server/base/my_idp"
        );
    }

    #[test]
    fn the_issuer_must_be_the_authority() {
        let metadata = ArkProviderMetadata::from_value(serde_json::json!({
            "issuer": "https://idp.example.com/my_idp",
            "scopes_supported": ["openid", 7],
        }));
        assert_eq!(metadata.scopes_supported, vec!["openid"]);
        assert!(check_issuer(&metadata, "https://idp.example.com/my_idp/", "u").is_ok());
        assert!(check_issuer(&metadata, "https://idp.example.com", "u").is_err());
    }
}
