//! Reads the provider's discovery document and pairs it with this application's own
//! configuration — the .NET `ArkSetupProbe` and `ArkSetupModel`.
//!
//! Without it the first symptom of a wrong port, a stopped provider or an untrusted development
//! certificate is a failed sign-in redirect, which says nothing about which of the three it was.

use serde::Serialize;

use crate::auth_config::ArkAuthConfig;
use crate::config::require_https_authority;
use crate::discovery::{check_issuer, discovery_urls};
use crate::errors::{ArkError, ArkOAuthError, ArkResult};
use crate::http::ArkHttp;
use crate::settings::{ArkSettingsSource, SharedSettings, shared_settings};

pub use crate::discovery::ArkProviderMetadata;

/// What an operator needs to tell whether an application is correctly registered: the values on
/// the left read from local configuration, the values on the right from the provider.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ArkSetupModel {
    pub authority: String,
    pub client_id: String,
    pub is_confidential: bool,
    pub scopes: Vec<String>,
    pub role_claim_type: String,
    /// The absolute redirect URI this app sends. Register it exactly.
    pub redirect_uri: String,
    /// How the sign-in is asked to come back: `query`, `form_post`, or `provider decides` when
    /// the application names no mode and the client's registration settles it.
    pub response_mode: String,
    pub post_logout_redirect_uri: String,
    pub origin: String,
    pub discovery_ok: bool,
    pub discovery_error: Option<String>,
    pub discovery_url: String,
    pub issuer: Option<String>,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub end_session_endpoint: Option<String>,
    pub jwks_uri: Option<String>,
    pub registration_endpoint: Option<String>,
    pub scopes_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    /// Set when the issuer in the discovery document is not the configured authority.
    pub issuer_mismatch: bool,
    /// Scopes this app asks for that the provider does not advertise.
    pub unsupported_scopes: Vec<String>,
    /// The provider does not advertise S256, which this client always sends.
    pub pkce_unsupported: bool,
    /// The application asks for a response mode the provider does not list. Never set when the
    /// application names none.
    pub response_mode_unsupported: bool,
    pub is_authenticated: bool,
    pub signed_in_as: Option<String>,
}

/// Reads discovery for the current settings. Cheap to clone.
#[derive(Clone)]
pub struct ArkSetupProbe {
    settings: SharedSettings,
    http: ArkHttp,
}

impl std::fmt::Debug for ArkSetupProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArkSetupProbe").finish_non_exhaustive()
    }
}

impl ArkSetupProbe {
    /// A probe over live settings.
    pub fn new(settings: impl ArkSettingsSource) -> Self {
        Self::with_http(shared_settings(settings), ArkHttp::default())
    }

    pub fn with_http(settings: SharedSettings, http: ArkHttp) -> Self {
        Self { settings, http }
    }

    pub fn settings(&self) -> std::sync::Arc<ArkAuthConfig> {
        self.settings.current()
    }

    pub fn http(&self) -> &ArkHttp {
        &self.http
    }

    pub fn discovery_url(authority: &str) -> String {
        discovery_urls(authority).0
    }

    /// Fetches and parses the provider metadata document. Answers whatever the issuer says, so a
    /// set-up page can show a mismatch.
    pub async fn read_metadata(&self, authority: Option<&str>) -> ArkResult<ArkProviderMetadata> {
        let authority = self.authority(authority)?;
        let url = Self::discovery_url(&authority);
        let response = self
            .http
            .send(reqwest::Method::GET, &url, None, None, None)
            .await?;
        if !response.is_success() {
            return Err(ArkOAuthError::new(
                "server_error",
                Some(format!("the provider answered {}.", response.status)),
            )
            .with_status(response.status)
            .with_endpoint(url)
            .into());
        }
        let body = response.body.ok_or_else(|| {
            ArkError::oauth("server_error", format!("{url} did not answer with JSON."))
        })?;
        Ok(ArkProviderMetadata::from_value(body))
    }

    /// [`read_metadata`](Self::read_metadata) for a caller about to send a secret to what it says:
    /// https unless loopback or `require_https_metadata` is off, and an issuer that is the
    /// authority asked for.
    pub async fn read_trusted_metadata(
        &self,
        authority: Option<&str>,
    ) -> ArkResult<ArkProviderMetadata> {
        let config = self.settings.current();
        let authority =
            require_https_authority(&self.authority(authority)?, config.require_https_metadata)?;
        let metadata = self.read_metadata(Some(&authority)).await?;
        check_issuer(&metadata, &authority, &Self::discovery_url(&authority))?;
        Ok(metadata)
    }

    /// The full picture for one request origin (`https://app.example.com`).
    pub async fn probe(
        &self,
        origin: &str,
        is_authenticated: bool,
        signed_in_as: Option<String>,
    ) -> ArkSetupModel {
        let config = self.settings.current();
        let authority = config.resolve_authority();
        let origin = origin.trim_end_matches('/').to_string();
        let asked_mode = config
            .response_mode
            .as_deref()
            .map(|mode| mode.trim().to_ascii_lowercase())
            .filter(|mode| !mode.is_empty());
        let mut model = ArkSetupModel {
            authority: authority.clone(),
            client_id: config.client_id.clone(),
            is_confidential: config
                .client_secret
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
            scopes: config.resolve_scopes(),
            role_claim_type: config.resolve_role_claim_type(),
            redirect_uri: config
                .redirect_uri
                .clone()
                .filter(|r| !r.trim().is_empty())
                .unwrap_or_else(|| format!("{origin}{}", config.resolve_callback_path())),
            response_mode: asked_mode
                .clone()
                .unwrap_or_else(|| "provider decides".into()),
            post_logout_redirect_uri: format!(
                "{origin}{}",
                config.resolve_signed_out_callback_path()
            ),
            origin,
            discovery_url: if authority.is_empty() {
                String::new()
            } else {
                Self::discovery_url(&authority)
            },
            is_authenticated,
            signed_in_as,
            ..ArkSetupModel::default()
        };
        if authority.is_empty() {
            model.discovery_error = Some("ark_oauth_client:Authority is not set.".into());
            return model;
        }
        match self.read_metadata(Some(&authority)).await {
            Err(error) => model.discovery_error = Some(error.to_string()),
            Ok(provider) => {
                model.discovery_ok = true;
                model.issuer_mismatch = !provider
                    .issuer
                    .as_deref()
                    .unwrap_or("")
                    .trim_end_matches('/')
                    .eq_ignore_ascii_case(authority.trim_end_matches('/'));
                if !provider.scopes_supported.is_empty() {
                    model.unsupported_scopes = model
                        .scopes
                        .iter()
                        .filter(|s| {
                            !provider
                                .scopes_supported
                                .iter()
                                .any(|p| p.eq_ignore_ascii_case(s))
                        })
                        .cloned()
                        .collect();
                }
                model.pkce_unsupported = !provider.code_challenge_methods_supported.is_empty()
                    && !provider
                        .code_challenge_methods_supported
                        .iter()
                        .any(|m| m == "S256");
                model.response_mode_unsupported = asked_mode.as_ref().is_some_and(|mode| {
                    !provider.response_modes_supported.is_empty()
                        && !provider.response_modes_supported.contains(mode)
                });
                model.issuer = provider.issuer;
                model.authorization_endpoint = provider.authorization_endpoint;
                model.token_endpoint = provider.token_endpoint;
                model.end_session_endpoint = provider.end_session_endpoint;
                model.jwks_uri = provider.jwks_uri;
                model.registration_endpoint = provider.registration_endpoint;
                model.scopes_supported = provider.scopes_supported;
                model.grant_types_supported = provider.grant_types_supported;
            }
        }
        model
    }

    fn authority(&self, authority: Option<&str>) -> ArkResult<String> {
        let authority = authority
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| self.settings.current().resolve_authority());
        if authority.is_empty() {
            return Err(ArkError::config("ark_oauth_client:Authority is not set."));
        }
        Ok(authority)
    }
}
