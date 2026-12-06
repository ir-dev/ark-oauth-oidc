//! ark-oauth-client — the OAuth 2.1 / OpenID Connect client for Rust applications talking to an Ark
//! identity server. The Rust sibling of the .NET `Ark.oAuth.Client`, the Python `ark-oauth-client`
//! and the Node `ark-oauth-client-node` packages, at the same version number, with the same names
//! wherever Rust allows.
//!
//! There is one URL to configure: the issuer, `{BaseUrl}/{TenantId}`. Every endpoint, signing key
//! and capability is read from the provider's discovery document, so an application does not need
//! to be redeployed when the provider rotates a key or moves an endpoint.
//!
//! ```no_run
//! # #[cfg(feature = "axum")]
//! # async fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! use ark_oauth_client::axum::{ArkAxum, ArkAxumOptions, ArkUser};
//! use ark_oauth_client::{ArkAuthConfig, ArkLiveSettings};
//! use axum::{Router, routing::get};
//!
//! let settings = ArkLiveSettings::new(ArkAuthConfig::new("https://idp.example.com/my_idp", "my-app"));
//! let ark = ArkAxum::new(settings.clone(), ArkAxumOptions::with_secret(std::env::var("ARK_SESSION_SECRET")?))?;
//!
//! let app: Router = Router::new()
//!     .route("/", get(|user: ArkUser| async move { format!("hello {}", user.name().unwrap_or_default()) }))
//!     .route("/billing", get(|| async { "billing" }).route_layer(ark.require_claims(["billing.admin"])))
//!     .layer(ark.layer());
//! # Ok(()) }
//! ```
//!
//! The axum integration (feature `axum`) is one way in; [`ArkOAuthClient`] is the whole protocol on
//! its own, for CLIs, workers, other frameworks and every flow without a browser.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

pub mod access;
pub mod auth_config;
pub mod client;
pub mod config;
pub mod crypto;
pub mod diagnostics;
pub mod discovery;
pub mod errors;
pub mod flows;
pub mod http;
pub mod jwks;
pub mod jwt;
pub mod pkce;
pub mod probe;
pub mod session;
pub mod settings;
pub mod support;
pub mod tokens;
pub mod user;

#[cfg(feature = "axum")]
pub mod axum;

/// This crate's version — the same number as every other Ark client port. Read from the manifest,
/// so it cannot drift from it; printed on the built-in access-denied page.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub use access::{
    ArkAccessDeniedContext, ArkAccessDeniedPage, ArkAccessDeniedReasons, ArkAccessDeniedState,
    ArkAccessEvaluationContext, ArkAccessGate, ArkAccountSwitchOptions, ArkChallengeProperties,
    ArkClientEvents, ArkDeniedAccount, ArkFormPostRelay, ArkItems, ArkRequestInfo, ArkResponse,
    ArkSignOutPage, local_or_default,
};
pub use auth_config::ArkAuthConfig;
pub use client::{
    AccessTokenChecks, ArkOAuthClient, ArkShared, AuthorizationRequest, AuthorizationUrlOptions,
    ClientCredentialsOptions, EndSessionOptions, IdTokenChecks, RefreshOptions, create_ark_client,
};
pub use config::{
    ArkConfig, ArkOptions, DEFAULT_SCOPES, normalize_config, require_https_authority,
};
pub use crypto::{base64url_decode, base64url_encode, left_half_hash, random_token};
pub use diagnostics::{ArkClaimReader, ArkJson, ArkJwt};
pub use discovery::{ArkProviderMetadata, MetadataResolver, discovery_urls};
pub use errors::{ArkError, ArkOAuthError, ArkResult};
pub use flows::{ArkClientCredentials, ArkRegistration, ArkRegistrationResult, ArkTokenResult};
pub use http::ArkHttp;
pub use jwks::{Jwk, JwksCache};
pub use jwt::{decode_jwt, validate_claims, validate_token_hashes, verify_jwt, verify_signature};
pub use pkce::{
    PkceHelper, PkcePair, code_challenge_for, create_code_verifier, create_nonce, create_pkce_pair,
    create_state,
};
pub use probe::{ArkSetupModel, ArkSetupProbe};
pub use session::{
    MemorySessionStore, SessionStore, create_session_id, sign_session_id, unsign_session_id,
};
pub use settings::{ArkLiveSettings, ArkSettingsFn, ArkSettingsSource, SharedSettings};
pub use support::{
    ArkSupportFix, ArkSupportMatch, ArkSupportReport, ArkSupportSignal, ArkSupportSkill,
    ArkSupportStep, diagnose, format_report, lexicon_updated, lexicon_version, skill, skills,
};
pub use tokens::TokenSet;
pub use user::ArkUser;
