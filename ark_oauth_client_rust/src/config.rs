//! Normalises and checks what the application configured.
//!
//! Everything that can be caught without talking to the network is caught here, at construction,
//! because the alternative is finding out from a user's failed sign-in. A `redirect_uri` with a
//! fragment, an authority that is really a base URL with the tenant id missing, a secret given to
//! a public client: all of those produce an `invalid_request` page hours later, or one sentence
//! here.
//!
//! [`ArkOptions`] is what the application passes (the Python port's keyword arguments);
//! [`normalize_config`] checks it and freezes it into an [`ArkConfig`].

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use url::{Host, Url};

use crate::errors::{ArkError, ArkResult};

/// openid, profile, email, offline_access — the same four in every port.
pub const DEFAULT_SCOPES: [&str; 4] = ["openid", "profile", "email", "offline_access"];

/// The client authentication methods this port can apply at the token endpoint.
///
/// `private_key_jwt` is served by the Ark server and by the Python and Node ports, but not by this
/// one yet; a client registered for it is refused here rather than failing at the token endpoint.
pub const AUTH_METHODS: [&str; 3] = ["client_secret_basic", "client_secret_post", "none"];

/// The response modes an application can ask for by name. Leaving the setting empty asks for
/// none, and the provider then uses the mode registered for the client. `fragment` is not among
/// them: a fragment stays in the browser, so a server-side application never receives it.
pub const RESPONSE_MODES: [&str; 2] = ["query", "form_post"];

/// Whether a URL points at this machine: `localhost`, 127.0.0.0/8 or `::1`.
pub fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Whether a host name (as in a `Host` header, port allowed) is this machine.
pub fn is_loopback_host(host: &str) -> bool {
    let host = host.trim();
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host.rsplit_once(':')
            .filter(|(_, port)| port.chars().all(|c| c.is_ascii_digit()))
            .map(|(name, _)| name)
            .unwrap_or(host)
    };
    if name.eq_ignore_ascii_case("localhost") {
        return true;
    }
    name.parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn require_absolute_url(value: &str, setting: &str) -> ArkResult<Url> {
    let url = Url::parse(value).map_err(|_| {
        ArkError::config(format!(
            "ark_oauth_client: '{setting}' must be an absolute URL, but is '{value}'."
        ))
    })?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(ArkError::config(format!(
            "ark_oauth_client: '{setting}' must be an http or https URL, but is '{value}'."
        )));
    }
    if url.host().is_none() {
        return Err(ArkError::config(format!(
            "ark_oauth_client: '{setting}' must be an absolute URL, but is '{value}'."
        )));
    }
    Ok(url)
}

/// The authority without its trailing slash, refused when it is plain http anywhere but loopback.
///
/// Every way in asks this, not only the client's constructor: the client credentials, registration
/// and set-up helpers read the same setting and send the same secret.
pub fn require_https_authority(authority: &str, require_https: bool) -> ArkResult<String> {
    let resolved = authority.trim().trim_end_matches('/').to_string();
    let url = require_absolute_url(&resolved, "authority")?;
    if require_https && url.scheme() != "https" && !is_loopback_url(&url) {
        return Err(ArkError::config(format!(
            "ark_oauth_client: 'authority' is {resolved}, which is plain http. Tokens would cross \
             the network in the clear. Use https, or set require_https / RequireHttpsMetadata to \
             false — only ever for local development."
        )));
    }
    Ok(resolved)
}

/// What an application passes to build an [`crate::ArkOAuthClient`]. Only `authority` (or
/// `auth_server_url` + `tenant_id`) and `client_id` are required; everything else has the default
/// every port shares.
#[derive(Debug, Clone)]
pub struct ArkOptions {
    /// The issuer, `{BaseUrl}/{TenantId}`.
    pub authority: String,
    /// The .NET client's two-part form of the authority, joined when `authority` is empty.
    pub auth_server_url: Option<String>,
    pub tenant_id: Option<String>,
    pub client_id: String,
    /// Set for confidential clients; omitted for public clients, which then use PKCE alone.
    pub client_secret: Option<String>,
    /// Defaults to `client_secret_post` when there is a secret — what the .NET client's OpenID
    /// Connect handler sends, and what kaira-style self-registration registers — and `none`
    /// without one. The server matches the registered method exactly.
    pub token_endpoint_auth_method: Option<String>,
    pub redirect_uri: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    /// Defaults to [`DEFAULT_SCOPES`].
    pub scopes: Vec<String>,
    /// The `aud` an API expects; left empty, the one the provider publishes.
    pub audience: Option<String>,
    /// How the provider hands the sign-in back to the redirect URI. Empty (the default) sends no
    /// `response_mode` at all, so the provider uses the mode registered for the client (the
    /// console's "Sign-in answer"), and `query` where none is registered. `query` or `form_post`
    /// sends exactly that; the provider refuses a request that names a mode other than the one
    /// registered for the client.
    ///
    /// Ask for `form_post` where something in front of the application refuses the callback URL:
    /// the answer always carries `iss` (RFC 9207), the provider's address, and a web application
    /// firewall that reads a link to another host in a query string as remote file inclusion
    /// answers `/signin-oidc?…&iss=https://…` with its own 403.
    pub response_mode: String,
    pub prompt: Option<String>,
    pub acr_values: Option<String>,
    /// Added to every authorization request. They can add to it, never replace `state`, the
    /// PKCE challenge, the redirect URI, the scope, the client id or the response mode.
    pub extra_authorization_params: BTreeMap<String, String>,
    pub clock_tolerance_seconds: i64,
    pub require_https: bool,
    pub require_token_hashes: bool,
    /// Algorithms an ID token may be signed with; empty means every supported one.
    pub id_token_signing_algorithms: Vec<String>,
    pub timeout: Duration,
    pub metadata_ttl: Duration,
    pub jwks_ttl: Duration,
    pub jwks_min_refresh_interval: Duration,
    pub role_claim: String,
    /// An HTTP client of the application's own (proxy, private CA). Turn redirects off on it.
    pub http_client: Option<reqwest::Client>,
}

impl Default for ArkOptions {
    fn default() -> Self {
        Self {
            authority: String::new(),
            auth_server_url: None,
            tenant_id: None,
            client_id: String::new(),
            client_secret: None,
            token_endpoint_auth_method: None,
            redirect_uri: None,
            post_logout_redirect_uri: None,
            scopes: Vec::new(),
            audience: None,
            response_mode: String::new(),
            prompt: None,
            acr_values: None,
            extra_authorization_params: BTreeMap::new(),
            clock_tolerance_seconds: 60,
            require_https: true,
            require_token_hashes: true,
            id_token_signing_algorithms: Vec::new(),
            timeout: Duration::from_secs(15),
            metadata_ttl: Duration::from_secs(300),
            jwks_ttl: Duration::from_secs(300),
            jwks_min_refresh_interval: Duration::from_secs(10),
            role_claim: "role".into(),
            http_client: None,
        }
    }
}

/// The validated configuration of one client. Immutable once built.
#[derive(Debug, Clone)]
pub struct ArkConfig {
    pub authority: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub token_endpoint_auth_method: String,
    pub redirect_uri: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub scopes: Vec<String>,
    pub audience: Option<String>,
    /// `query`, `form_post`, or empty: no `response_mode` is sent and the provider decides.
    pub response_mode: String,
    pub prompt: Option<String>,
    pub acr_values: Option<String>,
    pub extra_authorization_params: BTreeMap<String, String>,
    pub clock_tolerance_seconds: i64,
    pub require_https: bool,
    pub require_token_hashes: bool,
    pub id_token_signing_algorithms: Vec<String>,
    pub timeout: Duration,
    pub metadata_ttl: Duration,
    pub jwks_ttl: Duration,
    pub jwks_min_refresh_interval: Duration,
    pub role_claim: String,
}

impl ArkConfig {
    /// The response mode for a diagnostics page: the one asked for, or `provider decides`.
    pub fn response_mode_label(&self) -> &str {
        if self.response_mode.is_empty() {
            "provider decides"
        } else {
            &self.response_mode
        }
    }

    pub fn is_confidential(&self) -> bool {
        self.token_endpoint_auth_method != "none"
    }

    pub fn discovery_url(&self) -> String {
        format!("{}/.well-known/openid-configuration", self.authority)
    }
}

fn non_empty(value: &Option<String>) -> Option<String> {
    value
        .as_ref()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Validates and freezes the options an [`crate::ArkOAuthClient`] takes.
pub fn normalize_config(options: &ArkOptions) -> ArkResult<ArkConfig> {
    // The .NET client accepts AuthServerUrl + TenantId as well as Authority; the same two-part
    // form is honoured so an app can be configured from the values already in appsettings.json.
    let mut resolved = options.authority.trim().to_string();
    if resolved.is_empty() {
        if let (Some(base), Some(tenant)) = (
            non_empty(&options.auth_server_url),
            non_empty(&options.tenant_id),
        ) {
            resolved = format!("{}/{}", base.trim_end_matches('/'), tenant);
        }
    }
    if resolved.is_empty() {
        return Err(ArkError::config(
            "ark_oauth_client: set 'authority' to the issuer URL of your Ark tenant — \
             {BaseUrl}/{TenantId}, e.g. https://idp.example.com/my_idp. (Or set auth_server_url \
             + tenant_id and it will be joined for you.)",
        ));
    }
    let authority = require_https_authority(&resolved, options.require_https)?;

    let client_id = options.client_id.trim().to_string();
    if client_id.is_empty() {
        return Err(ArkError::config(
            "ark_oauth_client: 'client_id' is required — the client id registered with the tenant.",
        ));
    }

    let secret = non_empty(&options.client_secret);
    let method = non_empty(&options.token_endpoint_auth_method).unwrap_or_else(|| {
        if secret.is_some() {
            "client_secret_post".into()
        } else {
            "none".into()
        }
    });
    if method == "private_key_jwt" {
        return Err(ArkError::config(
            "ark_oauth_client: 'private_key_jwt' is not supported by the Rust port yet. Register \
             the client for client_secret_post or client_secret_basic, or use the Python or Node \
             port.",
        ));
    }
    if !AUTH_METHODS.contains(&method.as_str()) {
        return Err(ArkError::config(format!(
            "ark_oauth_client: 'token_endpoint_auth_method' is '{method}'; this client supports {}.",
            AUTH_METHODS.join(", ")
        )));
    }
    if (method == "client_secret_basic" || method == "client_secret_post") && secret.is_none() {
        return Err(ArkError::config(format!(
            "ark_oauth_client: '{method}' needs a 'client_secret'."
        )));
    }
    if method == "none" && secret.is_some() {
        return Err(ArkError::config(
            "ark_oauth_client: a 'client_secret' was given but token_endpoint_auth_method is \
             'none'. The server matches the registered method exactly, so pick the one this client \
             is registered for.",
        ));
    }

    let redirect_uri = match non_empty(&options.redirect_uri) {
        Some(value) => {
            let url = require_absolute_url(&value, "redirect_uri")?;
            // The server validates these at registration and matches the value exactly at
            // /authorize, so a mismatch here can never be recovered from at runtime.
            if url.fragment().is_some() {
                return Err(ArkError::config(format!(
                    "ark_oauth_client: 'redirect_uri' must not contain a fragment: {value}"
                )));
            }
            if url.scheme() != "https" && !is_loopback_url(&url) {
                return Err(ArkError::config(format!(
                    "ark_oauth_client: 'redirect_uri' is {value}. The server accepts http only for \
                     loopback addresses (RFC 8252 §7.3)."
                )));
            }
            Some(value)
        }
        None => None,
    };

    let post_logout_redirect_uri = non_empty(&options.post_logout_redirect_uri);
    if let Some(value) = &post_logout_redirect_uri {
        require_absolute_url(value, "post_logout_redirect_uri")?;
    }

    // Here, so a mistyped value stops at construction rather than showing as a sign-in the
    // provider turns down. Empty stays empty: no mode is then named and the provider decides.
    let response_mode = options.response_mode.trim().to_ascii_lowercase();
    if !response_mode.is_empty() && !RESPONSE_MODES.contains(&response_mode.as_str()) {
        return Err(ArkError::config(format!(
            "ark_oauth_client: 'response_mode' is '{}'; use 'query' or 'form_post', or leave it \
             empty and the provider uses the mode registered for the client.{}",
            options.response_mode.trim(),
            if response_mode == "fragment" {
                " A fragment stays in the browser, so a server-side application never receives it."
            } else {
                ""
            }
        )));
    }

    let scopes: Vec<String> = if options.scopes.iter().any(|s| !s.trim().is_empty()) {
        options
            .scopes
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        DEFAULT_SCOPES.iter().map(|s| s.to_string()).collect()
    };

    Ok(ArkConfig {
        authority,
        client_id,
        client_secret: secret,
        token_endpoint_auth_method: method,
        redirect_uri,
        post_logout_redirect_uri,
        scopes,
        audience: non_empty(&options.audience),
        response_mode,
        prompt: non_empty(&options.prompt),
        acr_values: non_empty(&options.acr_values),
        extra_authorization_params: options.extra_authorization_params.clone(),
        clock_tolerance_seconds: options.clock_tolerance_seconds.max(0),
        require_https: options.require_https,
        require_token_hashes: options.require_token_hashes,
        id_token_signing_algorithms: options.id_token_signing_algorithms.clone(),
        timeout: options.timeout,
        metadata_ttl: options.metadata_ttl,
        jwks_ttl: options.jwks_ttl,
        jwks_min_refresh_interval: options.jwks_min_refresh_interval,
        role_claim: if options.role_claim.trim().is_empty() {
            "role".into()
        } else {
            options.role_claim.clone()
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(authority: &str, client_id: &str) -> ArkOptions {
        ArkOptions {
            authority: authority.into(),
            client_id: client_id.into(),
            ..Default::default()
        }
    }

    #[test]
    fn authority_and_client_id_are_the_only_required_settings() {
        let config = normalize_config(&options("https://idp.example.com/my_idp/", "app")).unwrap();
        assert_eq!(config.authority, "https://idp.example.com/my_idp");
        assert_eq!(config.scopes, DEFAULT_SCOPES);
        assert_eq!(config.token_endpoint_auth_method, "none");
        assert!(normalize_config(&options("", "app")).is_err());
        assert!(normalize_config(&options("https://idp.example.com/t", " ")).is_err());
    }

    #[test]
    fn plain_http_is_refused_except_on_loopback() {
        assert!(normalize_config(&options("http://idp.example.com/t", "app")).is_err());
        assert!(normalize_config(&options("http://127.0.0.1:5000/t", "app")).is_ok());
        assert!(normalize_config(&options("http://localhost:5000/t", "app")).is_ok());
        let relaxed = ArkOptions {
            require_https: false,
            ..options("http://idp.internal/t", "app")
        };
        assert!(normalize_config(&relaxed).is_ok());
    }

    #[test]
    fn the_two_part_authority_is_joined() {
        let config = normalize_config(&ArkOptions {
            auth_server_url: Some("https://idp.example.com/".into()),
            tenant_id: Some("my_idp".into()),
            client_id: "app".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(config.authority, "https://idp.example.com/my_idp");
    }

    #[test]
    fn a_secret_defaults_to_client_secret_post_and_mismatches_are_refused() {
        let config = normalize_config(&ArkOptions {
            client_secret: Some("s3cret".into()),
            ..options("https://idp.example.com/t", "app")
        })
        .unwrap();
        assert_eq!(config.token_endpoint_auth_method, "client_secret_post");
        assert!(
            normalize_config(&ArkOptions {
                client_secret: Some("s3cret".into()),
                token_endpoint_auth_method: Some("none".into()),
                ..options("https://idp.example.com/t", "app")
            })
            .is_err()
        );
        assert!(
            normalize_config(&ArkOptions {
                token_endpoint_auth_method: Some("client_secret_basic".into()),
                ..options("https://idp.example.com/t", "app")
            })
            .is_err()
        );
    }

    #[test]
    fn redirect_uris_are_checked_up_front() {
        let bad = |uri: &str| {
            normalize_config(&ArkOptions {
                redirect_uri: Some(uri.into()),
                ..options("https://idp.example.com/t", "app")
            })
            .is_err()
        };
        assert!(bad("/signin-oidc"));
        assert!(bad("https://app.example.com/signin-oidc#x"));
        assert!(bad("http://app.example.com/signin-oidc"));
        assert!(!bad("http://localhost:8080/signin-oidc"));
    }

    #[test]
    fn the_response_mode_is_not_named_unless_the_application_asks() {
        let with = |mode: &str| {
            normalize_config(&ArkOptions {
                response_mode: mode.into(),
                ..options("https://idp.example.com/t", "app")
            })
        };
        assert_eq!(ArkOptions::default().response_mode, "");
        let unset = with("").unwrap();
        assert_eq!(unset.response_mode, "");
        assert_eq!(unset.response_mode_label(), "provider decides");
        assert_eq!(with("  ").unwrap().response_mode, "");
        assert_eq!(with("query").unwrap().response_mode, "query");
        assert_eq!(
            with("form_post").unwrap().response_mode_label(),
            "form_post"
        );
        assert_eq!(with(" Form_Post ").unwrap().response_mode, "form_post");

        let refused = with("web_message").unwrap_err().to_string();
        assert!(
            refused.starts_with("ark_oauth_client: 'response_mode' is 'web_message'; "),
            "{refused}"
        );
        assert!(refused.contains("'query' or 'form_post'"), "{refused}");
        let fragment = with("fragment").unwrap_err().to_string();
        assert!(fragment.contains("never receives it"), "{fragment}");
    }

    #[test]
    fn loopback_hosts_are_recognised() {
        assert!(is_loopback_host("localhost:3000"));
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("[::1]:8080"));
        assert!(!is_loopback_host("app.example.com"));
        assert!(!is_loopback_host("10.0.0.5:80"));
    }
}
