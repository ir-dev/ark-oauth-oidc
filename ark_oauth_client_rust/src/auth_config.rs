//! The `ark_oauth_client` configuration section, as the .NET client binds it.
//!
//! In practice only `authority` and `client_id` are needed — everything else is discovered from the
//! provider's `/.well-known/openid-configuration` document. [`ArkAuthConfig::from_mapping`] accepts
//! both the C# spelling (`AuthServerUrl`, `authServerUrl`) and Rust's (`auth_server_url`), so an
//! existing `appsettings.json` section can be loaded unchanged.
//!
//! This is the value the axum integration reads **per request** from an [`crate::ArkSettingsSource`],
//! so an application can change it at runtime (an Identity provider screen) without a restart.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::access::options::ArkAccountSwitchOptions;
use crate::config::{ArkOptions, DEFAULT_SCOPES};

fn default_true() -> bool {
    true
}
fn default_expire_mins() -> i64 {
    480
}
fn default_login_path() -> String {
    "/login".into()
}
fn default_logout_path() -> String {
    "/logout".into()
}

/// The bound `ark_oauth_client` section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ArkAuthConfig {
    /// The issuer URL of the authorization server, e.g. `https://idp.example.com/my_tenant`. Left
    /// unset, it is derived from `auth_server_url` + `tenant_id`.
    pub authority: Option<String>,
    pub auth_server_url: Option<String>,
    pub tenant_id: Option<String>,

    pub client_id: String,
    /// Set for confidential clients. Public clients (SPAs, native apps) leave this empty.
    pub client_secret: Option<String>,
    /// How the client authenticates at the token endpoint. Defaults to `client_secret_post` with a
    /// secret (what the .NET handler sends) and `none` without one.
    pub token_endpoint_auth_method: Option<String>,

    /// Defaults to openid, profile, email, offline_access.
    pub scopes: Option<Vec<String>>,
    /// The `aud` an API expects; left empty, the one the provider publishes.
    pub audience: Option<String>,

    /// An absolute redirect URI to send instead of `{origin}{callback_path}` — behind a proxy that
    /// rewrites the host, for instance. Registered byte for byte.
    pub redirect_uri: Option<String>,
    pub callback_path: Option<String>,
    pub signed_out_callback_path: Option<String>,
    pub signed_out_redirect_uri: Option<String>,
    /// Where to land when the sign-in callback fails. Receives `?auth_error=…`.
    pub auth_error_path: Option<String>,

    /// How the provider hands the sign-in back to `callback_path`: the .NET `ResponseMode`. Left
    /// unset, no `response_mode` is sent and the provider uses the mode registered for the client
    /// (the console's "Sign-in answer"), so an operator can change it without this application
    /// being redeployed. `query` or `form_post` asks for exactly that. The callback reads the
    /// answer from a GET or a POST whatever this says.
    pub response_mode: Option<String>,

    /// Where a sign-in can be started with a link (`?returnTo=/path`).
    #[serde(default = "default_login_path")]
    pub login_path: String,
    /// Where a sign-out can be started with a link or a form.
    #[serde(default = "default_logout_path")]
    pub logout_path: String,

    pub cookie_name: Option<String>,
    /// Cookie domain; `localhost` is ignored.
    pub domain: Option<String>,
    /// Claim type Ark authorization claims are projected onto. Defaults to `role`.
    pub role_claim_type: Option<String>,
    /// How long a session lasts, in minutes.
    #[serde(default = "default_expire_mins")]
    pub expire_mins: i64,

    /// Only turn this off for local development against a plain-http provider.
    #[serde(default = "default_true")]
    pub require_https_metadata: bool,
    /// API bearer validation accepts only `typ: at+jwt` tokens (RFC 9068).
    #[serde(default = "default_true")]
    pub require_access_token_type_header: bool,

    /// Account switching on a shared browser, and the access-denied page.
    pub account_switch: ArkAccountSwitchOptions,

    /// Every key this crate does not bind — an application's own settings in the same section
    /// (kaira-kg keeps `MachineClientId` and friends there), with snake_case names.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Default for ArkAuthConfig {
    fn default() -> Self {
        Self {
            authority: None,
            auth_server_url: None,
            tenant_id: None,
            client_id: String::new(),
            client_secret: None,
            token_endpoint_auth_method: None,
            scopes: None,
            audience: None,
            redirect_uri: None,
            callback_path: None,
            signed_out_callback_path: None,
            signed_out_redirect_uri: None,
            auth_error_path: None,
            response_mode: None,
            login_path: default_login_path(),
            logout_path: default_logout_path(),
            cookie_name: None,
            domain: None,
            role_claim_type: None,
            expire_mins: default_expire_mins(),
            require_https_metadata: true,
            require_access_token_type_header: true,
            account_switch: ArkAccountSwitchOptions::default(),
            extra: Map::new(),
        }
    }
}

fn set(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|v| !v.is_empty())
}

impl ArkAuthConfig {
    /// The two settings that are ever required.
    pub fn new(authority: impl Into<String>, client_id: impl Into<String>) -> Self {
        Self {
            authority: Some(authority.into()),
            client_id: client_id.into(),
            ..Self::default()
        }
    }

    /// The issuer, without a trailing slash; empty when neither form is set.
    pub fn resolve_authority(&self) -> String {
        if let Some(authority) = set(&self.authority) {
            return authority.trim_end_matches('/').to_string();
        }
        match (set(&self.auth_server_url), set(&self.tenant_id)) {
            (Some(base), Some(tenant)) => format!("{}/{}", base.trim_end_matches('/'), tenant),
            _ => String::new(),
        }
    }

    pub fn resolve_scopes(&self) -> Vec<String> {
        match &self.scopes {
            Some(scopes) if scopes.iter().any(|s| !s.trim().is_empty()) => scopes
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            _ => DEFAULT_SCOPES.iter().map(|s| s.to_string()).collect(),
        }
    }

    pub fn resolve_callback_path(&self) -> String {
        set(&self.callback_path)
            .unwrap_or("/signin-oidc")
            .to_string()
    }

    pub fn resolve_signed_out_callback_path(&self) -> String {
        set(&self.signed_out_callback_path)
            .unwrap_or("/signout-callback-oidc")
            .to_string()
    }

    pub fn resolve_signed_out_redirect_uri(&self) -> String {
        set(&self.signed_out_redirect_uri)
            .unwrap_or("/")
            .to_string()
    }

    pub fn resolve_auth_error_path(&self) -> String {
        set(&self.auth_error_path).unwrap_or("/").to_string()
    }

    pub fn resolve_cookie_name(&self) -> String {
        set(&self.cookie_name).unwrap_or("ark_auth").to_string()
    }

    pub fn resolve_role_claim_type(&self) -> String {
        set(&self.role_claim_type).unwrap_or("role").to_string()
    }

    /// The cookie domain to write, or `None` for a host-only cookie.
    pub fn resolve_cookie_domain(&self) -> Option<String> {
        set(&self.domain)
            .filter(|d| !d.eq_ignore_ascii_case("localhost"))
            .map(str::to_string)
    }

    /// The application's name on the built-in pages.
    pub fn app_display_name(&self) -> String {
        set(&self.account_switch.app_display_name)
            .map(str::to_string)
            .unwrap_or_else(|| self.client_id.clone())
    }

    /// One of the application's own keys from [`extra`](Self::extra), as text.
    pub fn extra_str(&self, snake_case_name: &str) -> Option<String> {
        match self.extra.get(snake_case_name)? {
            Value::String(s) => Some(s.clone()),
            Value::Null => None,
            other => Some(other.to_string()),
        }
    }

    /// The options for an [`crate::ArkOAuthClient`] made from this section. `redirect_uri`
    /// overrides the configured one (the integration derives it from the request's origin).
    pub fn to_options(&self) -> ArkOptions {
        ArkOptions {
            authority: self.resolve_authority(),
            client_id: self.client_id.clone(),
            client_secret: set(&self.client_secret).map(str::to_string),
            token_endpoint_auth_method: set(&self.token_endpoint_auth_method).map(str::to_string),
            redirect_uri: set(&self.redirect_uri).map(str::to_string),
            scopes: self.resolve_scopes(),
            audience: set(&self.audience).map(str::to_string),
            response_mode: set(&self.response_mode).unwrap_or_default().to_string(),
            require_https: self.require_https_metadata,
            role_claim: self.resolve_role_claim_type(),
            ..ArkOptions::default()
        }
    }

    /// Binds a configuration object, accepting the C# key spellings. `{"ark_oauth_client": {...}}`
    /// and the inner section are both accepted, so a whole `appsettings.json` can be handed over.
    pub fn from_mapping(value: &Value) -> Result<Self, serde_json::Error> {
        let section = value
            .get("ark_oauth_client")
            .filter(|v| v.is_object())
            .unwrap_or(value);
        serde_json::from_value(snake_keys(section, 0))
    }
}

/// `AuthServerUrl` / `authServerUrl` / `auth_server_url` all arrive as the same key, at the top level
/// and one level down (`AccountSwitch`).
fn snake_keys(value: &Value, depth: usize) -> Value {
    match value {
        Value::Object(map) if depth < 2 => Value::Object(
            map.iter()
                .map(|(k, v)| (snake(k), snake_keys(v, depth + 1)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn snake(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    let mut out = String::with_capacity(name.len() + 4);
    for (index, c) in chars.iter().enumerate() {
        if c.is_uppercase()
            && index > 0
            && !chars[index - 1].is_uppercase()
            && chars[index - 1] != '_'
        {
            out.push('_');
        }
        out.extend(c.to_lowercase());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn binds_an_appsettings_section_with_csharp_keys() {
        let config = ArkAuthConfig::from_mapping(&json!({
            "ark_oauth_client": {
                "Authority": "https://idp.example.com/my_idp/",
                "ClientId": "kg-host",
                "ClientSecret": "x",
                "Scopes": ["openid", "offline_access"],
                "CallbackPath": "/signin-oidc",
                "ResponseMode": "form_post",
                "RequireHttpsMetadata": false,
                "AccountSwitch": {"RequireArkClaims": true, "AccessDeniedPath": "/Auth/Login", "ServeDefaultPage": false},
                "MachineClientId": "ams_machine"
            }
        }))
        .unwrap();
        assert_eq!(config.resolve_authority(), "https://idp.example.com/my_idp");
        assert_eq!(config.client_id, "kg-host");
        assert!(!config.require_https_metadata);
        assert!(config.account_switch.require_ark_claims);
        assert!(!config.account_switch.serve_default_page);
        assert_eq!(config.account_switch.access_denied_path, "/Auth/Login");
        assert_eq!(config.account_switch.switch_user_path, "/ark/switch-user");
        assert_eq!(
            config.extra_str("machine_client_id").as_deref(),
            Some("ams_machine")
        );
        assert_eq!(config.resolve_scopes(), vec!["openid", "offline_access"]);
        assert_eq!(config.response_mode.as_deref(), Some("form_post"));
        assert_eq!(config.to_options().response_mode, "form_post");
        // Unset stays unset all the way to the request: the provider then decides.
        assert_eq!(ArkAuthConfig::default().to_options().response_mode, "");
    }

    #[test]
    fn the_two_part_authority_resolves() {
        let config = ArkAuthConfig {
            auth_server_url: Some("https://idp.example.com/".into()),
            tenant_id: Some("t1".into()),
            ..Default::default()
        };
        assert_eq!(config.resolve_authority(), "https://idp.example.com/t1");
        assert_eq!(config.resolve_callback_path(), "/signin-oidc");
        assert_eq!(
            config.resolve_signed_out_callback_path(),
            "/signout-callback-oidc"
        );
        assert_eq!(config.resolve_cookie_name(), "ark_auth");
    }
}
