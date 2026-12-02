//! One token endpoint response, with the parts an application actually asks for.
//!
//! `expires_in` is converted to an absolute `expires_at` the moment the response arrives. A
//! relative lifetime is only meaningful at the instant it is received, and a token set that has sat
//! in a session store for six minutes cannot answer "are you still valid" from it.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::crypto::now_unix;
use crate::jwt::decode_jwt;

/// The tokens from one grant, plus the validated ID token claims when there was one.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TokenSet {
    pub access_token: Option<String>,
    #[serde(default = "bearer")]
    pub token_type: String,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    pub scope: Option<String>,
    /// Unix seconds; `None` when the server gave no lifetime.
    pub expires_at: Option<i64>,
    pub issued_at: i64,
    /// Validated ID token claims — who the user is. `None` for a client credentials token.
    pub claims: Option<Map<String, Value>>,
    /// Anything else the server returned, so a provider extension is never silently dropped.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub raw: Map<String, Value>,
}

fn bearer() -> String {
    "Bearer".into()
}

impl TokenSet {
    /// Reads a token endpoint response.
    pub fn from_response(response: &Value, claims: Option<Map<String, Value>>) -> Self {
        let text = |name: &str| {
            response
                .get(name)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        let issued_at = now_unix();
        let expires_at = match response.get("expires_in") {
            Some(Value::Number(n)) => n
                .as_i64()
                .or_else(|| n.as_f64().map(|f| f as i64))
                .map(|seconds| issued_at + seconds),
            Some(Value::String(s)) => s.parse::<i64>().ok().map(|seconds| issued_at + seconds),
            _ => response.get("expires_at").and_then(Value::as_i64),
        };
        Self {
            access_token: text("access_token"),
            token_type: text("token_type").unwrap_or_else(bearer),
            refresh_token: text("refresh_token"),
            id_token: text("id_token"),
            scope: text("scope"),
            expires_at,
            issued_at,
            claims,
            raw: response.as_object().cloned().unwrap_or_default(),
        }
    }

    /// Seconds until expiry; negative once it has passed.
    pub fn expires_in(&self) -> Option<i64> {
        self.expires_at.map(|at| at - now_unix())
    }

    /// Whether the access token should be treated as spent. `leeway_seconds` renews a token
    /// before it dies rather than after.
    pub fn expired(&self, leeway_seconds: i64) -> bool {
        match self.expires_at {
            None => false,
            Some(at) => now_unix() >= at - leeway_seconds,
        }
    }

    /// The granted scopes, as a list.
    pub fn scopes(&self) -> Vec<String> {
        self.scope
            .as_deref()
            .unwrap_or("")
            .split(' ')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    }

    pub fn has_scope(&self, wanted: &[&str]) -> bool {
        let granted = self.scopes();
        wanted.iter().all(|w| granted.iter().any(|g| g == w))
    }

    /// The tenant's authorization claims from the access token — Ark's `ark_claims`. These, not
    /// the scopes, are what an application authorises against.
    pub fn ark_claims(&self) -> Vec<String> {
        crate::diagnostics::ArkClaimReader::read_ark_claims(self.access_token.as_deref())
    }

    /// The access token's own claims, unverified — for logging and for reading `sub`, never for
    /// authorising.
    pub fn access_token_claims(&self) -> Option<Map<String, Value>> {
        decode_jwt(self.access_token.as_deref()?)
            .ok()
            .map(|d| d.payload)
    }

    /// Who the tokens are about: the ID token's `sub`, else the access token's.
    pub fn subject(&self) -> Option<String> {
        let from = |claims: &Map<String, Value>| {
            claims
                .get("sub")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        self.claims
            .as_ref()
            .and_then(from)
            .or_else(|| self.access_token_claims().as_ref().and_then(from))
    }

    /// The value for an `Authorization` header.
    pub fn authorization_header(&self) -> String {
        format!(
            "{} {}",
            self.token_type,
            self.access_token.as_deref().unwrap_or("")
        )
    }
}
