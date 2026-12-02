//! Who signed in: the validated ID token claims, plus Ark's authorization claims.
//!
//! The .NET client hands an application a `ClaimsPrincipal` with `ark_claims` projected onto the
//! role claim; the Python port hands it `current_ark.user` and `current_ark.claims`. This is both
//! in one value. With the `axum` feature it is also an extractor.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The signed-in user, as the provider asserted it at the sign-in (and the last refresh).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ArkUser {
    /// The ID token's claims (and UserInfo's, for the same subject).
    pub claims: Map<String, Value>,
    /// Ark's per-user-per-client authorization claims, read from the access token. These, not the
    /// scopes, are what an application authorises against.
    pub ark_claims: Vec<String>,
    /// The scopes the access token was granted.
    pub scopes: Vec<String>,
}

impl ArkUser {
    pub fn new(claims: Map<String, Value>, ark_claims: Vec<String>, scopes: Vec<String>) -> Self {
        Self {
            claims,
            ark_claims,
            scopes,
        }
    }

    /// One claim as text: a string as it is, a number or boolean written out.
    pub fn claim(&self, name: &str) -> Option<String> {
        match self.claims.get(name)? {
            Value::String(s) if !s.is_empty() => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }

    /// The first of these claims that says anything.
    pub fn find_first(&self, names: &[&str]) -> Option<String> {
        names.iter().find_map(|name| self.claim(name))
    }

    /// `sub`: the provider's immutable id for this account.
    pub fn subject(&self) -> Option<String> {
        self.claim("sub")
    }

    pub fn name(&self) -> Option<String> {
        self.claim("name")
    }

    pub fn email(&self) -> Option<String> {
        self.claim("email")
    }

    /// The account's login id. An Ark IdP puts it in `preferred_username`.
    pub fn preferred_username(&self) -> Option<String> {
        self.claim("preferred_username")
    }

    pub fn issuer(&self) -> Option<String> {
        self.claim("iss")
    }

    /// `email_verified`, when the provider said.
    pub fn email_verified(&self) -> Option<bool> {
        match self.claims.get("email_verified")? {
            Value::Bool(b) => Some(*b),
            Value::String(s) => s.parse().ok(),
            _ => None,
        }
    }

    /// Whether the user holds every one of these Ark authorization claims.
    pub fn has_claim(&self, wanted: &[&str]) -> bool {
        wanted
            .iter()
            .all(|w| self.ark_claims.iter().any(|c| c == w))
    }

    /// Whether the access token was granted every one of these scopes.
    pub fn has_scope(&self, wanted: &[&str]) -> bool {
        wanted.iter().all(|w| self.scopes.iter().any(|s| s == w))
    }

    /// The roles the .NET client would project onto the principal: `ark_claims`.
    pub fn roles(&self) -> &[String] {
        &self.ark_claims
    }
}
