//! Display helpers for tokens and JSON. None of them is a security boundary.

use serde_json::Value;

use crate::crypto::base64url_decode;
use crate::jwt::decode_jwt;

/// Renders a JWT payload for a page or a log line — the .NET `ArkJwt`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ArkJwt;

impl ArkJwt {
    /// The payload, indented. It deliberately does not validate the token: validation belongs to
    /// whoever received it.
    pub fn decode_payload(jwt: Option<&str>) -> Option<String> {
        let jwt = jwt.filter(|j| !j.is_empty())?;
        let parts: Vec<&str> = jwt.split('.').collect();
        if parts.len() < 2 {
            return Some("(not a JWT — the provider issued an opaque token)".into());
        }
        Some(
            base64url_decode(parts[1])
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .map(|text| ArkJson::prettify(&text))
                .unwrap_or_else(|| "(could not decode)".into()),
        )
    }
}

/// Indents JSON for display — the .NET `ArkJson`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ArkJson;

impl ArkJson {
    /// Indents JSON, returning the input unchanged if it is not JSON.
    pub fn prettify(json: &str) -> String {
        if json.trim().is_empty() {
            return String::new();
        }
        serde_json::from_str::<Value>(json)
            .ok()
            .and_then(|v| serde_json::to_string_pretty(&v).ok())
            .unwrap_or_else(|| json.to_string())
    }
}

/// Reads Ark's `ark_claims` out of an access token without validating it again — the .NET
/// `ArkClaimReader`. The token was validated by whoever received it from the token endpoint.
#[derive(Debug, Clone, Copy, Default)]
pub struct ArkClaimReader;

impl ArkClaimReader {
    pub fn read_ark_claims(access_token: Option<&str>) -> Vec<String> {
        let Some(token) = access_token.filter(|t| !t.is_empty()) else {
            return Vec::new();
        };
        match decode_jwt(token) {
            // A non-JWT access token (another provider's opaque token) carries no ark_claims.
            Err(_) => Vec::new(),
            Ok(decoded) => match decoded.payload.get("ark_claims") {
                Some(Value::String(s)) if !s.is_empty() => vec![s.clone()],
                Some(Value::Array(items)) => items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect(),
                _ => Vec::new(),
            },
        }
    }
}
