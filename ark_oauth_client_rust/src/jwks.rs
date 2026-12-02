//! The provider's signing keys, cached and refreshed on rotation.
//!
//! Ark rotates in two phases: the new key becomes active and starts signing, the previous one stays
//! published until the last token it signed has expired. Both are in the JWKS at once, so a client
//! that caches the document keeps validating tokens across the change — provided it refreshes when
//! it meets a `kid` it has never seen. That refresh is the point of this type, and what the v1
//! client could not do at all: its public key was pasted into appsettings.json.
//!
//! The refresh is rate-limited. Without a cooldown, a stream of tokens bearing a bogus `kid` would
//! turn into a stream of requests to the provider's JWKS endpoint.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Mutex;

use crate::errors::{ArkError, ArkResult};
use crate::http::ArkHttp;

/// One published key (RFC 7517). Only the members verification needs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwk {
    #[serde(default)]
    pub kty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, rename = "use", skip_serializing_if = "Option::is_none")]
    pub use_: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
}

/// Stands in for an absent `kid` in the negative cache.
const NO_KID: &str = "<none>";

#[derive(Debug, Default)]
struct JwksState {
    keys: Option<Vec<Jwk>>,
    fetched_at: Option<Instant>,
    missing: HashSet<String>,
}

/// Caches one `jwks_uri`. Safe to share across tasks.
#[derive(Debug)]
pub struct JwksCache {
    uri: String,
    ttl: Duration,
    cooldown: Duration,
    http: ArkHttp,
    state: Mutex<JwksState>,
}

fn kty_for_alg(alg: Option<&str>) -> Option<&'static str> {
    match alg.map(|a| a.get(..2).unwrap_or("")) {
        Some("RS") | Some("PS") => Some("RSA"),
        Some("ES") => Some("EC"),
        _ => None,
    }
}

impl JwksCache {
    pub fn new(uri: impl Into<String>, http: ArkHttp, ttl: Duration, cooldown: Duration) -> Self {
        Self {
            uri: uri.into(),
            ttl,
            cooldown,
            http,
            state: Mutex::new(JwksState::default()),
        }
    }

    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// Every published key, fetching or refreshing as needed.
    pub async fn keys(&self, force: bool) -> ArkResult<Vec<Jwk>> {
        let mut state = self.state.lock().await;
        self.load(&mut state, force).await
    }

    /// The key that signed a token, chosen by `kid` and constrained to the algorithm's key type.
    ///
    /// A token with no `kid` is resolved only when the provider publishes exactly one usable key —
    /// guessing among several would turn an unauthenticated caller into an oracle for which keys
    /// are live.
    pub async fn get_signing_key(&self, kid: Option<&str>, alg: Option<&str>) -> ArkResult<Jwk> {
        // Held across the refetch: a burst of traffic arriving just after a rotation costs the
        // provider one JWKS request, not one per request.
        let mut state = self.state.lock().await;
        let keys = self.load(&mut state, false).await?;
        let mut candidates = select(&keys, kid, alg);

        if candidates.is_empty() {
            // An unknown kid is the normal signal that the provider has rotated, so the first sight
            // of one earns a refetch. The second sight of the same unknown kid does not, and the
            // cooldown covers a flood of tokens each carrying a different invented kid.
            let marker = kid.unwrap_or(NO_KID).to_string();
            let cooled = state
                .fetched_at
                .map(|at| at.elapsed() >= self.cooldown)
                .unwrap_or(true);
            if !state.missing.contains(&marker) && cooled {
                let keys = self.load(&mut state, true).await?;
                candidates = select(&keys, kid, alg);
            }
            if candidates.is_empty() {
                state.missing.insert(marker);
            }
        }

        candidates.into_iter().next().ok_or_else(|| match kid {
            Some(kid) => ArkError::token(
                format!(
                    "no key with kid '{kid}' is published at {}; the token may have been signed \
                     by a different provider.",
                    self.uri
                ),
                Some("kid"),
            ),
            None => ArkError::token(
                format!(
                    "the token carries no 'kid' and {} publishes more than one key, so the signing \
                     key is ambiguous.",
                    self.uri
                ),
                Some("kid"),
            ),
        })
    }

    /// Drops the cache — for tests, and for a deployment that knows a rotation just happened.
    pub async fn clear(&self) {
        *self.state.lock().await = JwksState::default();
    }

    async fn load(&self, state: &mut JwksState, force: bool) -> ArkResult<Vec<Jwk>> {
        let fresh = state
            .fetched_at
            .map(|at| at.elapsed() <= self.ttl)
            .unwrap_or(false);
        if let (Some(keys), false, true) = (&state.keys, force, fresh) {
            return Ok(keys.clone());
        }
        let document = self.http.get_json(&self.uri, None).await?;
        let keys: Vec<Jwk> = document
            .get("keys")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|k| serde_json::from_value::<Jwk>(k.clone()).ok())
                    .collect()
            })
            .unwrap_or_default();
        if keys.is_empty() {
            return Err(ArkError::token(
                format!("{} published no keys.", self.uri),
                None,
            ));
        }
        state.keys = Some(keys.clone());
        state.fetched_at = Some(Instant::now());
        // A fresh document may well contain the kid that was missing a moment ago.
        state.missing.clear();
        Ok(keys)
    }
}

fn select(keys: &[Jwk], kid: Option<&str>, alg: Option<&str>) -> Vec<Jwk> {
    let wanted_kty = kty_for_alg(alg);
    let usable: Vec<Jwk> = keys
        .iter()
        .filter(|k| k.use_.as_deref().is_none_or(|u| u == "sig"))
        .filter(|k| wanted_kty.is_none_or(|kty| k.kty == kty))
        .filter(|k| match (k.alg.as_deref(), alg) {
            (Some(key_alg), Some(alg)) => key_alg == alg,
            _ => true,
        })
        .cloned()
        .collect();
    match kid {
        Some(kid) => usable
            .into_iter()
            .filter(|k| k.kid.as_deref() == Some(kid))
            .collect(),
        None if usable.len() == 1 => usable,
        None => Vec::new(),
    }
}
