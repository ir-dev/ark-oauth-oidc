//! Where a signed-in user's tokens live between requests.
//!
//! The tokens never go to the browser. The cookie carries an opaque session id and a signature over
//! it, and everything else — access token, refresh token, ID token claims — stays in the store on
//! the server. A cookie the client can read is a cookie an XSS bug can exfiltrate, and a refresh
//! token in one is a session that outlives the fix.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::Value;

use crate::crypto::{base64url_encode, fixed_time_equal, hmac_sha256, random_token};

/// The four methods a session store owes this crate. Supply your own — Redis, a database table —
/// for anything that runs more than one instance. Values are plain JSON.
#[async_trait]
pub trait SessionStore: Send + Sync + 'static {
    async fn get(&self, session_id: &str) -> Option<Value>;
    async fn set(&self, session_id: &str, data: Value, ttl: Duration);
    async fn destroy(&self, session_id: &str);
    async fn touch(&self, session_id: &str, ttl: Duration);
}

/// The default store: a map with expiry, good for one process.
///
/// Behind a load balancer, or across a restart, every session lives in one process's heap and
/// disappears with it. Expiry is swept lazily: a background task in a library is a task the
/// application did not ask for and cannot see.
#[derive(Debug)]
pub struct MemorySessionStore {
    entries: Mutex<HashMap<String, (Value, Instant)>>,
    last_sweep: Mutex<Instant>,
    sweep_interval: Duration,
}

impl Default for MemorySessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemorySessionStore {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            last_sweep: Mutex::new(Instant::now()),
            sweep_interval: Duration::from_secs(60),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.lock().map(|e| e.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn maybe_sweep(&self, entries: &mut HashMap<String, (Value, Instant)>) {
        let Ok(mut last) = self.last_sweep.lock() else {
            return;
        };
        if last.elapsed() >= self.sweep_interval {
            let now = Instant::now();
            entries.retain(|_, (_, expires)| *expires > now);
            *last = now;
        }
    }
}

#[async_trait]
impl SessionStore for MemorySessionStore {
    async fn get(&self, session_id: &str) -> Option<Value> {
        let mut entries = self.entries.lock().ok()?;
        self.maybe_sweep(&mut entries);
        match entries.get(session_id) {
            Some((_, expires)) if *expires <= Instant::now() => {
                entries.remove(session_id);
                None
            }
            Some((value, _)) => Some(value.clone()),
            None => None,
        }
    }

    async fn set(&self, session_id: &str, data: Value, ttl: Duration) {
        if let Ok(mut entries) = self.entries.lock() {
            self.maybe_sweep(&mut entries);
            entries.insert(session_id.to_string(), (data, Instant::now() + ttl));
        }
    }

    async fn destroy(&self, session_id: &str) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.remove(session_id);
        }
    }

    async fn touch(&self, session_id: &str, ttl: Duration) {
        if let Ok(mut entries) = self.entries.lock() {
            if let Some(entry) = entries.get_mut(session_id) {
                entry.1 = Instant::now() + ttl;
            }
        }
    }
}

/// A fresh session id: 32 random bytes, never derived from anything about the user.
pub fn create_session_id() -> String {
    random_token(32)
}

/// Signs a session id for the cookie. The signature stops the store being probed with guessed ids.
pub fn sign_session_id(session_id: &str, secret: &[u8]) -> String {
    let mac = hmac_sha256(secret, session_id.as_bytes());
    format!("{session_id}.{}", base64url_encode(mac))
}

/// Verifies a cookie value and returns the session id, or `None` when the signature does not hold.
pub fn unsign_session_id(value: &str, secret: &[u8]) -> Option<String> {
    let dot = value.rfind('.')?;
    if dot == 0 {
        return None;
    }
    let session_id = &value[..dot];
    fixed_time_equal(value, &sign_session_id(session_id, secret)).then(|| session_id.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_ids_are_signed() {
        let id = create_session_id();
        let signed = sign_session_id(&id, b"0123456789abcdef");
        assert_eq!(
            unsign_session_id(&signed, b"0123456789abcdef").as_deref(),
            Some(id.as_str())
        );
        assert_eq!(unsign_session_id(&signed, b"another-secret!!"), None);
        assert_eq!(
            unsign_session_id(&format!("x{signed}"), b"0123456789abcdef"),
            None
        );
        assert_eq!(unsign_session_id("nodot", b"0123456789abcdef"), None);
    }

    #[tokio::test]
    async fn the_memory_store_expires_entries() {
        let store = MemorySessionStore::new();
        store
            .set("a", serde_json::json!({"x": 1}), Duration::from_secs(60))
            .await;
        assert!(store.get("a").await.is_some());
        store.set("b", serde_json::json!({}), Duration::ZERO).await;
        assert!(store.get("b").await.is_none());
        store.destroy("a").await;
        assert!(store.get("a").await.is_none());
    }
}
