//! Carries the refused identity from the callback to the access-denied page.
//!
//! The denial happens before any session is written — that is the point of it — so there is no
//! signed-in user on the next request to read the account off. A short-lived, encrypted, HttpOnly
//! cookie carries just enough to name it, and is spent on first read.
//!
//! The .NET client uses ASP.NET Core Data Protection for this; here, as in the Python port, it is
//! AES-GCM under a key derived from the application secret and a purpose string.

use serde_json::{Map, Value};

use crate::access::options::ArkDeniedAccount;
use crate::crypto::{protect, unprotect};

/// The cookie's name, as in every port.
pub const COOKIE_NAME: &str = "ark_denied";
/// The purpose its key is derived for, as in every port.
pub const PURPOSE: &str = "Ark.oAuth.Client.AccessDenied.v1";
/// Five minutes: long enough to land on the page, short enough not to name the wrong account on a
/// later visit.
pub const MAX_AGE_SECONDS: i64 = 300;

/// Seals and opens the `ark_denied` cookie value. Writing the `Set-Cookie` header is the web
/// integration's job.
#[derive(Debug, Clone, Copy, Default)]
pub struct ArkAccessDeniedState;

impl ArkAccessDeniedState {
    /// The sealed cookie value for an account.
    pub fn protect(secret: &[u8], account: &ArkDeniedAccount) -> String {
        let payload = match serde_json::to_value(account) {
            Ok(Value::Object(map)) => map,
            _ => Map::new(),
        };
        protect(secret, PURPOSE, &payload)
    }

    /// The account a cookie value names, or `None` when it was tampered with, sealed with another
    /// secret, or is older than five minutes. The page then falls back to the unnamed wording.
    pub fn unprotect(secret: &[u8], value: &str) -> Option<ArkDeniedAccount> {
        let payload = unprotect(secret, PURPOSE, value, MAX_AGE_SECONDS)?;
        serde_json::from_value(Value::Object(payload)).ok()
    }
}
