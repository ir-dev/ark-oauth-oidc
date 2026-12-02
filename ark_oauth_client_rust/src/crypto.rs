//! The small cryptographic primitives the protocol is built out of.
//!
//! Everything unguessable comes from the operating system's CSPRNG through `ring`, and every
//! digest, MAC and cipher from `ring` too: one audited dependency for all of it. The .NET client
//! this crate mirrors exists because its predecessor derived the PKCE verifier from a timestamp,
//! which made it predictable and meant PKCE protected nothing at all.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::{SecureRandom, SystemRandom};
use ring::{aead, digest, hkdf, hmac};
use serde_json::{Map, Value};

/// base64url without padding (RFC 7515 §2).
pub fn base64url_encode(value: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(value.as_ref())
}

/// Decodes base64url, tolerating the padding some encoders leave on. `None` when it is not
/// base64url at all.
pub fn base64url_decode(value: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(value.trim_end_matches('=')).ok()
}

/// `n` bytes from the operating system's CSPRNG.
pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; n];
    SystemRandom::new()
        .fill(&mut bytes)
        .expect("the operating system's random number generator failed");
    bytes
}

/// Cryptographically random bytes as base64url.
///
/// Every unguessable value in the protocol — `state`, `nonce`, the PKCE verifier, a session id —
/// comes from here and only from here.
pub fn random_token(num_bytes: usize) -> String {
    base64url_encode(random_bytes(num_bytes))
}

/// SHA-256 of a value.
pub fn sha256(value: impl AsRef<[u8]>) -> Vec<u8> {
    digest::digest(&digest::SHA256, value.as_ref())
        .as_ref()
        .to_vec()
}

/// The SHA-2 digest that goes with a JWS algorithm: SHA-384 for `*384`, SHA-512 for `*512`,
/// SHA-256 otherwise.
pub(crate) fn sha_for_alg(alg: &str, value: impl AsRef<[u8]>) -> Vec<u8> {
    let algorithm = if alg.ends_with("384") {
        &digest::SHA384
    } else if alg.ends_with("512") {
        &digest::SHA512
    } else {
        &digest::SHA256
    };
    digest::digest(algorithm, value.as_ref()).as_ref().to_vec()
}

/// Constant-time string comparison.
///
/// Used for `state` and for the session cookie signature. Both sides are hashed first, so the
/// compared buffers are always the same length and the comparison itself cannot be timed.
pub fn fixed_time_equal(a: &str, b: &str) -> bool {
    let (x, y) = (sha256(a), sha256(b));
    x.iter()
        .zip(y.iter())
        .fold(0u8, |acc, (p, q)| acc | (p ^ q))
        == 0
}

/// The left-most half of the SHA-256 of a value, base64url encoded — the construction OIDC Core
/// §3.1.3.6 uses for `at_hash` and `c_hash` with RS256.
pub fn left_half_hash(value: &str) -> String {
    left_half_hash_for("RS256", value)
}

/// As [`left_half_hash`], with the hash the token's own `alg` calls for.
pub fn left_half_hash_for(alg: &str, value: &str) -> String {
    let digest = sha_for_alg(alg, value);
    base64url_encode(&digest[..digest.len() / 2])
}

/// HMAC-SHA256.
pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&key, data).as_ref().to_vec()
}

/// Seconds since the Unix epoch.
pub(crate) fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

struct KeyLength(usize);

impl hkdf::KeyType for KeyLength {
    fn len(&self) -> usize {
        self.0
    }
}

/// A 256-bit key for one purpose, derived from the application secret with HKDF-SHA256 — the
/// same derivation as the Python port (`salt=None`, `info=purpose`), so a cookie minted for one
/// purpose can never be opened as another.
fn purpose_key(secret: &[u8], purpose: &str) -> aead::LessSafeKey {
    let mut key = [0u8; 32];
    hkdf::Salt::new(hkdf::HKDF_SHA256, &[])
        .extract(secret)
        .expand(&[purpose.as_bytes()], KeyLength(32))
        .and_then(|okm| okm.fill(&mut key))
        .expect("HKDF-SHA256 expanding 32 bytes cannot fail");
    let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, &key)
        .expect("a 32-byte key is valid for AES-256-GCM");
    aead::LessSafeKey::new(unbound)
}

/// Encrypts a small JSON object for a cookie: AES-256-GCM under a key derived from the secret and
/// the purpose, with the purpose as associated data and an issue time inside. The browser can
/// neither read nor alter it; the nonce travels with the ciphertext.
///
/// This is what ASP.NET Core Data Protection does for the .NET client, and what `access/state.py`
/// does for the Python one, byte for byte.
pub fn protect(secret: &[u8], purpose: &str, payload: &Map<String, Value>) -> String {
    let mut body = payload.clone();
    body.insert("_iat".into(), Value::from(now_unix()));
    let mut data = serde_json::to_vec(&Value::Object(body)).unwrap_or_default();
    let nonce_bytes = random_bytes(12);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_bytes);
    purpose_key(secret, purpose)
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(purpose.as_bytes()),
            &mut data,
        )
        .expect("AES-256-GCM sealing a small payload cannot fail");
    let mut sealed = nonce.to_vec();
    sealed.extend_from_slice(&data);
    base64url_encode(sealed)
}

/// Opens a value written by [`protect`], or `None` when it was tampered with, was sealed for
/// another purpose or with another secret, or is older than `max_age_seconds` (0: no limit).
pub fn unprotect(
    secret: &[u8],
    purpose: &str,
    value: &str,
    max_age_seconds: i64,
) -> Option<Map<String, Value>> {
    let raw = base64url_decode(value)?;
    if raw.len() < 12 + 16 {
        return None;
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&raw[..12]);
    let mut data = raw[12..].to_vec();
    let opened = purpose_key(secret, purpose)
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(purpose.as_bytes()),
            &mut data,
        )
        .ok()?;
    let mut payload = match serde_json::from_slice::<Value>(opened).ok()? {
        Value::Object(map) => map,
        _ => return None,
    };
    let issued = payload.remove("_iat").and_then(|v| v.as_i64()).unwrap_or(0);
    if max_age_seconds > 0 && (issued == 0 || now_unix() - issued > max_age_seconds) {
        return None;
    }
    Some(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protect_round_trips_and_binds_the_purpose() {
        let mut payload = Map::new();
        payload.insert("email".into(), Value::from("a@example.com"));
        let sealed = protect(b"0123456789abcdef", "one", &payload);
        let opened = unprotect(b"0123456789abcdef", "one", &sealed, 60).unwrap();
        assert_eq!(
            opened.get("email").and_then(Value::as_str),
            Some("a@example.com")
        );
        assert!(unprotect(b"0123456789abcdef", "two", &sealed, 60).is_none());
        assert!(unprotect(b"another-secret-xx", "one", &sealed, 60).is_none());
        let mut tampered = sealed.clone();
        tampered.replace_range(20..21, if &sealed[20..21] == "A" { "B" } else { "A" });
        assert!(unprotect(b"0123456789abcdef", "one", &tampered, 60).is_none());
    }

    #[test]
    fn fixed_time_equal_compares_values() {
        assert!(fixed_time_equal("abc", "abc"));
        assert!(!fixed_time_equal("abc", "abd"));
        assert!(!fixed_time_equal("abc", "abcd"));
    }

    #[test]
    fn left_half_hash_matches_the_oidc_example() {
        // OIDC Core A.3: at_hash for this access token is 77QmUPtjPfzWtF2AnpK9RQ.
        assert_eq!(
            left_half_hash("jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y"),
            "77QmUPtjPfzWtF2AnpK9RQ"
        );
    }
}
