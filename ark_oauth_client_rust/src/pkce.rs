//! PKCE (RFC 7636), `state` and `nonce`.
//!
//! The Ark server requires PKCE for every public client and accepts `S256` only — `plain` is not
//! implemented, because a plain challenge is the verifier and protects nothing once the
//! authorization request has been observed.

use crate::crypto::{base64url_encode, random_token, sha256};

/// Verifier, challenge and method in one value, for callers driving the flow by hand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkcePair {
    pub code_verifier: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
}

/// A code verifier: 32 random bytes as base64url, which lands at 43 characters — the minimum
/// RFC 7636 §4.1 allows, and entirely within its unreserved character set.
pub fn create_code_verifier() -> String {
    random_token(32)
}

/// `BASE64URL(SHA256(verifier))` — the `code_challenge` for `code_challenge_method=S256`.
pub fn code_challenge_for(verifier: &str) -> String {
    base64url_encode(sha256(verifier))
}

/// CSRF protection for the authorization response, and the key a sign-in is stored under.
pub fn create_state() -> String {
    random_token(24)
}

/// Binds the ID token to this authorization request so a captured one cannot be replayed.
pub fn create_nonce() -> String {
    random_token(24)
}

pub fn create_pkce_pair() -> PkcePair {
    let verifier = create_code_verifier();
    PkcePair {
        code_challenge: code_challenge_for(&verifier),
        code_verifier: verifier,
        code_challenge_method: "S256".into(),
    }
}

/// The PKCE helpers under the name the .NET package gives them.
#[derive(Debug, Clone, Copy, Default)]
pub struct PkceHelper;

impl PkceHelper {
    pub fn generate_code_verifier() -> String {
        create_code_verifier()
    }

    pub fn generate_code_challenge(code_verifier: &str) -> String {
        code_challenge_for(code_verifier)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifier_is_43_unreserved_characters() {
        let verifier = create_code_verifier();
        assert_eq!(verifier.len(), 43);
        assert!(
            verifier
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        );
        assert_ne!(verifier, create_code_verifier());
    }

    #[test]
    fn challenge_is_the_rfc_7636_example() {
        // RFC 7636 Appendix B.
        assert_eq!(
            code_challenge_for("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        let pair = create_pkce_pair();
        assert_eq!(pair.code_challenge_method, "S256");
        assert_eq!(pair.code_challenge, code_challenge_for(&pair.code_verifier));
    }
}
