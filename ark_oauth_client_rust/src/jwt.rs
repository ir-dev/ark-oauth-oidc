//! JWT decoding, signature verification and claim validation.
//!
//! The Ark server signs with RS256 and publishes its keys at `jwks_uri`; the other JWS families
//! `ring` verifies (RS384/512, PS256/384/512, ES256/384) are accepted too, so the same client can be
//! pointed at another provider without a second implementation.
//!
//! The one algorithm deliberately not supported is `none`. An unsigned token is a token anyone can
//! write, and every historical JWT library vulnerability of note comes from honouring the `alg`
//! header without first deciding which algorithms are acceptable.

use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde_json::{Map, Value};

use crate::crypto::{base64url_decode, left_half_hash_for, now_unix};
use crate::errors::{ArkError, ArkResult};
use crate::jwks::{Jwk, JwksCache};

/// The algorithms this crate verifies.
pub const SUPPORTED_ALGORITHMS: [&str; 8] = [
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384",
];

/// A compact JWS split into its parts, nothing verified.
#[derive(Debug, Clone)]
pub struct DecodedJwt {
    pub header: Map<String, Value>,
    pub payload: Map<String, Value>,
    pub signature: Vec<u8>,
    pub signing_input: String,
}

impl DecodedJwt {
    pub fn header_str(&self, name: &str) -> Option<&str> {
        self.header.get(name).and_then(Value::as_str)
    }
}

/// Splits a compact JWS without verifying anything.
///
/// Useful for reading `kid` before a key is chosen, or for logging a token's `sub` while diagnosing
/// a failure — never for deciding anything.
pub fn decode_jwt(token: &str) -> ArkResult<DecodedJwt> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(ArkError::token(
            format!(
                "the token is not a compact JWS: expected 3 segments, found {}.",
                parts.len()
            ),
            None,
        ));
    }
    let object = |segment: &str| -> Option<Map<String, Value>> {
        match serde_json::from_slice::<Value>(&base64url_decode(segment)?).ok()? {
            Value::Object(map) => Some(map),
            _ => None,
        }
    };
    let (Some(header), Some(payload)) = (object(parts[0]), object(parts[1])) else {
        return Err(ArkError::token(
            "the token header or payload is not a JSON object.",
            None,
        ));
    };
    let signature = base64url_decode(parts[2])
        .ok_or_else(|| ArkError::token("the token signature is not valid base64url.", None))?;
    Ok(DecodedJwt {
        header,
        payload,
        signature,
        signing_input: format!("{}.{}", parts[0], parts[1]),
    })
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    &bytes[first..]
}

fn left_pad(bytes: &[u8], size: usize) -> Option<Vec<u8>> {
    if bytes.len() > size {
        return None;
    }
    let mut out = vec![0u8; size - bytes.len()];
    out.extend_from_slice(bytes);
    Some(out)
}

/// Verifies the signature of an already-decoded token against one JWK.
pub fn verify_signature(decoded: &DecodedJwt, jwk: &Jwk, algorithms: &[String]) -> ArkResult<()> {
    let alg = decoded.header_str("alg").unwrap_or("");
    if alg.is_empty() || alg.eq_ignore_ascii_case("none") {
        return Err(ArkError::token(
            format!(
                "the token declares alg '{}'; unsigned tokens are never accepted.",
                if alg.is_empty() { "missing" } else { alg }
            ),
            Some("alg"),
        ));
    }
    let allowed: Vec<&str> = if algorithms.is_empty() {
        SUPPORTED_ALGORITHMS.to_vec()
    } else {
        algorithms.iter().map(String::as_str).collect()
    };
    if !allowed.contains(&alg) || !SUPPORTED_ALGORITHMS.contains(&alg) {
        return Err(ArkError::token(
            format!(
                "the token is signed with {alg}, which this client does not accept (allowed: {}).",
                allowed.join(", ")
            ),
            Some("alg"),
        ));
    }
    let kty = if alg.starts_with("ES") { "EC" } else { "RSA" };
    if jwk.kty != kty {
        return Err(ArkError::token(
            format!(
                "the signing key is a {} key but the token declares {alg}.",
                jwk.kty
            ),
            Some("alg"),
        ));
    }
    if let Some(key_alg) = jwk.alg.as_deref() {
        if key_alg != alg {
            return Err(ArkError::token(
                format!(
                    "the key published for kid '{}' is registered for {key_alg}, not {alg}.",
                    jwk.kid.as_deref().unwrap_or("")
                ),
                Some("alg"),
            ));
        }
    }

    let unusable = || {
        ArkError::token(
            format!(
                "the published key for kid '{}' could not be imported.",
                jwk.kid.as_deref().unwrap_or("")
            ),
            Some("kid"),
        )
    };
    let message = decoded.signing_input.as_bytes();
    let verified = if kty == "RSA" {
        let n = jwk
            .n
            .as_deref()
            .and_then(base64url_decode)
            .ok_or_else(unusable)?;
        let e = jwk
            .e
            .as_deref()
            .and_then(base64url_decode)
            .ok_or_else(unusable)?;
        let params: &signature::RsaParameters = match alg {
            "RS256" => &signature::RSA_PKCS1_2048_8192_SHA256,
            "RS384" => &signature::RSA_PKCS1_2048_8192_SHA384,
            "RS512" => &signature::RSA_PKCS1_2048_8192_SHA512,
            "PS256" => &signature::RSA_PSS_2048_8192_SHA256,
            "PS384" => &signature::RSA_PSS_2048_8192_SHA384,
            _ => &signature::RSA_PSS_2048_8192_SHA512,
        };
        RsaPublicKeyComponents {
            n: strip_leading_zeros(&n),
            e: strip_leading_zeros(&e),
        }
        .verify(params, message, &decoded.signature)
        .is_ok()
    } else {
        let (params, size, curve): (&'static signature::EcdsaVerificationAlgorithm, usize, &str) =
            match alg {
                "ES256" => (&signature::ECDSA_P256_SHA256_FIXED, 32, "P-256"),
                _ => (&signature::ECDSA_P384_SHA384_FIXED, 48, "P-384"),
            };
        if jwk.crv.as_deref() != Some(curve) {
            return Err(ArkError::token(
                format!(
                    "the published key uses curve '{}', not the {curve} that {alg} needs.",
                    jwk.crv.as_deref().unwrap_or("")
                ),
                Some("alg"),
            ));
        }
        let x = jwk
            .x
            .as_deref()
            .and_then(base64url_decode)
            .ok_or_else(unusable)?;
        let y = jwk
            .y
            .as_deref()
            .and_then(base64url_decode)
            .ok_or_else(unusable)?;
        let mut point = vec![0x04u8];
        point.extend(left_pad(strip_leading_zeros(&x), size).ok_or_else(unusable)?);
        point.extend(left_pad(strip_leading_zeros(&y), size).ok_or_else(unusable)?);
        UnparsedPublicKey::new(params, point)
            .verify(message, &decoded.signature)
            .is_ok()
    };
    if verified {
        Ok(())
    } else {
        Err(ArkError::token(
            "the token signature does not verify against the published key.",
            Some("signature"),
        ))
    }
}

/// What [`validate_claims`] checks. Unset members are not checked.
#[derive(Debug, Clone)]
pub struct ClaimChecks {
    pub issuer: Option<String>,
    pub audience: Option<String>,
    pub subject: Option<String>,
    pub nonce: Option<String>,
    pub max_age_seconds: Option<i64>,
    pub clock_tolerance_seconds: i64,
    pub require_exp: bool,
    pub require_iat: bool,
    /// Defaults to now; set in tests.
    pub now: Option<i64>,
}

impl Default for ClaimChecks {
    fn default() -> Self {
        Self {
            issuer: None,
            audience: None,
            subject: None,
            nonce: None,
            max_age_seconds: None,
            clock_tolerance_seconds: 60,
            require_exp: true,
            require_iat: false,
            now: None,
        }
    }
}

fn number(value: Option<&Value>) -> Option<i64> {
    match value? {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        _ => None,
    }
}

fn moment(seconds: i64) -> String {
    // Seconds since the epoch, written as a UTC date without a date crate.
    let days = seconds.div_euclid(86_400);
    let rem = seconds.rem_euclid(86_400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

/// The `aud` claim as a list.
pub fn audiences(payload: &Map<String, Value>) -> Vec<String> {
    match payload.get("aud") {
        Some(Value::String(s)) if !s.is_empty() => vec![s.clone()],
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

/// Validates the registered claims. Skipping any single one of these is how a token meant for a
/// different application, a different provider or a different moment ends up authorising a request.
pub fn validate_claims(payload: &Map<String, Value>, checks: &ClaimChecks) -> ArkResult<()> {
    let now = checks.now.unwrap_or_else(now_unix);
    let skew = checks.clock_tolerance_seconds;
    let text = |name: &str| payload.get(name).and_then(Value::as_str).unwrap_or("");

    if let Some(issuer) = &checks.issuer {
        if text("iss").is_empty() {
            return Err(ArkError::token(
                "the token has no `iss` claim.",
                Some("iss"),
            ));
        }
        if text("iss") != issuer {
            return Err(ArkError::token(
                format!(
                    "the token was issued by '{}', not by '{issuer}'.",
                    text("iss")
                ),
                Some("iss"),
            ));
        }
    }

    if let Some(audience) = &checks.audience {
        let auds = audiences(payload);
        if auds.is_empty() {
            return Err(ArkError::token(
                "the token has no `aud` claim.",
                Some("aud"),
            ));
        }
        if !auds.iter().any(|a| a == audience) {
            let listed: Vec<String> = auds.iter().map(|a| format!("'{a}'")).collect();
            return Err(ArkError::token(
                format!(
                    "the token is addressed to {}, not to '{audience}'.",
                    listed.join(", ")
                ),
                Some("aud"),
            ));
        }
        // OIDC Core §3.1.3.7: with several audiences, `azp` must name the party it is for.
        if auds.len() > 1 && !text("azp").is_empty() && text("azp") != audience {
            return Err(ArkError::token(
                format!(
                    "the token names '{}' as its authorized party, not '{audience}'.",
                    text("azp")
                ),
                Some("azp"),
            ));
        }
    }

    if let Some(subject) = &checks.subject {
        if text("sub") != subject {
            return Err(ArkError::token(
                format!(
                    "the token belongs to subject '{}', not '{subject}'.",
                    text("sub")
                ),
                Some("sub"),
            ));
        }
    }

    match (payload.get("exp"), number(payload.get("exp"))) {
        (None, _) if checks.require_exp => {
            return Err(ArkError::token(
                "the token has no `exp` claim.",
                Some("exp"),
            ));
        }
        (Some(_), None) => {
            return Err(ArkError::token(
                "the token's `exp` is not a number.",
                Some("exp"),
            ));
        }
        (Some(_), Some(exp)) if now >= exp + skew => {
            return Err(ArkError::token(
                format!("the token expired at {}.", moment(exp)),
                Some("exp"),
            ));
        }
        _ => {}
    }

    if let Some(nbf) = number(payload.get("nbf")) {
        if now + skew < nbf {
            return Err(ArkError::token(
                format!("the token is not valid before {}.", moment(nbf)),
                Some("nbf"),
            ));
        }
    }

    match number(payload.get("iat")) {
        None if checks.require_iat => {
            return Err(ArkError::token(
                "the token has no `iat` claim.",
                Some("iat"),
            ));
        }
        Some(iat) if now + skew < iat => {
            return Err(ArkError::token(
                format!("the token was issued in the future, at {}.", moment(iat)),
                Some("iat"),
            ));
        }
        _ => {}
    }

    if let Some(nonce) = &checks.nonce {
        // A missing nonce is as bad as a wrong one: the ID token was not bound to this request.
        if text("nonce").is_empty() {
            return Err(ArkError::token(
                "the ID token has no `nonce`, so it cannot be tied to this sign-in.",
                Some("nonce"),
            ));
        }
        if !crate::crypto::fixed_time_equal(text("nonce"), nonce) {
            return Err(ArkError::token(
                "the ID token `nonce` does not match the one sent with the authorization request.",
                Some("nonce"),
            ));
        }
    }

    if let Some(max_age) = checks.max_age_seconds {
        match number(payload.get("auth_time")) {
            None => {
                return Err(ArkError::token(
                    "`max_age` was requested but the ID token carries no `auth_time`.",
                    Some("auth_time"),
                ));
            }
            Some(auth_time) if now - auth_time > max_age + skew => {
                return Err(ArkError::token(
                    format!(
                        "the user authenticated {}s ago, beyond the requested max_age of {max_age}s.",
                        now - auth_time
                    ),
                    Some("auth_time"),
                ));
            }
            _ => {}
        }
    }

    Ok(())
}

/// Checks `at_hash` / `c_hash` (OIDC Core §3.1.3.6) — what stops an attacker swapping in an access
/// token or an authorization code of their own alongside a genuine ID token. The Ark server always
/// issues both, so a missing one is refused when `require` is set.
pub fn validate_token_hashes(
    payload: &Map<String, Value>,
    alg: &str,
    access_token: Option<&str>,
    code: Option<&str>,
    require: bool,
) -> ArkResult<()> {
    let check = |claim: &str, value: Option<&str>| -> ArkResult<()> {
        let Some(value) = value.filter(|v| !v.is_empty()) else {
            return Ok(());
        };
        match payload.get(claim).and_then(Value::as_str) {
            None | Some("") if require => {
                let thing = if claim == "at_hash" {
                    "access token"
                } else {
                    "authorization code"
                };
                Err(ArkError::token(
                    format!(
                        "the ID token has no `{claim}`, so the {thing} it arrived with cannot be \
                         tied to it."
                    ),
                    Some(claim),
                ))
            }
            None | Some("") => Ok(()),
            Some(present) if present != left_half_hash_for(alg, value) => Err(ArkError::token(
                format!(
                    "the ID token `{claim}` does not cover the value it arrived with — it may have \
                     been substituted."
                ),
                Some(claim),
            )),
            Some(_) => Ok(()),
        }
    };
    check("at_hash", access_token)?;
    check("c_hash", code)
}

/// Everything [`verify_jwt`] checks for one token.
#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    pub claims: ClaimChecks,
    /// `at+jwt` for an access token (RFC 9068), so an ID token cannot pass as one.
    pub typ: Option<String>,
    /// Signing algorithms accepted; empty means every supported one.
    pub algorithms: Vec<String>,
    pub access_token: Option<String>,
    pub code: Option<String>,
    pub require_token_hashes: bool,
}

/// The whole check for one token: type, signature against the provider's published keys, claims,
/// and the hashes of what it arrived with.
pub async fn verify_jwt(
    token: &str,
    jwks: &JwksCache,
    options: &VerifyOptions,
) -> ArkResult<Map<String, Value>> {
    let decoded = decode_jwt(token)?;

    if let Some(expected) = &options.typ {
        let typ = decoded.header_str("typ").unwrap_or("").to_ascii_lowercase();
        let expected_lower = expected.to_ascii_lowercase();
        if typ != expected_lower && typ != format!("application/{expected_lower}") {
            return Err(ArkError::token(
                format!(
                    "expected a token of type '{expected}' but the header declares '{}'.",
                    decoded.header_str("typ").unwrap_or("none")
                ),
                Some("typ"),
            ));
        }
    }

    let kid = decoded.header_str("kid");
    if kid.is_some_and(|k| k.chars().any(char::is_control)) {
        return Err(ArkError::token(
            "the token's `kid` is malformed.",
            Some("kid"),
        ));
    }
    let alg = decoded.header_str("alg").unwrap_or("").to_string();
    let jwk = jwks.get_signing_key(kid, Some(alg.as_str())).await?;
    verify_signature(&decoded, &jwk, &options.algorithms)?;
    validate_claims(&decoded.payload, &options.claims)?;
    if options.access_token.is_some() || options.code.is_some() {
        validate_token_hashes(
            &decoded.payload,
            &alg,
            options.access_token.as_deref(),
            options.code.as_deref(),
            options.require_token_hashes,
        )?;
    }
    Ok(decoded.payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn payload(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    #[test]
    fn claims_are_checked_with_skew() {
        let now = 1_700_000_000;
        let base = payload(json!({
            "iss": "https://idp/t", "aud": "app", "sub": "u1", "exp": now + 10, "iat": now,
            "nonce": "n1"
        }));
        let checks = ClaimChecks {
            issuer: Some("https://idp/t".into()),
            audience: Some("app".into()),
            nonce: Some("n1".into()),
            now: Some(now),
            ..Default::default()
        };
        assert!(validate_claims(&base, &checks).is_ok());

        let wrong_aud = ClaimChecks {
            audience: Some("other".into()),
            ..checks.clone()
        };
        assert_eq!(
            validate_claims(&base, &wrong_aud).unwrap_err().claim(),
            Some("aud")
        );

        let late = ClaimChecks {
            now: Some(now + 10 + 61),
            ..checks.clone()
        };
        assert_eq!(
            validate_claims(&base, &late).unwrap_err().claim(),
            Some("exp")
        );
        let within_skew = ClaimChecks {
            now: Some(now + 10 + 59),
            ..checks.clone()
        };
        assert!(validate_claims(&base, &within_skew).is_ok());

        let mut no_nonce = base.clone();
        no_nonce.remove("nonce");
        assert_eq!(
            validate_claims(&no_nonce, &checks).unwrap_err().claim(),
            Some("nonce")
        );

        let mut multi = base.clone();
        multi.insert("aud".into(), json!(["app", "api"]));
        multi.insert("azp".into(), json!("api"));
        assert_eq!(
            validate_claims(&multi, &checks).unwrap_err().claim(),
            Some("azp")
        );

        let mut future = base.clone();
        future.insert("nbf".into(), json!(now + 600));
        assert_eq!(
            validate_claims(&future, &checks).unwrap_err().claim(),
            Some("nbf")
        );
    }

    #[test]
    fn unsigned_tokens_are_refused() {
        let token = format!(
            "{}.{}.",
            crate::crypto::base64url_encode(br#"{"alg":"none"}"#),
            crate::crypto::base64url_encode(br#"{"sub":"x"}"#)
        );
        let decoded = decode_jwt(&token).unwrap();
        let jwk = Jwk {
            kty: "RSA".into(),
            ..Default::default()
        };
        assert_eq!(
            verify_signature(&decoded, &jwk, &[]).unwrap_err().claim(),
            Some("alg")
        );
        assert!(decode_jwt("a.b").is_err());
    }

    #[test]
    fn token_hashes_cover_what_came_with_them() {
        let access = "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y";
        let good = payload(json!({"at_hash": "77QmUPtjPfzWtF2AnpK9RQ"}));
        assert!(validate_token_hashes(&good, "RS256", Some(access), None, true).is_ok());
        assert!(validate_token_hashes(&good, "RS256", Some("other"), None, true).is_err());
        let none = payload(json!({}));
        assert!(validate_token_hashes(&none, "RS256", Some(access), None, true).is_err());
        assert!(validate_token_hashes(&none, "RS256", Some(access), None, false).is_ok());
    }

    #[test]
    fn moments_are_written_in_utc() {
        assert_eq!(moment(0), "1970-01-01T00:00:00Z");
        assert_eq!(moment(1_700_000_000), "2023-11-14T22:13:20Z");
    }
}
