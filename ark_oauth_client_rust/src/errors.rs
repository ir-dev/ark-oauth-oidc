//! The error types this crate returns.
//!
//! Every failure that came from the authorization server arrives as [`ArkError::OAuth`] carrying the
//! `error` code the spec defines, because that code is the only part a caller can branch on. A
//! library that collapses `invalid_grant` and a DNS failure into one string forces the application
//! to parse English to decide whether to retry, re-authenticate, or give up.
//!
//! The variants are the Python port's exception classes (`ArkConfigError`, `ArkOAuthError`,
//! `ArkTokenError`, `ArkCallbackError`, `ArkNetworkError`) under one enum.

use std::fmt;

use serde_json::Value;

/// Shorthand for `Result<T, ArkError>`.
pub type ArkResult<T> = Result<T, ArkError>;

/// An RFC 6749 §5.2 error response: a JSON body with `error` and, usually, `error_description`.
///
/// `error` is the machine-readable code (`invalid_grant`, `invalid_client`, `slow_down`, …);
/// `status` is the HTTP status it arrived with (0 when it came through the browser); `endpoint` is
/// the URL that produced it, without its query string, which is what makes "the token endpoint
/// rejected the code" and "the userinfo endpoint rejected the token" readable in a log.
#[derive(Debug, Clone, PartialEq)]
pub struct ArkOAuthError {
    pub error: String,
    pub error_description: Option<String>,
    pub error_uri: Option<String>,
    pub status: u16,
    pub endpoint: Option<String>,
    pub body: Option<Value>,
}

impl ArkOAuthError {
    pub fn new(error: impl Into<String>, description: impl Into<Option<String>>) -> Self {
        Self {
            error: error.into(),
            error_description: description.into(),
            error_uri: None,
            status: 0,
            endpoint: None,
            body: None,
        }
    }

    /// Builds the error from a response body, falling back to the HTTP status.
    pub fn from_response(status: u16, body: Option<Value>, endpoint: Option<String>) -> Self {
        let text = |name: &str| {
            body.as_ref()
                .and_then(|b| b.get(name))
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        match text("error") {
            Some(error) => Self {
                error,
                error_description: text("error_description"),
                error_uri: text("error_uri"),
                status,
                endpoint,
                body,
            },
            None => Self {
                error: "server_error".into(),
                error_description: Some(format!("the endpoint returned HTTP {status}.")),
                error_uri: None,
                status,
                endpoint,
                body,
            },
        }
    }

    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = Some(strip_query(&endpoint.into()));
        self
    }

    pub fn with_status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }
}

impl fmt::Display for ArkOAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.error_description {
            Some(description) if !description.is_empty() => {
                write!(f, "{}: {}", self.error, description)
            }
            _ => f.write_str(&self.error),
        }
    }
}

/// Everything this crate can fail with.
#[derive(Debug, thiserror::Error)]
pub enum ArkError {
    /// The client is misconfigured: a missing authority, a redirect URI that is not absolute, a
    /// secret given to a public client. Raised at construction wherever possible, so the mistake
    /// surfaces at startup rather than on the first user's sign-in.
    #[error("{0}")]
    Config(String),

    /// The authorization server refused (RFC 6749 §5.2), or answered with an HTTP error.
    #[error("{0}")]
    OAuth(Box<ArkOAuthError>),

    /// A token was received but did not survive validation: a bad signature, the wrong issuer or
    /// audience, an expired `exp`, a `nonce` that does not match, an `at_hash` that does not cover
    /// the access token that came with it. Never retry it: the server answered, and the answer
    /// cannot be trusted.
    #[error("{message}")]
    Token {
        message: String,
        claim: Option<String>,
    },

    /// The authorization response could not be tied back to a request this client started: an
    /// unknown or missing `state`, an expired sign-in, an `iss` that is not the provider the user
    /// was sent to (RFC 9207). Treat it as an attempted CSRF or mix-up attack.
    #[error("{0}")]
    Callback(String),

    /// The remote call did not complete: connection refused, DNS failure, timeout.
    #[error("{0}")]
    Network(String),
}

impl ArkError {
    pub(crate) fn config(message: impl Into<String>) -> Self {
        ArkError::Config(message.into())
    }

    pub(crate) fn token(message: impl Into<String>, claim: Option<&str>) -> Self {
        ArkError::Token {
            message: message.into(),
            claim: claim.map(str::to_string),
        }
    }

    pub(crate) fn callback(message: impl Into<String>) -> Self {
        ArkError::Callback(message.into())
    }

    pub(crate) fn oauth(error: &str, description: impl Into<String>) -> Self {
        ArkError::OAuth(Box::new(ArkOAuthError::new(
            error,
            Some(description.into()),
        )))
    }

    /// The RFC 6749 `error` code, when the server refused.
    pub fn oauth_error(&self) -> Option<&str> {
        match self {
            ArkError::OAuth(error) => Some(error.error.as_str()),
            _ => None,
        }
    }

    /// The claim a token failed on, when a token was refused.
    pub fn claim(&self) -> Option<&str> {
        match self {
            ArkError::Token { claim, .. } => claim.as_deref(),
            _ => None,
        }
    }

    /// The HTTP status the server answered with, or 0.
    pub fn status(&self) -> u16 {
        match self {
            ArkError::OAuth(error) => error.status,
            _ => 0,
        }
    }

    /// The known issue this failure is, when the support lexicon recognises its text with `high`
    /// confidence: the cause, a way to confirm it and the fix ([`crate::support`]). `None` for
    /// anything it does not recognise, which is most failures.
    ///
    /// Worked out when asked for, from the message and the HTTP status, so the error itself is
    /// what it always was: nothing about its variants, its text or how it compares has changed.
    pub fn support(&self) -> Option<crate::support::ArkSupportMatch> {
        let status = Some(self.status()).filter(|status| *status != 0);
        crate::support::recognise(&self.to_string(), status)
    }
}

impl From<ArkOAuthError> for ArkError {
    fn from(error: ArkOAuthError) -> Self {
        ArkError::OAuth(Box::new(error))
    }
}

/// A URL without its query string or fragment, for error messages and logs: a query can carry a
/// code, a token hint or a state value, none of which belongs in a log line.
pub(crate) fn strip_query(url: &str) -> String {
    let end = url.find(['?', '#']).unwrap_or(url.len());
    url[..end].to_string()
}
