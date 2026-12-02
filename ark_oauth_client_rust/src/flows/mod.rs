//! The two flows that need no browser: the client credentials grant, and dynamic client
//! registration.
//!
//! Both are stateless over the discovery document, read the authority from live settings on every
//! call, and report the exchange in full — request, HTTP status and response body — so a failure
//! can be read rather than guessed at. Neither ever returns `Err`: a failure is in `error`.

pub mod client_credentials;
pub mod registration;

pub use client_credentials::{ArkClientCredentials, ArkTokenResult};
pub use registration::{ArkRegistration, ArkRegistrationResult};
