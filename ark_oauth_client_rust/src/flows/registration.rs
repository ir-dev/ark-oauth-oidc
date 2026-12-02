//! Dynamic client registration (RFC 7591) and registration management (RFC 7592) — the .NET
//! `ArkRegistration`.
//!
//! Registration is how a client stops being something a human types into an admin console: the
//! application posts its own metadata and the provider answers with a client_id, optionally a
//! client_secret, and a `registration_access_token` that is the only credential able to read or
//! delete that registration afterwards.
//!
//! Two consequences are easy to miss and expensive to discover later:
//!
//! * The **registration access token is shown once**. Lose it and the registration can only be
//!   cleaned up by an operator.
//! * Registration is **not authentication**. On Ark a user still has to be mapped to the new client
//!   before anyone can sign in.
//!
//! The endpoint comes from the discovery document. Its absence is the provider saying dynamic
//! registration is switched off, which is reported rather than guessed around. Ark serves register,
//! read and delete (no RFC 7592 update), so a registration whose redirect URI changes is replaced.

use reqwest::Method;
use serde::Serialize;
use serde_json::Value;

use crate::diagnostics::ArkJson;
use crate::http::ArkHttp;
use crate::probe::ArkSetupProbe;
use crate::settings::{ArkSettingsSource, SharedSettings};

/// The result of a registration call, including the credentials shown only once.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ArkRegistrationResult {
    pub endpoint: String,
    pub status_code: u16,
    pub client_id: Option<String>,
    pub client_name: Option<String>,
    /// Returned once, for confidential clients. Store it now.
    pub client_secret: Option<String>,
    /// Returned once. The only credential that can read or delete this registration afterwards.
    pub registration_access_token: Option<String>,
    pub registration_client_uri: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
    pub request_body: Option<String>,
    pub raw_response: Option<String>,
    /// The whole answer, for metadata this type has no field for.
    pub response: Option<Value>,
}

impl ArkRegistrationResult {
    pub fn succeeded(&self) -> bool {
        self.error.is_none()
    }
}

/// Register, read and delete a client at the provider's registration endpoint.
#[derive(Clone, Debug)]
pub struct ArkRegistration {
    probe: ArkSetupProbe,
}

impl ArkRegistration {
    /// Over live settings: the authority is read on every call.
    pub fn new(settings: impl ArkSettingsSource) -> Self {
        Self::with_probe(ArkSetupProbe::new(settings))
    }

    pub fn with_probe(probe: ArkSetupProbe) -> Self {
        Self { probe }
    }

    pub fn with_http(settings: SharedSettings, http: ArkHttp) -> Self {
        Self::with_probe(ArkSetupProbe::with_http(settings, http))
    }

    /// Registers a new client (RFC 7591 §3.1).
    ///
    /// `metadata` is the client metadata; `redirect_uris` is required for any grant that returns
    /// through a browser, and an Ark IdP 2.1+ honours a requested `client_id`.
    /// `initial_access_token` authorises it — on Ark a token carrying `client.register`, which is
    /// what the client credentials grant of the tenant's machine client is for.
    pub async fn register(
        &self,
        metadata: &Value,
        initial_access_token: Option<&str>,
        authority: Option<&str>,
    ) -> ArkRegistrationResult {
        self.send(
            Method::POST,
            None,
            initial_access_token,
            Some(metadata),
            authority,
        )
        .await
    }

    /// Reads a registration back (RFC 7592 §2.1), using its registration access token.
    pub async fn read(
        &self,
        client_id: &str,
        registration_access_token: &str,
        authority: Option<&str>,
    ) -> ArkRegistrationResult {
        self.send(
            Method::GET,
            Some(client_id),
            Some(registration_access_token),
            None,
            authority,
        )
        .await
    }

    /// Deletes a registration (RFC 7592 §2.3). The client stops existing immediately.
    pub async fn delete(
        &self,
        client_id: &str,
        registration_access_token: &str,
        authority: Option<&str>,
    ) -> ArkRegistrationResult {
        self.send(
            Method::DELETE,
            Some(client_id),
            Some(registration_access_token),
            None,
            authority,
        )
        .await
    }

    async fn send(
        &self,
        method: Method,
        client_id: Option<&str>,
        bearer: Option<&str>,
        body: Option<&Value>,
        authority: Option<&str>,
    ) -> ArkRegistrationResult {
        let mut result = ArkRegistrationResult::default();
        let metadata = match self.probe.read_trusted_metadata(authority).await {
            Ok(metadata) => metadata,
            Err(error) => {
                result.error = Some("request_failed".into());
                result.error_description = Some(error.to_string());
                return result;
            }
        };
        let Some(endpoint) = metadata.registration_endpoint.clone() else {
            result.error = Some("registration_not_supported".into());
            result.error_description = Some(
                "the provider does not advertise a registration_endpoint, which means dynamic \
                 registration is disabled. Set ark_oauth_server:Oidc:EnableDynamicRegistration."
                    .into(),
            );
            return result;
        };
        result.endpoint = match client_id {
            None => endpoint,
            Some(id) => {
                let encoded: String = url::form_urlencoded::byte_serialize(id.as_bytes()).collect();
                format!("{}/{encoded}", endpoint.trim_end_matches('/'))
            }
        };
        result.request_body = body.map(|b| ArkJson::prettify(&b.to_string()));

        let response = match self
            .probe
            .http()
            .send(method, &result.endpoint, body, bearer, None)
            .await
        {
            Ok(response) => response,
            Err(error) => {
                result.error = Some("request_failed".into());
                result.error_description = Some(error.to_string());
                return result;
            }
        };
        result.status_code = response.status;
        result.raw_response = Some(ArkJson::prettify(&response.text));

        let text = |name: &str| {
            response
                .body
                .as_ref()
                .and_then(|b| b.get(name))
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        if !response.is_success() {
            result.error = Some(text("error").unwrap_or_else(|| "request_failed".into()));
            result.error_description = text("error_description")
                .or_else(|| Some(format!("the provider answered {}.", response.status)));
            return result;
        }
        if response.body.is_none() {
            // 204 from a delete: no body is the successful answer.
            return result;
        }
        result.client_id = text("client_id");
        result.client_secret = text("client_secret");
        result.registration_access_token = text("registration_access_token");
        result.registration_client_uri = text("registration_client_uri");
        result.client_name = text("client_name");
        result.response = response.body.clone();
        result
    }
}
