//! The one HTTP client every call to the provider is made with.
//!
//! Redirects are not followed: these requests carry a client secret, a refresh token or a bearer
//! token, and a redirect would forward them somewhere else. The .NET client turns redirects off on
//! its named `HttpClient` for the same reason.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use reqwest::Method;
use serde_json::Value;

use crate::errors::{ArkError, ArkOAuthError, ArkResult, strip_query};

/// What a request that is reported in full came back with.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub text: String,
    /// The body parsed as JSON, when it was JSON.
    pub body: Option<Value>,
}

impl HttpResponse {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// A cheap-to-clone handle on a `reqwest::Client` configured for talking to an identity provider.
#[derive(Clone, Debug)]
pub struct ArkHttp {
    client: reqwest::Client,
}

impl Default for ArkHttp {
    fn default() -> Self {
        Self::new(Duration::from_secs(15))
    }
}

impl ArkHttp {
    /// A client with no redirects and the given timeout.
    pub fn new(timeout: Duration) -> Self {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .user_agent(concat!("ark-oauth-client-rust/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("a reqwest client with rustls builds");
        Self { client }
    }

    /// Wraps a client the application configured itself (a proxy, a private CA). Turn redirects
    /// off on it: the requests made here carry credentials.
    pub fn from_client(client: reqwest::Client) -> Self {
        Self { client }
    }

    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

    /// GETs a JSON document; an HTTP error becomes [`ArkError::OAuth`].
    pub async fn get_json(&self, url: &str, bearer: Option<&str>) -> ArkResult<Value> {
        let response = self.send(Method::GET, url, None, bearer, None).await?;
        Self::expect_json(url, response)
    }

    /// POSTs `application/x-www-form-urlencoded` and expects a JSON object back.
    pub async fn post_form(
        &self,
        url: &str,
        form: &[(String, String)],
        basic: Option<(&str, &str)>,
    ) -> ArkResult<Value> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form.iter())
            .finish();
        let mut request = self
            .client
            .post(url)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .header(reqwest::header::ACCEPT, "application/json")
            .body(body);
        if let Some((id, secret)) = basic {
            request = request.header(
                reqwest::header::AUTHORIZATION,
                basic_auth_header(id, secret),
            );
        }
        let response = Self::read(url, request.send().await).await?;
        Self::expect_json(url, response)
    }

    /// Sends a request and reports the answer whatever its status. Fails only when nothing came
    /// back at all.
    pub async fn send(
        &self,
        method: Method,
        url: &str,
        json_body: Option<&Value>,
        bearer: Option<&str>,
        basic: Option<(&str, &str)>,
    ) -> ArkResult<HttpResponse> {
        let mut request = self
            .client
            .request(method, url)
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(token) = bearer.filter(|t| !t.is_empty()) {
            request = request.bearer_auth(token);
        }
        if let Some((id, secret)) = basic {
            request = request.header(
                reqwest::header::AUTHORIZATION,
                basic_auth_header(id, secret),
            );
        }
        if let Some(body) = json_body {
            request = request.json(body);
        }
        Self::read(url, request.send().await).await
    }

    async fn read(
        url: &str,
        sent: Result<reqwest::Response, reqwest::Error>,
    ) -> ArkResult<HttpResponse> {
        let response = sent.map_err(|error| network_error(url, &error))?;
        let status = response.status().as_u16();
        let text = response
            .text()
            .await
            .map_err(|error| network_error(url, &error))?;
        let body = if text.trim().is_empty() {
            None
        } else {
            serde_json::from_str::<Value>(&text).ok()
        };
        Ok(HttpResponse { status, text, body })
    }

    fn expect_json(url: &str, response: HttpResponse) -> ArkResult<Value> {
        if !response.is_success() {
            return Err(ArkOAuthError::from_response(
                response.status,
                response.body,
                Some(strip_query(url)),
            )
            .into());
        }
        match response.body {
            Some(value @ Value::Object(_)) => Ok(value),
            _ => Err(ArkOAuthError::new(
                "server_error",
                Some("the endpoint did not answer with a JSON object.".to_string()),
            )
            .with_status(response.status)
            .with_endpoint(url)
            .into()),
        }
    }
}

fn network_error(url: &str, error: &reqwest::Error) -> ArkError {
    let what = if error.is_timeout() {
        "timed out"
    } else if error.is_connect() {
        "could not connect"
    } else {
        "failed"
    };
    ArkError::Network(format!(
        "the request to {} {what}: {error}",
        strip_query(url)
    ))
}

/// `Authorization: Basic` for client authentication. RFC 6749 §2.3.1: the id and the secret are
/// form-encoded before they are joined, so a `:` in either survives.
pub fn basic_auth_header(client_id: &str, client_secret: &str) -> String {
    let encode = |value: &str| -> String {
        url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
    };
    let pair = format!("{}:{}", encode(client_id), encode(client_secret));
    format!("Basic {}", STANDARD.encode(pair))
}
