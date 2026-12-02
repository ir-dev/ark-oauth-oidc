//! Decides, at the sign-in and again with each token refresh, whether the account the provider
//! authenticated is entitled to this application, and shapes the denial when it is not.
//!
//! The check belongs at the callback rather than at each protected handler. An entitlement failure
//! is not "this user may not open that page", it is "this user may not use this application at
//! all": refuse at the callback and no session cookie is ever written, so the person at the
//! keyboard is not left holding somebody else's session while every page answers 403.

use crate::access::options::{
    ArkAccessDeniedContext, ArkAccessEvaluationContext, ArkAccountSwitchOptions, ArkClientEvents,
    ArkDeniedAccount, ArkItems, ArkRequestInfo,
};
use crate::diagnostics::ArkClaimReader;
use crate::tokens::TokenSet;
use crate::user::ArkUser;

/// The entitlement decision and the shape of the denial that follows it.
#[derive(Debug, Clone, Copy, Default)]
pub struct ArkAccessGate;

impl ArkAccessGate {
    /// Whether the gate is on at all: `require_ark_claims`, or a host rule.
    pub fn is_active(options: &ArkAccountSwitchOptions, events: &ArkClientEvents) -> bool {
        options.require_ark_claims || events.on_evaluate_access.is_some()
    }

    /// What the configured rules say, before any host rule.
    pub fn allowed_by_configuration(
        options: &ArkAccountSwitchOptions,
        ark_claims: &[String],
    ) -> bool {
        if !options.require_ark_claims {
            return true;
        }
        if options.required_claims.is_empty() {
            return !ark_claims.is_empty();
        }
        ark_claims.iter().any(|claim| {
            options
                .required_claims
                .iter()
                .any(|required| required.eq_ignore_ascii_case(claim))
        })
    }

    /// The whole decision. The host's rule replaces the configured one outright rather than being
    /// ANDed with it — a handler that wants both reads `allowed_by_configuration` and says so.
    #[allow(clippy::too_many_arguments)]
    pub async fn allowed(
        options: &ArkAccountSwitchOptions,
        events: &ArkClientEvents,
        principal: Option<ArkUser>,
        ark_claims: &[String],
        tokens: Option<TokenSet>,
        at_sign_in: bool,
        request: ArkRequestInfo,
        items: ArkItems,
    ) -> bool {
        let allowed = Self::allowed_by_configuration(options, ark_claims);
        match &events.on_evaluate_access {
            None => allowed,
            Some(handler) => {
                handler(ArkAccessEvaluationContext {
                    principal,
                    ark_claims: ark_claims.to_vec(),
                    allowed_by_configuration: allowed,
                    tokens,
                    at_sign_in,
                    request,
                    items,
                })
                .await
            }
        }
    }

    /// Builds the denial context, reading the account off whatever identity there is.
    pub fn describe(
        reason: &str,
        principal: Option<&ArkUser>,
        ark_claims: &[String],
        return_url: Option<String>,
        request: ArkRequestInfo,
        items: ArkItems,
    ) -> ArkAccessDeniedContext {
        let first = |names: &[&str]| principal.and_then(|p| p.find_first(names));
        ArkAccessDeniedContext {
            reason: reason.to_string(),
            subject: first(&["sub"]),
            email: first(&["email", "preferred_username"]),
            name: first(&["name"]),
            ark_claims: ark_claims.to_vec(),
            return_url,
            request,
            items,
            handled: false,
            response: None,
            response_headers: http::HeaderMap::new(),
        }
    }

    /// What the `ark_denied` cookie records about a denial.
    pub fn to_account(denied: &ArkAccessDeniedContext) -> ArkDeniedAccount {
        ArkDeniedAccount {
            subject: denied.subject.clone(),
            email: denied.email.clone(),
            name: denied.name.clone(),
            reason: Some(denied.reason.clone()),
            return_url: denied.return_url.clone(),
        }
    }

    /// The authorization claims Ark issued for this client, read off the access token.
    pub fn read_claims(access_token: Option<&str>) -> Vec<String> {
        ArkClaimReader::read_ark_claims(access_token)
    }

    /// The access-denied path with the return URL attached.
    pub fn denied_url(options: &ArkAccountSwitchOptions, return_url: Option<&str>) -> String {
        let path = if options.access_denied_path.trim().is_empty() {
            "/ark/no-access"
        } else {
            options.access_denied_path.as_str()
        };
        match return_url.filter(|r| !r.is_empty()) {
            None => path.to_string(),
            Some(target) => {
                let separator = if path.contains('?') { '&' } else { '?' };
                let encoded: String =
                    url::form_urlencoded::byte_serialize(target.as_bytes()).collect();
                format!("{path}{separator}returnUrl={encoded}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_claims_narrow_the_check() {
        let mut options = ArkAccountSwitchOptions::default();
        assert!(ArkAccessGate::allowed_by_configuration(&options, &[]));
        options.require_ark_claims = true;
        assert!(!ArkAccessGate::allowed_by_configuration(&options, &[]));
        assert!(ArkAccessGate::allowed_by_configuration(
            &options,
            &["alice".into()]
        ));
        options.required_claims = vec!["Billing.Admin".into()];
        assert!(!ArkAccessGate::allowed_by_configuration(
            &options,
            &["alice".into()]
        ));
        assert!(ArkAccessGate::allowed_by_configuration(
            &options,
            &["billing.admin".into()]
        ));
    }

    #[test]
    fn the_denied_url_carries_the_return_target() {
        let options = ArkAccountSwitchOptions::default();
        assert_eq!(
            ArkAccessGate::denied_url(&options, Some("/a?b=1")),
            "/ark/no-access?returnUrl=%2Fa%3Fb%3D1"
        );
        assert_eq!(ArkAccessGate::denied_url(&options, None), "/ark/no-access");
    }
}
