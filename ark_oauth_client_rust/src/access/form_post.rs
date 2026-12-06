//! The relay page: what a form-post callback gets when it arrives without the cookie that holds
//! the sign-in in progress.
//!
//! With `response_mode=form_post` the answer to a sign-in is a POST from the provider's page, so
//! it is a cross-site POST, and a browser sends no `SameSite=Lax` cookie with one. The sign-in in
//! progress is behind such a cookie, and loosening it to `SameSite=None` would hand it to every
//! cross-site request. Instead the callback answers that first POST with this page, which posts
//! the same values again from the application's own origin, and the cookie comes with it.
//!
//! It relays once: the second POST carries [`ArkFormPostRelay::MARKER`] and is never answered
//! with the page again. It echoes only the fields of an authorization response, each escaped, and
//! the page may run one script: the one whose hash its Content-Security-Policy names.

use std::collections::HashMap;
use std::sync::LazyLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::access::denied_page::{STYLE, escape};
use crate::access::endpoints::local_or_default;
use crate::crypto::sha256;

/// Builds the relay page. Returns HTML; the caller sends it with status 200,
/// `Content-Type: text/html; charset=utf-8`, `Cache-Control: no-store`,
/// `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff` and
/// [`csp`](Self::csp) as the Content-Security-Policy.
#[derive(Debug, Clone, Copy, Default)]
pub struct ArkFormPostRelay;

static CSP: LazyLock<String> = LazyLock::new(|| {
    format!(
        "default-src 'none'; script-src 'sha256-{}'; style-src 'unsafe-inline'; \
         form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        STANDARD.encode(sha256(ArkFormPostRelay::SCRIPT))
    )
});

impl ArkFormPostRelay {
    /// The fields of an authorization response. Nothing else in the body is echoed.
    pub const FIELDS: [&'static str; 7] = [
        "code",
        "state",
        "iss",
        "error",
        "error_description",
        "error_uri",
        "session_state",
    ];

    /// The field the page adds, and the callback reads as "this was relayed already".
    pub const MARKER: &'static str = "ark_relay";

    /// A value longer than this is not relayed: no authorization response is that long, and the
    /// page is not there to carry anything else.
    pub const MAX_VALUE_CHARS: usize = 4096;

    /// The page's one script, to the character: the policy names its hash.
    pub const SCRIPT: &'static str = "document.forms[0].submit()";

    /// The page's Content-Security-Policy. The hash is worked out from [`SCRIPT`](Self::SCRIPT),
    /// the same constant the page is built with, so the two cannot drift apart.
    pub fn csp() -> &'static str {
        &CSP
    }

    /// The page for a form body posted to `action`, the callback's own path. `None` when it must
    /// not be relayed: a value is over [`MAX_VALUE_CHARS`](Self::MAX_VALUE_CHARS), or `action` is
    /// not a path on this site. The caller then fails as it would have without this page.
    pub fn build(action: &str, form: &HashMap<String, String>) -> Option<String> {
        // A path, never a URL: the second POST must go to this application whatever a Host header
        // or a setting says.
        if action.trim().is_empty() || local_or_default(Some(action), Some("")) != action.trim() {
            return None;
        }
        let mut inputs = String::new();
        for name in Self::FIELDS {
            let Some(value) = form.get(name) else {
                continue;
            };
            if value.chars().count() > Self::MAX_VALUE_CHARS {
                return None;
            }
            inputs.push_str(&format!(
                "<input type=\"hidden\" name=\"{name}\" value=\"{}\">",
                escape(value)
            ));
        }
        inputs.push_str(&format!(
            "<input type=\"hidden\" name=\"{}\" value=\"1\">",
            Self::MARKER
        ));
        // The button is not decoration: an application's own, stricter policy may stop the script,
        // and the sign-in must still be one click away. The script comes after the form it submits.
        Some(format!(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
             <meta name=\"robots\" content=\"noindex, nofollow\">\
             <title>Signing you in…</title><style>{STYLE}</style></head>\
             <body><main class=\"card\"><h1>Signing you in…</h1>\
             <p>If this page stays, choose Continue.</p>\
             <form method=\"post\" action=\"{}\">{inputs}\
             <div class=\"actions\"><button type=\"submit\">Continue</button></div></form>\
             </main><script>{}</script></body></html>",
            escape(action.trim()),
            Self::SCRIPT
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn the_policy_names_the_hash_of_the_script_the_page_carries() {
        let page = ArkFormPostRelay::build("/signin-oidc", &form(&[("code", "c")])).unwrap();
        let script = page
            .split_once("<script>")
            .and_then(|(_, rest)| rest.split_once("</script>"))
            .map(|(script, _)| script)
            .expect("one inline script");
        assert_eq!(script, "document.forms[0].submit()");
        assert_eq!(page.matches("<script").count(), 1);
        let hash = STANDARD.encode(sha256(script));
        assert_eq!(
            ArkFormPostRelay::csp(),
            format!(
                "default-src 'none'; script-src 'sha256-{hash}'; style-src 'unsafe-inline'; \
                 form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
            )
        );
    }

    #[test]
    fn only_the_fields_of_an_authorization_response_are_echoed_and_each_is_escaped() {
        let page = ArkFormPostRelay::build(
            "/signin-oidc",
            &form(&[
                ("code", "abc"),
                ("state", "\"><script>alert(1)</script>"),
                ("iss", "https://idp.example.com/t?a=1&b='2'"),
                ("id_token", "must-not-appear"),
                ("returnUrl", "https://evil.example"),
            ]),
        )
        .unwrap();
        assert!(page.contains("<form method=\"post\" action=\"/signin-oidc\">"));
        assert!(page.contains("name=\"code\" value=\"abc\""));
        assert!(
            page.contains(
                "name=\"state\" value=\"&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;\""
            )
        );
        assert!(
            page.contains(
                "name=\"iss\" value=\"https://idp.example.com/t?a=1&amp;b=&#x27;2&#x27;\""
            )
        );
        assert!(page.contains("name=\"ark_relay\" value=\"1\""));
        assert!(!page.contains("must-not-appear") && !page.contains("evil.example"));
        assert!(!page.contains("alert(1)</script>"));
        assert_eq!(page.matches("<input ").count(), 4);
        assert!(page.contains("<button type=\"submit\">Continue</button>"));
    }

    #[test]
    fn an_over_long_value_or_an_action_off_this_site_is_not_relayed() {
        let long = "x".repeat(ArkFormPostRelay::MAX_VALUE_CHARS + 1);
        assert!(ArkFormPostRelay::build("/signin-oidc", &form(&[("code", &long)])).is_none());
        let fits = "x".repeat(ArkFormPostRelay::MAX_VALUE_CHARS);
        assert!(ArkFormPostRelay::build("/signin-oidc", &form(&[("code", &fits)])).is_some());
        // Over-long, but not a field the page would carry: it is simply left out.
        assert!(ArkFormPostRelay::build("/signin-oidc", &form(&[("other", &long)])).is_some());
        for action in [
            "",
            "https://evil.example/signin-oidc",
            "//evil.example/signin-oidc",
            "/\\evil.example",
            "signin-oidc",
        ] {
            assert!(
                ArkFormPostRelay::build(action, &form(&[("code", "c")])).is_none(),
                "{action}"
            );
        }
    }
}
