//! The built-in dead end, and the sign-out question.
//!
//! Self-contained HTML with inlined styles and no script: it has to render in an application that
//! has no templates, no static files and a strict Content-Security-Policy, and it is the one page a
//! stuck user sees, so it cannot itself depend on anything. Same markup and styles as the .NET and
//! Python ports.
//!
//! Replace it by pointing `access_denied_path` at your own route and setting `serve_default_page`
//! to false; `ArkRequest::denied_account()` gives your page the same information, and the two POST
//! endpoints keep working.

use crate::access::endpoints::local_or_default;
use crate::access::options::ArkAccountSwitchOptions;

pub(crate) const STYLE: &str = concat!(
    ":root{--bg:#f7f7f8;--surface:#fff;--border:#e2e2e6;--fg:#17171a;--muted:#6a6a73;",
    "--accent:#4f46e5;--accent-fg:#fff}",
    "@media(prefers-color-scheme:dark){:root{--bg:#111114;--surface:#1a1a1f;--border:#313139;",
    "--fg:#ececf1;--muted:#9a9aa5;--accent:#8b85ff;--accent-fg:#16161c}}",
    "*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;",
    "justify-content:center;padding:24px;background:var(--bg);color:var(--fg);",
    "font:15px/1.55 ui-sans-serif,-apple-system,\"Segoe UI\",Roboto,Helvetica,Arial,sans-serif}",
    ".card{width:100%;max-width:480px;background:var(--surface);border:1px solid var(--border);",
    "border-radius:12px;padding:28px}",
    "h1{margin:0 0 10px;font-size:19px;font-weight:640}p{margin:0 0 14px;color:var(--muted)}",
    "p.lede{color:var(--fg)}",
    "form{margin:0}.actions{display:flex;flex-direction:column;gap:10px;margin-top:20px}",
    "button{width:100%;padding:11px 14px;border-radius:8px;border:1px solid var(--accent);",
    "background:var(--accent);color:var(--accent-fg);font:inherit;font-weight:560;cursor:pointer}",
    "button.secondary{background:transparent;color:var(--fg);border-color:var(--border)}",
    ".foot{margin-top:18px;padding-top:14px;border-top:1px solid var(--border);font-size:13px;",
    "color:var(--muted)}.foot a{color:var(--accent)}",
    ".ver{margin:18px 0 0;padding-top:14px;border-top:1px solid var(--border);font-size:12px;",
    "color:var(--muted);text-align:center}",
    ".foot+.ver{margin-top:8px;padding-top:0;border-top:0}",
);

/// HTML-escapes text for an element body or a double-quoted attribute.
pub fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

fn app_name(app: Option<&str>) -> String {
    escape(
        app.map(str::trim)
            .filter(|a| !a.is_empty())
            .unwrap_or("this application"),
    )
}

/// Renders the access-denied page. Returns HTML; the caller sends it with status 403 and
/// `Cache-Control: no-store`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ArkAccessDeniedPage;

impl ArkAccessDeniedPage {
    pub fn build(
        options: &ArkAccountSwitchOptions,
        app: Option<&str>,
        account: Option<&str>,
        return_url: &str,
    ) -> String {
        let app_name = app_name(app);
        let target = escape(return_url);
        let home = escape(&local_or_default(Some(&options.home_path), Some("/")));
        let lede = match account {
            None => {
                format!("The account you are signed in with does not have access to {app_name}.")
            }
            Some(account) => format!(
                "You are signed in as <strong>{}</strong>, and that account does not have access \
                 to {app_name}.",
                escape(account)
            ),
        };

        let mut html = String::new();
        html.push_str("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">");
        html.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
        html.push_str(&format!(
            "<title>No access — {app_name}</title><style>{STYLE}</style></head>"
        ));
        html.push_str("<body><main class=\"card\">");
        html.push_str(&format!("<h1>You do not have access to {app_name}</h1>"));
        html.push_str(&format!("<p class=\"lede\">{lede}</p>"));
        html.push_str(&format!(
            "<p>If somebody else was using this browser, their sign-in is still active and it is \
             the one being offered to {app_name}. Choose “Sign in as a different user” to enter \
             your own credentials.</p>"
        ));
        html.push_str("<div class=\"actions\">");
        html.push_str(&format!(
            "<form method=\"post\" action=\"{}\">",
            escape(&options.switch_user_path)
        ));
        html.push_str(&format!(
            "<input type=\"hidden\" name=\"returnUrl\" value=\"{target}\">"
        ));
        html.push_str("<button type=\"submit\">Sign in as a different user</button></form>");
        if options.allow_full_sign_out {
            html.push_str(&format!(
                "<form method=\"post\" action=\"{}\">",
                escape(&options.sign_out_path)
            ));
            html.push_str(&format!(
                "<input type=\"hidden\" name=\"returnUrl\" value=\"{home}\">"
            ));
            html.push_str(
                "<button class=\"secondary\" type=\"submit\">Sign out completely</button></form>",
            );
        }
        html.push_str("</div>");

        let support_url = options
            .support_url
            .as_deref()
            .filter(|s| !s.trim().is_empty());
        let support_email = options
            .support_email
            .as_deref()
            .filter(|s| !s.trim().is_empty());
        if support_url.is_some() || support_email.is_some() {
            html.push_str(&format!("<p class=\"foot\">Need access to {app_name}? "));
            if let Some(link) = support_url {
                html.push_str(&format!("<a href=\"{}\">Request it here</a>", escape(link)));
            } else if let Some(address) = support_email {
                let address = escape(address);
                html.push_str(&format!("<a href=\"mailto:{address}\">{address}</a>"));
            }
            html.push_str("</p>");
        }

        // Which client library drew this page: the one screen a stuck user is looking at while
        // somebody works out why the account is wrong.
        html.push_str(&format!(
            "<p class=\"ver\">ark-oauth-client (Rust) {}</p>",
            escape(crate::VERSION)
        ));
        html.push_str("</main></body></html>");
        html
    }
}

/// What a sign-out somebody else's page started gets instead of being signed out: a question, and
/// a button whose POST comes from this site.
#[derive(Debug, Clone, Copy, Default)]
pub struct ArkSignOutPage;

impl ArkSignOutPage {
    /// No script, no frames, nothing fetched. `form-action` is left out on purpose: Chrome applies
    /// it to the redirect that follows a submission, and the sign-out redirects to the provider.
    pub const CSP: &'static str =
        "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'";

    pub fn build(
        options: &ArkAccountSwitchOptions,
        app: Option<&str>,
        logout_path: &str,
    ) -> String {
        let app_name = app_name(app);
        let home = escape(&local_or_default(Some(&options.home_path), Some("/")));
        format!(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
             <title>Sign out — {app_name}</title><style>{STYLE}</style></head>\
             <body><main class=\"card\"><h1>Sign out of {app_name}?</h1>\
             <p class=\"lede\">This was asked for by a page on another site.</p>\
             <p>Signing out ends your session here and at the identity provider, so the other \
             applications you are signed in to may ask for your password again.</p>\
             <div class=\"actions\"><form method=\"post\" action=\"{}\">\
             <button type=\"submit\">Sign out</button></form></div>\
             <p class=\"foot\"><a href=\"{home}\">Stay signed in</a></p></main></body></html>",
            escape(logout_path)
        )
    }
}
