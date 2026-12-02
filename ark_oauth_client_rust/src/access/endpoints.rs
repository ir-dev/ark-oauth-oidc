//! The guards the account endpoints need, kept away from any one web framework: the open-redirect
//! guard on a return URL, the same-origin check on the two POSTs, and the cookie reader.

use std::collections::HashMap;

use http::HeaderMap;

/// Keeps a return URL inside this application. Echoing an arbitrary one would turn the
/// access-denied page into an open redirect, which is a phishing primitive.
pub fn local_or_default(url: Option<&str>, fallback: Option<&str>) -> String {
    let home = fallback
        .map(str::trim)
        .filter(|f| !f.is_empty())
        .unwrap_or("/")
        .to_string();
    let candidate = match url.map(str::trim) {
        Some(c) if !c.is_empty() => c,
        _ => return home,
    };
    if !candidate.starts_with('/')
        || candidate.starts_with("//") // protocol-relative
        || candidate.starts_with("/\\") // backslash variant
        || candidate.chars().any(|c| c.is_control())
    {
        return home;
    }
    candidate.to_string()
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

/// The result of [`check_same_origin`]: whether to go on, and the refusal otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SameOriginCheck {
    pub ok: bool,
    pub status: u16,
    pub message: &'static str,
}

/// POST, from this origin.
///
/// Neither endpoint is a security boundary — the worst a forged request achieves is an unwanted
/// sign-out — but a cross-site page should not be able to end a user's session, and requiring a
/// POST from the same origin costs nothing.
pub fn check_same_origin(
    method: &http::Method,
    headers: &HeaderMap,
    origin_of_this_request: &str,
) -> SameOriginCheck {
    let ok = SameOriginCheck {
        ok: true,
        status: 200,
        message: "",
    };
    let cross = SameOriginCheck {
        ok: false,
        status: 400,
        message: "cross-site request rejected.",
    };
    if method != http::Method::POST {
        return SameOriginCheck {
            ok: false,
            status: 405,
            message: "POST required.",
        };
    }
    let fetch_site = header(headers, "sec-fetch-site");
    if !fetch_site.is_empty() {
        return if fetch_site == "same-origin" || fetch_site == "none" {
            ok
        } else {
            cross
        };
    }
    let origin = header(headers, "origin");
    if origin.is_empty() {
        return ok; // not a browser form post
    }
    if origin
        .trim_end_matches('/')
        .eq_ignore_ascii_case(origin_of_this_request.trim_end_matches('/'))
    {
        return ok;
    }
    cross
}

/// Whether another site started this request. `Sec-Fetch-Site` says so on every current browser;
/// without it, an `Origin` that is not this one is the only thing left to go by.
pub fn is_cross_site(headers: &HeaderMap, origin_of_this_request: &str) -> bool {
    let fetch_site = header(headers, "sec-fetch-site");
    if !fetch_site.is_empty() {
        return fetch_site == "cross-site";
    }
    let origin = header(headers, "origin");
    !origin.is_empty()
        && !origin
            .trim_end_matches('/')
            .eq_ignore_ascii_case(origin_of_this_request.trim_end_matches('/'))
}

/// Form first, then the query string. A null-coalescing chain would stop at an empty form value
/// and never look at the query, which is how the return URL goes missing.
pub fn read_field(
    form: &HashMap<String, String>,
    query: &HashMap<String, String>,
    name: &str,
) -> Option<String> {
    form.get(name)
        .filter(|v| !v.is_empty())
        .or_else(|| query.get(name).filter(|v| !v.is_empty()))
        .cloned()
}

/// Every cookie on the request, by name. A repeated name keeps its first value, as browsers send
/// the most specific path first.
pub fn read_cookies(headers: &HeaderMap) -> HashMap<String, String> {
    let mut cookies = HashMap::new();
    for value in headers.get_all(http::header::COOKIE) {
        let Ok(text) = value.to_str() else { continue };
        for pair in text.split(';') {
            if let Some((name, value)) = pair.trim().split_once('=') {
                let value = value.trim().trim_matches('"');
                cookies
                    .entry(name.trim().to_string())
                    .or_insert_with(|| value.to_string());
            }
        }
    }
    cookies
}

/// One request cookie by name.
pub fn read_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    read_cookies(headers).remove(name).filter(|v| !v.is_empty())
}

/// Parses `a=1&b=2` (a query string or a form body).
pub fn parse_query(query: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(query.trim_start_matches('?').as_bytes())
        .into_owned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn return_urls_stay_on_this_site() {
        assert_eq!(local_or_default(Some("/billing?x=1"), None), "/billing?x=1");
        assert_eq!(local_or_default(Some("https://evil.example"), None), "/");
        assert_eq!(
            local_or_default(Some("//evil.example"), Some("/home")),
            "/home"
        );
        assert_eq!(local_or_default(Some("/\\evil.example"), None), "/");
        assert_eq!(local_or_default(Some("/a\nb"), None), "/");
        assert_eq!(local_or_default(None, Some("")), "/");
    }

    #[test]
    fn the_account_posts_must_be_same_origin() {
        let mut headers = HeaderMap::new();
        let origin = "https://app.example.com";
        assert_eq!(
            check_same_origin(&http::Method::GET, &headers, origin).status,
            405
        );
        assert!(check_same_origin(&http::Method::POST, &headers, origin).ok);
        headers.insert("origin", "https://evil.example".parse().unwrap());
        assert_eq!(
            check_same_origin(&http::Method::POST, &headers, origin).status,
            400
        );
        headers.insert("sec-fetch-site", "same-origin".parse().unwrap());
        assert!(check_same_origin(&http::Method::POST, &headers, origin).ok);
        headers.insert("sec-fetch-site", "cross-site".parse().unwrap());
        assert!(!check_same_origin(&http::Method::POST, &headers, origin).ok);
        assert!(is_cross_site(&headers, origin));
    }

    #[test]
    fn cookies_are_read_from_every_header() {
        let mut headers = HeaderMap::new();
        headers.append("cookie", "a=1; b=two".parse().unwrap());
        headers.append("cookie", "c=3".parse().unwrap());
        let cookies = read_cookies(&headers);
        assert_eq!(cookies.get("b").map(String::as_str), Some("two"));
        assert_eq!(read_cookie(&headers, "c").as_deref(), Some("3"));
        assert_eq!(read_cookie(&headers, "d"), None);
    }
}
