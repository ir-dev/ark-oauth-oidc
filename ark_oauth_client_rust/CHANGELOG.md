# Changelog

## Next release

**The sign-in answer can arrive by POST, and the provider's operator can decide that it does.**
A firewall in front of an application can refuse the callback
`/signin-oidc?code=…&state=…&iss=https://idp…` with its own 403: `iss` (RFC 9207) is a link to
another host, and ModSecurity's "Off-Domain Reference/Link" rule (OWASP CRS 931130) reads that as
remote file inclusion. The fix is `response_mode=form_post`, and the provider now lets its operator
choose it per client in the console ("Sign-in answer"). For that to work without redeploying an
application:

- **`response_mode` is no longer sent by default.** `ArkOptions::response_mode` was `"query"` and
  is now empty: no `response_mode` parameter goes out, and the provider uses the mode registered
  for the client, `query` where none is registered, which is every provider before this release, so
  nothing changes against an older server. An application that sets `"query"` keeps sending it.
  `ArkConfig::response_mode` is empty in the same case (it was always `"query"`); code of yours
  that reads it should use `response_mode_label()`.
- **`form_post` is accepted** as a value, beside `query`. Anything else is still refused at
  construction; the message still begins `ark_oauth_client: 'response_mode' is '…'` and now ends
  with the two values instead of "the Rust port reads the authorization response from the query
  string only". The value is trimmed and its case ignored.
- **`ArkAuthConfig::response_mode`** (new, `ResponseMode` in an `appsettings.json` section) carries
  the setting into the axum integration, which could not name a mode before. Unset by default. A
  struct literal that lists every field of `ArkAuthConfig` or `ArkSetupModel` needs the new ones;
  one that ends in `..Default::default()` does not.
- **A `response_mode` in `extra_authorization_params` / `AuthorizationUrlOptions::extra` is still
  never sent.** It used to be overwritten with `query`; it is now removed when the setting is
  empty. The setting is the one way to name a mode.
- **The axum callback accepts a GET or a POST, whatever the setting says.** A POST's parameters are
  read from its `application/x-www-form-urlencoded` body (64 KB at most). Every check is the same:
  `state`, `iss`, nonce, PKCE, `max_age`, the access gate.
- **A form post that arrives without its cookie is relayed once.** The provider's page posts from
  another site, so the browser leaves the `SameSite=Lax` correlation cookie behind. The cookies are
  not loosened. A POST to the callback with no `ark_relay` field and without the correlation cookie
  of its `state` is answered 200 with a small "Signing you in…" page (`ArkFormPostRelay`) that posts
  `code`, `state`, `iss`, `error`, `error_description`, `error_uri` and `session_state` (those
  present, each escaped, nothing else) plus `ark_relay=1` to the callback's own path; that POST
  comes from the application's origin and the cookie comes with it. A relayed POST is never relayed
  again, a value over 4096 characters is not relayed, and a POST that carries the cookie is not
  relayed at all. The page is sent with `Cache-Control: no-store`, `Referrer-Policy: no-referrer`,
  `X-Content-Type-Options: nosniff` and a Content-Security-Policy that allows its one script by
  hash; its Continue button works without the script.
- **The provider refuses a request that names a mode other than the registered one**
  (`invalid_request`, "this client is registered for response_mode X; the request asked for Y.").
  It reaches `auth_error_path` like any other refusal. Leave `response_mode` unset to follow the
  registration.
- **Diagnostics:** `check_setup()` reports `response_mode` (`provider decides` when unset) and
  `ArkSetupModel` has `response_mode` and `response_mode_unsupported`. "The provider does not
  support response_mode …" is raised only when one is set and discovery lists its modes without it.

**Ark Support: known issues, in the crate** (`ark_oauth_client::support`, also exported from the
crate root). A lexicon of known issues, the same file as in the identity server and in the .NET,
Python, Node and browser libraries, with a matcher that follows the same rules in each: paste an
error, a URL or a log line and get the cause, a way to confirm it and the fix.

- `diagnose(text, status, library, max)` returns the report (`lexicon_version`, `matches` with
  `id`, `title`, `confidence`, `score`, `looks_like`, `cause`, `confirm`, `probe`, `fix`, `avoid`,
  `standards`, `docs`: the same JSON in every language); `format_report(&report, library)` writes
  it for a person; `skills()`, `skill(id)`, `lexicon_version()`, `lexicon_updated()` and
  `lexicon_json()` read the lexicon; `diagnose_skills` runs the matcher over skills of your own.
  No network, no clock, no configuration, no regular expression.
- **`ArkError::support()`** is the known issue a failure is, when the lexicon recognises its text
  with `high` confidence, and `None` otherwise. Nothing about `ArkError` itself changed: no
  variant, message or status.
- **One more log line** in the axum integration when a sign-in failure is recognised that way, at
  warning level after the existing `ark sign-in failed: …`:
  `ark-support: <id>: <title>.` The redirect and its `auth_error` are unchanged.
- The crate now packages `src/support/lexicon.json` (embedded with `include_str!`) and
  `tests/support_cases.json` (the cases every implementation passes).
- No `ark-doctor` command and no callback probe in this crate; the Python and Node packages have
  both.

Still not in this crate: `private_key_jwt`, PAR, the device grant, introspection, token exchange
and the agent-to-agent helpers, back-channel logout, and a bearer guard for APIs.
`response_mode=form_post`, on the 2.4.9 list below, is now here.

The test stub registers a response mode per client (applied when the request names none, a
different one refused in the registered mode) and answers `form_post` with the page that posts to
the redirect URI, as the server does; it lists `response_modes_supported`.

It is released with the provider's OpenID Connect conformance fixes (`Ark.oAuth.Oidc`, same
version). Before the changes above, this crate and 2.4.9 from crates.io alike were tested against
them end to end with an axum app: sign-in, refresh, UserInfo, `/logout` with the ID token and with
`client_id` only, and the `prompt=login` account switch. What an application can see of those:

- **`updated_at` is a number** (seconds since the epoch) in the ID token, `user_info()` and the
  `ArkUser` claims; it was a date string. Code of yours that parses it as a date has to change.
- **The account switch no longer loops** at the provider's consent page for a user who had not
  consented yet (a provider fix; no change here).
- The crate already sends `client_id` and the ID token it holds at sign-out, so the provider's new
  sign-out error pages are not met in normal use. A return address that is not registered byte for
  byte now ends on an error page saying so (the user is still signed out).

The test stub also answers as the provider does there: `updated_at` as a number, and RP-initiated
logout that redirects only to a registered address, on a verified hint (any age) or after
confirmation.

## 2.4.9

First release of the Rust port: `ark-oauth-client` on crates.io (library `ark_oauth_client`), the
fourth sibling of `Ark.oAuth.Client` (.NET), `ark-oauth-client` (Python) and `ark-oauth-client-node`,
at the same version number and with the same names wherever Rust allows.

- **Core, no web framework:** `ArkOAuthClient` — discovery cached per authority with the issuer
  checked, JWKS refetched on an unseen `kid` (rate-limited, with a negative cache), authorization code
  + PKCE (`S256`), `state`, `nonce` and RFC 9207 `iss` checked, ID tokens verified (signature, `iss`,
  `aud`/`azp`, `exp`/`nbf`/`iat` with a minute of skew, `nonce`, `at_hash`/`c_hash`, `auth_time` for
  `max_age`), refresh with rotation and a subject check, revocation, RP-initiated logout, UserInfo,
  client credentials, access-token verification for APIs (`at+jwt`, published audience, scopes,
  `ark_claims`), dynamic registration (RFC 7591/7592: register, read, delete) and `check_setup`.
- **The .NET classes by name:** `ArkClientCredentials`, `ArkRegistration`, `ArkSetupProbe`,
  `ArkTokenResult`, `ArkRegistrationResult`, `ArkAuthConfig` (binds an `appsettings.json` section with
  the C# key spellings), `ArkAccountSwitchOptions`, `ArkClientEvents` (`on_evaluate_access`,
  `on_access_denied`), `ArkAccessEvaluationContext`, `ArkAccessDeniedContext`,
  `ArkAccessDeniedReasons`, `ArkDeniedAccount`, `ArkChallengeProperties`, `ArkAccessGate`,
  `ArkAccessDeniedPage`.
- **Live settings:** everything reads the `ark_oauth_client` section from an `ArkSettingsSource`
  (`ArkLiveSettings`, an `ArcSwap`, or the application's own type) on every use, so an Identity
  provider screen can change the authority, client and secrets without a restart.
- **axum integration** (feature `axum`, axum 0.8): one layer serves `/login`, `/signin-oidc`,
  `/signout-callback-oidc`, `/logout`, `/ark/no-access`, `/ark/switch-user` and `/ark/sign-out`
  from the live settings; `ArkRequest` (`challenge`, `switch_user`, `sign_out_everywhere`,
  `sign_out_locally`, `denied_account`, `access_token`, …) and `ArkUser` are extractors;
  `require_claims` / `require_scopes` are route guards. The access gate runs at the callback before
  any session cookie is written, and again on every refresh.
- **Cookies work on loopback http:** correlation, session and denial cookies are `Secure` except for
  a plain-http request to a loopback host, so a scripted browser against `http://127.0.0.1` keeps its
  correlation cookie (the .NET client marks it `Secure` there too).

Not in this release: `private_key_jwt`, PAR, the device grant, introspection, token exchange and the
agent-to-agent helpers, back-channel logout, and `response_mode=form_post`.
