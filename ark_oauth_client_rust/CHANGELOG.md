# Changelog

## Next release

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
