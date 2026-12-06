# Changelog

## Next release

**Security: requires Python 3.9.2 or later.** Removed the `cryptography>=46.0.6` fallback
for Python 3.9.0/3.9.1: it admitted wheels with known OpenSSL vulnerabilities, including
[GHSA-537c-gmf6-5ccf](https://github.com/pyca/cryptography/security/advisories/GHSA-537c-gmf6-5ccf).
Every supported interpreter now requires `cryptography>=49.0.0`. Upgrade those two Python
patch releases before upgrading this package.

No change on the wire for an application that already works: `/logout`, `/ark/sign-out` and
`ark_sign_out_everywhere` send what they sent before. (The one exception is below: a
`post_logout_redirect_uri` given to `add_ark_oidc_client`, which used to be dropped, is now sent.)

It is released with the provider's OpenID Connect conformance fixes (`Ark.oAuth.Oidc`, same
version), and this version and 2.4.9 were tested against them end to end with a Flask app: sign-in,
refresh, UserInfo, sign-out with the ID token and with `client_id` only, and the `prompt=login`
account switch. What an application can see:

- **`updated_at` is a number** (seconds since the epoch) in the ID token, UserInfo and
  `current_ark.user`; it was a date string. The library passes it through unchanged. Code of yours
  that parses it as a date has to change.
- **The account switch no longer loops** at the provider's consent page for a user who had not
  consented yet (a provider fix; no change here).
- **The set-up report names the sign-out address the app really sends.** `auth.setup_model()`
  reported `post_logout_redirect_uri` as `{origin}/signout-callback-oidc`, and the README,
  AI-RECIPES, TROUBLESHOOTING and `examples/setup_check.py` said to register that. The Flask
  integration serves nothing there, and has always sent `{origin}/` from `/logout` and
  `{origin}{returnUrl}` from `/ark/sign-out`. The report now names what `/logout` sends, and the
  docs say to register it. This matters now because the provider no longer shows "You're signed
  out" for a return address that is not registered byte for byte; it shows an error page saying the
  address is not registered. **An app registered by the earlier docs must add `{origin}/`** (and
  `{origin}{returnUrl}` for each `returnUrl` it signs out to), or set `post_logout_redirect_uri` and
  register that. Otherwise its users end every sign-out on the provider's "return address not
  registered" page. They are still signed out.
- **`add_ark_oidc_client` honours `post_logout_redirect_uri`**, as a keyword argument and as a key of
  the `ark_oauth_client` section in any spelling (`PostLogoutRedirectUri` too). It used to drop it
  without a word, while `ark_flask`, `ArkFlask` and a prebuilt `client=` honoured the keyword. It is
  checked as `ArkOAuthClient` checks it (an absolute http or https URL) when the client is built. A
  relative one, ignored before, now raises `ArkConfigError`: at start-up for an app that builds the
  client then (`ArkBearer(auth.client)`), otherwise at the first sign-in. If you passed one before,
  it is sent now: make sure it is registered and that the page exists.
- An `ArkFlask` subclass with a helper of its own named `_post_logout_redirect_uri(self)` (the
  self-registering Flask apps have one) is unaffected. The library never called that name and still
  does not; its own helper is `_ark_post_logout_redirect_uri`.

New: `ArkAuthConfig.post_logout_redirect_uri` and `ArkSetupProbe.probe(post_logout_redirect_uri=…)`.
Given neither, the probe still names `{origin}` + `signed_out_callback_path`, the .NET handler's
address.

The test stub now answers as the provider does: `updated_at` as a number, and RP-initiated logout
that redirects only to an address registered byte for byte, on a verified hint (any age) or after
confirmation, with a 400 page otherwise.

### The response mode, and a sign-in callback behind a firewall

A firewall in front of an application can answer the sign-in callback
`/signin-oidc?code=…&state=…&iss=https://…` with its own 403: `iss` (RFC 9207) is a link to another
host, and ModSecurity's "Off-Domain Reference/Link" rule (OWASP CRS 931130) reads that as an attack.
The way past it is `response_mode=form_post`. From this release the provider's operator can set it
per client in the console ("Sign-in answer"), and an application on this version needs no change
and no redeploy for that to work:

- **`response_mode` is no longer sent unless the application sets it.** The default was `query`; it
  is now unset, and the request names no response mode. The provider then answers in the mode
  registered for the client, and in `query` where none is registered, which is every provider
  before this release: nothing changes against an older server. An application that sets
  `response_mode` keeps sending exactly that. `ArkConfig.response_mode` is `None` where it was
  `"query"`; code of yours that reads it has to allow for that. The value is trimmed and
  lower-cased, and an unknown one still raises `ArkConfigError` with the same message.
- **`add_ark_oidc_client` honours `response_mode`**, as a keyword argument and as a key of the
  `ark_oauth_client` section in any spelling (`ResponseMode`, as in the .NET client). It used to
  drop it without a word, while `ark_flask` and `ArkFlask` honoured the keyword. A mistyped value
  now stops start-up.
- **The callback accepts a POST and relays it once.** It always read a form post, but could not
  complete one: the provider's page posts from another site, a browser sends no `SameSite=Lax`
  cookie with that, and the sign-in in progress is found through the session cookie. A POST to the
  callback that carries no session cookie is now answered with a small page that posts the same
  values again from the application's own origin, where the cookie comes with it. Every check
  (`state`, `iss`, the nonce, PKCE, `max_age`) is made on the second POST. The cookie stays
  `SameSite=Lax`; with `cookie_samesite="None"` the cookie arrives on the first POST and nothing is
  relayed. The page carries only `code`, `state`, `iss`, `error`, `error_description`, `error_uri`
  and `session_state`, HTML-escaped, and posts to the callback's own path; it is served with
  `Cache-Control: no-store`, `Referrer-Policy: no-referrer` and a Content-Security-Policy that
  allows its one script by hash. A body marked as relayed is never relayed again, a value over 4096
  characters is not relayed, and a callback body over 64 KB is not read. For a callback written by
  hand: `ArkCallbackRelay`.
- **A provider that refuses the mode says so in the failure.** A request that names a mode other
  than the registered one comes back as `invalid_request`, "this client is registered for
  response_mode form_post; the request asked for query.", and that is the text of the failed
  sign-in, as for any other error from the provider.
- **The set-up report shows the response mode**: `auth.setup_model().response_mode` and
  `client.check_setup()["response_mode"]` are `provider decides` when none is set, and an
  unsupported mode is raised (`unsupported_response_mode`, and a line in `problems`) only when the
  application names one. New: `ArkAuthConfig.response_mode`, `ArkSetupProbe.probe(response_mode=…)`.

What an application of yours may notice: a cross-site guard of its own that compares `Origin` on
`/signin-oidc` has to let the relayed POST through (it carries `Origin: null` and
`Sec-Fetch-Site: same-origin`); and an authorization URL that used to end in `response_mode=query`
no longer does.

### Ark Support: `ark_oauth_client.support` and the `ark-doctor` command

New. The package ships the Ark Support lexicon, the known issues of the identity server and its
client libraries, each with how to recognise it, confirm it and fix it, and the matcher over it.
The same lexicon and the same rules are in the server and in every client library, so the same text
gets the same answer in each. No network, no model.

- `support.diagnose(text, status=None, library=None, max=5)`, `support.format_report(report,
  library=None)`, `support.skills()`, `support.skill(id)`, `support.lexicon_version()`.
- `ark-doctor "<what you saw>" [--status N] [--library L] [--json]`, `ark-doctor --list`,
  `ark-doctor --skill <id>`; also `python -m ark_oauth_client.support`. Exit code 0 when something
  was found, 1 when not, 2 for a usage error.
- `ark-doctor probe-callback <redirect_uri> <issuer>` and `support.probe_callback(…)`: two GETs to
  the callback address, with `iss` as a link and without, to tell whether a firewall refuses the
  callback. Nothing is signed in or changed.
- **Hints.** When a sign-in callback or a discovery lookup fails with something the lexicon knows
  for certain, one warning is logged (`ark-support: <id>: <title>. Run: ark-doctor --skill <id>`)
  and the match is on the error as `error.support` (`None` otherwise; new on every `ArkError`). No
  error type, message, status code or redirect changes.

The test stub registers a response mode per client (it answers a request that names none and
refuses one that names another) and answers `form_post` with a page that posts to the redirect URI.
The authorization response in the query string is now percent-encoded, as the server sends it.

## 2.4.9

Security fixes. No API is removed or renamed and nothing has to be configured, but some requests that
used to pass are now refused:

- **An API that was given no `audience` now checks one.** `ark_bearer`, `add_ark_oidc_api` and
  `verify_access_token` expect the audience the provider publishes for the tenant's access tokens
  (`ark_access_token_audience`, published from this release of `Ark.oAuth.Oidc`). A token addressed to
  one agent (A2A) or one MCP endpoint used to be accepted by every such API. Against an older
  provider the audience is still not checked, but a token carrying `act` is refused. An explicit
  `audience` works as before.
- **The access check runs again with each token refresh.** With `require_ark_claims` or
  `on_evaluate_access`, an account that has lost its access is signed out at the next refresh; a rule
  that raises there signs out too. It used to be asked at the callback only.
- **`/logout` asks before it acts on a request another site started** (`Sec-Fetch-Site: cross-site`):
  the answer is a page with a button. Links on the same site, typed addresses and bookmarks sign out
  straight away, as before. A cross-site POST is refused.
- **With refresh token rotation off, the refresh token is kept.** `refresh()` returns the one it was
  given when the provider sends none. A Flask session used to lose it at the first refresh, and with
  it every later check of the account.
- **A session is not written back after it was ended**, requests that share a session share one
  refresh whatever the store, and `sign_out_locally`, `switch_user` and a refused sign-in revoke the
  refresh token. A refreshed ID token about another user, or one that does not validate, ends the
  session. UserInfo about another subject is not merged.
- **A sign-in that is under way is kept for ten minutes**, not for a working day, so one that takes
  longer has to be started again.
- **`ArkClientCredentials`, `ArkRegistration` and `ArkDiscoveryCache` make the checks the client
  makes**: https unless loopback (or `require_https_metadata` / `require_https` off), and an issuer
  that is the authority asked for.
- **`extra` and `extra_authorization_params` cannot replace** `state`, `nonce`, the PKCE challenge,
  the redirect URI, the scope or the client id of a sign-in.
- `verify_agent_token`, `add_ark_agent_api` and `ArkBearer(agent=True)` require `typ: at+jwt`
  whatever `require_type_header` says: the client's own ID tokens carry the same audience.
- `current_ark.context().ip` is the last `X-Forwarded-For` entry, the one the proxy wrote, and the
  connection's address with `trust_proxy` off. It was the first entry, which the caller chooses.
- A bearer token is not forwarded when a GET is redirected to another origin. Error messages and
  `ArkOAuthError.endpoint` carry no query string. A `kid` with a line break is a 401, not a 500.

New: `refresh(subject=…)`, `verify_id_token(subject=…)`, `ArkSetupProbe.read_trusted_metadata()`.

In this release the provider, `Ark.oAuth.Oidc`, is itself an MCP server, with which an agent sets it up
and administers it. The client and the provider can be upgraded in either order.

## 2.4.2

Agent-to-agent (A2A). Additive: nothing existing changes, and nothing here is used until you call
it. It needs a provider that has A2A (`Ark.oAuth.Oidc`, same release).

- `ArkOAuthClient.agent_token(audience, subject_token=None, scopes=())` returns a token addressed
  to another agent. Without `subject_token` the client calls as itself (`client_credentials` with
  `audience`). With it, the client calls on behalf of that user (token exchange, RFC 8693). Tokens
  are cached per target and per user until shortly before they expire.
- `ArkOAuthClient.verify_agent_token(token)` is `verify_access_token` with the audience fixed to
  this client's own `client_id`.
- `agent_actors(payload)` reads the `act` chain, newest first.
- Flask: `add_ark_agent_api(app, prefix, ...)` and `ArkBearer(agent=True)` accept only tokens
  addressed to this agent. `current_ark.actors` is available on a bearer request, and
  `current_ark.agent_token(audience)` gets a token on behalf of the signed-in user.
- `ArkOAuthClient.agent_card_security(spec=None)` returns the security section for an A2A Agent
  Card.
- New exports: `agent_actors`, `TOKEN_EXCHANGE_GRANT`, `ACCESS_TOKEN_TYPE`.

## 2.4.1

No change to this package. It has the same code, API and dependencies as 2.4.0 and is published at
the family's version. In this release the provider, `Ark.oAuth.Oidc`, gains webhooks: an opt-in
module that a host turns on with `AddArkWebhooks()` and that delivers identity events (sign-ins,
tokens, user and client changes) to endpoints configured in its admin console.

There is nothing to do when you upgrade. The provider's endpoints, tokens and discovery document are
the same in 2.4.1 as in 2.4.0. This client therefore behaves the same against a 2.4.0 provider and a
2.4.1 one, and you can upgrade the two in either order. The requirements are unchanged: Python
`>=3.9` and `cryptography>=49.0.0` (`>=46.0.6` on Python 3.9.0/3.9.1). The built-in access-denied
page names `ark-oauth-client 2.4.1` in its footer.

## 2.4.0

No change to this package. It has the same code, API and dependencies as 2.3.0 and is published at
the family's version. In this release the provider, `Ark.oAuth.Oidc`, is built to hold 30,000
signed-in users and to run on more than one instance: its lookups use indexes, it keeps clients,
scopes and signing keys in memory for a short time, and its instances share one data-protection key
ring through the database.

There is nothing to do when you upgrade. The provider's endpoints, tokens and discovery document are
the same in 2.4.0 as in 2.3.0. This client therefore behaves the same against a 2.3.0 provider and a
2.4.0 one, and you can upgrade the two in either order. The requirements are unchanged: Python
`>=3.9` and `cryptography>=49.0.0` (`>=46.0.6` on Python 3.9.0/3.9.1). The built-in access-denied
page names `ark-oauth-client 2.4.0` in its footer.

## 2.3.0

No change to this package. It has the same code, API and dependencies as 2.2.1 and is published at
the family's version. In this release the .NET packages, `Ark.oAuth.Oidc` and `Ark.oAuth.Client`,
move to .NET 10 and EF Core 10.

There is nothing to do when you upgrade. The provider's endpoints, tokens and discovery document are
the same in 2.3.0 as in 2.2.x. This client therefore behaves the same against a 2.2.x provider and a
2.3.0 one, and you can upgrade the two in either order. The requirements are unchanged: Python
`>=3.9` and `cryptography>=49.0.0` (`>=46.0.6` on Python 3.9.0/3.9.1). The built-in access-denied
page names `ark-oauth-client 2.3.0` in its footer.

## 2.2.1

2.2.0 republished through the repository's release workflow. The published files differ from 2.2.0
only in the version number.

## 2.2.0

A security release, published with `Ark.oAuth.Oidc` 2.2.0. Upgrade the provider too. Its single
sign-on sessions from before the upgrade are not recognised, so every user signs in at the provider
once more.

**Behaviour change: the Flask session cookie is Secure by default**, as the README always said and
as the Node and .NET clients do. `ArkFlask` used to read `SESSION_COOKIE_SECURE`, but Flask presets
that key to `False`, so the cookie went out on plain http. Browsers keep a Secure cookie for
`http://localhost`, so local development is unaffected. Pass `cookie_secure=False` only for a
plain-http host that is not localhost.

**Fixed: the client-credentials cache ignored the secret.** Once a token was cached, a caller with
the right `client_id` and any secret was given it. A setup step that tested a secret could pass for
one the provider refuses. `ArkOAuthClient.client_credentials` and `ArkClientCredentials` key the
cache on a SHA-256 of the secret, so the cache holds no secret.

The Node port is now published on npm as `ark-oauth-client-node`. This package keeps its name.

## 2.0.11

`cryptography` is now required at a version clear of every published advisory. The floor was
`>=41.0`, which admitted releases with a Bleichenbacher timing oracle (CVE-2023-50782), missing EC
subgroup validation (CVE-2026-26007) and bundled vulnerable OpenSSL builds. It is now `>=49.0.0`, or
`>=46.0.6` on Python 3.9.0/3.9.1, which 49 does not support.

`ark_oauth_client.__version__` agrees with the package version again. It had stayed at `2.0.5`
through 2.0.8–2.0.10, so the access-denied page's footer named the wrong release.

Published alongside `Ark.oAuth.Oidc` and `Ark.oAuth.Client` 2.0.11. No API change.

## 2.0.5

The built-in access-denied page now names the library that drew it — `ark-oauth-client <version>`,
quietly at the foot of the card. On a shared browser that page is where a stuck user waits while
somebody else works out why the account is wrong, and answering "which version of the client is
this?" meant a `pip show` on a host the person asking cannot reach.

Published alongside `Ark.oAuth.Oidc` 2.0.5, whose admin console gained the same line in its footer,
and `Ark.oAuth.Client` 2.0.5, whose access-denied page gained it too. No API change: the string is
`ark_oauth_client.__version__`, and an application serving its own page
(`account_switch.serve_default_page = False`) is unaffected.

## 2.0.4

First release of the Python client, published alongside `Ark.oAuth.Client` 2.0.4 and
`ark-oauth-client` 2.0.1 for Node so the three halves carry the same version.

Feature parity with the .NET package:

* `add_ark_oidc_client(app, config)` — interactive sign-in for Flask. Authorization code + PKCE
  against the provider's discovery document: real `state` and `nonce` validation, JWKS rollover,
  silent refresh, and RP-initiated logout that revokes the refresh-token family first.
* `add_ark_oidc_api(app, prefix, …)` — bearer-token protection for an API, verified locally against
  the cached JWKS.
* Account switching on a shared browser, in full: `account_switch.require_ark_claims` moves the
  entitlement check to the callback so no session is written for an account that cannot use the
  application; the built-in access-denied page at `/ark/no-access` names the account and offers
  "Sign in as a different user" with `prompt=login`; `ark_switch_user()`,
  `ark_sign_out_everywhere()`, `ark_sign_out_locally()` and `ark_denied_account()`; and the
  `on_evaluate_access` / `on_access_denied` events for a rule or a page of your own. Every part is
  off or unchanged by default.
* The three non-browser services: `ArkSetupProbe` (configuration against live metadata),
  `ArkClientCredentials` (with caching and a redacted request form) and `ArkRegistration`
  (RFC 7591/7592).
* `ArkOAuthClient` — the whole protocol on its own, for CLIs, workers, Django and FastAPI. Adds the
  device grant (RFC 8628), pushed authorization requests (RFC 9126), introspection, revocation and
  `private_key_jwt` client authentication over what the .NET package exposes.
* `ArkAuthConfig.from_mapping` binds an existing `appsettings.json` unchanged, in either the C# or
  the Python spelling of every key.
* `ArkAuthContext`, `AUserInfo`, `AUser`, `AuthClientHelper`, `ArkJwt`, `ArkJson` and `PkceHelper`
  carry their .NET names.

Not carried over: the legacy cookie/bearer middleware. `use_legacy_flow` is accepted for
configuration parity, but the flow itself never validated `state` or `nonce` and derived its PKCE
verifier from a timestamp; it was a migration aid in the .NET package, not a supported
configuration, and there is nothing in Python to migrate from.

Requires Python 3.9+. One runtime dependency, `cryptography`, for signature verification; Flask is
an optional extra.
