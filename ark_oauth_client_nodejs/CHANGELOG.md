# Changelog

## Next release

**The sign-in answer can arrive in a form post, and the provider's operator can decide that.** A
firewall in front of an application can refuse the callback
`/signin-oidc?code=…&state=…&iss=https://idp…` with its own 403: `iss` (RFC 9207) is a link to
another host, and ModSecurity's "Off-Domain Reference/Link" rule (OWASP CRS 931130) reads that as
remote file inclusion. The fix is `response_mode=form_post`, and from this release it needs no
redeploy: the operator sets the client's *Sign-in answer* to *Form post* in the provider's console.
See "Behind a web application firewall" in the README.

- **`responseMode` is unset by default, and unset sends no `response_mode`.** It used to default to
  `query` and send it. The provider now uses the mode registered for the client, and `query` where
  none is registered, which is every provider before this release, so nothing changes against an
  older server. An application that sets `responseMode` (`query`, `fragment` or `form_post`) sends
  exactly that, as before. `config.responseMode` is `null` when unset; code of yours that read
  `'query'` there has to change. The provider refuses a request that names a mode other than the
  registered one (`invalid_request: this client is registered for response_mode X; the request
  asked for Y.`), and that description reaches `onError` / `errorPath` like any other.
- **The callback accepts a GET or a POST, whatever the setting says, and relays a form post once.**
  The provider's page posts cross-site, and a browser sends no `SameSite=Lax` cookie with that, so
  the first POST cannot find the sign-in in progress. It is answered with a small page that posts
  the same values again from the application's own origin; the cookie comes with the second POST
  and every check (`state`, `iss`, nonce, PKCE, `max_age`) is made there. The page carries only
  `code`, `state`, `iss`, `error`, `error_description`, `error_uri` and `session_state`, escaped,
  posts to the callback's own path, and allows its one script by hash; a value over 4096 characters
  is not relayed. A POST that brings the cookie is handled at once, and one marked as relayed is
  never relayed again. The cookie is not loosened: it stays `SameSite=Lax`.
- **The start-up refusal is gone.** `responseMode: 'form_post'` with a `SameSite=Lax` cookie used to
  throw `responseMode 'form_post' needs cookie: { sameSite: 'None' … }`. It now starts and works.
  `SameSite=None; Secure` keeps working: the cookie then arrives with the first POST and nothing is
  relayed.
- A form post was read as empty behind Express 4's `express.json()`, which leaves `req.body = {}` on
  a request it does not parse. The form is now read unless a parser really consumed it. Checked
  under Express 4.22 and 5.3 with `express.json()` and `express.urlencoded()` in front.
- `checkSetup()` reports `responseMode` (`provider decides` when unset) and lists "the provider does
  not support response_mode X" only when one is set. `ArkAuthConfig.fromMapping` reads `ResponseMode`.

**Ark Support: what a sign-in error means, and how to fix it.** The package ships the lexicon of
known issues that the identity server and every Ark client library share, and a matcher over it:
no model, no network, the same answer in every language. See "When something goes wrong" in the README.

- **`ark-doctor`**, installed with the package: `npx ark-doctor "<what you saw>" [--status N]
  [--library L] [--json]`, `--list`, `--skill <id>`, and `probe-callback <redirect_uri> <issuer>`,
  which asks a callback whether something in front of it refuses a query string that links to the
  identity server (two GET requests; nothing is signed in). Exit code 0 found, 1 nothing matched,
  2 usage.
- **`support`** on the package root, and `ark-oauth-client-node/support`: `diagnose(text, { status,
  library, max })`, `skills()`, `skill(id)`, `formatReport(report, library)`, `lexiconVersion()` and
  `probeCallback(redirectUri, issuer)`. A report's field names are the lexicon's (`lexicon_version`,
  `looks_like`).
- **A failed sign-in callback or discovery names its known cause.** When the lexicon is sure of one,
  the error carries it as `error.support` (otherwise `null`), and one line goes to the new `logger`
  option (`console` by default, `null` for silence, at most once a minute per issue):
  `ark-support: <id>: <title>. Run: ark-doctor --skill <id>`. No error class, message, status or
  redirect changes.

The test stub answers as the provider does here too: a response mode registered per client, which
applies when the request names none and refuses a different one, and the form-post page.

**Also in this release: the provider's OpenID Connect conformance fixes** (`Ark.oAuth.Oidc`, same
version). They needed no change here. Before the changes above were made, this package and 2.4.9
alike were tested against them end to end: sign-in, refresh, UserInfo, sign-out with the ID token
and with `client_id` only, and the `prompt=login` account switch. What an application can see:

- **`updated_at` is a number** (seconds since the epoch) in the ID token, UserInfo and `req.ark.user`;
  it was a date string. The library passes it through either way. Code of yours that parses it as a
  date has to change.
- **The account switch no longer loops** at the provider's consent page for a user who had not
  consented yet (a provider fix; no change here).
- `/logout` and `endSessionUrl()` already send `client_id` and the ID token they hold, so the
  provider's new sign-out error pages are not met in normal use. A return address that is not
  registered byte for byte now ends on an error page saying so (HTTP 400; the user is still signed
  out). **Check which address yours is:** with no `postLogoutRedirectUri` configured, `/logout` sends
  `{origin}{returnTo}`, which is `{origin}/` by default (`defaultReturnTo`), and the sign-out path
  sends `{origin}{returnUrl}` (`homePath` when none). Register those exact addresses on the client,
  or set `postLogoutRedirectUri` and register that. The README's registration table now says so.

The test stub now answers as the provider does: `updated_at` as a number, and RP-initiated logout
that redirects only to a registered address, on a verified hint (any age) or after confirmation.

## 2.4.9

Security fixes. No API is removed or renamed and nothing has to be configured, but some requests that
used to pass are now refused:

- **An API that was given no `audience` now checks one.** `arkBearer` and `verifyAccessToken` expect
  the audience the provider publishes for the tenant's access tokens (`ark_access_token_audience`,
  published from this release of `Ark.oAuth.Oidc`). A token addressed to one agent (A2A) or one MCP
  endpoint used to be accepted by every such API. Against an older provider the audience is still not
  checked, but a token carrying `act` is refused. An explicit `audience` works as before.
- **The access check runs again with each token refresh.** With `requireArkClaims` or
  `onEvaluateAccess`, an account that has lost its access is signed out at the next refresh; a rule
  that throws there signs out too. It used to be asked at the callback only.
- **`/logout` asks before it acts on a request another site started** (`Sec-Fetch-Site: cross-site`):
  the answer is a page with a button. Links on the same site, typed addresses and bookmarks sign out
  straight away, as before. A cross-site POST is refused.
- **With refresh token rotation off, the refresh token is kept.** `refresh()` returns the one it was
  given when the provider sends none. A session used to lose it at the first refresh, and with it
  every later check of the account.
- **A session is not written back after it was ended.** A refreshed ID token about another user, or
  one that does not validate, ends the session. UserInfo about another subject is not merged.
- **A sign-in that is under way is kept for ten minutes**, not for a working day, so one that takes
  longer has to be started again.
- `verifyAgentToken` and `arkBearer({ agent: true })` require `typ: at+jwt` whatever
  `requireTypeHeader` says: the client's own ID tokens carry the same audience.

New: `refresh(token, { subject })`, `verifyIdToken(token, { subject })`.

In this release the provider, `Ark.oAuth.Oidc`, is itself an MCP server, with which an agent sets it up
and administers it. The client and the provider can be upgraded in either order.

## 2.4.2

Agent-to-agent (A2A). Additive: nothing existing changes, and nothing here is used until you call
it. It needs a provider that has A2A (`Ark.oAuth.Oidc`, same release).

- `client.agentToken({ audience, subjectToken, scopes })` returns a token addressed to another
  agent. Without `subjectToken` the client calls as itself (`client_credentials` with `audience`).
  With it, the client calls on behalf of that user (token exchange, RFC 8693). Tokens are cached per
  target and per user until shortly before they expire.
- `client.verifyAgentToken(token)` is `verifyAccessToken` with the audience fixed to this client's
  own `clientId`.
- `agentActors(payload)` reads the `act` chain, newest first.
- `arkBearer({ agent: true })` accepts only tokens addressed to this agent, and `req.ark.actors` is
  set on every bearer request. In an `arkExpress` app, `req.ark.agentToken(audience)` gets a token
  on behalf of the signed-in user.
- `client.agentCardSecurity({ spec })` returns the security section for an A2A Agent Card.
- New exports: `agentActors`, `TOKEN_EXCHANGE_GRANT`, `ACCESS_TOKEN_TYPE`. The type declarations
  cover all of the above.

## 2.4.1

No change to this package. It has the same code, API and options as 2.4.0 and is published at the
family's version. In this release the provider, `Ark.oAuth.Oidc`, gains webhooks: an opt-in module
that a host turns on with `AddArkWebhooks()` and that delivers identity events (sign-ins, tokens,
user and client changes) to endpoints configured in its admin console.

There is nothing to do when you upgrade. The provider's endpoints, tokens and discovery document are
the same in 2.4.1 as in 2.4.0. This client therefore behaves the same against a 2.4.0 provider and a
2.4.1 one, and you can upgrade the two in either order. The requirements are unchanged: Node 20 or
later, ESM, and no runtime dependencies. The built-in access-denied page names
`ark-oauth-client-node 2.4.1` in its footer.

## 2.4.0

No change to this package. It has the same code, API and options as 2.3.0 and is published at the
family's version. In this release the provider, `Ark.oAuth.Oidc`, is built to hold 30,000
signed-in users and to run on more than one instance: its lookups use indexes, it keeps clients,
scopes and signing keys in memory for a short time, and its instances share one data-protection key
ring through the database.

There is nothing to do when you upgrade. The provider's endpoints, tokens and discovery document are
the same in 2.4.0 as in 2.3.0. This client therefore behaves the same against a 2.3.0 provider and a
2.4.0 one, and you can upgrade the two in either order. The requirements are unchanged: Node 20 or
later, ESM, and no runtime dependencies. The built-in access-denied page names
`ark-oauth-client-node 2.4.0` in its footer.

## 2.3.0

No change to this package. It has the same code, API and options as 2.2.1 and is published at the
family's version. In this release the .NET packages, `Ark.oAuth.Oidc` and `Ark.oAuth.Client`, move
to .NET 10 and EF Core 10.

There is nothing to do when you upgrade. The provider's endpoints, tokens and discovery document are
the same in 2.3.0 as in 2.2.x. This client therefore behaves the same against a 2.2.x provider and a
2.3.0 one, and you can upgrade the two in either order. The requirements are unchanged: Node 20 or
later, ESM, and no runtime dependencies. The built-in access-denied page names
`ark-oauth-client-node 2.3.0` in its footer.

If you are still on the old package name, `ark-oauth-client` (up to 2.1.8), the move to this name is
described under 2.2.0 below.

## 2.2.1

2.2.0 republished through the repository's release workflow. The published files differ from 2.2.0
only in the version number.

## 2.2.0

**Renamed to `ark-oauth-client-node`.** Up to 2.1.8 this package was published as
`ark-oauth-client`. That name is deprecated and gets no further releases. The new name makes the
package distinct from the Python `ark-oauth-client` on PyPI and the browser `ark-oauth-client-js`.

```bash
npm uninstall ark-oauth-client
npm install ark-oauth-client-node
```

Then change the import specifier from `'ark-oauth-client'` to `'ark-oauth-client-node'`, and
`'ark-oauth-client/express'` to `'ark-oauth-client-node/express'`. There is no API change: the
same exports, options and types, and session data and the denial cookie are read as before.

The built-in access-denied page names the package in its footer as `ark-oauth-client-node 2.2.0`.

Published with `Ark.oAuth.Oidc` 2.2.0, a security release. Upgrade the provider too. Its single
sign-on sessions from before the upgrade are not recognised, so every user signs in at the provider
once more.

## 2.1.1

The first release of the Node client published to npm, at the version `Ark.oAuth.Client` and the
Python `ark-oauth-client` already carry. It catches up with 2.1.0 on both and fixes what a review
before publishing found.

**Account switching on a shared browser**, as in the .NET and Python 2.1.0 releases. Everything is
off or unchanged by default:

* `accountSwitch.requireArkClaims` moves the entitlement check to the callback. An account with no
  `ark_claims` for this client is refused before any session is written, and its refresh token is
  revoked.
* A built-in access-denied page at `/ark/no-access`. It names the signed-in account and offers
  "Sign in as a different user", which challenges with `prompt=login`, and "Sign out completely".
  It has no script, a strict CSP, and the library version in its footer. A browser that is signed
  in but lacks a guarded claim lands here instead of on a bare 403.
* `/ark/switch-user` and `/ark/sign-out` accept only a same-origin POST.
* `req.ark.switchUser()`, `signOutEverywhere()`, `signOutLocally()` and `deniedAccount()`, and
  `ArkChallengeProperties`. The `events.onEvaluateAccess` and `events.onAccessDenied` hooks let
  you supply your own rule or your own page. The denial cookie uses the Python client's format
  byte for byte.

**Also new**

* `ArkAuthConfig.fromMapping` binds an `appsettings.json` `ark_oauth_client` section unchanged, in
  C#, camel or snake spelling.
* `auth.checkSetup(req)` reports the redirect URI the request would really send. The report also
  names the tenant, admin console and integration page.
* `VERSION`, read from package.json.

**Fixed**

* A request that waited on another request's refresh kept the retired refresh token in its copy of
  the session. With any store that copies (Redis, a database), its next token read presented that
  token again, and the provider revoked the whole family. Every waiter now receives the rotated
  tokens, and a refresh re-reads the store first.
* A refresh that failed for a transient reason threw, which failed the request. It now keeps the
  session, and the next request tries again.
* `usePar` defaulted to `false`, which hid the tenant's `require_pushed_authorization_requests`.
* `extraAuthorizationParams` / `extra` could replace `state`, `nonce`, the PKCE challenge or the
  redirect URI. Protocol parameters now win.
* The client-credentials cache ignored the secret. A caller presenting a wrong secret was handed a
  token another caller had obtained with the right one.
* A bearer challenge copied error text, including a forged token's `kid`, into
  `WWW-Authenticate`. A CR/LF there made `setHeader` throw inside an async handler. That text is
  now escaped.
* `form_post` bodies are capped at 64 KiB, values are taken as strings only, and `state` is looked
  up as an own property.
* `trustProxy` honoured `X-Forwarded-Host` without `X-Forwarded-Proto`. It now needs both, as the
  Python client does.
* `responseMode: 'form_post'` with a `SameSite=Lax` cookie can never complete a sign-in. It is now
  refused at startup.
* Non-numeric `nbf`/`iat` claims, and token segments that are not JSON objects, are rejected.
  Before, they were skipped or surfaced as a `TypeError`.
* A provider error sent back without `state` was reported as "could not be matched to a request
  from this browser". The provider's own `error` and description are now shown. The error is
  displayed only; nothing is redeemed.
* The set of unknown `kid`s is bounded, and device-grant polling no longer leaks abort listeners.
* `refreshLeewaySeconds` now defaults to 120, the .NET and Python window.

Requires Node 20+. Still no runtime dependencies.
