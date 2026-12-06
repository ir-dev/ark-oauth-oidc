# Changelog

## Next release

- **`responseMode` is unset by default, and no `response_mode` is sent.** It used to default to
  `'query'` and send it. With none in the request, the provider uses the mode its operator
  registered for the client (console: Clients → the client → Policy → Sign-in answer), and `query`
  where none is registered, which is every provider before this release: nothing changes against an
  older one. The answer is read from the query string or the fragment, whichever it arrives in, and
  removed from the address bar as before. An app that sets `'query'` or `'fragment'` keeps sending
  it; the provider refuses a request that names a mode other than the registered one, and its
  description (`this client is registered for response_mode …; the request asked for ….`) is on the
  `ArkOAuthError`. `'form_post'` is still refused: it needs a server.
- **Why:** a firewall in front of an app can answer the callback
  `/signin-oidc?code=…&state=…&iss=https://…` with its own 403, because it reads `iss` as a link to
  another host. For a browser app the fix is the fragment, and an operator can now choose it for one
  client with no redeploy. README: *Behind a web application firewall*.
- **Ark Support.** The package carries the lexicon of known issues that the provider and every Ark
  client library share, and the matcher over it: `diagnose(text, { status, library, max })`,
  `formatReport(report, library)`, `skills()`, `skill(id)`, `lexiconVersion()`, from the package
  root and from the new entry point `ark-oauth-client-js/support`. Paste an error, a URL or a log
  line and get the cause and the fix. It is local and deterministic. There is no command and no
  network probe in this package: `ark-doctor` ships with the Node and Python clients.
- **`error.support`.** Every `ArkError` has it, `null` by default. When a sign-in callback or
  discovery fails with something the lexicon knows for certain, the client sets it to the match and
  logs one line with `console.warn`: `ark-support: <id>: <title>.` No error type, message or status
  changed. The lexicon is loaded for this with a dynamic `import()`, so a bundler puts it in a chunk
  of its own that a working sign-in never fetches; the single-file `dist/` builds carry it whole.
- `checkSetup()` reports `responseMode: 'provider decides'` when none is set, and holds the mode
  against the provider's `response_modes_supported` only when one is.
- `signinRedirect({ responseMode })` and `signinPopup({ responseMode })` now check the value as the
  setting is checked. `'form_post'` for one sign-in used to be sent to the provider, which then
  posted an answer no single-page app could receive; it is an `ArkConfigError` instead.
- Types: `responseMode` is `'query' | 'fragment' | null` in the options, the configuration and the
  transaction; `ArkError.support`; the support module's types in `types/support.d.ts`.

Upgrading: nothing to do, unless your code reads `ark.config.responseMode` or a transaction's
`responseMode` and expects `'query'` there. It is now `null` when the app set none.

The test stub registers a response mode per client as the provider does (it applies when the
request names none and refuses a different one) and answers `form_post` with a page that posts.

This package is also released with the provider's OpenID Connect conformance fixes
(`Ark.oAuth.Oidc`, same version) and was tested against them, this version and 2.4.9 alike, with a
plain page and the React sample: sign-in, refresh, UserInfo, `signoutRedirect()` with the ID token
and with `client_id` only, and the `prompt=login` account switch. What an application can see:

- **`updated_at` is a number** (seconds since the epoch) in the ID token and UserInfo; it was a date
  string. Code of yours that parses it as a date has to change.
- **The account switch no longer loops** at the provider's consent page for a user who had not
  consented yet (a provider fix; no change here).
- `signoutRedirect()` already sends `client_id` and the ID token it holds, so the provider's new
  sign-out error pages are not met in normal use. A return address that is not registered byte for
  byte now ends on an error page saying so (the user is still signed out).

The test stub now answers as the provider does: `updated_at` as a number, and RP-initiated logout
that redirects only to a registered address, on a verified hint (any age) or after confirmation.

## 2.4.9

- **The access check runs again with each token refresh.** With `accountSwitch.requireArkClaims` or
  `onEvaluateAccess`, an account that has lost its access becomes `denied` at the next refresh, with
  the way out, and its refresh token is revoked; `refresh()` then rejects with
  `ArkLoginRequiredError`. A rule that throws takes up no new access token and is asked again. It
  used to be asked at the callback only.

In this release the provider, `Ark.oAuth.Oidc`, is itself an MCP server, with which an agent sets it up
and administers it. The client and the provider can be upgraded in either order.

## 2.4.2

No change to this package. The provider and the three server-side clients gain agent-to-agent (A2A)
tokens in this release. A browser application is a public client and cannot be an agent, because
nothing authenticates it. Its back end is the agent, and it uses `ark-oauth-client-node`,
`ark-oauth-client` (Python) or `Ark.oAuth.Client` for that.

## 2.4.1

No change to this package. It has the same code, API and adapters as 2.4.0 and is published at the
family's version. In this release the provider, `Ark.oAuth.Oidc`, gains webhooks: an opt-in module
that a host turns on with `AddArkWebhooks()` and that delivers identity events (sign-ins, tokens,
user and client changes) to endpoints configured in its admin console.

There is nothing to do when you upgrade. The provider's endpoints, CORS behaviour, tokens and
discovery document are the same in 2.4.1 as in 2.4.0. This client therefore behaves the same against
a 2.4.0 provider and a 2.4.1 one, and you can upgrade the two in either order. There are still no
runtime dependencies, and the framework adapters keep the same peer ranges. `VERSION` reads
`2.4.1`. The CDN `<script>` example in the README now pins `@2.4.1`.

## 2.4.0

No change to this package. It has the same code, API and adapters as 2.3.0 and is published at the
family's version. In this release the provider, `Ark.oAuth.Oidc`, is built to hold 30,000
signed-in users and to run on more than one instance: its lookups use indexes, it keeps clients,
scopes and signing keys in memory for a short time, and its instances share one data-protection key
ring through the database.

There is nothing to do when you upgrade. The provider's endpoints, CORS behaviour, tokens and
discovery document are the same in 2.4.0 as in 2.3.0. This client therefore behaves the same against
a 2.3.0 provider and a 2.4.0 one, and you can upgrade the two in either order. There are still no
runtime dependencies, and the framework adapters keep the same peer ranges. `VERSION` reads
`2.4.0`. The CDN `<script>` example in the README now pins `@2.4.0`.

## 2.3.0

No change to this package. It has the same code, API and adapters as 2.2.1 and is published at the
family's version. In this release the .NET packages, `Ark.oAuth.Oidc` and `Ark.oAuth.Client`, move
to .NET 10 and EF Core 10.

There is nothing to do when you upgrade. The provider's endpoints, CORS behaviour, tokens and
discovery document are the same in 2.3.0 as in 2.2.x. This client therefore behaves the same against
a 2.2.x provider and a 2.3.0 one, and you can upgrade the two in either order. There are still no
runtime dependencies, and the framework adapters keep the same peer ranges. `VERSION` reads
`2.3.0`. The CDN `<script>` example in the README now pins `@2.3.0`.

## 2.2.1

2.2.0 republished through the repository's release workflow. The published files differ from 2.2.0
only in the version number.

## 2.2.0

No API change. Published at the family's version, with `Ark.oAuth.Oidc` 2.2.0, a security
release. Upgrade the provider too. Its single sign-on sessions from before the upgrade are not
recognised, so every user signs in at the provider once more.

The Node client this package mirrors is now published as `ark-oauth-client-node` (formerly
`ark-oauth-client`). The docs and the `ArkConfigError` message for a client secret in the browser
use the new name.

## 2.1.1

The first release of the browser client, at the version the .NET, Python and Node clients carry.
It is the fourth port in the family: the same names wherever the concepts are shared (`TokenSet`,
`ArkOAuthError`, `accountSwitch`, `ArkChallengeProperties`, `checkSetup()`), for single-page apps
that sign in from the browser.

**The client.** `ArkBrowserClient`, framework-agnostic, with no runtime dependencies.

* Authorization code + PKCE (S256) as a public client, by redirect or popup. `state` is per tab,
  single use and compared in constant time; `iss` is checked (RFC 9207).
* The ID token is verified in the browser with Web Crypto: signature (RS/PS/ES), issuer,
  audience, `azp`, times, `nonce`, `at_hash`, `c_hash`, `max_age`, and the same `sub` on refresh.
  JWKS rotation is followed, with a rate-limited refetch for an unknown `kid`.
* Rotating refresh tokens renew the session before expiry, or half-way through a short token's
  life. Ark revokes the whole family on a replay, so the client never presents a spent token:
  * refreshes are serialised across tabs (Web Locks) and across instances on one page, which
    re-read storage first;
  * a rotated token is stored before the response is validated;
  * a duplicated tab recognises a refresh token its twin has already redeemed, from hashes kept in
    localStorage.
* `fetch()` attaches the bearer token to the app's origin and `apiOrigins` only, and retries a 401
  once after a refresh.
* `signoutRedirect()` revokes and ends the provider session with `id_token_hint`, so there is no
  confirmation page. `signoutLocal()` ends only this app's session. Other tabs are signed out too.
* Account switching, off by default as in the other clients: `accountSwitch.requireArkClaims` and
  `requiredClaims` refuse an account at the callback without storing a token. `switchUser()`
  signs in with `prompt=login`. `renderAccessDenied()` draws the dead end, with CSP-safe DOM.
* `checkSetup()` proves CORS from the page: it fetches discovery and JWKS and sends a harmless
  token-endpoint probe.
* Safe to create during server-side rendering. Nothing touches `window` until `init()`.
  `isBrowser` tells the two apart. The Angular and Vue route guards cancel on the server instead
  of starting a sign-in, and the Angular one names the fix (`RenderMode.Client`) once.
* Configuration that a browser cannot use safely is refused when the client is created: a client
  secret, `private_key_jwt`, PAR, `form_post` and a plain-http authority. The error explains why.

**Adapters.**

* `ark-oauth-client-js/react`: `ArkProvider`, `useArk`, `useArkUser`, `RequireArk`,
  `ArkCallback`, `ArkAccessDenied`. React 18/19, StrictMode and SSR safe.
* `ark-oauth-client-js/next`: the React adapter plus `ArkNextProvider` (App Router navigation).
* `ark-oauth-client-js/vue`: `createArk` plugin, `useArk` composable and the `createArkGuard`
  router guard.
* `ark-oauth-client-js/angular`: `provideArk`, `injectArk` (signals), `arkAuthGuard`,
  `arkClaimsGuard`, `createArkGuard` and `arkInterceptor`. Angular 16+, no compilation step.
* `client.state` is a Svelte store. `subscribe` / `getSnapshot` serve every other framework.
* `dist/ark-oauth-client.global.min.js` provides `window.ArkOAuth` for a plain `<script>` tag.

**Server behaviour this client is built around**, all checked against `Ark.oAuth.Oidc`:

* CORS is granted on discovery, JWKS, token and userinfo only. Revocation is therefore sent
  `no-cors`, and PAR is unavailable.
* `/authorize` sends `frame-ancestors 'self'`, so renewal uses refresh tokens, not hidden iframes.
* `id_token_hint` is accepted past ID-token expiry, so sign-out keeps the last one.
