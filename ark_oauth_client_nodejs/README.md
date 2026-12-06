# ark-oauth-client-node

The OAuth 2.1 / OpenID Connect client for **Node.js** applications talking to an
[ARK Identity Server](../README.md).

There is one URL to configure — the issuer, `{BaseUrl}/{TenantId}`. Endpoints, signing keys and
capabilities are read from the provider's discovery document, so the application does not have to
be redeployed when a key rotates or an endpoint moves.

No runtime dependencies. Everything is built on `node:crypto` and the global `fetch`.

```bash
npm install ark-oauth-client-node
```

> **Renamed in 2.2.0.** Up to 2.1.8 this package was published as `ark-oauth-client`, which is
> deprecated and gets no further releases. The API is unchanged: replace the dependency and change
> the import specifier from `'ark-oauth-client'` to `'ark-oauth-client-node'`
> (and `'ark-oauth-client/express'` to `'ark-oauth-client-node/express'`).

---

## Contents

- [Quick start](#quick-start)
- [What it implements](#what-it-implements)
- [Configuration](#configuration)
- [The middleware](#the-middleware)
- [Behind a web application firewall](#behind-a-web-application-firewall)
- [Account switching on a shared browser](#account-switching-on-a-shared-browser)
- [Loading appsettings.json](#loading-appsettingsjson)
- [Protecting an API](#protecting-an-api)
- [Agent-to-agent (A2A)](#agent-to-agent-a2a)
- [Sessions](#sessions)
- [Using the client directly](#using-the-client-directly)
- [Checking the setup](#checking-the-setup)
- [Errors](#errors)
- [Registering the client](#registering-the-client)
- [Security notes](#security-notes)
- [When something goes wrong](#when-something-goes-wrong)
- [Troubleshooting](#troubleshooting)
- [Development](#development)

---

## Quick start

```js
import express from 'express';
import { arkExpress } from 'ark-oauth-client-node';

const app = express();

const auth = arkExpress({
  authority: 'https://idp.example.com/my_idp',   // {BaseUrl}/{TenantId}
  clientId: 'my-app',
  clientSecret: process.env.ARK_CLIENT_SECRET,   // omit for public clients
  redirectUri: 'https://app.example.com/signin-oidc',
  postLogoutRedirectUri: 'https://app.example.com/',
  secret: process.env.ARK_SESSION_SECRET         // signs the session cookie
});

app.use(auth);                                    // serves /login, /signin-oidc and /logout

app.get('/', (req, res) => {
  res.send(req.ark.isAuthenticated ? `Hello ${req.ark.user.name}` : '<a href="/login">Sign in</a>');
});

app.get('/billing', auth.requireClaims('billing.admin'), (req, res) => res.send('billing'));

app.listen(3000);
```

That is the whole integration. Authorization code + PKCE, `state`, `nonce`, `iss`, `at_hash`,
JWKS rotation, silent token refresh and sign-out are handled underneath.

Runnable versions of this and every other flow are in [`examples/`](examples/) — `examples/web-app.js`
needs no dependencies at all.

---

## What it implements

| Specification | What the client does |
|---|---|
| OpenID Connect Discovery 1.0 | Reads and caches `/.well-known/openid-configuration`; verifies `issuer` matches the configured authority |
| RFC 8414 metadata | Falls back to the `oauth-authorization-server` spelling for other providers |
| Authorization code (RFC 6749) | The only interactive flow; implicit and hybrid are gone in OAuth 2.1 and are not offered |
| PKCE (RFC 7636) | Always sent, `S256` only, verifier from `crypto.randomBytes` |
| OpenID Connect Core 1.0 | ID token verification: signature, `iss`, `aud`, `azp`, `exp`, `nbf`, `iat`, `nonce`, `at_hash`, `c_hash`, `auth_time`/`max_age` |
| RFC 7517 JWKS | Cached, and refetched on an unseen `kid`, so a two-phase key rotation needs no restart |
| RFC 9068 access tokens | `typ: at+jwt` enforced, so an ID token cannot be presented to an API in its place |
| Refresh (RFC 6749 §6) | Rotation-aware, scope narrowing, one refresh per session at a time |
| Client credentials | With per-client-and-scope caching |
| Device grant (RFC 8628) | Polling that handles `authorization_pending` and `slow_down` |
| PAR (RFC 9126) | `usePar: true`, or automatically when the tenant requires it |
| Introspection (RFC 7662) | With client authentication |
| Revocation (RFC 7009) | Called on sign-out, so the refresh-token family really ends |
| RP-Initiated Logout 1.0 | `id_token_hint`, `post_logout_redirect_uri`, `state` |
| RFC 9207 `iss` | Checked on every authorization response |
| Dynamic registration (RFC 7591/7592) | Register, read and delete |
| Client authentication | `client_secret_basic`, `client_secret_post`, `private_key_jwt`, `none` |

Ark's per-user-per-client authorization claims (`ark_claims` in the access token) are surfaced as
`req.ark.claims`, and are what `requireClaims()` checks.

---

## Configuration

Only `authority` and `clientId` are required; `redirectUri` too for interactive sign-in.

| Option | Default | Meaning |
|---|---|---|
| `authority` | — | The issuer URL: `{BaseUrl}/{TenantId}` |
| `authServerUrl` + `tenantId` | — | Alternative to `authority`; joined for you, matching the .NET client's config shape |
| `clientId` | — | The client id registered with the tenant |
| `clientSecret` | `null` | Confidential clients only. Omit for SPA, native and CLI clients |
| `tokenEndpointAuthMethod` | derived | `client_secret_basic` when a secret is set, `private_key_jwt` when a key is, otherwise `none` |
| `privateKeyJwt` | `null` | `{ privateKey, kid, alg }` — PEM, JWK or `KeyObject` |
| `redirectUri` | — | Absolute, no fragment, `https` unless loopback. The server matches it **exactly** |
| `postLogoutRedirectUri` | — | Must also be registered |
| `scopes` | `openid profile email offline_access` | `offline_access` is what earns a refresh token |
| `audience` | `null` | Expected `aud` when verifying access tokens in an API. `null`: the one the provider publishes for the tenant |
| `usePar` | `false` | Push authorization parameters over the back channel |
| `responseMode` | unset | Unset: no `response_mode` is sent and the provider answers the way its operator registered for this client (`query` where nothing is registered). `query`, `fragment` or `form_post`: exactly that is sent. See [Behind a web application firewall](#behind-a-web-application-firewall) |
| `prompt`, `acrValues`, `extraAuthorizationParams` | — | Passed through to `/authorize` |
| `clockToleranceSeconds` | `60` | Leeway on `exp`, `nbf` and `iat` |
| `requireHttps` | `true` | Only ever `false` for local development |
| `requireTokenHashes` | `true` | Require `at_hash`/`c_hash`; Ark always sends them |
| `timeoutMs` | `10000` | Per-request timeout |
| `metadataTtlMs`, `jwksTtlMs` | `300000` | Cache lifetimes, matching the server's `max-age=300` |
| `jwksMinRefreshIntervalMs` | `10000` | How soon an unseen `kid` may trigger another JWKS fetch |
| `fetch` | global | Inject your own for tracing, proxies or tests |
| `logger` | `console` | Where a failure the support lexicon recognises is named, in one line (`logger.warn`). `null` for silence. See [When something goes wrong](#when-something-goes-wrong) |

Mistakes here are caught at construction, not at a user's sign-in: a `redirectUri` with a fragment,
a plain-http authority, `private_key_jwt` with no key, a `clientSecret` alongside
`tokenEndpointAuthMethod: 'none'`.

---

## The middleware

`arkExpress(options)` returns a plain Connect-style middleware. It works with Express, with
`@fastify/middie`, with `koa-connect`, and with a bare `http.createServer` — the package depends on
none of them.

It claims these paths and passes everything else through:

| Path | Purpose |
|---|---|
| `loginPath` (`/login`) | Starts a sign-in. `?returnTo=/somewhere` comes back to that page — same-origin paths only |
| `callbackPath` (path of `redirectUri`, else `/signin-oidc`) | Completes it. **Never add a route of your own here** |
| `logoutPath` (`/logout`) | Revokes the refresh token, destroys the session, clears the cookie, then redirects to the provider's `end_session_endpoint`. A link from another site gets a page that asks first |
| `/ark/no-access`, `/ark/switch-user`, `/ark/sign-out` | The access-denied page and its two POSTs — see [account switching](#account-switching-on-a-shared-browser) |

### `req.ark`

| Member | |
|---|---|
| `isAuthenticated` | |
| `user` | ID token claims, plus UserInfo when `fetchUserInfo: true` |
| `sub` | |
| `claims` | Ark authorization claims — **what to authorise on** |
| `scopes` | Granted scopes |
| `tokens` | The `TokenSet` |
| `await accessToken()` | The access token, renewed first if it is close to expiring |
| `await authorize(headers?)` | Returns headers with `Authorization: Bearer …` set, for a downstream call |
| `hasClaim(…)`, `hasScope(…)` | |
| `await login({ returnTo, prompt, loginHint })`, `await logout({ returnTo })` | Drive the flows from your own routes |
| `await switchUser({ returnUrl })` | Drop this session and challenge with `prompt=login` |
| `await signOutEverywhere()`, `await signOutLocally()` | Provider session too, or this application only |
| `deniedAccount()` | Who the last denial was about, for an access-denied page of your own |

Read the access token through `accessToken()` on every call rather than keeping it: it is renewed
underneath you, and the refresh token it was renewed with is retired the moment that happens.

### Guards

```js
app.get('/account',  auth.requireAuth(),                     handler);
app.get('/billing',  auth.requireClaims('billing.admin'),    handler);
app.get('/reports',  auth.requireScopes('reports.read'),     handler);
app.get('/admin',    auth.requireAuth({ claims: ['tenant.root'], scopes: ['admin'] }), handler);
```

An unauthenticated **browser** request is redirected to the login page with a `returnTo`. Anything
else — `fetch`, XHR, a mobile client — gets `401` with an RFC 6750 challenge, because redirecting a
background request to a sign-in page produces a CORS error rather than anything the caller can act
on. A signed-in user missing a claim gets `403`, never a redirect loop — for a browser, the
access-denied page with a way out; for anything else, an RFC 6750 `insufficient_scope` body.

### Middleware options

| Option | Default | |
|---|---|---|
| `secret` | — | **Required**, 16+ characters. Signs the session cookie. Same value on every instance |
| `client` | — | Reuse an existing `ArkOAuthClient` instead of configuring one here |
| `store` | `MemorySessionStore` | See [Sessions](#sessions) |
| `cookieName` | `ark_session` | |
| `cookie` | `{ httpOnly: true, secure: true, sameSite: 'Lax', path: '/' }` | `secure: false` only for local http |
| `sessionTtlSeconds` | `28800` | Matches the server's default session lifetime |
| `refreshLeewaySeconds` | `120` | Renew the access token this long before it expires — the .NET and Python window |
| `fetchUserInfo` | `false` | Also call `/userinfo` at sign-in and merge it into `req.ark.user` |
| `defaultReturnTo` | `/` | |
| `errorPath` | `null` | Where a failed sign-in lands, with `?auth_error=…`. Otherwise a plain 400 |
| `onError` | `null` | `(error, req, res, next)` — full control instead of `errorPath` |
| `trustProxy` | `true` | Honour `X-Forwarded-Proto` + `X-Forwarded-Host` (both, or neither) when deriving this app's own origin. Turn it off when nothing in front of the app sets them |
| `accountSwitch` | all off | See [below](#account-switching-on-a-shared-browser) |
| `events` | `{}` | `onEvaluateAccess`, `onAccessDenied` |

The callback takes the sign-in answer from the query string of a GET or from the form body of a
POST, whatever `responseMode` says. Nothing has to be configured for a form post, and the cookie
stays `SameSite=Lax`: see the next section.

---

## Behind a web application firewall

Every answer to a sign-in carries `iss`, the provider's address
([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)), so the callback is
`/signin-oidc?code=…&state=…&iss=https://idp.example.com/my_idp`. A firewall that takes a link to
another host in a query string for remote file inclusion (ModSecurity's "Off-Domain Reference/Link"
rule: OWASP CRS 931130 and the rule sets derived from it) answers that request with its own **403**,
before the application sees it. It happens only where the application and the provider are on
different hosts, never on localhost, and in every browser. The application logs nothing.

The fix is `response_mode=form_post`: the provider returns the same values in the body of a POST to
the same callback, which those rules do not read as a link. There are two ways to get it, and the
redirect URI stays the same in both:

- **From the provider's console, without redeploying anything.** The operator sets the client's
  *Sign-in answer* to *Form post* (Clients → the client → Policy). This library names no response
  mode unless you set one, so the provider's choice applies at the next sign-in.
- **From the application.** Set `responseMode: 'form_post'`. The provider refuses a request that
  names a mode other than the one registered for the client, so set this only where the client is
  registered for `form_post` or for nothing.

The alternative is to switch that one rule off for the application's host. Do not leave `iss` out
or rename it: it is what tells the application which provider answered.

**How the form post is received.** The provider's page posts to the callback from another site, and
a browser sends no `SameSite=Lax` cookie with such a request, so the session that holds the sign-in
in progress is not there yet. The callback answers that first POST with a small page ("Signing you
in…") that posts the same values again. The second POST comes from the application's own origin, the
cookie rides along, and the sign-in completes with every check a GET gets: `state`, `iss`, nonce,
PKCE. The page carries only the fields of a sign-in answer, escaped, under a Content-Security-Policy
that allows its one line of script by hash, and it has a **Continue** button for a browser in which
that script does not run. A cookie set to `SameSite=None; Secure` arrives with the first POST, and
then there is no relay. Earlier releases refused to start with `form_post` and a `Lax` cookie; that
refusal is gone.

Two things to know if the application has middleware of its own in front of `arkExpress`: a body
parser is fine (the form is read from `req.body` when one has parsed it), and a same-origin or CSRF
check has to let the callback path through, because the first POST is cross-site by design and the
relayed one carries `Origin: null` (the page is served with `Referrer-Policy: no-referrer`).

To find out whether a host has this problem, ask it: see
[When something goes wrong](#when-something-goes-wrong).

---

## Account switching on a shared browser

Single sign-on is browser-wide. Once one person has signed in anywhere, the provider's session
answers the authorize request of every other client in that browser: the next person opens this
application, is silently signed in **as the first person**, is told they have no access — and has no
way out, because the sign-in link returns to the same session and gives the same answer.

The fix is the same in all three Ark clients and, as there, **off by default**:

```js
const auth = arkExpress({
  authority, clientId, secret,
  accountSwitch: {
    requireArkClaims: true,          // refuse, at the callback, an account with no ark_claims here
    appDisplayName: 'Billing Portal',
    supportEmail: 'help@example.com'
  },
  events: {
    // Optional: your own entitlement rule, replacing the configured one.
    onEvaluateAccess: ({ arkClaims, allowedByConfiguration }) => allowedByConfiguration || arkClaims.includes('tenant.root'),
    // Optional: log it, or draw your own page (respond, or set denied.handled = true).
    onAccessDenied: (denied, req, res) => console.warn('access denied', denied.email, denied.reason)
  }
});
```

* **`requireArkClaims`** moves the entitlement check to the callback. An account the provider issued
  no `ark_claims` for is refused *before* the session is written — the browser never holds a session
  for somebody who cannot use the application — and its refresh token is revoked. `requiredClaims`
  narrows it to particular values. It is asked again with each token refresh, so an account that loses
  its access loses its session too. **Set `requiredClaims` in practice:** the Ark server issues the
  whole access-mapping list as `ark_claims`, identity names (`sub`, `email`, …) included, so a
  mapping with no authorization claim still satisfies "any `ark_claims`".
* **`/ark/no-access`** names the account that is signed in and offers **Sign in as a different user**,
  which challenges with `prompt=login` so the provider draws its sign-in form instead of answering
  from its session. It is a self-contained page — no script, a strict CSP,
  `ark-oauth-client-node <version>` in the footer. A guarded route a signed-in browser lacks a claim for lands here too.
* **`/ark/switch-user`** and **`/ark/sign-out`** accept only a same-origin `POST`. The return URL is
  kept to same-origin paths. `endProviderSessionOnSwitch: true` makes switching a full provider
  sign-out, for a kiosk.

| `accountSwitch` option | Default | |
|---|---|---|
| `enabled` | `true` | Serve the endpoints and send a browser's 403 to the page |
| `requireArkClaims` | `false` | The check that makes the case recoverable |
| `requiredClaims` | `[]` | At least one of these (case-insensitive); empty means any |
| `accessDeniedPath`, `switchUserPath`, `signOutPath` | `/ark/…` | Local paths only |
| `serveDefaultPage` | `true` | Off when `accessDeniedPath` is your own route; read `req.ark.deniedAccount()` there |
| `appDisplayName` | client id | |
| `showSignedInAccount`, `allowFullSignOut` | `true` | |
| `endProviderSessionOnSwitch` | `false` | |
| `prompt` | `login` | |
| `homePath` | `/` | Fallback for a missing or off-site return URL |
| `supportUrl`, `supportEmail` | — | Shown as "Need access?" on the page |

The account named on the page travels from the callback in a five-minute, `HttpOnly` cookie sealed
with AES-256-GCM under a key derived from `secret` — the Python client's format, byte for byte.

---

## Loading appsettings.json

An Ark application usually already has an `ark_oauth_client` section. `ArkAuthConfig.fromMapping`
reads it unchanged — C# (`ClientId`), camel or snake spellings, the whole file or just the section:

```js
import { readFileSync } from 'node:fs';
import { arkExpress, ArkAuthConfig } from 'ark-oauth-client-node';

const settings = JSON.parse(readFileSync('appsettings.json', 'utf8'));
app.use(arkExpress({ ...ArkAuthConfig.fromMapping(settings), secret: process.env.ARK_SESSION_SECRET }));
```

`Authority` (or `AuthServerUrl` + `TenantId`), `ClientId`, `ClientSecret`, `Scopes`, `CallbackPath`,
`ResponseMode`, `LoginPath`, `LogoutPath`, `AuthErrorPath`, `CookieName`, `RoleClaimType`,
`RequireHttpsMetadata`, `ExpireMins`, `PostLogoutRedirectUri` and `AccountSwitch` are read. The v1 keys (`RsaPublic`,
`Issuer`, `Tenants`, `RedirectUri`) are ignored on purpose: the redirect URI is derived from
`CallbackPath`, as the .NET handler does.

---

## Protecting an API

```js
import { arkBearer } from 'ark-oauth-client-node';

const bearer = arkBearer({
  authority: 'https://idp.example.com/my_idp',
  clientId: 'my-api'              // audience: '…' only to expect another one than the tenant's
});

app.use('/api', bearer);
app.get('/api/me', (req, res) => res.json({ sub: req.ark.sub, claims: req.ark.claims }));
app.get('/api/reports', bearer.require({ claims: ['reports.read'] }), handler);
```

Verification is local, against the cached JWKS, so a request costs no round trip to the identity
server. `optional: true` lets anonymous requests through with `req.ark.isAuthenticated === false`.

The expected audience is the one the provider publishes for this tenant's access tokens
(`ark_access_token_audience` in its metadata), so a token addressed to one agent or one MCP endpoint
is refused. `audience` replaces it. Against a provider that publishes none the audience is not
checked, but a token carrying `act` — one an agent holds on a user's behalf — is still refused. Every
client of a tenant shares that audience: authorise on `claims`, never on "the token is valid".

---

## Agent-to-agent (A2A)

When this application is an agent that calls other agents, or is called by them. An agent is an
ordinary confidential client; the agent being called lists its callers on its client record in the
provider's console, and a token is addressed to that one agent (`aud` is its client_id).

```js
import { ArkOAuthClient, arkBearer, agentActors } from 'ark-oauth-client-node';

const client = new ArkOAuthClient({ authority: 'https://idp.example.com/my_idp', clientId: 'agent-a', clientSecret });

// calling another agent
const asItself = await client.agentToken({ audience: 'agent-b' });                          // sub = agent-a
const forUser = await client.agentToken({ audience: 'agent-b', subjectToken: userToken });   // sub = the user, act = agent-a
const onBehalf = await req.ark.agentToken('agent-b');   // in an arkExpress app: for the signed-in user
await fetch(url, { headers: { authorization: `Bearer ${asItself.accessToken}` } });

// being called — accepts only tokens addressed to this agent's clientId
const agent = arkBearer({ authority: 'https://idp.example.com/my_idp', clientId: 'agent-b', clientSecret, agent: true });
app.post('/a2a/tasks', agent, agent.require({ claims: ['orders.read'] }), (req, res) =>
  res.json({ sub: req.ark.sub, actors: req.ark.actors }));   // newest first; [] when the caller acts as itself
```

Tokens are cached until shortly before they expire, per target and per user. The provider answers
`invalid_target` (an `ArkOAuthError`) until the target lists this client. Without the middleware,
`client.verifyAgentToken(token)` does the same check and `agentActors(payload)` reads the chain;
`client.agentCardSecurity()` returns the security section for an A2A Agent Card. The full guide —
setup, token contents, every refusal — is [A2A.md](https://github.com/ir-dev/ark-oauth-oidc/blob/main/Ark.oAuth.Oidc/Ark.oAuth.Oidc/A2A.md).

---

## Sessions

Tokens never reach the browser. The cookie carries an opaque session id and an HMAC over it;
the access token, refresh token and claims stay server-side in a store.

`MemorySessionStore` is the default and is fine for one process. Behind a load balancer, or across
a restart, supply a shared store — any object with these methods:

```js
const redisStore = {
  async get(id)                { const v = await redis.get(`ark:${id}`); return v ? JSON.parse(v) : null; },
  async set(id, data, ttl)     { await redis.set(`ark:${id}`, JSON.stringify(data), { EX: ttl }); },
  async destroy(id)            { await redis.del(`ark:${id}`); },
  async touch(id, ttl)         { await redis.expire(`ark:${id}`, ttl); }
};

const auth = arkExpress({ /* … */, store: redisStore });
```

One thing to know when you do. This server **rotates refresh tokens**, and presenting a retired one
is treated as theft of the whole family. Concurrent refreshes within a process are serialised for
you; across processes they are not, so a shared store should also carry a short lock around the
refresh if your traffic can put two requests for the same session on two instances at the same
instant.

---

## Using the client directly

For CLIs, workers, Fastify/Koa/Hapi, or any flow the middleware does not cover.

```js
import { ArkOAuthClient } from 'ark-oauth-client-node';

const client = new ArkOAuthClient({ authority, clientId, clientSecret, redirectUri });
```

### Authorization code by hand

```js
// 1. starting a sign-in
const tx = await client.createAuthorizationUrl({ returnTo: '/dashboard' });
// store tx (state, nonce, codeVerifier) server-side, keyed to this browser
redirect(tx.url);

// 2. on the callback
const tokens = await client.handleCallback(req.query, tx);
tokens.accessToken; tokens.idToken; tokens.refreshToken;
tokens.claims;        // validated ID token claims
tokens.arkClaims();   // Ark authorization claims
```

`state`, `nonce` and `codeVerifier` are the entire security of the flow. Keep them somewhere the
user cannot read or edit — a hidden form field or a plain cookie hands an attacker exactly the
three values the checks are made of.

### Refresh

```js
const next = await client.refresh(tokens.refreshToken);   // store what comes back: the old one is now dead
```

### Client credentials

```js
const token = await client.clientCredentials({ scopes: ['reports.read'] });   // cached until near expiry
```

### Device grant

```js
const authorization = await client.deviceAuthorization({ scopes: ['openid', 'profile'] });
console.log(`Go to ${authorization.verification_uri} and enter ${authorization.user_code}`);
const tokens = await client.pollDeviceToken(authorization);
```

### The rest

```js
await client.userInfo(accessToken);
await client.introspect(token, { tokenTypeHint: 'refresh_token' });
await client.revoke(refreshToken);
await client.endSessionUrl({ idTokenHint: tokens.idToken, state });
await client.verifyAccessToken(token, { scopes: ['reports.read'], arkClaims: ['billing.admin'] });
await client.verifyIdToken(idToken, { nonce });
await client.pushAuthorizationRequest(params);
await client.registerClient(metadata, initialAccessToken);
```

---

## Checking the setup

```js
const report = await client.checkSetup();
if (report.problems.length) console.warn(report.problems);

// Inside the app: the redirect URI this request would really send, and who is signed in.
app.get('/setup', async (req, res) => res.json(await auth.checkSetup(req)));
```

Pairs local configuration with the provider's live metadata and returns what does not line up:
a wrong port, a stopped provider, an issuer mismatch, a scope this client is not registered for, an
authentication method the tenant does not offer, PAR required but not enabled. Render it on a health
page, or run `node examples/setup-check.js` in CI. Without it, the first symptom of any of these is
`invalid_request` on a page a user is looking at.

`report.responseMode` is the `response_mode` this application sends, or `provider decides` when it
sends none. A mode the provider does not list is a problem only when one is set.

---

## Errors

Every error carries what is needed to decide what to do next, rather than a string to grep.

| Class | Meaning | Usual response |
|---|---|---|
| `ArkConfigError` | This application is misconfigured | Fix and redeploy; thrown at construction where possible |
| `ArkOAuthError` | The server refused. `.error` is the RFC 6749 code, `.status` the HTTP status, `.endpoint` the URL | Branch on `.error` |
| `ArkTokenError` | A token failed validation — signature, issuer, audience, expiry, `nonce`, `at_hash` | Never retry. The answer cannot be trusted |
| `ArkCallbackError` | The authorization response does not belong to a request this client started | Treat as CSRF or a mix-up attempt |
| `ArkNetworkError` | The call did not complete: refused, DNS, timeout | Retry with backoff |

```js
import { ArkOAuthError } from 'ark-oauth-client-node';

try {
  await client.refresh(token);
} catch (error) {
  if (error instanceof ArkOAuthError && error.error === 'invalid_grant') signInAgain();
  else throw error;
}
```

Every error also has `support`: the known issue it fits, when the support lexicon is sure of one,
otherwise `null`. See [When something goes wrong](#when-something-goes-wrong).

---

## Registering the client

In the admin console at `/{tenant}/admin`, or from the generated setup page at
`/{tenant}/oauth2/integrate/{client_id}`:

| Field | Value |
|---|---|
| Redirect URI | Exactly your `redirectUri`, e.g. `https://app.example.com/signin-oidc` |
| Post-logout redirect URI | Your `postLogoutRedirectUri`. Without one the address is built from the page the user returns to: register `{origin}/` (what `/logout` sends, from `defaultReturnTo`), plus `{origin}{returnTo}` for each `returnTo` you pass to `logout()` and `{origin}{returnUrl}` for each `returnUrl` posted to the sign-out path (`homePath`, `/`, when none) |
| Grant types | `authorization_code`, `refresh_token` |
| Scopes | `openid`, `profile`, `email`, `offline_access` |
| Auth method | `none` for a public client, `client_secret_basic` for a confidential one |

Then **give each user access to the client**. Ark maps users to clients explicitly, and without a
mapping sign-in fails in a way that looks exactly like a wrong password.

A server-side Node application needs nothing in the tenant's `CorsOrigins` — that list is for
browser clients redeeming their own codes.

---

## Security notes

- **Tokens never reach the browser.** The cookie is an opaque id plus a signature; it is `HttpOnly`,
  `Secure` and `SameSite=Lax`.
- **The session id is replaced at sign-in**, so an id planted before authentication is never the one
  that ends up authenticated.
- **`state` is compared in constant time**, and `iss` is checked on every authorization response.
- **A missing `nonce` or `at_hash` fails as hard as a wrong one.** Absence is the easiest check to
  skip and the easiest one to attack.
- **`alg: none` is refused**, and the accepted algorithms are decided before the token's own header
  is read.
- **JWKS refetching is rate-limited**, and a `kid` already known to be absent never triggers another
  fetch — otherwise a stream of forged tokens turns this client into a request amplifier pointed at
  your identity server.
- **`returnTo` accepts same-origin paths only**, so the login route cannot become an open redirect.
- **Sign-out revokes the refresh token** before ending the local session; so do switching accounts
  and a refused sign-in. `/logout` asks before it acts on a request another site started.
- **A refresh is shared, and its result reaches every waiting request.** With rotation on, a request
  left holding the retired refresh token would present it again and revoke the whole family. An
  answer that arrives after the session ended is dropped and revoked.
- **The access check is asked again with each refresh** (`requireArkClaims`, `onEvaluateAccess`).
- **Bodies are bounded and parameters are strings.** A callback or account form over 64 KiB is
  refused; `state` is looked up as an own property only.
- **A form-post answer is relayed, never trusted.** The relay page writes back only `code`, `state`,
  `iss`, `error`, `error_description`, `error_uri` and `session_state`, escaped, to the callback's own
  path, once. Its policy allows one script by hash and a form to this origin only. A value over 4096
  characters is not relayed. Every check is made on the second POST.
- **Error text never reaches a header unescaped.** A forged token's `kid` cannot inject a header or
  crash the process through a `WWW-Authenticate` challenge.
- **Extra authorization parameters cannot replace** `state`, `nonce`, the PKCE challenge or the
  redirect URI.

---

## When something goes wrong

The package ships **Ark Support**: a lexicon of known issues, each with how to recognise it, how to
confirm it and how to fix it, and a matcher over it. The same lexicon and the same rules are in the
identity server and in every other Ark client library, so the answer is the same wherever you ask.
There is no model and no network in it: paste what you saw and read the answer.

From a shell, with the 403 of the section above (the address from the address bar, and the status):

```bash
npx ark-doctor "https://app.example.com/signin-oidc?code=Cr6W5_2K&state=CfDJ8Kp&iss=https%3A%2F%2Fidp.example.com%2Fmy_idp" --status 403
```

```text
1. The sign-in callback gets a 403 from a firewall, because of iss in the query string [high] (callback-403-firewall-iss)
   Looks like: A missing claim, a missing access mapping or a stale session: the person has just signed in and is told they are forbidden.
   Cause: Every answer to a sign-in carries iss, the identity server's own address (RFC 9207). A web application firewall in front of the application takes a query-string value that is a link to another host for remote file inclusion (ModSecurity "Off-Domain Reference/Link", OWASP CRS 931130 and the rule sets derived from it) and answers with its own 403 before the application runs. It shows only where the application and the identity server are on different hosts.
   Confirm: Ask the application's host for a query string that links elsewhere, and for one that does not. Run: curl -i "https://{app}/?x=https://example.com"   then   curl -i "https://{app}/?x=example.com" Expect: 403 for the first, the application's own answer for the second
   Confirm: Send the callback values in a POST body. Run: curl -i -X POST -d "code=x&state=x&iss=https://{idp}/{tenant}" "https://{app}/signin-oidc" Expect: The application answers (a redirect to its error page), not the firewall
   Fix (operator): Have the identity server return the sign-in in a POST body for this client. No application is redeployed where its library accepts a form post without being told (see the settings).
      server: Console → Clients → the client → Policy → Sign-in answer: Form post (response_mode = form_post). MCP: client_update with response_mode.
   Fix (developer): Or ask for a form post from the application itself.
      node: responseMode: 'form_post'
   Fix (hosting): Or switch that one rule off for the application's host. Find its id in the firewall's log for a blocked /signin-oidc request.
   Avoid: Removing or renaming iss: it is what tells the application which identity server answered.
   Avoid: Turning the whole firewall off.
   Avoid: Looking for the cause in claims, the access mapping or cookies: the request never reaches the application.
   Docs: Ark.oAuth.Oidc/Ark.oAuth.Client/README.md, Ark.oAuth.Oidc/Ark.oAuth.Client/TROUBLESHOOTING.md
```

```
ark-doctor "<what you saw>" [--status N] [--library L] [--json]     text may also come from stdin
ark-doctor --list [--json]                                         every known issue: id and title
ark-doctor --skill <id> [--json]                                   one known issue in full
ark-doctor probe-callback <redirect_uri> <issuer> [--json]         is the callback behind such a firewall?
```

`--library` says where it was seen (`server`, `dotnet`, `python`, `node`, `browser`, `rust`) and
defaults to `node`. The exit code is 0 when something was found, 1 when nothing matched or the skill
is unknown, 2 when the command could not be read. `--json` prints the report and nothing else.

`probe-callback` settles the firewall question without anybody signing in. It asks the callback
twice, once with the issuer as a link in the query string and once with the same text without its
scheme, and compares the answers (two GET requests, redirects not followed, 10 seconds each):

```bash
npx ark-doctor probe-callback https://app.example.com/signin-oidc https://idp.example.com/my_idp
```

```text
Probe callback-query-url
   With a link in the query string: 403
   Without one: 302
   Blocked: yes
   Blocked: the callback answers 403 when the query string links to the identity server and 302 when it does not. Something in front of the application refuses the link, and every sign-in answer carries one (iss).
   Known issue: callback-403-firewall-iss. Run: ark-doctor --skill callback-403-firewall-iss
```

The same from code:

```js
import { support } from 'ark-oauth-client-node';          // or 'ark-oauth-client-node/support'

const report = support.diagnose(text, { status: 403, library: 'node' });   // { lexicon_version, matches: [...] }
console.log(support.formatReport(report, 'node'));

support.skills();                    // every known issue
support.skill('callback-403-firewall-iss');
support.lexiconVersion();            // { version, updated }
await support.probeCallback('https://app.example.com/signin-oidc', 'https://idp.example.com/my_idp');
```

A report's field names are the lexicon's own (`lexicon_version`, `looks_like`) in every language,
because it is JSON that people and agents pass from one tool to the next. `diagnose` does not
assume a library: name one to leave out the issues that cannot show there.

**The library does this for you where it already reports a failure.** When the sign-in callback or
discovery fails with something the lexicon is sure of, one line goes to `logger.warn` (`console` by
default; at most once a minute per issue):

```text
ark-support: response-mode-not-allowed-for-client: The application asks for one response mode and its registration requires another. Run: ark-doctor --skill response-mode-not-allowed-for-client
```

and the match is on the error as `error.support`, for an `onError` handler or an error page to
show. Nothing else about the failure changes: its class, message, status and redirect are what they
were.

---

## Troubleshooting

| Symptom | Cause |
|---|---|
| `redirect_uri does not match a registered value` | The registered value differs by a character — scheme, port, trailing slash. Matching is exact, with one carve-out for loopback ports |
| Sign-in fails as though the password were wrong | The user has no access mapping to this client |
| The next person at a shared browser is signed in as the previous one | SSO. Turn on `accountSwitch.requireArkClaims`; the access-denied page offers `prompt=login` |
| After signing in at the provider, `/signin-oidc?code=…&state=…&iss=https://…` answers **403** with the web server's own page; works on localhost; the application logs nothing | A web application firewall refuses a query string that links to another host, and `iss` is one. Have the operator set the client's *Sign-in answer* to *Form post*, or set `responseMode: 'form_post'`. Confirm with `npx ark-doctor probe-callback <redirect_uri> <issuer>`. See [Behind a web application firewall](#behind-a-web-application-firewall) |
| `invalid_request: this client is registered for response_mode X; the request asked for Y.` | The application names one response mode and the provider's registration requires another. Remove `responseMode` (the provider then decides), or set it to X |
| `responseMode 'form_post' needs cookie: { sameSite: 'None' … }` at startup | A release before the relay page. Upgrade: the refusal is gone and nothing has to be configured |
| `this sign-in could not be matched to a request from this browser` | The login expired (10 minutes), or the process restarted with the in-memory store |
| `invalid_grant` on the second refresh | A retired refresh token was presented; the family is revoked. Always store what a refresh returns |
| `the provider … identifies itself as '…'` | `authority` is not the issuer. It is `{BaseUrl}/{TenantId}`, tenant id included |
| `no key with kid '…' is published` | A token from a different provider — or a rotation more than `jwksMinRefreshIntervalMs` ago that has not been refetched yet |
| `unable to verify the first certificate` in development | The provider's development certificate is not trusted by Node. Trust it, or set `NODE_TLS_REJECT_UNAUTHORIZED=0` **locally only** |

---

## Development

```bash
npm test          # no install required
```

The suite runs against `test/stub-idp.js`, an in-process stand-in for the Ark server that mirrors
its wire behaviour: the same paths, RS256 with a `kid` and two keys across a rotation, `at+jwt`
access tokens carrying `ark_claims`, ID tokens with `at_hash`/`c_hash`, `iss` on the authorization
response, refresh-token rotation where a replay revokes the family, and RFC 6749 §5.2 error bodies.
It is useful in your own tests too.

**Requirements:** Node 20 or newer. ESM; on Node 22.12+ `require()` of this package works as well.

**License:** MIT.
