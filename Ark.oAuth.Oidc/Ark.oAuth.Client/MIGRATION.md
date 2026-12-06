<!--
  MIGRATION.md — Ark.oAuth.Client
  Audience: AI coding agents planning an upgrade. Facts from the .csproj release notes and source.
-->

# Ark.oAuth.Client — versions, compatibility & migration

## Current version

- **`2.4.1`** (`<Version>` in `Ark.oAuth.Client.csproj`), `net10.0`.
- Ships in lockstep with **`Ark.oAuth.Oidc 2.4.1`** — the client and server packages deliberately
  carry the **same version number**. Upgrade both together.
- **2.4.1 changes nothing in this package.** It is 2.4.0 published at the family's version,
  alongside the provider's opt-in webhooks module, which changes nothing on the wire.
- **2.4.0 changed nothing in this package.** It is 2.3.0 published at the family's version,
  alongside the provider's scale release, which changes nothing on the wire.
- **2.3.0 moved to .NET 10 (LTS); no API, option or behaviour change.** 2.2.1 is the last `net9.0`
  release (it is 2.2.0 republished, no code change), and .NET 9 left support on 2026-11-10.
  Retarget a `net9.0` app to `net10.0` before upgrading (restore fails with NU1202 otherwise). If
  the app pins `Microsoft.IdentityModel.*` itself, raise those pins to `8.23.0` or remove them.
  The provider changes nothing on the wire in 2.3.0, so app and provider upgrade in either order.
- The Python (`ark-oauth-client` / PyPI) and Node (`ark-oauth-client-node` / npm) clients are ports of
  this one and carry the same version; an integration translates almost line-for-line.

> **Version-number vs changelog note (flagged discrepancy):** the `PackageReleaseNotes` in the
> `.csproj` are written under the heading of the version a feature *landed in*. The heading
> **"2.1.0 — account switching on a shared browser"** names a version that was never published: the
> feature is present and compiled from 2.0.11 on (`Access/ArkAccountSwitch.cs` etc.), and is **off by
> default**. Treat the shipped assembly as the source of truth.

## Framework & dependency compatibility

| Requirement | Value |
|---|---|
| Target framework | `net10.0` (host app must be ASP.NET Core, `Microsoft.NET.Sdk.Web`); `net9.0` up to 2.2.1 |
| OIDC handler | `Microsoft.AspNetCore.Authentication.OpenIdConnect` |
| Bearer | `Microsoft.AspNetCore.Authentication.JwtBearer` |
| IdentityModel graph | **All on `8.23.0`** (`8.8.0` up to 2.2.1) — `JsonWebTokens`, `Protocols.OpenIdConnect`, `System.IdentityModel.Tokens.Jwt` |

**Hard rule:** keep the `Microsoft.IdentityModel.*` graph on one major/version. A mixed graph
(Protocols 7.x with Tokens 8.x) restores and compiles, then fails at the **first challenge** with
"Cannot redirect to the authorization endpoint, the configuration may be missing or invalid." The
package pins these as direct references so consumers inherit the aligned graph — do not override them
downward.

## Changelog (from the .csproj, newest first)

- **Next release**: the end-session request carries `client_id` (`OnRedirectToIdentityProviderForSignOut`), as the
  other ports' do. Without it, a sign-out with no saved ID token (*Sign out completely* on `/ark/no-access`, an
  expired app cookie) gets an error page (`client_id_required`) from the provider's next release instead of the
  confirmation page. A host that replaces that event sets `ctx.ProtocolMessage.ClientId` itself. Against an older
  provider the same sign-outs now return to the application after the confirmation page, where 2.4.9 stopped at the
  provider's signed-out page. Released with `Ark.oAuth.Oidc`'s OpenID Connect conformance fixes; upgrade in either
  order. One new option, `ResponseMode` (unset by default, or `query` / `form_post`). Unset, the request names no
  response mode, exactly as 2.4.9 behaved, so the provider decides: its operator can now choose *Form post* for the
  client in the console (**Sign-in answer**), which is the fix where a firewall in front of the application answers
  `/signin-oidc?…&iss=https://…` with a 403 ([TROUBLESHOOTING.md](TROUBLESHOOTING.md)), with no redeploy and on
  2.4.9 too. Set `ResponseMode` only to insist on a mode: it is then named on the request, and a provider whose
  client is registered for another refuses the sign-in. An application that worked around the 403 on 2.4.9 with
  `PostConfigure<OpenIdConnectOptions>` can keep the line or replace it with the setting; with both, the
  `PostConfigure` decides. New and additive: the support lexicon (`Ark.oAuth.Support.ArkSupport.Diagnose`,
  `ArkSetupModel.Diagnosis`, `ArkSupportProbes.ProbeCallbackAsync`), one warning in the log when a failed callback is
  a known issue (`ark-support: <id>: <title>.`), and `ArkSetupModel.ResponseMode` / `UnsupportedResponseMode`.
  Building this package from source now needs `agents/agent-002-support` beside it.
- **2.4.1**: no change to this package; the same code, API, options and dependencies as 2.4.0,
  published alongside `Ark.oAuth.Oidc` 2.4.1 (the provider's opt-in webhooks module). App and
  provider upgrade in either order.
- **2.4.0**: no change to this package; the same code, API, options and dependencies as 2.3.0,
  published alongside `Ark.oAuth.Oidc` 2.4.0 (the provider's scale release). App and provider
  upgrade in either order.
- **2.3.0 — .NET 10, alongside `Ark.oAuth.Oidc` 2.3.0.** Target framework `net9.0` → `net10.0`;
  `Microsoft.AspNetCore.Authentication.OpenIdConnect` / `JwtBearer` `8.0.15` → `10.0.15`;
  `Microsoft.IdentityModel.*` `8.8.0` → `8.23.0`. No API, option or behaviour change: ASP.NET Core
  10's 401/403 for API endpoints does not alter this package's flow, because challenges go to the
  OIDC handler and the access-denied redirect is the package's own handler.
- **2.2.1**: 2.2.0 republished through the release workflow; the files differ only in the version.
- **2.2.0 — security release**: `AddArkOidcApi` accepts only `typ: at+jwt` access tokens; the v1
  routes answer only with `UseLegacyFlow`. Full list in `<PackageReleaseNotes>`.
- **"2.1.0" — account switching on a shared browser** (present in 2.0.11): `AccountSwitch:RequireArkClaims`
  moves the entitlement check to the callback; a built-in `/ark/no-access` page offers "Sign in as a
  different user" (`prompt=login`) and replaces the framework's `/Account/AccessDenied` for `[Authorize]`
  403s; `HttpContext.ArkSwitchUserAsync`/`ArkSignOutEverywhereAsync`/`ArkSignOutLocallyAsync`;
  `ArkChallengeProperties.SwitchUser`; the `AddArkOidcClient(configuration, options)` overload with
  `ArkClientEvents` (`OnEvaluateAccess`, `OnAccessDenied`). **All off/unchanged by default** — an
  upgrade changes nothing except that a 403 now reaches an explanation instead of a 404.
- **2.0.3** — version alignment with `Ark.oAuth.Oidc 2.0.3`. No API change over 2.0.2. Note the server
  added back-channel logout; this package does **not** host the receiving endpoint (see below).
- **2.0.2 / 2.0.1** — version alignment + packaging fixes (icon + readme at the `.nupkg` root, SPDX
  license, symbol package). No API change.
- **2.0.0 — the standards release.** `AddArkOidcClient` now configures ASP.NET Core's OIDC + cookie
  handlers against discovery (real PKCE/`state`/`nonce`/JWKS rollover/silent refresh). `Authority` +
  `ClientId` are the only required settings. Added `AddArkOidcApi`, `ark_claims`→role projection,
  `GetArkAccessTokenAsync`/`WithArkTokenAsync`, and the `ArkSetupProbe`/`ArkClientCredentials`/
  `ArkRegistration` services. **Breaking:** the standard flow is the default; `UseLegacyFlow=true`
  keeps the old middleware while migrating.

## Migrating from the v1 client (pasted `rsaPublic` key)

The v1 client validated neither `state` nor `nonce`, used a custom callback route, and pasted a
base64 RSA public key into config. To migrate:

1. **Upgrade the package** to 2.x.
2. **(Optional, day one)** set `"ark_oauth_client": { "UseLegacyFlow": true }` to keep the old
   callback routes working while you register the standard ones. This preserves compilation
   (`UseArkOidcClient` still exists) but **does not validate `state`/`nonce`** and derives PKCE
   predictably — a migration aid only.
3. **Register the standard redirect URIs** on the provider: `https://<host>/signin-oidc` and
   `https://<host>/signout-callback-oidc` (byte-for-byte).
4. **Switch to the standard flow:** remove `UseLegacyFlow` (or set `false`). Delete legacy config
   (`RsaPublic`, `Issuer`, `Audience`, `RedirectUri`, `RouteKey`, `tenants`). Keep only `Authority`
   (`{BaseUrl}/{TenantId}`) and `ClientId` (+ `ClientSecret` for confidential clients).
5. **Remove any route at the callback path** and any code that copies a bearer token out of a cookie.
6. **Verify** with an `ArkSetupProbe` page and a real sign-in.

## `UseLegacyFlow` — what it is and is not

- **Is:** a bridge so an existing `Program.cs` compiles and its old callback routes keep working
  during a migration.
- **Is not:** a supported configuration. It skips `state`/`nonce` validation and derives its PKCE
  verifier from a timestamp. Never enable it for new code, and remove it as soon as the standard
  redirect URIs are registered.

## Interop with `Ark.oAuth.Oidc 2.0.3+` back-channel logout

The server can POST a signed `logout_token` to a client's `backchannel_logout_uri`. **This package
does not host that endpoint.** If you want the app's cookie dropped when the IdP session ends
elsewhere, register a `backchannel_logout_uri` and implement the endpoint yourself: validate the
posted token against the provider's JWKS (`typ: logout+jwt`, matching `iss`/`aud`, an `events` claim,
**no** `nonce`), sign out the session it names, and answer `200`/`204`. Register nothing and the app
is simply never notified (its prior behaviour).

## Deprecated / do-not-use

- `Ark.oAuth.Client.ClientController` (v1 callback controller).
- `AuthClientHelper` (legacy onboarding wrapper) — use the provider's provisioning API.
- Legacy `ArkAuthConfig` properties: `RsaPublic`, `Issuer`, `Audience`, `RedirectUri`,
  `RedirectRelative`, `AuthServerUrl`, `RouteKey`, `Domain`, `Suffix`, `tenants`.
