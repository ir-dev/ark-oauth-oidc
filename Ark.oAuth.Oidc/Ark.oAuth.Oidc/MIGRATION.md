<!--
  MIGRATION.md — Ark.oAuth.Oidc
  Audience: AI coding agents planning an upgrade. Facts from the .csproj release notes, migration
  scripts, and source.
-->

# Ark.oAuth.Oidc — versions, compatibility & migration

## Current version

- **`2.4.2`** (`<Version>` in `Ark.oAuth.Oidc.csproj`), `net10.0`, EF Core `10.0.x`.
- Ships in lockstep with **`Ark.oAuth.Client 2.4.2`** — deliberately the **same version number** —
  and with the Python, Node and browser clients at 2.4.2. Upgrade both .NET packages together.
- **2.4.1 adds webhooks, an opt-in module.** A host that does not call `AddArkWebhooks()` sees no
  change: no tables, no background work, no console link, and the module's routes answer 404.
  Endpoints, discovery, tokens, pages and existing configuration are as in 2.4.0, so every client
  that works with a 2.4.0 provider works with 2.4.1, and the four client packages are unchanged.
  See the 2.4.1 entry under "Behavioural changes by version" and `WEBHOOKS.md`.
- **2.4.0 is the scale release: built to hold 30,000 signed-in users and to run on more than one
  instance.** Endpoints, discovery, tokens, pages and existing configuration are as in 2.3.0, so
  every client that works with a 2.3.0 provider works with 2.4.0, and the four client packages are
  unchanged. The first start adds indexes to an existing database, and on PostgreSQL and MySQL the
  `data_protection_keys` table; see the 2.4.0 entry under "Behavioural changes by version".
- **2.3.0 moved to .NET 10 (LTS) and EF Core 10, and changed nothing else.** Endpoints, discovery,
  tokens, pages, configuration and schema are as in 2.2.1, so every client that works with a 2.2.x
  provider works with 2.3.0. 2.2.1 is the last `net9.0` release (it is 2.2.0 republished, no code
  change), and .NET 9 left support on 2026-11-10. Retarget a `net9.0` host to `net10.0` before
  upgrading (restore fails with NU1202 otherwise). The database needs nothing: a database built
  under EF Core 9 opens as it is.

> **Release-note headings:** the `PackageReleaseNotes` are headed by the version a change first
> shipped in, newest first, and every later release carries it, except that after 2.4.1 the entries
> for 2.0.3 and earlier are dropped (nuget.org takes 35,000 characters at most; 2.4.1 has them in
> full). Before 2.3.0 some entries were headed
> "Next release" or "Earlier"; they now carry the version that shipped them (2.0.14, 2.1.3, 2.1.6).
> Treat the shipped assembly and the schema scripts on disk as the source of truth.

## Framework, database & dependency compatibility

| Requirement | Value |
|---|---|
| Target framework | `net10.0` (host is ASP.NET Core, `Microsoft.NET.Sdk.Web`); `net9.0` up to 2.2.1 |
| ORM | EF Core `10.0.x`; `9.0.x` up to 2.2.1 |
| Databases | SQLite (default), MySQL, PostgreSQL — **SQL Server is not wired** |
| IdentityModel graph | pinned to `8.23.0`, `8.8.0` up to 2.2.1 (`JsonWebTokens`, `Protocols.OpenIdConnect`, `System.IdentityModel.Tokens.Jwt`) |

**SQL Server:** `Provider: "sqlserver"` falls through every branch of `ArkDataContext.OnConfiguring`
and leaves the context with no provider. It has never worked; do not select it.

**IdentityModel graph:** the framework's OpenID Connect handler asks for
`Microsoft.IdentityModel.Protocols.OpenIdConnect 8.19.2` while `JsonWebTokens` lifts
`Microsoft.IdentityModel.Tokens` to `8.23.0` (and up to 2.2.1, `MySql.Data` asked for Protocols
`7.5.0`). A split graph does not fail at restore or build — it fails at the **first OIDC challenge**
with a `MethodAccessException`/missing-method error naming neither package. The .csproj pins all
three to `8.23.0`; do not override it downward.

**Dependency change in 2.0.3 (present in 2.0.11):** `Ark.EfCore`, `Azure.Identity` and `BouncyCastle`
were removed. EF Core and the Sqlite/MySQL/PostgreSQL providers are now referenced directly.
Nothing in this package used a type from `Ark.EfCore`; it was only a carrier for EF packages (and was
dragging in a SQL Server provider stack this package cannot select).

## Schema scripts & the self-applying updater

Schema changes ship as numbered scripts and **run themselves on start-up** via `UseArkAuthData()` →
`ArkSchemaUpdater.Apply`, recorded in `ark_schema_history`. Only the SQLite scripts are embedded, so
after them, **on every provider**, the updater compares the EF entity model with the live database and
adds any table or column the model has and the database lacks (`ArkSchemaUpdater.AddMissingFromModel`,
audited as `schema_sync`). The DDL comes from the provider's own EF migrations SQL generator, so column
types are the ones `EnsureCreated` would choose; a missing table is created with its indexes, and an
index over an added column is created with it.

- **Strictly additive.** Nothing is dropped, renamed or retyped; a column the DB has and the model
  does not is left alone.
- **Existing rows get the entity's initialiser**, not the CLR default: `is_active`, `require_pkce`
  and `backchannel_logout_session_required` arrive `true`, lifetimes as `3600` etc. A NOT NULL
  column with no initialiser gets `''`/`0`/`false`.
- **One transaction** on PostgreSQL/SQLite, so a failure adds nothing; MySQL commits DDL per statement
  and the next start re-measures.
- **Packages up to 2.0.11 lacked this step.** On MySQL/PostgreSQL every new column reached the DB
  only as the first query selecting it failing, e.g. `42703: column c.backchannel_logout_session_required
  does not exist` from `ReconcileAdminConsoleClient`.

| Script | Version | Adds |
|---|---|---|
| `00003_sql.sql` | 2.0.0 | Protocol state tables, RFC 7591 metadata columns; seeds the scope catalogue; adopts each tenant's existing RSA key as its active signing key (`kid = tenant_id`) so already-issued tokens keep validating. Rewrites every client that holds no secret. |
| `00004_sql.sql` | 2.0.2 | `users.is_active` (one additive, defaulted column). |
| `00005_sql.sql` | 2.0.3 | `clients.backchannel_logout_uri`, `clients.backchannel_logout_session_required`, `sessions.browser_id`, and the `session_clients` table. All additive and defaulted. |

**Nothing is ever replayed.** A database predating the history table is *measured*, not replayed: each
script is checked against the live schema and one whose tables/columns are all present is recorded as
a **baseline** without executing. This matters because `00003` rewrites secret-less clients (right for
a 2.0.0 upgrade, wrong afterwards). A database created by `EnsureCreated` on this version records all
scripts and runs none.

**Skipping a script fails specifically:** without `00004` the entity carried `users.is_active` and the
table did not, so `/api/oauth/v1/user/list` answered a bare 500 and the console's Users grid came up
empty with nothing saying why.

Run/rollback one by hand: `POST /api/migration/v1/sql?action=up|down&name=00005_sql.sql` (reports
whether the script actually worked instead of always saying "executed"). Since 2.0.14 the
endpoint is off unless `ark_oauth_server:Management:AllowMigrationEndpoint` is `true`.

## Upgrade playbook

**SQLite:** upgrade the package and restart. `UseArkAuthData()` applies `00003`→`00005` as needed and
records them. Nothing to run by hand.

**MySQL / PostgreSQL:** upgrade the package and restart. The model sync adds whatever 00003/00004/00005
(and anything later) would have added. It does not replay 00003's data rewrite, and does not need to:
`IsPublicClient` already treats a secretless client as public, `ArkKeyService` adopts the tenant's
existing key as `kid = tenant_id` on first use, and `ReconcileScopeCatalogue`,
`ReconcileAdminConsoleClient` and `ReconcileMachineClient` fill in the built-in scopes, the standard
admin-console callback URLs, and a machine client on start-up. The DB login needs `CREATE`/`ALTER` on
its own tables for this; with a DDL-less login, apply the DDL yourself before the upgrade.

**Unblocking a PostgreSQL DB on 2.0.11 or earlier, without a redeploy.** 00004 + 00005 in the types
the model sync (and `EnsureCreated`) produce; every statement is idempotent. Restart the app after.

```sql
ALTER TABLE users    ADD COLUMN IF NOT EXISTS is_active boolean NOT NULL DEFAULT true;
ALTER TABLE clients  ADD COLUMN IF NOT EXISTS backchannel_logout_uri text NULL;
ALTER TABLE clients  ADD COLUMN IF NOT EXISTS backchannel_logout_session_required boolean NOT NULL DEFAULT true;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS browser_id text NULL;
CREATE TABLE IF NOT EXISTS session_clients (
    id         text NOT NULL CONSTRAINT "PK_session_clients" PRIMARY KEY,
    tenant_id  text NOT NULL,
    session_id text NOT NULL,
    client_id  text NOT NULL,
    subject    text NOT NULL,
    created_at timestamp with time zone NOT NULL
);
CREATE INDEX IF NOT EXISTS "IX_session_clients_session_id" ON session_clients (session_id);
CREATE INDEX IF NOT EXISTS "IX_sessions_browser_id" ON sessions (browser_id);
```

## Behavioural changes by version (from the .csproj notes)

- **Next release — OpenID Connect conformance fixes. Backward compatible; nothing to configure.**
  No Ark client package has to be upgraded, nothing new has to be set, and the one schema change is additive: a
  nullable column, `clients.response_mode`, which the start-up schema sync adds and the previous version ignores
  (checked: 2.4.9's code reads and saves clients over a database that has it, and leaves its value alone), so
  redeploying the previous version over the same database brings the old behaviour back. An application changes only if it parses
  `updated_at` as a date, sends a request object, or signs out to a `post_logout_redirect_uri` that is not registered
  byte for byte. Before upgrading, read **Before you upgrade** at the end of this entry: a key retirement, a host with
  no `BaseUrl` and an overridden consent view each need a look. Found by a run of the OpenID Foundation's conformance
  suite.
  - **POST to `/{tenant}/oauth2/authorize`** (OIDC Core §3.1.2.1): an authorization request sent as a form body is
    handled like a GET. It got an empty 400, because `[ValidateAntiForgeryToken]` refused it before it was read. The
    server's own sign-in, consent and deny forms (`ark_action`) are checked for their anti-forgery token by hand
    (`IAntiforgery`) and refused exactly as before; a POST without `ark_action` never signs anyone in or consents.
    Such a POST does not carry the `SameSite=Lax` session cookie when it comes from another site, so it gets the
    sign-in page, not single sign-on.
  - **`updated_at` is a JSON number**, seconds since the epoch (OIDC Core §5.1), in the ID token, UserInfo and the MCP
    `my_profile` tool. That includes the ID token from the v1 token endpoint (`/oauth/{tenant}/v1/token`, when the
    grant has `profile`) and UserInfo called with a v1 access token. It was the stored `yyyy-MM-ddTHH:mm:ss` string;
    a value that does not read as a date is now left out. Tokens issued before the upgrade carry the string until
    they expire, and an application session built from one (a .NET cookie principal, a Rust `ArkUser`) keeps it
    until that session ends, up to `ExpireMins` / `expire_mins` (480 minutes by default): for that long an
    application sees both types. No Ark client parses the claim; each passes it through.
  - **A `request` parameter (request object) gets `error=request_not_supported`** (OIDC Core §3.1.2.6) at the redirect
    URI, once the client and the redirect URI are validated (before that, the error page). It was ignored and the
    request ran on its plain parameters, while discovery said `request_parameter_supported: false`. The refusal goes
    back with the request's `response_mode` and `state`; where only the object carries them (OIDC Core §6.1 requires
    just `response_type` and `client_id` outside it), they are read from it, unverified, for that answer alone. A request object
    pushed through PAR is refused at `/authorize` the same way; PAR's own `request_uri` is unchanged.
    `ark_oauth_server:Compat:IgnoreRequestObject=true` restores the old behaviour while such an application is fixed.
    Audited as `authorize_request_object_refused` / `authorize_request_object_ignored`, naming the client only.
  - **Sign-out (`/{tenant}/oauth2/logout`, RP-Initiated Logout 1.0):**
    - A genuine `id_token_hint` is accepted whatever its age (the OP SHOULD accept expired hints). It was refused once
      older than its expiry plus `SessionLifetimeMinutes`, which put a confirmation page in front of the user.
      Signature and issuer are still checked; a key that has been retired is no longer published, so its hints fail.
    - A hint that is sent and does not verify (signature, issuer, retired key, malformed, or `aud` not the
      `client_id` the request names) gets an error page and is never redirected. It used to be treated as no hint.
      While an IdP session is live in that browser, the page has a **Sign out** button (POST, anti-forgery) that
      ends it and stays on the server, so an unverifiable hint never leaves a shared browser signed in. With no live
      session (a second sign-out, or one after the IdP session ended) there is no button: the page says there is
      nothing to sign out of, and the user is not sent back to the application either.
    - An unregistered `post_logout_redirect_uri` still ends the session, then shows "This sign-out return address is
      not registered for {application}. You are signed out." It showed the plain signed-out page. A Flask app set
      up by the Python package's earlier docs registered `/signout-callback-oidc` but sends `{origin}/` (and
      `{origin}{returnUrl}` from `/ark/sign-out`): register those addresses, or set `post_logout_redirect_uri` in
      the app. The package's `setup_model()` now reports the address it really sends. The Node package's `/logout`,
      given no `postLogoutRedirectUri`, sends `{origin}{returnTo}` (`{origin}/` by default, `defaultReturnTo`), and
      its sign-out path `{origin}{returnUrl}`: register those too. The Rust (axum) and browser packages send `{origin}/signout-callback-oidc`, as their docs say.
    - A `post_logout_redirect_uri` with neither `id_token_hint` nor `client_id` gets the error page (Sign out button
      only while a session is live): there is no client whose list it could be checked against. With `client_id`
      and no hint nothing changes (confirmation page, then the redirect). With no parameters at all nothing changes
      either.
    - **The new sign-out pages answer HTTP 400**, both the "couldn't verify" page and the "return address is not
      registered" page. The confirmation and signed-out pages still answer 200. A monitor, health probe or
      end-to-end test that expects 200 from `/oauth2/logout` will notice.
    - Error codes on the pages, also the `reason` of the audit lines `logout_refused` / `logout_return_refused`:
      `invalid_id_token_hint`, `id_token_hint_client_mismatch`, `client_id_required`,
      `post_logout_redirect_uri_not_registered`.
  - **The account switch no longer loops at the consent page.** `prompt=login` and `max_age` were applied again
    when the consent form was answered, because that form posts back to the request's own address, so the session
    the sign-in had just made was dropped: sign-in, consent, sign-in, for ever. It hit every client's `prompt=login`
    account switch on a user's first use of the application, and every switch to a client with `require_consent`
    (or with `AlwaysRequireConsent` on). They are now skipped only for the Allow / Deny answer to a consent page
    drawn straight after a sign-in in the same request: that page carries `ark_fresh`, a data-protected proof bound
    to the new session and to the URL the form posts to (the request, or its single-use `request_uri`), valid ten
    minutes. Every other consent answer, and the sign-in form, are treated exactly as before, so a sign-in form
    whose `ark_action` was edited to `consent` gets the sign-in page again: nobody at a browser answers a pushed
    (PAR) `prompt=login` request without signing in. A consent page shown to a session kept at arrival carries no
    proof, so a slow Allow past `max_age` asks for the sign-in again, as before. Deny now always reaches the
    application as `access_denied` (it drew the sign-in page under `prompt=login`, and issued a code where no
    consent turned out to be needed). The proof uses the data-protection key ring, shared by every instance.
  - **Sign-out pages and audit lines no longer repeat an unknown `client_id`.** The not-registered page names an
    application only when the `client_id` belongs to one ("this application" otherwise), and the `logout`,
    `logout_refused` and `logout_return_refused` audit lines record `(no such client)` for an unknown one: the
    request's text had reached the audit trail, which reads `key: value` facts out of the details.
  - The Python, Node, browser and Rust clients send `client_id` and, when they hold one, the hint, so they do not meet
    the new sign-out pages in normal use. **`Ark.oAuth.Client` up to 2.4.9 sends only the ID token it saved**: the
    stock OpenID Connect handler has no `client_id` at sign-out. Where it holds none (the library's own
    `/ark/no-access` page, *Sign out completely*; `/ark/sign-out` after the application cookie expired while the IdP
    session lives) it now gets the error page (`client_id_required`) and its Sign out button instead of the
    confirmation page. The end state is the same: signed out at the IdP, not sent back. `Ark.oAuth.Client` from this
    release names itself at sign-out (`OnRedirectToIdentityProviderForSignOut`), so it gets the confirmation page and
    the redirect back. It does so against older providers too, where 2.4.9 stopped at the signed-out page, so it can
    be upgraded before or after the server. An application on an older client can do the same in its own event
    handler: `ctx.ProtocolMessage.ClientId ??= ctx.Options.ClientId`.
  - `ArkTokenService.ValidateIdTokenHintAsync(token, tenant, issuer)` is new (no age limit); the overload with
    `maxAge` is kept for code that calls it.

  - **New: a response mode per client** (`clients.response_mode`; console → a client → Policy → *Sign-in answer*;
    `response_mode` on `client/upsert` and `provision/client`; MCP `client_update`). Empty, the default, is "the
    application decides" and nothing changes. With `form_post`, `query` or `fragment` registered, an authorization
    request that names no `response_mode` is answered in that mode, and one that names another gets
    `error=invalid_request` ("this client is registered for response_mode X; the request asked for Y"), returned in the
    registered mode. A save that does not carry the field leaves it alone, so an older console tab or script cannot
    clear it. For the whole server there is `Oidc:DefaultResponseMode` (`form_post`, or empty), which the
    Ark.WayMaker asks for as *Sign-in answer*: it applies after the request and the client's own setting, refuses
    nothing, and reaches only a client with a secret or a key at an http(s) redirect URI. Unset, nothing changes. It exists for one case above all: a firewall in front of an application that answers
    `/signin-oidc?code=…&iss=https://…` with its own 403, because it reads `iss` (RFC 9207) as a link to another site.
    Setting *Form post* moves the answer into a POST body with no application redeployed, for every version of
    `Ark.oAuth.Client` (the stock handler names no mode and reads a form post) and for the Python, Node and Rust
    clients from this release. **Their earlier versions, and the browser client's, always name `query`**: registering
    another mode refuses every sign-in to such an application until it is upgraded or its own setting agrees. A
    browser-only application gets *Fragment*, never *Form post*. Standards: a registered mode is extension client
    metadata (RFC 7591 §2), the same shape as OIDC's `default_max_age`; discovery is unchanged and `iss` is never
    dropped or renamed.
  - **New: Ark Support** (`Support/`, the lexicon and matcher of `agents/agent-002-support`, embedded in the assembly;
    anything that builds the server already needed `agents/` in its checkout). Console page `/{tenant}/admin/support`
    (operator), `POST /api/oauth/v1/support/diagnose` and `GET …/support/skills`, `/skills/{id}`, `/lexicon`, `/check`
    (management API authorisation), MCP tools `support_diagnose` and `support_skills`. Additive: no table, no setting,
    nothing at start-up, nothing on the request path. What is pasted is matched in memory and neither stored nor
    logged. A host that overrides `Views/Admin/_ConsoleHeader.cshtml` adds the Support link itself.

  **Before you upgrade** (no client version avoids these):

  - **Retire a rotated signing key only after the longest application session has passed**, not only the last
    token's lifetime: `ExpireMins` / `expire_mins` in the clients, 480 minutes by default. An application keeps the
    ID token for its whole session and sends it as the hint at sign-out. Once the key that signed it is retired, the
    hint no longer verifies and that sign-out ends on the "couldn't verify" page instead of returning to the
    application. The previous version ignored such a hint.
  - **A host with no `BaseUrl` takes its issuer from each request** (scheme and host). While those stay the same,
    sign-out behaves as before. If they change (a custom domain added, a forwarded-headers fix that turns `http` into
    `https`, `BaseUrl` set for the first time), the hints minted before the change no longer verify and get the
    "couldn't verify" page, where the previous version ignored them and asked for confirmation or sent the user back.
    Set `ark_oauth_server:BaseUrl` before upgrading, and change the public address only once the application
    sessions from before the change have ended.
  - **A host that overrides `Views/Oidc/Consent.cshtml`** keeps the account-switch loop until its form posts the
    `ark_fresh` field, as the packaged view does:
    `@if (!string.IsNullOrEmpty(Model.FreshSignIn)) { <input type="hidden" name="ark_fresh" value="@Model.FreshSignIn" /> }`.

  **If something broke after upgrading to this release:**

  | Symptom after upgrading | Change | Where to look / fix |
  |---|---|---|
  | A sign-in or consent form POST now gets a 400 | POST to `/authorize` (manual anti-forgery check) | `OidcAuthorizeController.AuthorizePost`: are the `ark_idp_csrf` cookie and the form token still sent? Same refusal as before the change |
  | A third-party application's POSTed authorization request shows the sign-in page instead of single sign-on | POST to `/authorize` (`SameSite=Lax` cookie, by design) | Expected; it got a 400 before |
  | An application fails to parse `updated_at`, or shows a large number | `updated_at` is epoch seconds | It is a number now (OIDC Core §5.1); fix the application's parsing |
  | An application gets `error=request_not_supported` | Request objects refused | It sends a `request` object; set `ark_oauth_server:Compat:IgnoreRequestObject=true` while it is fixed |
  | Users see "We couldn't verify that sign-out request" | Unverifiable `id_token_hint` (code `invalid_id_token_hint` / `id_token_hint_client_mismatch`) | Hint signature or issuer, a retired key, or `client_id` differs from the hint's `aud`; the Sign out button still ends the session |
  | `invalid_id_token_hint` for users who signed in before a key rotation | The old key was retired while application sessions still held ID tokens it signed | Keep a rotated key until the longest application session has passed (`ExpireMins` / `expire_mins`, 480 minutes by default). The users are signed out; it stops once those sessions end |
  | `invalid_id_token_hint` for everyone signed in before the IdP's public address changed | Host with no `BaseUrl`: the issuer follows the request's scheme and host, so hints minted under the old address fail | Set `ark_oauth_server:BaseUrl`. Hints minted since the change verify; the older ones stop arriving once those sessions end |
  | "We couldn't verify that sign-out request" with no Sign out button ("nothing to sign out of") | No IdP session was live in that browser (already signed out there) | Nothing to end; the user is not returned to the application. Fix the cause the error code names |
  | A user stays signed in at the IdP after sign-out | Sign-out error page done wrong | The error page must end the session on its button (shared-browser trap) |
  | A monitor or end-to-end test of sign-out now fails on HTTP 400 | The "couldn't verify" and "not registered" pages answer 400 by design | Expect 400 for those cases, or fix the request (send `client_id` and the hint; register the return address) |
  | After sign-out: "return address is not registered" | Unregistered `post_logout_redirect_uri` (code `post_logout_redirect_uri_not_registered`) | Register the exact `post_logout_redirect_uri` on the client, byte for byte |
  | Every sign-out from a Python (Flask) app ends on "return address is not registered" | The app was registered with `{origin}/signout-callback-oidc`, as the package's earlier docs said; it sends `{origin}/` | Register `{origin}/` (and `{origin}{returnUrl}` for each `returnUrl`), or set `post_logout_redirect_uri` and register that |
  | Sign-out from a Node (Express) app ends on "return address is not registered" | No `postLogoutRedirectUri` configured: `/logout` sends `{origin}{returnTo}` (`{origin}/` by default) | Register that address, or set `postLogoutRedirectUri` and register that |
  | Sign-out from a .NET application shows "We couldn't verify that sign-out request" (code `client_id_required`), typically from *Sign out completely* on `/ark/no-access` or after the app cookie expired | Return address with neither hint nor `client_id` | `Ark.oAuth.Client` up to 2.4.9 never sends `client_id` and had no ID token to send. Upgrade `Ark.oAuth.Client`, or set `ProtocolMessage.ClientId` in `OnRedirectToIdentityProviderForSignOut`. The Sign out button on the page still ends the session |
  | After the upgrade a user with `prompt=login` gets a code without typing a password | Account switch fix (should not happen) | Only a consent/deny answer carrying a valid `ark_fresh` (minted after a sign-in in that request, bound to session and URL, ten minutes) skips the reset. Check the data-protection key ring is the same on every instance; a plain GET can still be stripped of `prompt=login` by the browser, so the application checks `auth_time` |
  | After the upgrade the account switch asks for the password twice | `ark_fresh` did not verify on the consent answer (another instance with a different key ring, or more than ten minutes on the consent page) | Share the data-protection key ring (`ark_oauth_server:DataProtectionKeys`, or PostgreSQL/MySQL); otherwise sign in again |
  | The account switch still loops at the consent page on an upgraded server | The host overrides `Views/Oidc/Consent.cshtml`, and its form does not post `ark_fresh` | Add the hidden `ark_fresh` field (`Model.FreshSignIn`) to the overridden view, as in the packaged one |

- **2.4.9 — security. Upgrade promptly, and read the first item before you do.**
  - **A confidential client without a secret could be authenticated as.** Every release since 2.0 accepted one
    particular value for a client whose secret had never been set, above all the seeded `{tenant}_machine`
    client, which administers the server. Such a client is now always refused. On a server that has not been
    upgraded: **Clients → `{tenant}_machine` → Regenerate secret** closes it, for every client without a secret.
    Afterwards look in the audit trail for machine-client tokens nobody can account for; if there are any, rotate
    the signing key and reset the administrators' passwords.
  - The management API no longer returns a tenant's private signing key inside client and mapping rows.
  - The lockout holds for attempts sent in parallel: they take turns per account. Login ids over 320 characters and
    passwords over 1,024 are refused unread.
  - `/oauth/{tenant}/v1/token` refuses a client that has a credential (it cannot show it there). Only while an
    application registered with a secret is still on the v1 flow: `Oidc:AllowConfidentialClientsAtV1Token`. v1
    sign-in refuses an account whose password is waiting to be replaced.
  - A `code_verifier` for a code issued without a challenge is refused. A refresh drops scopes the client has lost.
    An approved device code counts for nothing once its session ended or its account lost access.
  - **Any password change ends that account's sessions and refresh tokens everywhere**, and tells the applications.
    Changing your own signs you out of the console. A console session also ends with its IdP session and at a
    factory reset or a replacing import. Operator authority is read from the database on every request.
  - **The setup code is asked for outside Development, on localhost too**, and in Development whenever the request
    carries an `X-Forwarded-*`, `X-Original-*`, `Forwarded` or `X-Real-IP` header. A server that has been configured
    never falls back into setup: unreadable or missing settings answer 503 `configuration_unavailable`. Setting it up
    again means moving the file away and restarting. An Ark.WayMaker-installed server whose database is empty does not seed
    an administrator with `DefaultPw`.
  - MCP: `ark.*`, `service_role` and the operator console's claims are refused for an account another tenant manages;
    other access to one needs `confirm` with that tenant's name, and making an existing account an administrator
    needs `confirm` with its username. Below tenant level a new account gets a one-time link, never a password.
    `service_role` is handed out by a tenant administrator or above. Tenant ids `host`, `mcp` and `v1` are refused.
  - Dynamic registration refuses a `client_id` found on a caller list or in `IntrospectionClients`. A deleted client
    leaves every caller list.
  - MySQL connections are made and saved with local file loading off; `OciConfigFile` and `Passfile` are refused.
  - The v1 console is operator-only. Claim keys may not contain `<`, `>`, quotes or control characters; stored ones
    stay but cannot be saved again. Console pages send security headers, the v2 pages a full content security policy.
    The IdP's and the console's cookies are `Secure` whenever `BaseUrl` is https. A cross-site link to the sign-out
    address asks first.
  - Audit text is capped (4,000 characters of details, 400 of the rest). Webhooks: an unknown shard answers 404, every
    failed attempt counts, a token endpoint's answer is read to 64 KB. Failed sign-in counters untouched for 30 days
    are removed by the clean-up job.
  - New data directories are 0700 and SQLite files 0600; existing ones are left as they are, so tighten those by hand.
  - Discovery publishes `ark_access_token_audience`; the client packages use it when no audience is configured, and so
    refuse tokens addressed to one agent or MCP endpoint.
- **2.4.9 — the server is an MCP server (`MCP.md`). On by default; nothing answers without a credential.**
  - New routes: `POST /ark-idp/mcp`, `/{tenant}/mcp`, `/{tenant}/mcp/{client_id}`; `GET …/server-card` and
    `…/config` beside each; `GET /.well-known/oauth-protected-resource/…`. `ark_oauth_server:Mcp:Enabled=false`
    removes them all. Only POST is mapped at an endpoint, so a host's own GET page at such a path stays its own.
  - `resource` is honoured on `/authorize`, PAR, device, refresh and `client_credentials` **only** when it names
    one of these endpoints. Every other value behaves as in 2.4.2.
  - New scopes `mcp.read`, `mcp.manage` (the second refused by provisioning and dynamic registration). A client
    registered for `client.register` may request both without being edited.
  - Schema: `auth_codes.resource`, `refresh_tokens.resource`, `device_codes.resource`, `users.home_tenant_id`,
    all nullable, added by the start-up sync. 2.4.2 opens the upgraded database. A save of a user row that does
    not carry `home_tenant_id` leaves it alone.
  - `{tenant}_machine` of a tenant other than the operator's now has a meaning: it administers that tenant over
    MCP. One exists only if somebody creates it (`tenant_create`, `tenant_machine_secret_reset`). The management
    API still admits the operator's machine client alone. Before upgrading, check that nobody registered a client
    of that name in another tenant for something else.
  - Bootstrap fix: a database holding only the webhook module's tables is now given the core schema.
  - The onboarding agent is part of the package (a second assembly in `lib/`, no new dependency). It does
    anything only on a server that is **not** configured: there the Ark.WayMaker's first page links to `/ark-agent`,
    and the host's log carries its start-up lines. A configured server registers no route for it, so a tenant
    or page of that name is untouched. `ark_onboarding_agent:Enabled=false` removes it; so does switching off
    the Ark.WayMaker, MCP or its host level. Set a server up with **one instance** running: the conversation is in
    that process and in `agent-state.json`, not shared.
  - Console: an **MCP** page for the operator, `/{tenant}/admin/mcp`, over `GET /api/oauth/v1/mcp/endpoints`.
  - Dependency: `Ark.Watch.Client` **0.1.6** (was 0.1.3), with `Ark.Watch.Core` 0.1.6. The client's code is unchanged
    since 0.1.1 (0.1.4 to 0.1.6 changed the Watch server only); `System.IO.Hashing` stays on 10.0.15. A host that
    pins `Ark.Watch.Client` or `Ark.Watch.Core` itself raises the pin to 0.1.6.
  - Setup link: `ark_oauth_server:Setup:AccessKey` (16+ characters) adds `POST /ark-idp/setup/api/code` and makes
    `/ark-idp/setup#key=<key>` open the Ark.WayMaker with the setup code filled in. With a key set, the setup code is
    derived from it instead of being random, and `setup-code.txt` is rewritten to match. `GET /ark-idp/setup/api/state`
    carries `setup_link`. A configured server, or one without the setting, behaves exactly as before.
    A host that overrides `Views/Admin/_ConsoleHeader.cshtml` has no link to it until it adds one
    (`ViewBag.McpEnabled`, `ViewBag.McpUrl`). The public documents beside an endpoint are now indented JSON.
  - Console: an **Audit trail** page for the operator, `/{tenant}/admin/audit`, that changes the audit trail's
    destination at run time, over `GET /api/oauth/v1/watch/settings`, `POST …/watch/test`, `POST …/watch/settings`
    and `POST …/watch/settings/remove`. Nothing changes until somebody saves there: configuration applies as before.
    - **Schema:** one table, `server_settings` (`name` key, `value`, `updated_at`, `updated_by`), added by the
      start-up sync on every provider; empty until a save. A database managed by hand needs it created
      (the model's DDL). 2.4.2 opens the upgraded database and ignores the table.
    - **Precedence:** a destination saved there replaces `ark_oauth_server:Watch` (settings file, appsettings,
      environment), apart from `SpoolDirectory`, on every instance, until it is removed on the page. Before this,
      an environment variable always won. **`ark_oauth_server:Watch:AllowConsoleChanges = false`** restores that:
      the page is read-only, the routes answer 403 and a saved destination is ignored. Set it on a deployment
      where the audit destination is a compliance control the operator must not change.
    - **Cost:** the instance that saves applies it at once; every instance reads one row at start-up and, while
      it records events, at most once per `Oidc:ReferenceCacheSeconds` (30 s, minimum 5), off the request path.
      `AllowConsoleChanges = false` removes those reads.
    - Every change is recorded (`audit_trail.update`, `.disable`, `.revert`) in the trail that stops, the one
      that starts and `audit_trace`, whatever `EnableLogTrace` says. `GET v1/watch/status` carries `source`.
    - Export, import and factory reset skip `server_settings`.
    - A host that overrides `Views/Admin/_ConsoleHeader.cshtml` has no link to the page until it adds one
      (`ViewBag.AuditUrl`, operator only).
  - No new dependency. **Upgrade action:** none.

- **2.4.2 — agent-to-agent (A2A) tokens; inert until an operator lists a caller.**
  A token can now be addressed to one client (`aud` = its client_id): the `client_credentials`
  grant with `audience` (the agent as itself), or `urn:ietf:params:oauth:grant-type:token-exchange`
  (RFC 8693, the agent on behalf of a user, with an `act` chain). Both are refused with
  `invalid_target` unless the target client lists the caller in `a2a_callers`, which is empty on
  every existing client. `GET {issuer}/a2a/agent-card-security` serves the security section of an
  A2A Agent Card. Options `Oidc:EnableA2A` (true), `A2ATokenLifetimeSeconds` (300),
  `A2AMaxDelegationDepth` (4). See `A2A.md`.
  - **Schema:** one nullable column, `clients.a2a_callers_`, added by the start-up schema sync on
    every provider. Nothing else. An older build runs against the upgraded database unchanged.
  - **Discovery** lists the token-exchange grant in `grant_types_supported`.
  - **Introspection** additionally answers for an A2A token when the caller is the agent it is
    addressed to or the client that obtained it. Every other answer is as before.
- **2.4.2 — agents are marked, and the audit trail can leave the server. Both optional.**
  - **`clients.is_agent`**, one more nullable column added by the schema sync: a label an operator
    sets ("This client is an agent" in the client drawer, `is_agent` on `client/upsert`). It grants
    nothing. Null on every existing client; a save that does not carry it leaves it alone.
  - **New package dependency: `Ark.Watch.Client` 0.1.3** (and its `Ark.Watch.Core`, which needs
    `System.IO.Hashing` 10.0.15). Nothing of it runs until `ark_oauth_server:Watch` has an
    `Endpoint` and an `ApiKey`; a host that sets neither is unchanged apart from two assemblies in
    its output. `AddArkOidcServer` now also calls `AddHttpContextAccessor()`.
  - **`ark_oauth_server:Watch`** (`Enabled`, `Endpoint`, `ApiKey`, `Application`, `Environment`,
    `SpoolDirectory`, `IncludeProtocolTrace`): sends the audit trail to an ARK-RAPID Watch node.
    The Ark.WayMaker has a step for it. See the README, "Audit trail".
  - **New rows in `audit_trace`.** A refused agent-token request (`a2a_refused`) and an introspected
    agent token (`a2a_introspect`) are now traced when `EnableLogTrace` is on; before, a refusal
    left no row. A change to an agent's caller list (`a2a_callers`) or mark (`a2a_agent`) is
    written whatever `EnableLogTrace` says, like an import or a reset.
  - **New management route:** `GET /api/oauth/v1/watch/status`.
  - **One behaviour change:** a `client_credentials` request carrying `audience` or `resource` used
    to have it ignored. It is still ignored when it names the tenant's own audience or the issuer;
    any other value is now an A2A request and is answered `invalid_target` unless it names an
    agent the caller may call. `Oidc:EnableA2A = false` restores the old behaviour entirely.
  - **Not affected:** authorization code, refresh, device, PAR, registration, userinfo, logout,
    the management API (an A2A token is refused there: wrong audience) and every existing token.
  - **Upgrade action:** none.

- **2.4.1 — webhooks, opt-in; nothing changes for a host that does not ask for them.**
  `builder.Services.AddArkWebhooks()` adds an operator-only Webhooks page to the console
  (`/{tenant}/admin/webhooks`), an API under `/api/oauth/v1/webhooks`, and a database-backed
  dispatcher on every instance. Events (sign-ins, token issuance and revocation, device approval,
  user, client and tenant changes, and the host's own through `IArkWebhookPublisher`) are stored,
  signed per Standard Webhooks, retried, dead-lettered and replayable. Each event hook is one call
  beside an existing audit line that does nothing unless the module is registered.
  - **Schema:** none in the IdP's own tables. With the module on, the next start creates two control
    tables, `ark_wh_endpoints` and `ark_wh_shards`, beside the IdP's schema; the shard tables an
    endpoint's plan needs are created when it is saved, in the IdP's database or one named under
    `ark_oauth_server:Webhooks:Databases`. The start-up schema sync, export/import and factory reset
    never touch `ark_wh_*`.
  - **Upgrade action:** none. To use webhooks, add the line and configure an endpoint; nothing is
    sent until one exists. Removing the line turns the module off; its tables stay until dropped.

- **2.4.0 — scale: 30,000 signed-in users, more than one instance; nothing changes on the wire.**
  Sign-in and token lookups ask for the stored value first and fall back to a `lower()` index
  instead of comparing `lower(column)` across the whole table. Tenants, clients, scopes and the
  signing key are kept in memory for `Oidc:ReferenceCacheSeconds` (30), and a confidential client's
  verified secret for `Oidc:ClientSecretCacheSeconds` (300); nothing about a user is cached, and
  nothing is refused on a cached copy. Password hashing is bounded by
  `Oidc:MaxConcurrentPasswordHashes` (0 = half the cores). The data-protection key ring is kept in
  the server's database on PostgreSQL and MySQL (`DataProtectionKeys: auto`). Failed sign-ins are
  counted atomically. The purge also removes refresh tokens whose session has ended. The audit
  trail is written in batches off the request path, and error rows, which were being discarded,
  are now written.
  - **Schema, applied by the first start:** the missing indexes on the hot paths (including
    `refresh_tokens.session_id` and the `expires_at` columns), never a unique index and never
    fatal; and the `data_protection_keys` table where the key ring moves into the database. It
    reads each table once, so allow that start longer on a database with millions of rows.
  - **Upgrade action:** none is required; every new setting has a default. The keys the machine
    was already using are copied into the database the first time, so the upgrade signs nobody
    out. A host that configures its own key storage (`PersistKeysTo…`) keeps it; `off` leaves the
    ring to the host, `database` moves it on SQLite too.
  - **What an operator will notice:** with more than one instance, a change that takes something
    away from a client, scope or tenant reaches the other instances within
    `ReferenceCacheSeconds`; set `0` to read the database every time. The audit table now receives
    the error rows it was missing, and with `EnableLogTrace` on a busy server writes several rows
    per sign-in; `Oidc:AuditRetentionDays` (0 = keep all) trims it. Nobody is turned away by the hashing limit unless `Oidc:MaxPasswordHashWaitSeconds` is set;
    then a sign-in that waits longer gets "the server is busy" (token endpoint: 503
    `temporarily_unavailable`) and is not counted as a failed attempt.
  - Settings and sizing: README → "Running at scale".
- **2.3.0 — .NET 10 and EF Core 10; no behaviour change.** Target framework `net9.0` → `net10.0`;
  EF Core / Sqlite `9.0.19` → `10.0.15`; `Npgsql.EntityFrameworkCore.PostgreSQL` `9.0.4` → `10.0.4`;
  `MySql.EntityFrameworkCore` `9.0.17` → `10.0.12` (MySql.Data 26.10.0, which no longer pulls
  IdentityModel 7.5.0); `Microsoft.AspNetCore.Authentication.OpenIdConnect` `9.0.10` → `10.0.15`;
  `Microsoft.IdentityModel.*` `8.8.0` → `8.23.0`.
  - **Upgrade action:** retarget the host to `net10.0` (SDK and runtime 10; container image
    `mcr.microsoft.com/dotnet/aspnet:10.0`), and raise any EF Core, EF provider,
    `Microsoft.AspNetCore.Authentication.*` or `Microsoft.IdentityModel.*` reference the host
    holds itself.
  - No schema change, no migration, no configuration change. A database created by 2.2.x opens as
    it is (checked on SQLite, PostgreSQL 16 and MySQL 8.4).
- **2.2.1**: 2.2.0 republished through the release workflow; the files differ only in the version.
- **2.2.0 — security release**, **2.1.6 — landing page after sign-in**, **2.1.3 — Ark.WayMaker and
  appearance picker**: see `<PackageReleaseNotes>` in the .csproj, which has them in full.

- **2.0.14 — management API authorization (breaking).**
  - `ManageController` and `ProvisionController` take the `ArkOperator` policy instead of a bare
    `[Authorize]`. Admitted: the operator's console session (`AdminUser:Username`, or an `admin` /
    `ark_admin` claim on the console mapping), or a bearer token issued to `{TenantId}_machine` with
    `client.register` (or an operator-approved token from a `Management:OperatorDeviceClients` client).
    Everyone else gets 401/403 JSON instead of a sign-in redirect.
  - **Upgrade action:** a console user who is not `AdminUser` and used the console's grids needs the
    `admin` claim on their mapping to `{TenantId}_client`, or every API call answers 403.
  - **Upgrade action for hosts that added their own bearer scheme** for the API (e.g. a policy scheme
    made the default, or JWT bearer with a client_id check): remove it. The package's schemes are
    `ArkManagement` and `ArkManagementBearer`; a host scheme of either name is a duplicate-scheme error on the first request.
  - New, optional `ark_oauth_server:Management`: `MachineClientSecret` (applied to the machine client
    on start-up; ≥ 16 characters or the bootstrap stops; while set the console refuses to regenerate
    that secret), `OperatorDeviceClients` (default empty), `AllowMigrationEndpoint` (default `false`).
  - `/api/migration` answers 404 unless `AllowMigrationEndpoint` is true.
  - `client.register` is refused when requested through `/provision/client` (`invalid_scope`) or
    `/oauth2/register` (`invalid_client_metadata`); an operator still grants it in the console.
  - No schema change.

- **2.0.14**, too: the operator's **Data** page (`/{tenant}/admin/data`) and API —
  full export (every table and column, optionally AES-256-GCM encrypted), analysed import with three
  modes (`replace`, `merge_skip`, `merge_overwrite`) and rule-based per-record exclusion, and factory
  reset to the first-run seed. **No schema change and no migration**; existing routes are unchanged.
  New optional settings under `ark_oauth_server:Admin:DataTools` (all default on). See API-GUIDE.md.
- **2.0.3** (present in 2.0.11): Back-Channel Logout 1.0 (signed `logout_token`, `typ: logout+jwt`,
  `sid`, no `nonce`); a down client cannot block sign-out (parallel, per-client timeout, logged not
  raised); clients notified because they *took part* (recorded via `session_clients`, not derived from
  live refresh tokens); browser-wide sign-out via the `ark_idp_bid` cookie; discovery corrected —
  `backchannel_logout_supported: true`, `frontchannel_logout_supported: false`; new `Oidc` settings
  (`EnableBackChannelLogout`, `BackChannelLogoutTimeoutSeconds`, `LogoutTokenLifetimeSeconds`,
  `SignOutAllBrowserSessions`, `SignOutAcrossTenants`); the trimmed dependency graph.
- **2.0.2**: one-call provisioning (`/provision/client`); two-level activation
  (`/activation/client`, `/activation/user`); sign-in says which level is off (after password
  verification, preserving anti-enumeration); self-applying schema updates; the console's
  Provisioning page (admin-only) with generated `curl`; client logos inlined as `data:` URIs; a live
  authorization-code+PKCE runner on the setup page; CSP `frame-ancestors 'self'`.
- **2.0.1**: maintenance/packaging (icon + readme at `.nupkg` root, SPDX license, symbol package). No
  API/protocol change.
- **2.0.0 — the standards release**: full protocol core (discovery, JWKS two-phase rotation, code+PKCE
  S256, refresh rotation, client credentials, device grant, PAR, introspection, revocation, dynamic
  registration, RP-initiated logout, RFC 9207); `at+jwt` access tokens (RFC 9068); codes/refresh
  tokens stored as SHA-256 (replay revokes the family); the admin console shipped inside the package
  at `/{tenant}/admin`.
  **Breaking:** the seeded admin account now comes from `ark_oauth_server:AdminUser` (no more
  compiled-in `admin`/`admin`); `Password` is required and a `<<placeholder>>` counts as unset.
  **Not supported:** implicit grant, hybrid flow, ROPC. The v1 `/oauth/{tenant}/v1/...` routes still
  work but delegate to the protocol core (single-use codes, PKCE verified). Existing DBs must run
  `00003`.

## Version immutability

Package versions are **immutable once pushed** on nuget.org (and PyPI/npm for the ports). Read the
checked-in runbook `nuget_deploy.txt` before publishing. Never commit a token, key or secret — this
repository is public, and a live signing key had to be purged from history once already.
