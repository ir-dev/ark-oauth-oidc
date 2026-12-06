<!--
  AI-PROMPT.md — Ark.oAuth.Oidc
  Audience: AI coding agents standing up / operating the identity provider.
  Source of truth: the C# in this directory. Do not add APIs, endpoints, or settings not listed here.
-->

# Ark.oAuth.Oidc — AI coding instructions

Compact, source-verified instructions for an AI coding agent hosting or operating the
**`Ark.oAuth.Oidc`** NuGet package (the identity provider / authorization server). Task recipes are in
[`AI-RECIPES.md`](AI-RECIPES.md); the full endpoint/API surface is in [`API-GUIDE.md`](API-GUIDE.md);
failures in [`TROUBLESHOOTING.md`](TROUBLESHOOTING.md); upgrades in [`MIGRATION.md`](MIGRATION.md).

## 1. Library identity

| | |
|---|---|
| **Package** | `Ark.oAuth.Oidc` (nuget.org) |
| **Current version** | `2.4.1` (moves in lockstep with `Ark.oAuth.Client`) |
| **Root namespace** | `Ark.oAuth.Oidc`. Host also uses `Ark.oAuth` for the client extension. |
| **Target framework** | `net10.0` (`net9.0` up to 2.2.1) |
| **Purpose** | A self-contained OAuth 2.1 / OpenID Connect **provider** (IdP) for ASP.NET Core. Add two lines to `Program.cs`; standard OIDC clients configure themselves from discovery. |
| **Problem solved** | Run your own multi-tenant IdP without stitching together a protocol stack. Ships sign-in, consent, device and admin UI. |
| **Multi-tenancy** | The protocol is multi-tenant (issuer = `{BaseUrl}/{TenantId}`). **Administration is not** — one operator tenant administers all. |
| **Databases** | SQLite (default), MySQL, PostgreSQL. (SQL Server is *not* wired — do not select `Provider: "sqlserver"`.) |
| **Config section** | `ark_oauth_server` (+ `ConnectionStrings:ArkAuthConnection`) |

**Key dependencies:** EF Core `10.0.x` (+ Sqlite/MySQL/PostgreSQL providers), `Microsoft.IdentityModel.*`
`8.23.0` (kept on one version deliberately — see anti-patterns), `ark.net.util`.

## 2. AI usage instructions

```text
When using Ark.oAuth.Oidc:
1. The host wiring is ONE of two shapes:
   a) Zero-config (new IdPs): builder.AddArkIdp(); ... app.UseArkIdp();  Nothing else. Started with no
      TenantId / connection string, every request goes to the Ark.WayMaker at /ark-idp/setup, which
      writes ark-idp-data/settings.json, seeds the DB and makes the same process the IdP (no restart).
      The console's sign-in (cookie + OIDC to itself) is built in. Do NOT also add AddArkOidcClient.
   b) Configured: AddArkOidcServer(env) + AddArkOidcClient(configuration) (the admin console is itself
      a client); then in the pipeline, in ORDER:
        UseRouting(); UseArkOidcCors(); UseArkAuthData(); UseArkOidcClient();
        UseAuthentication(); UseAuthorization();  then MapControllerRoute.
   A host with TenantId + ConnectionStrings:ArkAuthConnection set never sees the Ark.WayMaker (either shape).
2. Configure via "ark_oauth_server" (or let the Ark.WayMaker write it). Only TenantId + BaseUrl (+ a
   connection string) are structurally required; AdminUser:Password (or DefaultPw) is required to seed. Everything under Oidc has defaults.
3. Do NOT hard-code endpoint URLs into clients. Clients read {BaseUrl}/{TenantId}/.well-known/
   openid-configuration. The issuer is {BaseUrl}/{TenantId}.
4. Do NOT invent endpoints, settings, or management routes. Read the source (Code/ArkExtn.cs,
   Model/ArkModel.cs, Protocol/ArkOidcEndpoints.cs, Endpoints/*, Api/*).
5. Provisioning a new app = ONE call: POST /api/oauth/v1/provision/client. It creates the client,
   registers redirect URIs, creates/reuses the user, AND adds the user-client access mapping (the
   step people forget). Prefer it over four manual steps.
6. Secrets: AdminUser:Password has NO safe default (never "admin"/"admin"). The machine client is
   seeded WITHOUT a secret and cannot mint tokens until an operator regenerates one.
7. Signing keys are generated in-process on first run and rotate via JWKS (two-phase). Nothing needs
   redeploying on rotation.
8. Schema updates self-apply on start-up on every provider: SQLite scripts, then any table/column the
   entity model has and the DB lacks (additive only). The DB login needs CREATE/ALTER on its tables.
9. Preserve OAuth 2.1 posture: PKCE S256 is required for public clients; implicit, hybrid and ROPC
   are deliberately unsupported. Do not try to re-enable them.
10. Point the admin console's Sign out at your OWN route (ark_oauth_server:Admin:SignOutUrl) that
    drops the host cookie AND the OIDC scheme.
11. Ark.WayMaker in a container or behind any proxy (Docker, Azure App Service, Kubernetes, nginx):
    - The setup code is ALWAYS required there (only a Development server at unproxied loopback goes without). It is in the
      container log (docker logs / az webapp log tail / Portal Log stream), written once per start,
      and in {DataPath}/setup-code.txt until setup is finished.
    - BEFORE the first start, set ark_oauth_server__Setup__DataPath to persistent storage. The
      default (ark-idp-data under the content root) is the container's own filesystem: the next
      restart loses settings.json and the Ark.WayMaker comes back. App Service: DataPath under /home, plus
      WEBSITES_ENABLE_APP_SERVICE_STORAGE=true.
    - App Service ends TLS in front of the container: set ASPNETCORE_FORWARDEDHEADERS_ENABLED=true,
      or the public URL pre-fills as http:// and the console callback fails redirect_uri matching.
    - One instance until setup is finished; each instance holds its own code.
    - A pipeline-deployed slot should skip the Ark.WayMaker: TenantId, BaseUrl, connection string and
      AdminUser:Password as app settings. Recipe 14 in AI-RECIPES.md has the commands.
12. When something fails (a sign-in, a callback, a token call, a deployment), diagnose before changing
    anything: give what was seen, word for word, to the support lexicon. On a running server: the
    MCP tool support_diagnose, POST /api/oauth/v1/support/diagnose, or the console's Support page.
    In code: Ark.oAuth.Oidc.Support.ArkSupport.Diagnose(text, status, "server"). Each match has the
    cause, confirm steps, the fix and who makes it (developer / operator / hosting). Confirm first.
    Never apply anything under "avoid". An empty answer means nothing known fits: do not invent one.
13. How a sign-in is answered is a client setting: clients.response_mode ("Sign-in answer" in the
    console; response_mode on client/upsert; MCP client_update). Empty = the application decides.
    form_post is the fix for an application behind a firewall that answers
    /signin-oidc?...&iss=https://... with its own 403; fragment for a browser-only application.
    A request that names another mode is refused, never silently changed. Never remove or rename iss.
    For every application at once: Oidc:DefaultResponseMode=form_post (the Ark.WayMaker's "Sign-in
    answer"; setup tools: protocol.default_response_mode). It applies after the request and the
    client's own setting, refuses nothing, and reaches only clients with a secret or a key.
```

## 3. Capability map

```text
Host bootstrap
 ├── Purpose        Turn an ASP.NET Core app into the IdP; create/seed/upgrade the database
 ├── Namespace      Ark.oAuth.Oidc
 ├── Entry points   builder.AddArkIdp() + app.UseArkIdp()  (zero-config: Ark.WayMaker + console sign-in + pipeline)
 │                  services.AddArkOidcServer(IWebHostEnvironment)
 │                  app.UseArkAuthData()  (Ark.WayMaker if unconfigured, then one-time DB bootstrap, latched)
 │                  app.UseArkOidcCors()  (only if SPA clients call token/userinfo)
 ├── Config         ark_oauth_server: TenantId, BaseUrl, BasePath, Provider, DefaultPw,
 │                  UserPasswordMode, AdminUser{Username,Password,Name}, Admin{SignOutUrl,LandingUrl},
 │                  Oidc{...}, EmailConfig{...}, ShowPoweredBy, Setup{Enabled,RequireToken,DataPath};
 │                  ConnectionStrings:ArkAuthConnection
 └── Anti-patterns  Provider "sqlserver"; running requests before UseArkAuthData; seeding with a
                    <<placeholder>> password

OAuth 2.1 / OIDC protocol core  (endpoints under the issuer {BaseUrl}/{TenantId})
 ├── Discovery      /.well-known/openid-configuration  (+ /oauth-authorization-server, RFC 8414)
 ├── JWKS           /.well-known/jwks.json             (two-phase key rotation, RS256)
 ├── Authorize      /oauth2/authorize                  (code + PKCE S256; response_type=code only)
 ├── Token          /oauth2/token                      (authorization_code, refresh_token, client_credentials, device_code, token-exchange for A2A)
 ├── UserInfo       /oauth2/userinfo
 ├── Introspect     /oauth2/introspect (RFC 7662)      Revoke /oauth2/revoke (RFC 7009)
 ├── End session    /oauth2/logout     (RP-initiated; browser-wide by default)
 ├── Device         /oauth2/device_authorization (RFC 8628)   PAR /oauth2/par (RFC 9126)
 ├── Register       /oauth2/register (RFC 7591/7592; OFF by default)
 ├── Setup page     /oauth2/integrate/{client_id}      (copy-paste config + a live PKCE run)
 └── Anti-patterns  implicit/hybrid/ROPC; plain PKCE; hard-coded endpoint URLs in clients

Provisioning & activation API   (/api/oauth/v1/... , [Authorize] — needs a valid token)
 ├── Provision      POST /provision/client   -> client + user + redirect URIs + access mapping (1 call)
 ├── Activate       POST /activation/client, POST /activation/user  (is_active on/off; revokes tokens)
 ├── Collision      client name taken => 409 client_exists, nothing written; existing user => reused+mapped
 └── Anti-patterns  four manual steps; forgetting the access mapping (looks like a wrong password)

Management API   (/api/oauth/v1/... , operator only: operator console session, or {tenant}_machine bearer with client.register)
 ├── Tenants        v1/tenant/list, v1/tenant/upsert
 ├── Clients        v1/client/list|upsert|delete, v1/client/secret/reset
 ├── Users          v1/user/list|upsert, v1/user/pw/reset/init, v1/user/pw/set
 ├── Access map     v1/user/client/claims/upsert|delete, v1/user/list/client/claims/mapping/{email}/{ten}
 ├── Scopes/Claims  v1/scope/*, v1/claim/*
 ├── Service token  v1/service/pw/reset
 └── Anti-patterns  editing rows directly in the DB instead of the API

Data tools API   (/api/oauth/v1/data/... , operator account only; JSON POSTs)
 ├── Export         POST /export {passphrase?, include_setting_secrets?} -> every table+column, AES-256-GCM if passphrase
 ├── Analyse        POST /import/analyze {file, passphrase?, include?} -> all 3 modes, per-row actions + reasons, plan_hash
 ├── Apply          POST /import/apply {..., mode, plan_hash, confirm?} -> one transaction; 409 plan_changed if DB moved
 ├── Modes          replace (wipe + exact load; confirm = TenantId) | merge_skip | merge_overwrite (operator records protected)
 ├── Reset          POST /reset {confirm: TenantId} -> wipe + first-run seed; 409 seed_unavailable before deleting anything
 └── Anti-patterns  hand-rolling SQL dumps between servers; expecting import to apply app settings (compared only)

Admin console (UI)
 ├── Path           /{tenant_id}/admin  (/admin redirects to the configured tenant)
 ├── Provisioning   /{tenant_id}/admin/provisioning  (forms + generated curl; admin-only)
 ├── MCP            /{tenant_id}/admin/mcp  (every MCP endpoint + its documents; operator-only; API GET /api/oauth/v1/mcp/endpoints)
 ├── Data           /{tenant_id}/admin/data  (export / import / factory reset; operator-only)
 ├── Assets         /ark-admin/asset/ark-admin.css|.js  (served from the assembly)
 ├── Sign out       ark_oauth_server:Admin:SignOutUrl  (host route; only the host can drop its cookie)
 └── Anti-patterns  copying views into the host; expecting the console to end the host session itself

Migration API
 ├── Switch         off (404) unless ark_oauth_server:Management:AllowMigrationEndpoint=true; operator session only
 ├── Run/rollback   POST /api/migration/v1/sql?action=up|down&name=00005_sql.sql
 ├── List embeds    GET /api/migration/v1/embeded/list
 └── Note           SQLite scripts self-apply on start-up; MySQL/PostgreSQL ALTERs are manual
```

## 4. API / configuration decision guide

```text
Standing up a new IdP?                     -> builder.AddArkIdp(); app.UseArkIdp(); run it; finish the Ark.WayMaker at /ark-idp/setup
Ark.WayMaker on a hosted server?                 -> persistent Setup:DataPath FIRST; setup code from the log or setup-code.txt (AI-RECIPES Recipe 14: Docker, App Service, Container Apps, Elastic Beanstalk)
Ark.WayMaker run by someone without log access?  -> Setup:AccessKey (16+ chars, platform settings) and send {host}/ark-idp/setup#key=<key>; the code is derived from the key
Standing up an IdP from a pipeline?        -> AddArkOidcServer(env) + AddArkOidcClient(cfg); set TenantId+BaseUrl+AdminUser:Password
Onboarding a new application?              -> POST /api/oauth/v1/provision/client (one call, includes the access mapping)
Turning an app or account off temporarily? -> POST /api/oauth/v1/activation/client | /activation/user (is_active=false; revokes tokens)
SPA client can't reach /token from browser?-> add its exact origin to Oidc:CorsOrigins, then UseArkOidcCors()
Need machine-to-machine tokens?            -> use the seeded {tenant}_machine client; regenerate its secret in the console, or set Management:MachineClientSecret (key vault/env)
Need dynamic client registration?          -> Oidc:EnableDynamicRegistration=true (keep RequireRegistrationAccessToken on)
Want mandatory PAR?                         -> Oidc:RequirePushedAuthorizationRequests=true
Onboarding passwords via email links?       -> UserPasswordMode="email_based" (email accounts parked in reset mode)
Shared-machine sign-out should clear all?   -> keep Oidc:SignOutAllBrowserSessions=true (default)
Different DB?                               -> Provider="mysql"|"postgres"; set ConnectionStrings:ArkAuthConnection
Upgrading an existing DB?                   -> SQLite: automatic on start-up; MySQL/PG: apply the ALTERs (see MIGRATION.md)

AVOID:
- Provider="sqlserver" (falls through every branch; no provider configured).
- Re-enabling implicit/hybrid/ROPC (removed by OAuth 2.1; unsupported here).
- Seeding with AdminUser:Password left as "<<placeholder>>" (treated as unset; seeding refuses).
- Putting AdminUser:Password in appsettings.json (use a secret store / env var).
```

## 5. Anti-patterns (do NOT generate)

```text
DO NOT:
- Set Provider to "sqlserver". OnConfiguring has no branch for it; the context ends up with no
  provider and fails. Use sqlite (default), mysql, or postgres.
- Compile in or default the admin password. AdminUser:Password has no default; a "<<placeholder>>"
  counts as unset and seeding stops with a message. Never re-introduce "admin"/"admin".
- Seed the machine client with a secret in source. It ships secret-less on purpose; an operator
  regenerates one per deployment.
- Hard-code endpoint URLs into clients. Clients configure from discovery; the issuer is {BaseUrl}/{TenantId}.
- Provision an app in four manual steps and forget the user-client access mapping — its absence looks
  exactly like a wrong password. Use POST /provision/client.
- Try to re-enable the implicit grant, hybrid flow, or resource-owner password credentials.
- Accept plain PKCE. Only S256 is advertised/accepted; PKCE is mandatory for public clients.
- Mix Microsoft.IdentityModel.* versions. The OIDC handler asks for Protocols 8.19.2; the graph is
  pinned to 8.23.0 so the OIDC challenge does not die with a MethodAccessException. Keep it aligned.
- Add a plain http BaseUrl in production, or turn RequireHttpsMetadata off on clients.
- Expect the admin console's Sign out to end the host session — only the host can drop its cookie;
  point Admin:SignOutUrl at a host route that signs out of the cookie AND the OIDC scheme.
- Skip a MySQL/PostgreSQL schema script. The entities will carry columns the tables lack and the
  management API answers a bare 500. Only SQLite self-applies.
- Run app requests before UseArkAuthData() has bootstrapped the database.
- Run the Ark.WayMaker in a container with the default Setup:DataPath. The container's filesystem is
  replaced on every restart; settings.json goes with it and the Ark.WayMaker comes back. Point DataPath at
  a volume (App Service: under /home) first.
- Tell someone to "open the Ark.WayMaker from localhost" on a hosted server. Outside Development the code is
  asked for on localhost too; it comes from the container log or {DataPath}/setup-code.txt.
```

## 6. Version & compatibility

- Target framework `net10.0`; EF Core `10.0.x` (`net9.0` and EF Core `9.0.x` up to 2.2.1).
- Current version **2.4.2**; ships with `Ark.oAuth.Client 2.4.2`. 2.4.1 added webhooks, an opt-in module (`AddArkWebhooks()`, see `WEBHOOKS.md`) that changes nothing for a host that does not call it; 2.4.0 was the scale release (indexed lookups, the reference and client-secret caches, the key ring in the database, bounded password hashing) and changes nothing on the wire; 2.3.0 was 2.2.1 moved to .NET 10 / EF Core 10, with no behaviour change.
- **Next release: OpenID Connect conformance fixes, backward compatible.** `/oauth2/authorize` takes the request as a POSTed form as well as a GET. `updated_at` is a number (epoch seconds), not a date string: never parse it as one. A `request` object is refused with `request_not_supported` (`ark_oauth_server:Compat:IgnoreRequestObject=true` while an application still sends one); send plain parameters or use PAR. Sign-out: send `client_id` and the `id_token_hint` you hold, and register the `post_logout_redirect_uri` byte for byte. A genuine hint is accepted whatever its age; one that does not verify, or a return address with neither hint nor `client_id`, gets an HTTP 400 error page and no redirect, with a Sign out button only while an IdP session is live; an unregistered return address signs the user out and says so (also 400). Do not write a monitor or test that expects 200 from those. Retire a rotated signing key only after the longest application session (`ExpireMins` / `expire_mins`, 480 minutes by default), and give a hosted server a fixed `ark_oauth_server:BaseUrl`, or hints from before an address change fail. A `prompt=login` account switch no longer loops at the consent page (sign-in, consent, sign-in…); `prompt=login` / `max_age` are skipped only for the consent answer that follows a sign-in in the same request (a short-lived proof, `ark_fresh`, in the consent form; a host that overrides `Views/Oidc/Consent.cshtml` must post it too); check `auth_time` when a fresh sign-in matters. Deny always answers `access_denied`. Symptoms and fixes: MIGRATION.md, "Next release".
- **2.4.9: the onboarding agent is included.** `AddArkIdp()` / `AddArkOidcServer()` register Ark Pilot; the Ark.WayMaker's first page links to `/ark-agent`. Nothing to add in `Program.cs`. It is active only while the server is unconfigured, uses no model unless `ark_onboarding_agent:Llm` names one, and is switched off with `ark_onboarding_agent:Enabled=false`. `AddArkOnboardingAgent(configuration)` is for an application that sets up a server elsewhere (`McpUrl`, `SetupCode`).
- **2.4.9: the server is itself an MCP server** (`MCP.md`, code in `Mcp/`). `/ark-idp/mcp` is setup while unconfigured (setup code = bearer token) and the operator's level afterwards; `/{tenant}/mcp` administers a tenant; `/{tenant}/mcp/{client_id}` is one application. Tokens are addressed to the endpoint with `resource` (RFC 8707); `mcp.read` looks, `mcp.manage` changes. Start with `setup_status`, `host_overview` or `tenant_overview`: each ends in `next_steps`. `ark_oauth_server:Mcp:Enabled=false` removes it. Do not write a gateway MCP server in front of the management API for what these tools already do.
- **2.4.2 adds agent-to-agent (A2A) tokens** (`A2A.md`): `client_credentials` + `audience` and RFC 8693 token exchange issue a token whose `aud` is the target agent's client_id, only to callers the target lists in `ArkClient.a2a_callers`. On by default, inert until a caller is listed; `Oidc:EnableA2A=false` removes it. Logic in `Protocol/ArkAgentTokens.cs`.
- **2.4.2 also adds the agent mark and an optional audit trail.** `ArkClient.is_agent` is a label (console badge, audit trail), never a permission. `ark_oauth_server:Watch` (`Endpoint` + `ApiKey`, or the Ark.WayMaker's *Audit trail* step) sends every audit line, and every A2A token, refusal, introspection and caller-list change in detail, to an ARK-RAPID Watch node through `Ark.Watch.Client`; without both settings nothing is constructed. Code in `Code/ArkWatch.cs` and `Protocol/ArkAgentAudit.cs`; events and attributes in `A2A.md` → "The audit trail"; status at `GET /api/oauth/v1/watch/status`.
- **2.4.9: the audit destination can be changed at run time** on the console's *Audit trail* page (`/{tenant}/admin/audit`) or `POST /api/oauth/v1/watch/settings`. It is stored in the database (`server_settings`), reaches every instance without a restart, and replaces `ark_oauth_server:Watch` until removed; `Watch:AllowConsoleChanges=false` pins it to configuration. Do not write `Watch` into `settings.json` from host code to change the destination at run time: a file reaches one instance and loses to the environment.
- **Unsupported by design:** implicit grant, hybrid flow, ROPC, plain PKCE, SQL Server.
- Schema history is tracked in `ark_schema_history`; scripts `00003` (2.0.0), `00004` (2.0.2),
  `00005` (2.0.3). Full detail: [`MIGRATION.md`](MIGRATION.md).

## 7. AI context block (inject into a system/developer prompt)

```text
LIBRARY: Ark.oAuth.Oidc (net10.0 — net9.0 up to 2.2.1 — namespace Ark.oAuth.Oidc)

PURPOSE:
Self-contained multi-tenant OAuth 2.1 / OpenID Connect provider for ASP.NET Core. Two lines in
Program.cs give discovery, JWKS, code+PKCE, refresh, client credentials, device grant, PAR,
introspection, revocation, dynamic registration, RP-initiated + back-channel logout, and sign-in/
consent/admin UI. Runs on SQLite/MySQL/PostgreSQL.

USE WHEN:
- You need to RUN an identity provider (issue tokens), not consume one.
- You need self-hosted, multi-tenant OIDC with an admin console and a one-call provisioning API.

DO NOT USE WHEN:
- The app only needs to sign users IN against an existing provider (use Ark.oAuth.Client).
- You need SQL Server, or the implicit/hybrid/ROPC grants.

PRIMARY APIS:
- builder.AddArkIdp(); app.UseArkIdp();   (zero-config; the Ark.WayMaker collects the rest)
- or: services.AddArkOidcServer(env); services.AddArkOidcClient(configuration);
- pipeline: UseRouting(); UseArkOidcCors(); UseArkAuthData(); UseArkOidcClient(); UseAuthentication(); UseAuthorization();
- POST /api/oauth/v1/provision/client        (client + user + redirects + access mapping)
- POST /api/oauth/v1/activation/client|user  (is_active on/off; revokes tokens)
- Management API under /api/oauth/v1/... (operator only — ArkManagementAuth; the host registers nothing for it)
- Protocol endpoints under {BaseUrl}/{TenantId}/oauth2/... and /.well-known/...

CONFIGURATION ("ark_oauth_server"):
TenantId (required), BaseUrl (required), BasePath, Provider (sqlite|mysql|postgres),
DefaultPw, UserPasswordMode (admin_managed|email_based|auto), AdminUser{Username,Password(required),Name},
ShowPoweredBy=true ("Powered by Ark Identity Server" on sign-in pages and console footer),
Admin{SignOutUrl,LandingUrl}, Oidc{EnableDynamicRegistration=false, RequireRegistrationAccessToken=true,
EnableDeviceFlow=true, EnablePushedAuthorizationRequests=true, RequirePushedAuthorizationRequests=false,
DefaultResponseMode="" ("" or query | form_post: the answer to a sign-in when neither request nor client says),
EnableA2A=true (agent-to-agent tokens, see A2A.md), A2ATokenLifetimeSeconds=300, A2AMaxDelegationDepth=4,
Mcp{Enabled=true, HostLevel, TenantLevel, ClientLevel, ReadOnly=false, AllowClientSecret=true} beside Oidc (MCP.md),
AlwaysRequireConsent=false, SessionLifetimeMinutes=480, MaxFailedSignIns=10, LockoutMinutes=15,
EnableBackChannelLogout=true, BackChannelLogoutTimeoutSeconds=5, LogoutTokenLifetimeSeconds=120,
SignOutAllBrowserSessions=true, SignOutAcrossTenants=true, CorsOrigins=[], CleanupIntervalMinutes=60,
AuditRetentionDays=0 (keep all), ReferenceCacheSeconds=30, ClientSecretCacheSeconds=300,
MaxConcurrentPasswordHashes=0 (half the cores), MaxPasswordHashWaitSeconds=0 (never refuse)}, DataProtectionKeys=auto (auto|database|off: the
data-protection key ring is kept in the IdP database on every provider but SQLite, so instances share it).
ConnectionStrings:ArkAuthConnection.
SCALE: more than one instance needs postgres or mysql and nothing else; never SQLite across machines.
Never cache users, access mappings or sessions in a host; the server reads those by index per request.

PREFERRED PATTERNS:
Discovery-driven clients; issuer = {BaseUrl}/{TenantId}; one-call provisioning (never forget the
access mapping); in-process signing keys with JWKS rotation; secret out of band; SQLite auto-migrate.

ANTI-PATTERNS:
Provider "sqlserver"; defaulted/compiled admin password; secret-seeded machine client; hard-coded
client endpoints; implicit/hybrid/ROPC; plain PKCE; mixed IdentityModel versions; skipping a MySQL/
PostgreSQL schema script.

IMPORTANT CONSTRAINTS:
- Administration is single-tenant (one operator tenant administers all); the protocol is multi-tenant.
- Access token = at+jwt (RFC 9068). Codes & refresh tokens stored as SHA-256; replay revokes the family.
- Sign-out is browser-wide by default (ark_idp_bid cookie). Back-channel logout notifies only clients
  that registered a backchannel_logout_uri.
- Deactivating revokes already-issued refresh tokens/sessions; issued access tokens live until expiry.
- Ark.WayMaker in a container / behind a proxy: the setup code is always required (container log, or
  {DataPath}/setup-code.txt); Setup:DataPath must be persistent storage or settings.json is lost on
  restart; App Service also needs ASPNETCORE_FORWARDEDHEADERS_ENABLED=true and one instance.

ERROR HANDLING:
Standard OAuth error bodies. Management/list endpoints return { error, msg }. Provisioning: 200
{error:false,...}, 409 {error:true, code:"client_exists"}. A vague single sign-in message resists
account enumeration; deactivation messages only show after the password is verified.

PERFORMANCE:
DB bootstrap runs once (latched). Discovery is cacheable (max-age=300). Back-channel logout deliveries
run in parallel behind a per-client timeout; a down client cannot block sign-out.

EXAMPLE (zero-config):
  builder.AddArkIdp();
  var app = builder.Build();
  app.UseArkIdp();     // first run: /ark-idp/setup; after Install, the same process is the IdP

EXAMPLE (configured):
  builder.Services.AddArkOidcServer(builder.Environment);
  builder.Services.AddArkOidcClient(builder.Configuration);
  var app = builder.Build();
  app.UseRouting(); app.UseArkOidcCors(); app.UseArkAuthData(); app.UseArkOidcClient();
  app.UseAuthentication(); app.UseAuthorization();
  // "ark_oauth_server": { "TenantId":"my_idp", "BaseUrl":"https://idp.example.com", "Provider":"sqlite" }
  // issuer  = https://idp.example.com/my_idp
  // discovery = https://idp.example.com/my_idp/.well-known/openid-configuration
```
