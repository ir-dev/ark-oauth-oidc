<!--
  AI-RECIPES.md — Ark.oAuth.Oidc
  Audience: AI coding agents. Reusable prompts + verified examples for hosting/operating the IdP.
  Every API, endpoint, and setting used below exists in this directory's source.
-->

# Ark.oAuth.Oidc — AI recipes

Task-oriented prompts and canonical, source-verified examples. Pair with
[`AI-PROMPT.md`](AI-PROMPT.md) (rules), [`API-GUIDE.md`](API-GUIDE.md) (full surface),
[`TROUBLESHOOTING.md`](TROUBLESHOOTING.md).

Config section `ark_oauth_server` · issuer = `{BaseUrl}/{TenantId}` · version `2.4.1`.

---

## Recipe 1 — Stand up the identity provider

> **PROMPT:** "Host Ark.oAuth.Oidc as an OAuth 2.1 / OIDC provider in an ASP.NET Core MVC app.
> Register both server and client (the admin console is a client), put the middleware in the exact
> required order, and configure only TenantId + BaseUrl. Supply the admin password out of band."

```bash
dotnet new mvc -n MyIdp && cd MyIdp
dotnet add package Ark.oAuth.Oidc
# Zero-config alternative, preferred for a new IdP with a person at the keyboard:
#   Program.cs = builder.AddArkIdp(); var app = builder.Build(); app.UseArkIdp(); app.Run();
#   dotnet run, open the app, finish the Ark.WayMaker at /ark-idp/setup. Skip everything below.
#   On a hosted server (Docker, App Service, Container Apps, Elastic Beanstalk), do Recipe 14 before the first start.
# The configured route, for pipelines:
dotnet add package Ark.oAuth.Client
dotnet user-secrets set "ark_oauth_server:AdminUser:Password" "<strong-password>"
```

**Program.cs**
```csharp
using Ark.oAuth;
using Ark.oAuth.Oidc;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddArkOidcServer(builder.Environment);    // the identity provider
builder.Services.AddArkOidcClient(builder.Configuration);  // the admin console is itself a client
builder.Services.AddControllersWithViews();

var app = builder.Build();

app.UseHttpsRedirection();
app.UseStaticFiles();

app.UseRouting();          // MUST precede UseAuthentication/UseAuthorization
app.UseArkOidcCors();      // only needed if browser (SPA) clients call the token endpoint
app.UseArkAuthData();      // one-time DB bootstrap (create/seed/upgrade), latched
app.UseArkOidcClient();
app.UseAuthentication();
app.UseAuthorization();

app.MapControllerRoute(name: "default", pattern: "{controller=Home}/{action=Index}/{id?}");
app.Run();
```

**appsettings.json**
```jsonc
{
  "ark_oauth_server": {
    "TenantId": "my_idp",
    "BaseUrl": "https://idp.example.com",
    "Provider": "sqlite",
    "DefaultPw": "<initial password for new users>",
    "AdminUser": { "Username": "admin", "Name": "Admin User" }  // Password comes from user-secrets/env
  },
  "ConnectionStrings": { "ArkAuthConnection": "Data Source=./data/ark_auth.db" }
}
```

- **Expected:** first request creates the schema, generates an RSA signing key in-process, seeds the
  scope catalogue and the admin account. Issuer = `https://idp.example.com/my_idp`; discovery at
  `…/my_idp/.well-known/openid-configuration`.
- **Order matters:** `UseRouting` before auth; `UseArkOidcCors` after routing, before authorization.
- **Mistake:** leaving `AdminUser:Password` (and `DefaultPw`) unset or as `<<placeholder>>` — seeding
  refuses with a message naming the setting, and no database is created.

---

## Recipe 2 — Onboard an application in one call (provisioning)

> **PROMPT:** "Provision a new application with `POST /api/oauth/v1/provision/client`. It must create
> the client, register the redirect URIs, create the user, AND add the user-client access mapping in
> one call. Authenticate with a bearer token."

```http
POST /api/oauth/v1/provision/client
Authorization: Bearer <token>
Content-Type: application/json

{
  "client_name": "Billing Portal",
  "user_name":   "jane@example.com",
  "tenant_id":   "my_idp",
  "client_id":   "billing_portal",
  "redirect_uris": [ "https://billing.example.com/signin-oidc" ],
  "post_logout_redirect_uris": [ "https://billing.example.com/signout-callback-oidc" ],
  "claims": [ "sub", "name", "email", "email_verified" ],
  "send_activation_email": false
}
```

```jsonc
// 200 — created
{ "error": false, "code": "provisioned",
  "data": { "client_id": "billing_portal", "client_created": true,
            "user_name": "jane@example.com", "user_created": true,
            "user_credential": "default_password", "mapping_created": true,
            "issuer": "…", "discovery": "…", "setup_url": "…" } }

// 409 — name taken; NOTHING written (a live app's redirect URIs are never silently rewritten)
{ "error": true, "code": "client_exists", "msg": "an application named 'Billing Portal' …" }
```

- **Why one call:** the four manual steps end with the user-client **access mapping**, which is the
  step people forget — and its absence looks exactly like a wrong password.
- **Collision semantics:** an existing **client name** → 409, nothing written; an existing **user** →
  reused and mapped (that is how someone gets their second app). `user_credential` is one of
  `default_password | activation_email | existing_account`.
- **Console equivalent:** `/{tenant}/admin/provisioning` is this endpoint with a form that also
  writes the `curl` for you.

---

## Recipe 3 — Register a client for the Ark client package (browser web app)

> **PROMPT:** "After provisioning, tell me what the client app needs. It uses Ark.oAuth.Client."

The client app needs only two settings; everything else is discovered:
```jsonc
"ark_oauth_client": {
  "Authority": "https://idp.example.com/my_idp",   // = issuer from the provisioning result
  "ClientId": "billing_portal"
}
```
- Register **both** callbacks on the client record: `…/signin-oidc` and `…/signout-callback-oidc`
  (byte-for-byte). Provisioning does this from `redirect_uris`/`post_logout_redirect_uris`.
- The generated setup page `…/my_idp/oauth2/integrate/billing_portal` shows copy-paste config and can
  **run the flow live** (real `code_verifier`/S256 in the browser, ending on your redirect URI).

---

## Recipe 4 — Deactivate / reactivate a user or a client

> **PROMPT:** "Switch an application or an account off without deleting it. Deactivation must revoke
> what was already handed out."

```http
POST /api/oauth/v1/activation/client
{ "tenant_id": "my_idp", "client_id": "billing_portal", "is_active": false, "reason": "offboarding" }

POST /api/oauth/v1/activation/user
{ "user_name": "jane@example.com", "is_active": false }
```

- **Effect:** a deactivated **client** loses its refresh tokens; a deactivated **user** loses their
  sessions *and* refresh tokens. Already-issued **access tokens** stay valid until they expire
  (self-contained JWTs — the usual bound on revoking a JWT).
- **Sign-in messaging:** a deactivated app names itself; a deactivated account is told it is
  deactivated — but only **after** the password verifies, so the form still resists account
  enumeration.

---

## Recipe 5 — Enable SPA (browser) clients to call the token endpoint

> **PROMPT:** "A single-page app redeems its code from the browser. Allow its origin for the token/
> userinfo endpoints via CORS."

```jsonc
"ark_oauth_server": {
  "Oidc": { "CorsOrigins": [ "https://app.example.com", "https://localhost:7255" ] }
}
```
and ensure `app.UseArkOidcCors();` sits **after** `UseRouting()` and **before** `UseAuthorization()`.

- **Expected:** listed origins can `fetch`/XHR the token, userinfo, discovery and JWKS endpoints.
- **No wildcard:** an empty `CorsOrigins` means cross-origin is **off**, not open. Server-side
  clients (web app code flow, client_credentials) do not go through a browser and need nothing here.
- **Mistake:** ordering `UseArkOidcCors()` after `UseAuthorization()` — a rejected preflight never
  gets its headers, and the browser reports a misconfigured client.

---

## Recipe 6 — Machine-to-machine (client credentials)

> **PROMPT:** "A backend service needs a token as itself. Use the seeded machine client after giving
> it a secret."

1. In the console's client editor for `{tenant}_machine`, press **Regenerate secret** (it ships
   secret-less on purpose and cannot mint tokens until it has one) — or, for a pipeline-provisioned
   deployment, set `ark_oauth_server:Management:MachineClientSecret` from a key vault or environment
   variable; it is applied on start-up.
2. Exchange:
```http
POST /my_idp/oauth2/token
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&client_id=my_idp_machine&client_secret=<secret>&scope=client.register
```
- **`client.register`** is the scope an initial access token needs to create clients via `/oauth2/register`.
- On the client side use `ArkClientCredentials.GetTokenAsync(...)` from `Ark.oAuth.Client`.
- The same token drives the management API (`/api/oauth/v1/...`): send it as `Authorization: Bearer`.
  Only `{tenant}_machine` tokens are admitted — giving `client.register` to another client does not.
- **Mistake:** expecting `{tenant}_machine` to work immediately — regenerate its secret first.
- **Mistake:** confusing the two secrets. `ark_oauth_client:ClientSecret` is the calling app's *own*
  client secret (`null` for a public client); the machine secret belongs to `{tenant}_machine` and
  lives in a setting of the caller's choosing (the sample uses `sample:Machine:ClientSecret`).
- **Mistake:** trusting a stored machine secret after the IdP's database was recreated (deleted
  `data/`, factory reset, `replace` import). The new database seeds the machine client with **no
  secret**, so every caller gets `invalid_client: client authentication failed.` A caller showing the
  secret as "configured" only knows it holds a value — try it against `/oauth2/token` to know it
  works. Fix it permanently with `Management:MachineClientSecret`, which the bootstrap re-applies to
  every new database.
- **Mistake:** committing the secret. Hand it over as an environment variable
  (`sample__Machine__ClientSecret`, `ark_oauth_server__Management__MachineClientSecret`) or a key
  vault reference. A machine token is operator authority.

**Process for a caller that registers clients** (what `Ark.Client.Web`'s `/flows/register` does):
1. On load, try the stored secret with `RequestTokenAsync` (uncached). Show *accepted*, *rejected* or
  *not set*, never just "configured".
2. If it is not accepted, link to `{issuer}/admin` with the steps: sign in as the administrator →
  **Clients** → `{tenant}_machine` → **Regenerate secret** → copy (shown once).
3. Accept a pasted secret for the one request, use it uncached (`ArkClientCredentials` caches by
  client and scope, not by secret), and store it nowhere. Send `Cache-Control: no-store` on the
  response that echoes it back.
4. Use the token as the initial access token (`Authorization: Bearer`) for `POST /oauth2/register`.

---

## Recipe 7 — Turn on dynamic client registration (RFC 7591)

> **PROMPT:** "Allow programmatic client registration, but keep it gated behind an initial access
> token."

```jsonc
"ark_oauth_server": {
  "Oidc": { "EnableDynamicRegistration": true, "RequireRegistrationAccessToken": true }
}
```
- Discovery then advertises `registration_endpoint` at `…/oauth2/register`.
- Callers register with an initial access token carrying the `client.register` scope (see Recipe 6);
  from the client library use `ArkRegistration.RegisterAsync(...)`.
- **Off by default** because it creates clients. Keep `RequireRegistrationAccessToken` on.

---

## Recipe 8 — Password onboarding modes

> **PROMPT:** "Choose how new-user passwords are set."

```jsonc
"ark_oauth_server": { "UserPasswordMode": "email_based" }   // admin_managed | email_based | auto
```
- `admin_managed` — always create on `DefaultPw`; operators set/communicate passwords out of band.
- `email_based` — email-address accounts are parked in reset mode and emailed an activation link;
  plain usernames still fall back to `DefaultPw`.
- `auto` (or unset) — legacy behaviour: the caller decides (`send_activation_email`).
- Requires a working `EmailConfig` for the email flow.

---

## Recipe 9 — Sign-out that clears the whole shared machine

> **PROMPT:** "On a shared machine, signing out should end every session in the browser and notify
> the apps that were signed in."

- Keep the defaults: `Oidc:SignOutAllBrowserSessions = true`, `Oidc:SignOutAcrossTenants = true`.
- Point clients at `end_session_endpoint` = `…/my_idp/oauth2/logout`. A long-lived `ark_idp_bid`
  cookie identifies the **browser**; every session records the browser it was created in, and logout
  ends all of them.
- For each app that wants its own cookie dropped when the IdP session ends, register a
  `backchannel_logout_uri` (console client editor, `/oauth2/register`, or the provisioning body). The
  app is POSTed a signed `logout_token` (`typ: logout+jwt`, `sid`, no `nonce`); validate against the
  same JWKS as an ID token and answer 200/204.
- **A down client cannot block sign-out** — deliveries run in parallel behind
  `Oidc:BackChannelLogoutTimeoutSeconds` and a failure is logged, not raised.

---

## Recipe 10 — Wire the admin console's Sign out to the host

> **PROMPT:** "Make the admin console Sign out end the host session too."

```jsonc
"ark_oauth_server": { "Admin": { "SignOutUrl": "/Home/SignOutAll" } }
```
```csharp
// The host route it points at — only the host can drop its own cookie:
public async Task SignOutAll()
{
    await HttpContext.SignOutAsync(ArkOidcClient.CookieScheme);
    await HttpContext.SignOutAsync(ArkOidcClient.OidcScheme,
        new AuthenticationProperties { RedirectUri = "/" });
}
```
- Left unset, the console's Sign out falls back to the tenant's `end_session_endpoint`, which ends the
  IdP session but leaves the host cookie in place until it expires.

---

## Recipe 11 — Run on MySQL or PostgreSQL

> **PROMPT:** "Point the IdP at PostgreSQL."

```jsonc
"ark_oauth_server": { "Provider": "postgres" },   // or "mysql"
"ConnectionStrings": { "ArkAuthConnection": "Host=…;Database=…;Username=…;Password=…" }
```
- **The schema follows the entity model on start-up, on every provider.** After the SQLite scripts,
  `ArkSchemaUpdater` adds any table/column the model has and the DB lacks, additively, with the
  entity's initialiser as the default for existing rows. Do not hand-write MySQL/PostgreSQL DDL for
  an upgrade; the DB login does need `CREATE`/`ALTER` on its own tables. See
  [`MIGRATION.md`](MIGRATION.md).
- **Never `Provider: "sqlserver"`** — it is not wired and leaves the context with no provider.

---

## Recipe 12 — Upgrade an existing database

> **PROMPT:** "Upgrade a live SQLite deployment; what happens to the schema?"

- On start-up `UseArkAuthData()` applies every script the DB has not had yet and records it in
  `ark_schema_history`. Nothing is replayed; a DB predating the history table is *measured* (each
  script checked against the live schema) and recorded as a baseline if already present.
- Scripts: `00003` (2.0.0 — protocol tables, RFC 7591 metadata), `00004` (2.0.2 — `users.is_active`),
  `00005` (2.0.3 — back-channel logout metadata, `sessions.browser_id`, `session_clients`).
- Then, on every provider, any table/column still missing from the entity model is added (audited as
  `schema_sync`). A new entity property therefore needs no script on any provider; write one only for
  a *data* change, and make it safe to run twice.
- To run/rollback one by hand: `POST /api/migration/v1/sql?action=up|down&name=00005_sql.sql`, after setting
  `ark_oauth_server:Management:AllowMigrationEndpoint=true` (it answers 404 otherwise); operator session only.

---

## Recipe 13 — Before production checklist

> **PROMPT:** "Harden the IdP before going live."

1. Set `AdminUser:Password` out of band (secret store/env), then change it after first sign-in.
2. Set a strong `DefaultPw`.
3. Keep `RequireHttpsMetadata=true` on clients; use an https `BaseUrl`.
4. Leave `Oidc:EnableDynamicRegistration` off unless needed; keep `RequireRegistrationAccessToken` on.
5. Give confidential clients real secrets and set `token_endpoint_auth_method` accordingly.
6. Regenerate the `{tenant}_machine` client secret (it ships without one), or set
   `Management:MachineClientSecret` from a key vault — never from a tracked settings file.
7. List exact SPA origins in `Oidc:CorsOrigins`; leave it empty if there are none.

---

## Recipe 14 — Run the Ark.WayMaker on a hosted server (Docker, Azure App Service, Azure Container Apps, AWS Elastic Beanstalk)

> **PROMPT:** "The zero-config IdP runs as a container on Azure App Service. Make the Ark.WayMaker's
> settings survive restarts, and tell me where to find the setup code."

The Ark.WayMaker asks for a setup code everywhere but on a Development server at unproxied loopback, so in a
container it **always** asks. And its directory (`Setup:DataPath`) is the server's configuration, so it must
outlive the container.

**1. Before the first start:** persistent storage, `DataPath` inside it, and the forwarded scheme.
```bash
az webapp config appsettings set -g <rg> -n <app> --slot <slot> --settings \
  WEBSITES_ENABLE_APP_SERVICE_STORAGE=true \
  ark_oauth_server__Setup__DataPath=/home/data/ark-idp \
  ASPNETCORE_FORWARDEDHEADERS_ENABLED=true
```

**2a. Easiest: the setup link**, when the person running the Ark.WayMaker cannot read the log:
```bash
az webapp config appsettings set -g <rg> -n <app> --slot <slot> --settings \
  ark_oauth_server__Setup__AccessKey="$(openssl rand -hex 16)"
# then send: https://<public address>/ark-idp/setup#key=<that value>
```
The Ark.WayMaker trades the key for the code (`POST /ark-idp/setup/api/code`) and continues. With a key the code
is derived from it, so it is the same on every instance and restart. The key is after `#`, so it never reaches a
request log. Once setup is finished the link answers 404; remove the setting then. 16 characters minimum: a
shorter key is ignored, with `fail: Ark.oAuth.Oidc.Setup` in the log. The same setting works on every host
(`eb setenv …`, `az containerapp update --set-env-vars …`).

**2b. Or the setup code**, written to the log once per start:
```bash
az webapp log config -g <rg> -n <app> --slot <slot> --docker-container-logging filesystem
az webapp log tail   -g <rg> -n <app> --slot <slot>
# warn: Ark.oAuth.Oidc.Setup[0]
#       Ark IdP is not configured yet. ... From any other machine, enter the setup code N9VL-VTVB-2T5N.
```
If it has scrolled past, `az webapp restart -g <rg> -n <app> --slot <slot>` prints it again (the
same code, since `DataPath` now persists), or read it in **Advanced Tools** (Kudu) → **Bash** →
`cat /home/data/ark-idp/setup-code.txt`. Portal → the slot → **Log stream** shows the same log.

**3. Run the Ark.WayMaker** at the slot's `https://` address + `/ark-idp/setup`, with the slot at one
instance. Enter the `https://` address users will use as the public URL.

- **Why `/home`:** it is the only path App Service keeps. Everything else in the container is
  replaced on every restart and redeploy; with the default `DataPath` (`/app/ark-idp-data`)
  `settings.json` is lost and the Ark.WayMaker comes back. The .NET 8+ images' non-root user may not be
  able to write `/app` at all (`cannot_write`).
- **Why the forwarded-headers switch:** TLS ends at App Service's front end. Without it the app sees
  `http`, pre-fills an `http://` public URL, and the console sends an `http://` callback that fails
  `redirect_uri` matching.
- **Why one instance:** each instance holds its own code; a request on another instance is refused.
- **Mistake:** looking for `setup-code.txt` in Kudu with the default `DataPath`. Kudu sees only
  `/home`; `az webapp ssh` reaches the container only if the image runs sshd on port 2222.
- **Mistake:** SQLite under `/home` for production. It is a network share, where SQLite's locking is
  not reliable; use PostgreSQL or MySQL (`Provider`, Recipe 11).
- **Pipeline instead:** set `ark_oauth_server__TenantId`, `ark_oauth_server__BaseUrl`,
  `ConnectionStrings__ArkAuthConnection` and `ark_oauth_server__AdminUser__Password` as slot app
  settings (Key Vault references for secrets). The server is then configured, the Ark.WayMaker never runs,
  and neither the code nor `DataPath` matters. The forwarded-headers setting still applies.
- **Plain Docker:** the same rules. Mount a volume the container's user can write, set
  `ark_oauth_server__Setup__DataPath` to it, and read the code with
  `docker logs <container> 2>&1 | grep "setup code"`.
- **App Service, code deploy (no container):** `DataPath` defaults into `site/wwwroot`, which
  `az webapp deploy --type zip` cleans and `WEBSITE_RUN_FROM_PACKAGE=1` makes read-only. Set it to
  `/home/data/ark-idp` (Linux) or `D:\home\data\ark-idp` (Windows; check `echo %HOME%` in Kudu).
  On Linux, read the code as above. On Windows, IIS discards console output, so the log never has
  it: open the site once, then Kudu → **Debug console** → `type %HOME%\data\ark-idp\setup-code.txt`.
- **Azure Container Apps:** mount an Azure Files share (`az containerapp env storage set`, then a
  volume in the app's YAML), set `DataPath` to the mount, and use `--min-replicas 1 --max-replicas 1`.
  A new revision or scale-to-zero otherwise means a new replica, an empty directory and a new code.
  Read it with `az containerapp logs show -g <rg> -n <app> --tail 300 | grep -i "setup code"` or
  Portal → **Log stream**.
- **AWS Elastic Beanstalk:** every deploy replaces `/var/app/current`, and instances are replaced
  with their disks. Use EFS for `DataPath`, or move the result into environment properties after
  install (below), on a single instance (`eb scale 1`). Read the code with
  `eb logs | grep -i "setup code"`, or `eb ssh` → `/var/log/web.stdout.log` (Docker platform:
  `/var/log/eb-docker/containers/eb-current-app/`). Windows platforms: IIS discards console output,
  so read the file over RDP.
- **No persistent volume:** on a PostgreSQL/MySQL database, after install, flatten
  `{DataPath}/settings.json` into settings with
  `jq -r '{ConnectionStrings, ark_oauth_server} | paths(type | IN("object","array","null") | not) as $p | "\($p | map(tostring) | join("__"))=\(getpath($p))"' settings.json`
  and set them in the host's environment (secrets in its secret store). The administrator, key and
  machine secret are already in the database. Uploaded logos (`{DataPath}/branding/`) must then be
  hosted elsewhere, with `EmailConfig__host_logo` / `client_logo` set to their URLs.
- **Mistake:** putting `Setup:AccessKey` in a committed `appsettings.json`. It is as good as the setup code
  until setup is finished: platform settings or a secret store only. Nor print it: the server never does.
- **Mistake:** `paths(scalars)` in that `jq` line. It skips `false` values, so a switched-off option
  such as `ShowPoweredBy` silently returns to its default.

Step-by-step for each host: README → *Running the Ark.WayMaker on a hosted server*.
