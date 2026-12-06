# IdP server samples

Two runnable identity servers, both built on the `Ark.oAuth.Oidc` package (here a project
reference; in your own app, `dotnet add package Ark.oAuth.Oidc`). They show the two ways of standing
a server up. Neither is published.

| Sample | Use it when | Address |
|---|---|---|
| [`Ark.oAuth.Oidc.QuickStart`](Ark.oAuth.Oidc.QuickStart) | You are starting a new server and want nothing to configure first. **This is the default.** | `https://localhost:7300` |
| [`Ark.oAuth.Oidc.Host`](Ark.oAuth.Oidc.Host) | The server lives inside an app with its own pages and pipeline, and its settings come from `appsettings.json`. Its landing page is the project's public site. | `https://localhost:7233` |

Both need the HTTPS development certificate trusted once: `dotnet dev-certs https --trust`.

## QuickStart (the default)

Two lines in `Program.cs`: `builder.AddArkIdp()` and `app.UseArkIdp()`. Started with nothing
configured it serves the Ark.WayMaker at `/ark-idp/setup`; after **Install** the same process is the
server, with no restart.

* **VS Code:** press **F5**. `QuickStart IdP` is the first launch configuration, so it is what F5
  starts until you pick another.
* **Terminal**, from the repository root:

  ```bash
  dotnet run --project Samples/Idp-Server/Ark.oAuth.Oidc.QuickStart
  ```

What the Ark.WayMaker collects is written to `ark-idp-data/` in the project folder (git-ignored).
Delete that folder to start again from an unconfigured server. A local
`appsettings.Development.json` (git-ignored; copy `appsettings.Development.sample.json`) can
pre-set values for local tries.

## Host

The explicit wiring: `AddArkOidcServer`, `AddArkOidcClient`, then `UseRouting`, `UseArkOidcCors`,
`UseArkAuthData`, `UseAuthentication` and `UseAuthorization` in that order, beside the app's own
controllers and views. A server with a tenant and a connection string never shows the Ark.WayMaker.
This is the server `run.sh` / `run.bat` start next to `Ark.Client.Web`, and the one to verify .NET
changes against.

It will not create an administrator without a password, so set one before the first run:

```bash
dotnet user-secrets init --project Samples/Idp-Server/Ark.oAuth.Oidc.Host
dotnet user-secrets set "ark_oauth_server:AdminUser:Password" "<choose-one>" \
  --project Samples/Idp-Server/Ark.oAuth.Oidc.Host
```

* **VS Code:** open Run and Debug, choose `Host IdP` in the dropdown, then **F5**.
* **Terminal**, from the repository root:

  ```bash
  dotnet run --project Samples/Idp-Server/Ark.oAuth.Oidc.Host
  ```

Its SQLite database is `data/ark_idp.db` in the project folder (git-ignored). Every setting is
explained in [GETTINGSTARTED.md](../../GETTINGSTARTED.md).

### The Host is also the project's site

Its landing page is the project's public site, <https://ark-oauth-host.immanuel.co>: the OpenID
conformance results, the reports, the standards this deployment has switched on, agents (A2A and
MCP), the feature list and the quick start. What is on it and where it comes from:

| Address | What it is |
|---|---|
| `/` | The landing page (`Views/Home/Index.cshtml`, `wwwroot/css/ark-landing.css`, `wwwroot/js/ark-landing.js`). The conformance numbers and the report list at the top of the view are copied from `site/`: a newly published run or report changes both |
| `/docs/…` | The repository's [`site/`](../../site) folder, served as it is: the conformance, security and performance reports and the agents and webhooks guides. Read from the repository when run from source; a publish carries a copy as `docs/` beside the app. `site/index.html` is left out, and `/docs/index.html` redirects to `/`, which keeps the reports' "all reports" links working |
| `/live/status` | What the live identity provider says about itself: this server reads its discovery document and key set, at most once a minute, and the landing page draws the answer |
| `/try` | "Try a real sign-in": authorization code + PKCE run by the visitor's browser against the live provider, with every check and token shown. Nothing passes through this server |

**The live identity provider** is the QuickStart sample, deployed at
<https://ark-oauth-idp.immanuel.co>. The site points at it through the `Showcase` section of
`appsettings.json`; with `Showcase:LiveIdp:BaseUrl` empty the live sections are left out and the
page describes this host alone.

`/try` needs four things on the live provider, all from its console or its provisioning API
(`POST /api/oauth/v1/provision/client` does the first three in one call):

1. a public client (auth method `none`, PKCE) with `{SiteUrl}/try` as its redirect URI **and** its
   post-logout redirect URI, and the scopes `openid profile email`;
2. a demonstration account, made for this page;
3. that account mapped to that client, and to nothing else;
4. the site's origin in the provider's `Oidc:CorsOrigins`, or the page cannot read discovery or
   exchange the code.

Then set `Showcase:LiveIdp:DemoClientId` on the site. `DemoUser` and `DemoPassword` are printed on
the page beside the button, so set them only for an account that exists to be public. Until the
client id is set, `/try` lists these steps.

`appsettings.Production.json` holds the site's public addresses and no secret. The administrator
password, `DefaultPw`, the machine client secret and the connection string come from the
environment; point the connection string outside the deployed folder, or a redeploy replaces the
database.
