# site/ — the project home page

Published to <https://ir-dev.github.io/ark-oauth-oidc/> by `.github/workflows/pages.yml` on every push to
`main` that touches this folder. It is plain HTML with no build step: edit `index.html` and push.

One-time setup: **Settings → Pages → Source = GitHub Actions**.

Keep it in step with the root `README.md` when a fact on it changes (supported specs, endpoints, the
quickstart snippets, the governance API). Package versions are read live from NuGet, PyPI and npm, so a
release needs no edit.

| File | What it is |
|---|---|
| `index.html` | The page: setup wizard, onboarding, governance, quickstart, AI agents, standards, PKCE builder, brand marks |
| `security/YYYY-MM-DD-security-review.html` | One self-contained page per security review, linked (newest first) from the **Security reviews** section of `index.html`, where each opens in a new tab. A new review is a new file plus one `<li class="card review">` entry. Advisory level only: what was wrong, its impact, the fix and what operators must do. No reproduction steps, since this site is public. Publish only once the fixes are released and deployed |
| `webhooks.html` | The webhooks developer guide, linked from the home page's nav and its **Webhooks** section: a ten-minute quick start with a RequestBin URL, an in-browser signature checker, receivers in Python, Node and .NET, the console tour, failure experiments against httpbin.org, and management-API recipes. It restates facts from `Ark.oAuth.Oidc/Ark.oAuth.Oidc/WEBHOOKS.md`, so keep the two in step. The checker's sample request is signed with a demo secret made for the page, and it must still verify after any edit (**Load a sample** → *Signature valid*). The "new in 2.4.1" pills (here and on `index.html`) can go once a later release has shipped |
| `agents.html` | The agents guide, linked from the home page's nav and its **Agents, A2A and MCP** section: agent to agent, agent to MCP server, and agent to the IdP through an MCP gateway. Sequence diagrams to step through, the checks in order, "Try to break it", the sign-out timeline, the MCP specification line by line, and limits. It restates facts from `Ark.oAuth.Oidc/Ark.oAuth.Oidc/A2A.md`, so keep the two in step. Tokens, replies and refusals on it were recorded from a running server on the date in its last section, and the server code was run as printed: if a message or an SDK changes, record it again rather than editing the text. The "since 2.4.2" / "new in 2.4.2" pills (here and on `index.html`) can go once a later release has shipped |
| `performance/YYYY-MM-DD-scale-test.html` | One self-contained page per load test, linked from the same **Reviews and reports** list as the security reviews, newest first, with its date. A new test is a new file plus one `<li class="card review">` entry. It is the team's source of truth for sizing and for choosing a database and topology, so it states the exact hardware, operating system, software versions, network path, power state and every provider and database setting; the method; before and after from the same test; what was not tested; and never a number that was not measured |
| `conformance/YYYY-MM-DD-openid-conformance.html` | One self-contained page per published OpenID conformance run, linked from the **Reviews and reports** list (newest first) and summarised in the home page's **OpenID conformance** section (`#openid`, with the hero badge and the sponsor card), whose numbers and report link must match the newest page. Written from the run's evidence in `compare/openid-conformance/runs/` (git-ignored); the per-test table is generated from that run's `summary.json`, never typed. Never publish the run's exports, captured pages or logs: they hold its throwaway client secrets. Say "self-run, not a certification" and never use the OpenID Certified mark until the OpenID Foundation certifies a deployment. The sponsor button opens a prefilled public GitHub issue; drop the sponsor card once certified |
| `performance/YYYY-MM-DD-data/` | The raw result files behind that report's tables, as the load generator (`scripts/loadtest`) wrote them, linked from the report's **Raw results** section |
| `llms.txt` | The machine-readable digest for coding agents ([llmstxt.org](https://llmstxt.org) format). Update it with the README's §4 context block |
| `assets/img/` | Web-sized copies of the brand images in `Samples/Idp-Server/Ark.oAuth.Oidc.Host/wwwroot/img`. The root `README.md` uses them too |
| `assets/favicon.png`, `assets/apple-touch-icon.png` | Made from `assets/img/ark-shield-512.png` |

**This folder is served twice.** GitHub Pages publishes it, and the Host sample
(`Samples/Idp-Server/Ark.oAuth.Oidc.Host`, the project's site at <https://ark-oauth-host.immanuel.co>)
serves the same files under `/docs`, except `index.html`: its own landing page stands in for that one.
So keep links between these pages relative, and when a run or a report is added here, update the
numbers and the report list at the top of the Host's `Views/Home/Index.cshtml` as well.

The originals stay in `wwwroot/img`. When one changes, re-export the web copy here at the display size
(the largest is 1600 px wide) rather than linking the original, which can be several megabytes.
Tenant logos (`tenant-*.png`) are fictional examples.

## Can the identity provider itself run here, on SQLite?

No. GitHub Pages serves static files only: no .NET runtime, no server process, no writable disk. The
provider needs all three. It answers `/oauth2/token`, signs tokens with a private RSA key that must
never reach a browser, and writes to its database on every sign-in.

SQLite compiled to WebAssembly (sql.js, wa-sqlite) does run in a page, but each visitor gets their own
private copy. A provider built that way would be a different database per visitor, with its signing key
in the page source. It would not be a demo of ARK, just a demonstration of why ARK runs on a server.

What the page does instead is everything that works without a server. The **Try it** section builds a
real PKCE authorization request (`S256`, `state`, `nonce`) in the browser for any issuer.

To host a live instance, run `Ark.oAuth.Oidc.Host` (or any host using the NuGet package) on a real
server and link to it from the page. SQLite remains the default there:

* **Azure App Service (Linux container)**: the `aas-deploy` recipe. Put the database under `/home`,
  the only path that survives a restart, and run a **single instance**: SQLite does not tolerate
  several writers, and `/home` is a network share.
* **Fly.io / Railway / Render, or any VM**: mount a persistent volume and point
  `ConnectionStrings:ArkAuthConnection` at it, e.g. `Data Source=/data/ark_auth.db`.
* **More than one instance**: switch `Provider` to `postgres` or `mysql`. SQLite is the default for one box.

Whichever you choose, the administrator password comes from the environment
(`ark_oauth_server__AdminUser__Password`), never from a tracked file. This repository is public.
