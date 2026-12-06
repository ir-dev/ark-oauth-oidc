# Agent 002 · Ark Support: known issues, recognised and fixed

An agent that recognises a failing sign-in, sign-out, token call or deployment from what was seen (an
error message, the address in the address bar, a log line, an HTTP status) and answers with the cause,
a way to confirm it, and the fix, step by step and addressed to whoever has to make it.

It exists because most of these failures look like something else. A missing access mapping reads
exactly like a wrong password. A firewall that refuses `iss` in a callback URL reads like a missing
claim. A proxy that hides https reads like an unregistered redirect URI. Each cost somebody hours
once; each is now one record, a **skill**, in one file, the **lexicon**, and every part of this
project reads the same file.

```
$ ark-doctor "https://app.example.com/signin-oidc?code=…&state=…&iss=https%3A%2F%2Fidp.example.com%2Fark_idp" --status 403

1. The sign-in callback gets a 403 from a firewall, because of iss in the query string [high] (callback-403-firewall-iss)
   Looks like: A missing claim, a missing access mapping or a stale session: …
   Cause: Every answer to a sign-in carries iss, the identity server's own address (RFC 9207). A web application firewall …
   Confirm: Ask the application's host for a query string that links elsewhere, and for one that does not. Run: curl -i …
   Fix (operator): Have the identity server return the sign-in in a POST body for this client. …
   Fix (developer): Or ask for a form post from the application itself.
   Avoid: Removing or renaming iss: it is what tells the application which identity server answered.
```

There is no model in it. Matching is a fixed set of rules over substrings ([MATCHING.md](MATCHING.md)),
so the same observation gives the same answer in every language, offline, in a microsecond, and never
an invented one: when nothing known fits, it says so. A model, where there is one (a coding agent, Ark
Pilot, an MCP client), is the thing that *calls* it: it collects the observation, runs the confirm
steps, and applies the fix it is allowed to apply.

## Where it runs

| Where | How | Adds beyond the lexicon |
|---|---|---|
| Identity server, console | **Support** page, `/{tenant}/admin/support` (operator) | Checks the chosen client's registration and what the server sees of the request (proxy headers, scheme, `BaseUrl`) |
| Identity server, API | `POST /api/oauth/v1/support/diagnose`, `GET …/support/skills`, `…/skills/{id}`, `…/lexicon`, `…/check` (management API authorisation) | The same |
| Identity server, MCP | Tools `support_diagnose` and `support_skills` at host, tenant and client level ([MCP.md](../../Ark.oAuth.Oidc/Ark.oAuth.Oidc/MCP.md)) | Registration findings at the caller's level of authority, server findings for the operator |
| .NET client | `Ark.oAuth.Support.ArkSupport.Diagnose(…)`, `ArkSetupModel.Diagnosis`, `ArkSupportProbes.ProbeCallbackAsync(…)` | One log line on a failed callback the lexicon knows for certain |
| Python client | `ark-doctor`, `python -m ark_oauth_client.support`, `ark_oauth_client.support.diagnose(…)`, `probe_callback(…)` | The same log line, and `error.support` |
| Node client | `ark-doctor` (`npx ark-doctor`), `diagnose(…)`, `probeCallback(…)` | The same |
| Browser client | `diagnose(…)`, `formatReport(…)` | The same, on the error object |
| Rust client | `ark_oauth_client::support::diagnose(…)` | The same |
| A coding agent | The Agent Skill in [`skills/ark-idp-support`](skills/ark-idp-support/SKILL.md): a procedure, the lexicon, and a standard-library script | How to collect, confirm and fix, and what never to do |

The answers are identical because the data is: the server and the .NET client embed
`lexicon/ark-support-lexicon.json` itself, and the other libraries and the skill carry a copy that
`scripts/support.sh sync` writes and `scripts/support.sh check` compares before a release.

## What is in this folder

| Path | What it is |
|---|---|
| `lexicon/ark-support-lexicon.json` | The lexicon: every known issue. **The one source.** |
| `lexicon/ark-support-lexicon.schema.json` | Its shape, as JSON Schema |
| `lexicon/cases.json` | Observations and the skill each must be matched to first. Every implementation runs all of them |
| `MATCHING.md` | The matching rules, the report's shape, how to write a signal |
| `dotnet/ArkSupportCore.cs` | The .NET matcher: one file, compiled into both `Ark.oAuth.Oidc` and `Ark.oAuth.Client` (linked, not referenced: two packages cannot ship one DLL) |
| `Ark.Agents.Support.Checks` | Checks that need no server: `dotnet run` validates the lexicon against its rules, that every `docs` path exists, every case, and that every skill has a case |
| `skills/ark-idp-support` | The Agent Skill: `SKILL.md`, a generated copy of the lexicon, `scripts/diagnose.py` |

Anything that builds the server or the .NET client needs `agents/` in its checkout or Docker context,
as it already did for agent 001.

## A skill

```jsonc
{
  "id": "redirect-uri-http-behind-proxy",          // kebab-case, never reused, never renamed
  "title": "…",                                     // what is happening, in one line
  "area": "hosting",                                // sign-in, sign-out, tokens, registration, hosting, server-setup,
                                                    // database, scale, agents, mcp, webhooks, packages, audit
  "libraries": ["*"],                               // where it can be seen: server, dotnet, python, node, browser, rust, or *
  "side": "hosting",                                // where the fix is made: client, server or hosting
  "severity": "blocker",                            // blocker, degraded or notice
  "looks_like": "…",                                // what it is usually taken for: the reason the skill exists
  "symptoms": ["…"],                                // what a person reports, in their words
  "signals": [                                      // what the matcher looks for (MATCHING.md)
    { "all": ["redirect_uri", "http://"], "none": ["localhost"], "weight": 8 }
  ],
  "cause": "…",                                     // the mechanism, precisely
  "confirm": [{ "do": "…", "run": "curl …", "expect": "…" }],
  "probe": null,                                    // the automated check that settles it, where one exists
  "fix": [{ "who": "hosting", "do": "…", "settings": { "dotnet": "…", "server": "…" } }],
  "avoid": ["…"],                                   // the fixes that look right and are wrong
  "standards": ["RFC 9207"],
  "docs": ["Ark.oAuth.Oidc/Ark.oAuth.Oidc/README.md"],
  "since": null, "fixed_in": null                  // versions, where the issue began or ended with one
}
```

`fix.who` is `developer` (the application), `operator` (the identity server) or `hosting` (a proxy,
a firewall, the platform). A remedy says who makes it because the person reading is rarely all three.

## Adding a skill

1. Find the cause first. A skill records something understood, never a guess.
2. Add it to `lexicon/ark-support-lexicon.json`. Write `looks_like` and `avoid` with the most care:
   they are what saves the next person. Signals come from text the software itself prints (an error
   code, a fixed phrase, a path); a weight of 9 or 10 means the text can mean nothing else.
3. Add at least one case to `lexicon/cases.json`, from the real observation, with every hostname
   replaced by `example.com` and every code, token and secret removed. Add a case that must **not**
   match where the signal is close to something else.
4. `scripts/support.sh sync`, then `scripts/support.sh verify`, then each client library's tests
   (every one of them runs the cases file).
5. Raise `updated` in the lexicon. Raise `version` only when the shape of the file changes.

A skill's `id` is permanent: log lines, error objects and people's notes name it.

## What it must never do

* **Guess.** No match is an answer. Only a `high` match is ever written to a log or put on an error.
* **Weaken a check.** Every skill's fix keeps the check that failed: `iss`, `state`, the redirect URI
  match, the audience, the cookie rules. `avoid` names the shortcut so that nobody takes it.
* **Carry a secret.** The lexicon and the cases hold no token, key, password, real hostname or
  customer name: this repository is public. What a person pastes into the console's Support page is
  sent in a POST body, never stored, never logged, and never put in an address.
* **Act.** It describes. A change to a client's registration is the operator's, made in the console or
  through the MCP tools with the operator's token.
* **Cost anything when unused.** The lexicon is parsed on first use. Nothing runs at start-up, nothing
  touches the database, and the request path calls it only where a callback has already failed.

## Checks

```
scripts/support.sh verify      # the lexicon against its rules, every case (.NET), every case (the skill's script)
scripts/support.sh check       # every generated copy matches the source
```

End to end: against a scratch host and data directory, never a real server.
