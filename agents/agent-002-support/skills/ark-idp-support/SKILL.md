---
name: ark-idp-support
description: Diagnose a failing sign-in, sign-out, token call, registration or deployment that involves an Ark identity server (Ark.oAuth.Oidc) or one of its client libraries (Ark.oAuth.Client for .NET, ark-oauth-client for Python, ark-oauth-client-node, ark-oauth-client-js, the Rust crate ark-oauth-client). Use it whenever someone reports an Ark / OAuth / OIDC problem by its symptom, such as "403 at /signin-oidc", "it says the password is wrong", "redirect_uri does not match", "invalid_client", "works on localhost but not when deployed", "Correlation failed", "the callback fails behind the proxy", a sign-in loop, or a 400 or 500 from the identity server, and before changing any sign-in code or setting to fix one. It matches the observation against the Ark support lexicon of known issues and returns the cause, how to confirm it and the fix.
---

# Ark IdP support

Most Ark sign-in failures are one of a known set, and most of them look like something else: a
missing access mapping reads exactly like a wrong password, a firewall's 403 reads like a missing
claim, a proxy that hides https reads like an unregistered redirect URI. The support lexicon records
each one as a **skill**: what it is taken for, the cause, how to confirm it, the fix, and what not to
do. Use it before reasoning from first principles, and before editing anything.

## 1. Collect the observation, exactly

Ask for, or read from the logs, the terminal or the page:

- the message **word for word** (the page text, the `error` and `error_description` values, the log line);
- the **address** in the address bar when it failed, query string included;
- the **HTTP status**, and which side answered: the application, the identity server, or something in front of either;
- which library the application uses (`dotnet`, `python`, `node`, `browser`, `rust`) or `server` when the identity server itself misbehaves;
- whether it works on localhost and fails only when deployed.

An authorization code or a token in what was pasted is a secret that is still live for a short time.
Never repeat one in an answer, a commit, an issue or a file. Matching needs none of it: you may cut
the value of `code=`, `access_token=`, `id_token=` and `client_secret=` before running anything.

## 2. Match it

Use the first of these that is available. They give the same answer: one lexicon, one set of rules.

| Where you are | Call |
|---|---|
| Anywhere, with this skill's folder | `python3 scripts/diagnose.py "<what was seen>" --status 403 --library dotnet` (add `--json` for the full record) |
| A Python app with `ark-oauth-client` | `ark-doctor "<what was seen>" --status 403` or `from ark_oauth_client.support import diagnose` |
| A Node app with `ark-oauth-client-node` | `npx ark-doctor "<what was seen>" --status 403` or `import { diagnose } from 'ark-oauth-client-node'` |
| A .NET app with `Ark.oAuth.Client` | `Ark.oAuth.Support.ArkSupport.Diagnose(text, status, "dotnet")`; `ArkSetupModel.Diagnosis` on a setup page |
| A browser app with `ark-oauth-client-js` | `import { diagnose } from 'ark-oauth-client-js'` |
| A Rust app with the `ark-oauth-client` crate | `ark_oauth_client::support::diagnose(text, status, Some("rust"))` |
| Connected to the identity server over MCP | tool `support_diagnose` (`observation`, `status`, `library`, `client_id`), which also checks the client's registration and the server's own view of the request; `support_skills` lists or opens skills |
| Signed in to the console as the operator | `/{tenant}/admin/support`, or `POST /api/oauth/v1/support/diagnose` |

`scripts/diagnose.py --list` shows every skill; `--skill <id>` prints one in full.

Read the result by its **confidence**:

- `high`: the text can hardly mean anything else. Go to step 3.
- `medium`: likely. Confirm before acting.
- `low`, or several close matches: treat them as candidates and let the confirm steps choose.
- **No match:** say so. Do not stretch a skill to fit. List the area's skills (`--list --area sign-in`),
  compare their `looks_like` lines with what was seen, and if nothing fits, debug it as an unknown
  problem, then propose a new skill (step 5).

## 3. Confirm before fixing

Every skill has `confirm` steps: something to do, usually a command (`run`), and what to `expect`.
Run them, or ask the person to, when they need access you do not have. Where the skill names a
`probe`, prefer it: `ark-doctor probe-callback <redirect_uri> <issuer>` (Python, Node) or
`ArkSupportProbes.ProbeCallbackAsync` (.NET) settles `callback-query-url` in two harmless GETs.

Confirm against the system that fails. A scratch copy on localhost often cannot show the problem:
several skills exist only where a proxy, a firewall or a second instance is involved.

## 4. Apply the fix that belongs to whoever you are helping

Each `fix` step names **who** makes it:

- `developer`: a change in the application: a setting (the step's `settings` has the exact one per
  library) or code. You can usually make it.
- `operator`: a change on the identity server: a client's registration, a mapping, a server setting.
  Make it only with the operator's authority: through the console, or the MCP tools when connected
  with a token that carries it. Otherwise write the step out for the operator.
- `hosting`: a proxy, firewall or platform setting. Write it out; do not guess at a platform's syntax.

Where a skill offers alternatives ("or …"), prefer the one that changes least and needs no redeploy,
and say which alternatives exist.

**Read `avoid` before changing anything.** It lists the fixes that look right and are wrong: dropping
`iss`, loosening cookie rules, turning a firewall off, disabling issuer or audience validation,
registering a wildcard redirect URI. Never apply one, even if asked to "just make it work"; explain
what it would open instead.

After the fix, repeat the confirm step and report what changed. State plainly what you verified and
what you only reasoned about.

## 5. When the lexicon did not know it

Once the cause is found, the repository that owns the lexicon wants it recorded, so the next person
gets an answer in one call. In `ark-oauth-oidc`:

1. Add a skill to `agents/agent-002-support/lexicon/ark-support-lexicon.json` (shape:
   `ark-support-lexicon.schema.json`; how to write a signal: `MATCHING.md`).
2. Add at least one case to `lexicon/cases.json`, taken from the real observation, with every real
   hostname replaced by `example.com` and every code, token and secret removed.
3. Run `scripts/support.sh sync`, then `scripts/support.sh verify`, then each client library's tests.

Outside that repository, write the proposed skill and case in your answer for the person to pass on.

## Rules that hold throughout

- The lexicon describes; it never authorises. A fix on a deployed identity server is the operator's decision.
- Never weaken a check to make an error go away. Every error in the lexicon has a fix that keeps the check.
- Never paste a code, token, secret or setup code into anything that leaves the conversation.
- Test against a scratch identity server and scratch data, never a real one, unless the person asks
  for a read-only check of a named address.
