# Security regression checks

From the repository root, with the .NET 10 SDK:

```sh
dotnet run --project scripts/security/Ark.Security.Checks.csproj -p:GeneratePackageOnBuild=false
```

The checks create a temporary SQLite database and random credentials, then delete the database.
Separate contexts pause after reading the same reset link, forcing the vulnerable interleaving
without sleeps. They verify that only one request changes the password, a spent link cannot be
replayed, an administrator can invalidate an in-flight request by reissuing or cancelling its link,
unrelated account edits survive, expired and unknown links fail, and existing sessions and refresh
tokens are revoked after a successful reset. Unexpected exceptions fail the process.

## Review on 2026-12-06

This was a source and dependency review, not a penetration test or a guarantee of absence of bugs.
Existing sample-host moves and other unrelated work were left intact.

Fixed:

- Password-reset redemption used a read followed by an unconditional tracked update. Concurrent
  requests could both succeed, and an in-flight reset could overwrite a reissued link or another
  account edit. Redemption now atomically checks the current reference and reset flag while setting
  the password. No database migration is required.
- Reset pages now send `Referrer-Policy: no-referrer` and disable response caching on GET and POST.
  The link is a bearer credential and should not become a referrer. See the
  [OWASP reset guidance](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html).
- Python 3.9.0/3.9.1 could select cryptography wheels below the intended security floor, including
  versions affected by
  [GHSA-537c-gmf6-5ccf](https://github.com/pyca/cryptography/security/advisories/GHSA-537c-gmf6-5ccf).
  Python now requires 3.9.2+ and `cryptography>=49.0.0` unconditionally. Upgrade those old interpreter
  patch releases before installing the next package version.

Secret checks:

- Gitleaks scanned all Git refs and a snapshot of tracked and non-ignored untracked files.
  Six additional candidates were reviewed: dynamically generated test keypairs, the public OIDC
  `at_hash` test vector, and illustrative audit token IDs. No new credential exposure was confirmed.
- Existing `.gitleaksignore` entries include historical development credentials. Their prior
  assessments were not revalidated against deployed servers; this review does not establish that
  every historical credential has been revoked. No history was rewritten.
- Ignored runtime databases, local secret configuration, and generated key files were excluded from
  the publishable-file scan. Never force-add them to Git.

Dependency checks:

- NuGet's advisory check, including transitive packages, reported no known vulnerable packages in
  the six solution projects. npm audit reported none in the browser client and React sample locks.
  The Node client has no runtime dependencies.
- OSV checked the Rust lockfile and local Python lock. No Rust runtime dependency was flagged.
  `rsa 0.9.10` remains flagged by
  [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html): it is a dev dependency
  used only to generate fresh test keys; production verification and test signing use `ring`.
  Do not move it into runtime code. This advisory is retained as a known test-only dependency issue.
- The installed Python development environment had no OSV findings. The ignored local `uv.lock`
  initially contained older vulnerable alternatives for other Python versions; it was refreshed
  locally and is not committed. Older-interpreter development-tool branches can still resolve
  versions with advisories; use a current Python interpreter for development and re-audit the
  actual deployment environment after resolving its dependencies.

Advisory results are a point-in-time check of resolved versions, not every version allowed by each
manifest. Rerun scans before releases. Scan reports containing code or matched credentials belong
outside the repository and must be redacted before sharing.

Validation: the forced race check fails against the original `DataAccess` implementation and passes
with the fix. The scratch QuickStart host returned `no-store` and `no-referrer` on a reset GET and an
antiforgery-validated POST. The QuickStart build, Python wheel/sdist build and wheel metadata check,
192 Python tests, 171 Node tests, 121 browser tests, and browser TypeScript check passed.
