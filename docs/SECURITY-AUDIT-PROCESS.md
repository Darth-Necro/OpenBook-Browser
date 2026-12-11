# Weekly Security Audit Process

**Status: not demonstrated to be running.** The Audit Log below has a single entry (2026-09-19); nothing in
the repository shows that the recurring audit has run since, or who runs it.

This document is the canonical checklist for the recurring Saturday security
audit of this repository. It is referenced by a short goal condition kept
outside this repo (see the audit runner's configuration); this file holds
the full detail so that condition can stay short and this checklist can stay
complete and versioned.

Scope note: this is a Firefox/Gecko fork (patches, AutoConfig,
`distribution/policies.json`, bundled WebExtensions, a Rust native-messaging
host over stdio) — **not** an Electron/Chromium application. The runtime
review section below targets that actual architecture.

## Cadence

Run every Saturday against the current state of the default branch.

1. Fetch the newest repository state.
2. Diff against the revision recorded in the most recent entry of the
   [Audit Log](#audit-log) below.
3. Review every changed file in detail.
4. Re-scan the *whole* repo for secrets and sensitive information, not just
   the diff — a prior scan missing something is not evidence it's clean.
5. Re-check dependencies/lockfiles for newly disclosed vulnerabilities
   (ecosystem-wide CVEs can newly affect unchanged pinned versions).
6. Review `.github/workflows` and CI/CD configuration for changes.
7. Re-evaluate security-sensitive code paths (crypto, native host, prefs,
   policies, patch application, build/release scripts).
8. Run applicable tests, builds, lints, type checks, dependency audits, and
   security tooling; capture raw output as evidence.
9. Compare findings against the previous audit log entry so recurring
   problems are never silently dropped.

Do not restrict the review to changed files only — upstream Firefox
releases, the GitHub Actions platform, and the Rust/crate ecosystem can all
create new risk without a single line in this repo changing.

## Repository exposure review

Search for: passwords, API keys, access/OAuth/auth tokens, private/signing
keys, certificates with private material, database credentials, session
cookies, developer/test/cloud credentials, GitHub tokens, internal
URLs/IPs/hostnames/domains, developer usernames, emails that shouldn't be
public, local filesystem paths, home-directory info, machine names,
infrastructure info, organization-specific metadata, production
identifiers, debug info, and logs containing sensitive data.

Check for accidental inclusion of: `.env*`, backup files, database files,
debug/crash dumps, temp/cache files, IDE metadata, shell history, local
config, build output, signing material, release artifacts, and secrets
embedded in docs or examples.

Verify `.gitignore` (and equivalents) still excludes these categories.

## Application security review

Actively examine for: auth weaknesses, authorization failures, privilege
escalation, command/shell/code/SQL/NoSQL injection, path traversal,
arbitrary file read/write, unsafe deserialization, prototype pollution,
XSS, SSRF, CSRF, open redirects, race conditions, temp-file
vulnerabilities, unsafe filesystem permissions, improper validation,
improper trust boundaries, unsafe URL handling, unsafe external process
execution, improper certificate validation, dangerous protocol handling,
data leakage, sensitive logging, and information disclosure.

Don't just pattern-match known CVE shapes — trace trust boundaries and
determine what an attacker could realistically control (e.g. a malicious
web page's content, a crafted native-messaging message, a hostile
`policies.json`/AutoConfig override, an untrusted patch input).

## Browser runtime / WebExtension / native-host security review

Since this is a Gecko fork rather than Electron, review the equivalent
surface:

- WebExtension manifest permissions (are they minimal for what the
  extension does?), content-script injection scope, and message-passing
  trust boundaries between content scripts, background scripts, and the
  native host.
- Native messaging host (`native-host`/`vault-host`/`vpn-helper` etc.):
  length-prefixed JSON framing correctness, input validation on every
  message field, no trust of renderer/content-script-originated data
  without validation, and no shell/process execution built from untrusted
  input.
- `defaults/pref/autoconfig.js` and install-root `openbook.cfg`: which
  prefs are locked vs. merely defaulted, and whether the lock actually
  takes (a `lockPref` on a dead pref name silently creates it and proves
  nothing — cross-check against the real pref list).
- `distribution/policies.json`: policy set still matches documented
  intent; no policy silently retired/no-op'd by the current Firefox
  version (this has happened before — see `docs/DECISIONS.md`).
- Content-process sandboxing / site isolation settings unchanged or
  intentionally changed.
- Protocol handler registrations, download handling, permission-prompt
  behavior (camera/mic/notifications/geolocation), and clipboard access.
- CSP on any bundled browser-chrome or `about:` pages.
- Certificate/HSTS handling, and whether "fail closed" (per the repo's
  proxy/VPN invariant) actually holds when a tunnel drops, rather than
  silently falling back to direct.
- Remote-debugging/Marionette exposure — must not be reachable outside a
  deliberate test harness context.

Treat page/content-script content as attacker-controlled: a compromised
page must not become compromise of the native host or host OS.

## GitHub Actions / CI-CD review

Audit `.github/workflows` and associated automation for: excessive
`GITHUB_TOKEN` permissions or `write-all`, dangerous `pull_request_target`
usage, workflow command injection, untrusted PR data reaching shell
commands, secret exposure to forked-PR runs, unsafe checkout behavior,
unpinned third-party Actions or mutable tags, dependency confusion,
artifact/release/cache poisoning, build-script injection, secret leakage
through logs, unsafe env var handling, automatic publication without
sufficient validation, and unnecessarily broad secret access. Prefer least
privilege throughout.

## Dependency / supply-chain review

Every run: review dependency and lockfile changes, run vulnerability
checks, look for newly disclosed CVEs against unchanged pinned deps,
abandoned or suspicious packages, unnecessary dependencies, provenance
where practical, dependency-confusion risk, and install/postinstall/build
scripts (including in GitHub Actions dependencies). Do not upgrade
blindly — check whether an upgrade introduces breaking changes or new
risk before taking it (see the RustCrypto cross-crate-generation trap
logged in `docs/DECISIONS.md`).

## Privacy review

Verify the application does not unintentionally expose or transmit
browsing history, URLs, cookies, tokens, credentials, evidence collected
by the browser, user files, device identifiers, or personal/organization
information. Check outbound connections and telemetry against the
project's actual documented privacy claims — silence from a browser that
never actually started is not evidence of zero telemetry; require a
liveness assertion alongside any egress-silence claim.

## Documentation review

Review README, `SECURITY.md`, `docs/THREAT-MODEL.md`, install
instructions, privacy statements, architecture docs, example config, and
release docs. Flag claims that are inaccurate or no longer enforced by the
implementation — documentation must never claim a protection the code
doesn't actually provide.

## AI-generated-code review

Assume parts of this repo may be AI-assisted. Look specifically for:
functions that look complete but are placeholders, fake or fail-open
security checks, exception handlers that silently swallow security
errors, hardcoded dev values, duplicate implementations, dead code,
inconsistent validation, incorrect API usage, calls to
libraries/methods that don't actually exist, comments describing behavior
the code doesn't implement, mock implementations reachable in production,
TODOs in security-sensitive code, dangerous generated-config defaults, and
tests that validate a mock instead of real security behavior. Passing
compilation or a green suite is not evidence of correctness — see the
negative-regression standard below.

## Evidence standard

A generic green test suite is not evidence a specific finding is fixed —
only a negative regression is: a test that fails against the pre-fix code
and passes against the post-fix code, with raw output preserved. For every
fix: identify the exact file/code, explain the vulnerability, determine
realistic impact, fix the root cause (not a cosmetic patch), search for
similar instances elsewhere, add/improve tests, run regression tests, and
confirm the fix actually blocks the attack path. No broad cosmetic
rewrites under audit cover.

## Secrets discovered during a run

If a real credential/secret is found: remove it from current repo state,
never print it in reports/logs/commits/PRs (record only type + location),
check whether it also exists elsewhere in the repo, and flag it as
requiring external rotation — do not rotate/revoke automatically.
Removing a secret from the current branch does not remove it from git
history; that requires a separate, deliberate history-rewrite decision.

## Repository change process

Never modify the default branch directly. When fixes are required: branch
from main (a security-hardening branch), apply fixes, validate, commit,
push, and open a PR against main. Never force-push main. Batch related
fixes into one coherent PR rather than one PR per file.

## No-change runs

If a run finds nothing requiring remediation, do not manufacture a change.
Record a clean-run entry in the Audit Log below: revision reviewed, checks
performed, tests run, and any unresolved risk carried forward.

## Final adversarial pass

Before concluding any run, ask: "studying this repo from the outside, what
could be used to compromise the application, its users, or its
development/release pipeline?" and investigate those specific paths before
closing out. Never claim the repository is 100% secure, vulnerability-free,
or unhackable — report what was inspected, tested, fixed, and what risk
remains.

## Audit Log

| Date | Revision reviewed | Findings | PR | Notes |
|------|-------------------|----------|----|-------|
| 2026-09-19 | `0ed96bb` (origin/main) | No critical/high issues. Fixed: `.gitignore` had no rules for `.env*`/`*.pem`/`*.key`/`*.sqlite*`/keystores/etc. (defense-in-depth gap, nothing tracked was actually exposed); a completed RustCrypto dependency-generation bump (commit `f46d480`) shipped without the ADR entry CLAUDE.md requires — added retroactively as ADR-0028; `cargo audit` was not wired into CI — added as a weekly-scheduled job in `experimental.yml` for both native crates. Documented-only, no code change: a 2026 commit briefly contained committed `node_modules` symlinks to a CI-host path (removed same era, no credential exposure) — hygiene note added to `docs/DECISIONS.md`. Unresolved / carried forward: the `dtolnay/rust-toolchain` action pin's SHA↔tag correspondence could not be independently re-verified against the GitHub API this cycle (this session's GitHub access is scoped to this repository only); Dependabot security-update settings (a GitHub repo setting, not visible from a clone) should be confirmed enabled for the three excluded/experimental roots (`vault-ui`, `vault-host`, `vpn-helper`) despite their `open-pull-requests-limit: 0`; the TPM 2.0/Secure Enclave hardware-lockout path remains an honestly-labeled unimplemented stub (software-fallback labeling confirmed correct, but the "hardware-enforced" invariant itself is currently unverifiable in this repo state — no working hardware path exists yet to audit). | [#59](https://github.com/Darth-Necro/OpenBook-Browser/pull/59) | First-ever run (full-repo baseline, not a diff). Five parallel review passes: repository exposure/secrets, GitHub Actions/CI-CD, dependency/supply-chain, native-host/WebExtension/prefs trust boundaries, and AI-generated-code defect patterns. `cargo audit` run live against both `native/vault-host/Cargo.lock` (83 deps) and `native/vpn-helper/Cargo.lock` (12 deps) against 1,251 RustSec advisories: 0 vulnerabilities found in either. `cargo test --locked` and `cargo clippy --locked --all-targets -- -D warnings` clean for both crates post-change. `tests/release/test_ci_workflows.py` (158 checks), `tests/release/test_scope_manifest.py` (61 checks), and `tests/phase0/test_phase0_structure.py` all pass unchanged. No secrets, credentials, or PII found in the working tree or full git history (133 commits reviewed). Architecture note: this repo is a Firefox/Gecko fork, not Electron/Chromium — the requested Electron-specific checklist (nodeIntegration, contextIsolation, BrowserWindow config, etc.) does not apply and was mapped to this project's actual trust boundaries (WebExtension permissions/messaging, native-messaging-host stdio framing, AutoConfig/policy locking) instead of answered literally. |
