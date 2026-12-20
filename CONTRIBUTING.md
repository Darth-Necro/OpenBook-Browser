<!-- SPDX-License-Identifier: MPL-2.0 -->

# Contributing to OpenBook

OpenBook is a patch / settings / extension / native-host / release layer over a
pinned upstream Firefox stable — not a Gecko rewrite. Read
`docs/OpenBook-Browser-Build-Plan.md` (authoritative) and `CLAUDE.md`
(operational guardrails) before contributing. Log every non-trivial decision in
`docs/DECISIONS.md` as an ADR.

## Ground rules

1. **The security invariants are non-negotiable.** They are listed in
   `README.md` and `CLAUDE.md`. A change that violates one (telemetry, fail-open
   proxy fallback, deletion-as-erasure, unlabeled software lockout fallback,
   AI on by default, user-writable privileged files) will not be merged,
   regardless of other merits.
2. **Patch upstream, don't rewrite it.** Changes to Firefox behavior go in the
   ordered patch series (`patches/`), the AutoConfig layer
   (`config/autoconfig/`), or enterprise policy (`config/policies/`) — in that
   order of preference *reversed*: prefer prefs/policy, patch only what prefs
   and policy cannot reach.
3. **Destructive work runs in disposable environments.** Lockout, erasure,
   profile-encryption, and mount testing only ever runs in throwaway
   VMs/containers against throwaway profiles (invariant 7).
4. **No new outbound connections.** Anything that adds egress must be opt-in,
   documented, and covered by the privacy-regression suite.

## Repository layout

See `README.md` for the map. Per-component `README.md` files document as-built
detail.

## Development setup

Everything a first contribution needs runs from a clone on Linux x86-64, without
building Firefox.

- **Required:** `git`, `bash`, Python 3.9 or newer, Node.js 22 with `npm`, and
  the packaging tools `dpkg-deb`, `fakeroot`, `xz`, `zip`, `unzip`, `tar`, `gpg`.
  `tests/README.md` lists what each suite needs and what it does when a tool is
  missing. CI uses Python 3.11 and Node.js 22 (`.github/workflows/ci.yml`).
- **Network:** the Python gates read only the repository, but the three locked
  `npm ci` installs (`tools/gate-deps`, `extensions/proxy-manager`,
  `extensions/ai-sidebar`) need the npm registry. Without it the gate script
  reports `BLOCKED` and exits nonzero. That is not a pass.
- **Only for the experimental native hosts:** a Rust toolchain with `clippy`.
  `.github/workflows/experimental.yml` pins 1.90.0. Nothing that ships in the
  preview needs Rust.

### The one command to run before opening a pull request

```bash
build/scripts/release-gate.sh
```

It runs the component gates listed in `tests/gate-manifest.json`, the
dependency-free `node:test` suites, a shell syntax check, and a locked
`npm ci` + build + Jest for both shipping extensions. The last line is the
verdict: `COMPONENT GATES: PASS`, `FAIL`, or `INCOMPLETE`. Only `PASS` is green;
a `BLOCKED` line or exit code `77` means a gate could not run.

Read the result with these limits in mind:

- **Run it as an ordinary user, from a git clone.** `tests/README.md`
  ("Caveat: `--clean` and root") records the suites whose result changes when
  the script runs as root or in a directory without git history. Quote any
  non-PASS line in your pull request instead of working around it.
- It says nothing about a running browser. That is
  `build/scripts/candidate-acceptance.sh`, on a build host (`docs/ACCEPTANCE.md`).
- CI does not call this script; it runs the same suites one by one. CI also
  runs the pin-currency check (`ci/mfsa-track.sh --check-pin`, needs network),
  which this script does not.
- It never runs `cargo`. The Rust hosts are excluded from the preview.

### Iterating on one thing

Every gate is a plain script (more in `docs/BUILD.md` and `tests/README.md`):

```bash
# Python gates (structure, privacy regression, leak, repro)
python3 tests/phase0/test_phase0_structure.py
for t in tests/privacy-regression/test_*.py; do python3 "$t"; done
python3 tests/leak/failclosed_sim.py && python3 tests/leak/leak_assertions.py
python3 tests/repro/test_repro_diff.py

# Documentation and workflow parity (run these after editing docs or .github/)
python3 tests/release/test_doc_consistency.py
python3 tests/release/test_ci_workflows.py

# A shipping extension (proxy-manager or ai-sidebar)
npm --prefix extensions/proxy-manager ci
npm --prefix extensions/proxy-manager run build
npm --prefix extensions/proxy-manager test

# The dependency-free extension logic suites (no npm install needed)
tools/tsrun/run.sh extensions/proxy-manager/nodetests/*.nodetest.ts \
                   extensions/ai-sidebar/nodetests/*.nodetest.ts

# Experimental components: excluded from the preview, not run by release-gate.sh
cargo test   --locked --manifest-path native/vault-host/Cargo.toml
cargo clippy --locked --manifest-path native/vault-host/Cargo.toml --all-targets -- -D warnings
cargo test   --locked --manifest-path native/vpn-helper/Cargo.toml
npm --prefix extensions/vault-ui ci && npm --prefix extensions/vault-ui test
```

A new `test_*.py` must be listed in `tests/gate-manifest.json` (or excluded there
with a reason) and run by `ci.yml`, `release.yml` and `release-gate.sh`;
`tests/release/test_gate_manifest.py` fails otherwise.

### What CI runs, and when

| Workflow | Runs on | What it checks |
|---|---|---|
| `.github/workflows/ci.yml` | every pull request, pushes to `main`, daily, manual | The component gates for the code that ships, the two shipping extensions, the `node:test` suites, and the pin-currency check. The patch-apply smoke job runs only on the schedule or a manual run that asks for it. |
| `.github/workflows/experimental.yml` | pull requests and pushes to `main` that touch `extensions/vault-ui`, `native/vault-host`, `native/vpn-helper` or the vault harness Dockerfile; weekly; manual | `cargo test` and `clippy -D warnings` for the two Rust hosts, the vault-ui build and tests, and a weekly `cargo audit` of both `Cargo.lock` files. |
| `.github/workflows/release.yml` | a `v*` tag, or a manual run | Re-runs the gates and assembles component artifacts; a separate `publish` job creates the draft release (ADR-0037). Maintainers only. |

Every job sets `timeout-minutes`, and every checkout sets
`persist-credentials: false` (`tests/release/test_ci_workflows.py`,
`tests/release/test_workflow_hardening.py`). The workflows grant
`contents: read`; only the `publish` job in `release.yml` asks for
`contents: write`.

The pin-currency job fails whenever Mozilla has shipped a newer Firefox stable
than the repository pins. That is the gate working. It is fixed by a maintainer
re-pin, not by your pull request: say so in the pull request instead of working
around it.

## Finding something to work on

- `docs/remediation/CHECKPOINT.md` ("Next") says what the project is trying to
  finish next. `docs/remediation/open-claims.md` lists the open release-blocking
  claims, and `docs/remediation/owner-actions.md` the decisions only the owner
  can make.
- `docs/SUPPORT-MATRIX.md` marks what is unverified; turning one of those rows
  into a check is a contribution.
- Before starting anything larger than a small fix, open an issue describing
  the change so scope can be agreed first.

## Making changes

- **Prefs / policy:** edit `config/autoconfig/openbook.cfg` (privileged JS —
  first line must stay a comment; values are JS literals) or
  `config/policies/policies.json`. Add or extend an assertion in
  `tests/privacy-regression/` for any hardening change; the suite is the
  regression contract.
- **Patches:** patches are an ordered series under `patches/<area>/`. Keep them
  minimal and rebaseable; `build/scripts/apply-patches.sh` must apply the whole
  series cleanly or fail — never hand-edit upstream trees.
- **Extensions:** TypeScript, Manifest V2 (ADR-0012), no remote SDKs, no new
  host permissions without an ADR. `npm run build && npm test` must pass.
- **Native hosts:** Rust; the native-messaging parser handles untrusted input —
  extend the protocol-robustness tests and keep fuzz targets building for any
  protocol change. No panics reachable from stdin.
- **Shell:** `bash -n` clean; fail closed (a missing tool/key/input aborts,
  never soft-continues).

## Commits and pull requests

- One logical change per commit; explain *why* in the body.
- Reference the Build-Plan section or ADR your change implements.
- New decisions of consequence get an ADR entry in `docs/DECISIONS.md`.
- Update `CHANGELOG.md` under the unreleased heading for user-visible changes.
- Fill in the pull-request template (`.github/PULL_REQUEST_TEMPLATE.md`): the
  problem, the change, the component it touches, and the commands you actually
  ran with their result lines. Write NOT RUN for anything you did not run.

## Dependency updates

Three different things get called "a dependency update" here, and they are
handled differently:

| What | How it moves | What must run |
|---|---|---|
| **The Firefox pin** (`VERSION`, and `FIREFOX_VERSION` in `build/scripts/fetch-verify-upstream.sh`) | By hand: a re-pin, with the patch series, the preference inventory and the docs re-verified against the new source (`docs/RELEASE-CHECKLIST.md`, section 1). Dependabot does not track it. `ci/mfsa-track.sh --check-pin` fails CI when the pin is no longer the current stable. | The component gates, the patch-apply smoke job in `ci.yml`, then a real build and `build/scripts/candidate-acceptance.sh` on a build host |
| **Build toolchain pins**: the Rust and rustup versions and base-image digests in `build/docker/`, and the Rust toolchain in `experimental.yml` | By hand, normally with a re-pin (Firefox sets the minimum Rust version). Dependabot does not track them. | `python3 tests/repro/test_docker_base_pinned.py`, `python3 tests/release/test_ci_workflows.py`, then a build |
| **npm roots that ship or gate** (`extensions/proxy-manager`, `extensions/ai-sidebar`, `tools/gate-deps`) and **GitHub Actions pins** | Dependabot proposes one grouped pull request per root (`.github/dependabot.yml`); semver-major toolchain bumps are ignored and done by hand. Nothing merges automatically. | `ci.yml` on the pull request |
| **Excluded components** (`extensions/vault-ui`, `native/vault-host`, `native/vpn-helper`) | Dependabot version updates are off (limit 0). The weekly `cargo audit` job reads the two `Cargo.lock` files; no scheduled job reads the vault-ui lockfile. | `experimental.yml` |

Who owns dependency review, and its cadence, is an open owner decision
(`docs/remediation/owner-actions.md` B7); Dependabot alerts are disabled on the
repository as of 2026-12-11 according to that file.

Reviewing a dependency pull request: the title names the group, which is the
root (for example "bump the proxy-manager group"). Both shipping extensions
declare `devDependencies` only, so an update changes how the XPI is built and
tested, not what is bundled into it. Confirm that is still true (no
`dependencies` key in the root's `package.json`) and that the lockfile is the
only other file changed. A GitHub Actions bump must keep every `uses:` on a full
commit SHA with a trailing comment naming the tag.

## Reporting bugs

Use the bug-report form (`.github/ISSUE_TEMPLATE/bug_report.yml`). It asks for
the commit or version, the platform, how you installed or built, what you
expected, what happened, and a minimal reproduction. Redact before you paste:
no passwords, API keys, proxy credentials, private keys, cookies, browsing
history or profile copies, and replace usernames, hostnames and IP addresses in
logs. Nobody triaging will ask for any of those.

## Security issues

Do **not** open public issues or pull requests for vulnerabilities. See
`docs/SECURITY.md` and `.well-known/security.txt` for the disclosure process.
`docs/SECURITY.md` currently states that no monitored private reporting channel
exists yet; this guide does not promise one.
