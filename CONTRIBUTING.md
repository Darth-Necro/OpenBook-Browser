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

Everything a first contribution needs runs from a clone, on Linux x86-64, without
building Firefox.

- **Required:** `git`, `bash`, Python 3.9 or newer, Node.js 22 with `npm`, and
  the packaging tools `dpkg-deb`, `xz`, `zip`, `unzip`, `tar`, `gpg`.
- **Network:** the Python gates are offline, but the three locked `npm ci`
  installs (`tools/gate-deps`, `extensions/proxy-manager`,
  `extensions/ai-sidebar`) need the npm registry. Without it the gate reports
  `BLOCKED` and exits nonzero — that is not a pass.
- **Only for the experimental native hosts:** a Rust toolchain with `clippy`.
  CI pins **1.90.0** (`.github/workflows/experimental.yml`); the crates need
  1.89 or newer. You do not need Rust for anything that ships in the preview.

### The one command to run before opening a pull request

```bash
build/scripts/release-gate.sh
```

It runs the same component gates as `.github/workflows/ci.yml` — structure,
privacy regression, release consistency, packaging fixtures, leak logic, the
`node:test` suites, shell syntax, and a locked `npm ci` + build + Jest for both
shipping extensions — in one to two minutes, and ends with
`COMPONENT GATES: PASS`. `FAIL`, `BLOCKED` and `INCOMPLETE` are all non-green.
The README's "Start here" section shows the expected output.

Two things it does not do, which CI does: it does not check that the Firefox pin
is still the current stable (`ci/mfsa-track.sh --check-pin`, needs network), and
it never runs `cargo`.

Run it as an ordinary user from a checkout other users can traverse. Run as
root inside a private directory, `tests/desktop-integration/test_desktop_and_launcher.py`
fails with `Permission denied`, because it drops to an unprivileged user that
cannot read the checkout.

### Iterating on one thing

Every gate is a plain script (more in `docs/BUILD.md`):

```bash
# Python gates (structure, privacy regression, leak, repro)
python3 tests/phase0/test_phase0_structure.py
for t in tests/privacy-regression/test_*.py; do python3 "$t"; done
python3 tests/leak/failclosed_sim.py && python3 tests/leak/leak_assertions.py
python3 tests/repro/test_repro_diff.py

# A shipping extension (proxy-manager or ai-sidebar)
npm --prefix extensions/proxy-manager ci
npm --prefix extensions/proxy-manager run build
npm --prefix extensions/proxy-manager test

# The dependency-free extension logic suites (no npm install needed)
tools/tsrun/run.sh extensions/proxy-manager/nodetests/*.nodetest.ts \
                   extensions/ai-sidebar/nodetests/*.nodetest.ts

# Experimental components — excluded from the preview, not run by release-gate.sh
cargo test   --locked --manifest-path native/vault-host/Cargo.toml
cargo clippy --locked --manifest-path native/vault-host/Cargo.toml --all-targets -- -D warnings
cargo test   --locked --manifest-path native/vpn-helper/Cargo.toml
npm --prefix extensions/vault-ui ci && npm --prefix extensions/vault-ui test
```

### What CI runs, and when

| Workflow | Runs on | What it gates |
|---|---|---|
| `.github/workflows/ci.yml` | every pull request, pushes to `main`, weekly | The component gates above for the code that ships, plus the pin-currency check. Expected green before merge. |
| `.github/workflows/experimental.yml` | only when `extensions/vault-ui`, `native/vault-host` or `native/vpn-helper` change; weekly for `cargo audit` | `cargo test` + `clippy -D warnings` and the vault-ui build. It never blocks a change to shipping code. |
| `.github/workflows/release.yml` | a `v<VERSION>` tag, or a manual dry-run | Re-runs the gates and assembles component artifacts into a draft release. Maintainers only. |

A pull request from a fork runs with a read-only token and no secrets. The
pin-currency job fails whenever Mozilla has shipped a newer Firefox stable than
the repository pins; that is the gate working, it is fixed by the maintainer's
rebase and not by your pull request — say so in the PR rather than working
around it.

## Finding something to work on

`docs/NEXT-MILESTONE.md` lists what the project is trying to finish next and
what is blocked on the maintainer. Issues labeled `good first issue` are scoped
to be doable from a clone with the command above. Before starting anything
larger than a small fix, open an issue describing the change so scope can be
agreed first.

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
- Fill in the pull-request template: the problem, the change, the component it
  touches, and the commands you actually ran with their result lines.

## Dependency updates

Three different things get called "a dependency update" here, and they are
handled differently:

| What | How it moves | Who owns it | What must run |
|---|---|---|---|
| **The Firefox pin** (`VERSION`, `build/scripts/fetch-verify-upstream.sh`) | By hand: a rebase of the patch series onto the new upstream stable, with the pref inventory, mozconfigs and docs re-verified. Dependabot does not and cannot track it. `ci/mfsa-track.sh --check-pin` turns CI red when the pin falls behind. | The maintainer | The component gates, the patch-apply smoke (`workflow_dispatch` on `ci.yml`), a real build, and `build/scripts/candidate-acceptance.sh` |
| **Build toolchain pins** — Rust and rustup versions, Docker base-image digests in `build/docker/`, and the Rust toolchain in `experimental.yml` | By hand, normally as part of a Firefox rebase (Firefox sets the minimum Rust version). Not tracked by Dependabot. | The maintainer | `python3 tests/repro/test_docker_base_pinned.py`, `python3 tests/release/test_ci_workflows.py`, then a build |
| **npm roots that ship or gate** (`extensions/proxy-manager`, `extensions/ai-sidebar`, `tools/gate-deps`) and **GitHub Actions pins** | Dependabot, monthly, one grouped pull request per root (`.github/dependabot.yml`). Semver-major toolchain bumps are ignored and done by hand. | Dependabot proposes; a maintainer reviews and merges. Nothing auto-merges. | `ci.yml` on the pull request: the `Extension (<name>)` job for an extension root, the Python gates for `tools/gate-deps`, every job for an Actions bump |
| **Excluded components** (`extensions/vault-ui`, `native/vault-host`, `native/vpn-helper`) | Version updates are off (limit 0). Advisories are watched by the weekly `cargo audit` job; a finding is fixed by hand. | The maintainer | `experimental.yml` |

Reviewing a dependency pull request: the title names the root (for example
"bump the proxy-manager group"), which tells you the component. Both shipping
extensions have `devDependencies` only, so an update changes how the XPI is
built and tested rather than what is bundled into it — confirm that is still
true (`dependencies` absent from the root's `package.json`) and that the
lockfile is the only other file changed. A GitHub Actions bump must keep every
`uses:` on a full commit SHA whose trailing comment is the tag that SHA really
carries; check it with `git ls-remote https://github.com/<owner>/<repo> refs/tags/<tag>`.

## Reporting bugs

Use the bug-report form. It asks for the commit or version, the platform, how
you installed or built, what you expected, what happened, and a minimal
reproduction. Redact before you paste: no passwords, API keys, proxy
credentials, private keys, cookies, browsing history or profile copies, and
replace usernames, hostnames and IP addresses in logs. Nobody triaging will ask
for any of those.

## Security issues

Do **not** open public issues or pull requests for vulnerabilities. Use the
private channel described in `docs/SECURITY.md` (see also
`.well-known/security.txt`).
