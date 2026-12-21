<!-- SPDX-License-Identifier: MPL-2.0 -->

# Tests

This directory holds the verification suites for the OpenBook layer (patches, settings,
branding, the shipping extensions, packaging and release logic) and for the
installed-browser acceptance path.

**A passing suite does not show that a browser was built, installed, or observed.**
Each tier below says what its result means. Read `docs/ACCEPTANCE.md` for why the
two release commands are separate.

## The three tiers

| Tier | Where it runs | What a pass means | Entry point |
|---|---|---|---|
| 1. Component gates | Linux, no browser build; CI job `python-gates` in `ci.yml` and `release.yml` | The sources, settings, packaging logic and fixtures agree with each other | `build/scripts/release-gate.sh` |
| 2. Installed-browser acceptance | A build host, against an installed candidate | Observed behaviour of a real binary built from the pinned upstream | `build/scripts/candidate-acceptance.sh` |
| 3. Experimental and manual | `.github/workflows/experimental.yml` (excluded components), or by hand | Excluded components compile and pass their own tests. Manual probes check one thing on one machine | See below |

Exit code `77` means **SKIP**. A SKIP is not a pass, and the project's gates do not treat it as one.

## Tier 1: component gates

Run the complete set:

```bash
build/scripts/release-gate.sh            # working tree; the gate-deps bootstrap needs npm registry access
build/scripts/release-gate.sh --clean    # pristine export of HEAD (see the caveat below)
```

**The authoritative list is `tests/gate-manifest.json`.** It names 25 scripts and two globs
(`tests/privacy-regression/test_*.py`, `tests/release/test_*.py`), plus one excluded scaffold with its reason.
`tests/release/test_gate_manifest.py` fails if a listed gate is missing from `ci.yml`, `release.yml` or
`build/scripts/release-gate.sh`, and if a `test_*.py` in the tree is neither listed, matched by a glob, nor
excluded with a reason. A new gate means editing the manifest and all three runners.

CI does not call `release-gate.sh`. The `python-gates` jobs in `ci.yml` and `release.yml` run the same scripts
and globs, each as `python3 <path>`. In `ci.yml` that job also runs shell syntax checks and the first-run egress
scaffold, and it checks out full history (`fetch-depth: 0`). The node:test suites run in their own job, `node-logic-tests`.

| Group | Suites | What they check | Requirements and notes |
|---|---|---|---|
| Structure and configuration | `phase0/test_phase0_structure.py`, `phase1/test_phase1_config.py` | Required directories and files; config, patch and script structure | None |
| Privacy regression | `privacy-regression/test_*.py` (8 files, globbed) | AutoConfig and policy hardening, telemetry endpoints, branding, mozconfigs, fail-closed build wiring | Static checks over the repository. `cfgparse.py`, a helper, is imported by five of the files |
| Release layer | `release/test_*.py` (38 files, globbed) | Scope, patch series, fetch and signer pinning, promotion, provenance, package identity, permissions, the .deb control-member allowlist, install and desktop claims, the installed-package verifier's offline logic (it never reports a graphical step or a stand-in as evidence), CI and documentation parity | `test_build_provenance.py` replays a pre-fix commit from git history, so it needs full history (see the caveat) |
| Desktop | `desktop-integration/test_desktop_and_launcher.py`; by hand, not in the gate: `desktop-integration/verify_installed_deb.py` | `.desktop` entry and launcher argument safety; the verifier installs a given `.deb` into a clean Ubuntu 24.04 container and walks the headless part of the release checklist (dependencies, menu entry, icons, launch, window class, link hand-off, uninstall), reporting PASS, FAIL or NOT_RUN per step | Run as root, its pass-through checks execute as `$SUDO_USER` or `nobody`, so the working directory must be traversable by that user. `desktop-file-validate` runs only if installed |
| Install and packaging | `install-upgrade/test_deb_build.py`, `test_component_assembly.py`, `test_apt_repo.py`, `test_rehearse_update.py`, `test_ext_dist_fresh.py` | The `.deb` recipe on an inert payload; extension dependency closure; APT publisher controls with throwaway keys; update rehearsal | `test_deb_build.py` needs `fakeroot` and `dpkg-deb`. `test_component_assembly.py` exits 77 without `npm ci --prefix tools/gate-deps`. `test_rehearse_update.py` exits 77 unless it runs as root with `unshare`, `chroot`, `gpg` and `dpkg-deb` present. `test_apt_repo.py` needs `gpg`, `dpkg-deb`, and `apt-ftparchive` or `dpkg-scanpackages` |
| Leak | `leak/` (10 files, all in the manifest) | Fail-closed simulation; the four leak controls; egress classifier; capture parser and validity; detector mutations; capture hardening | Runs in CI without root and without a browser |
| Acceptance, offline | `acceptance/test_expectations_are_real_prefs.py`, `test_marionette_probe.py`, `test_marionette_probe_mutations.py`, `test_private_window_plan.py` | Every asserted preference in `acceptance/expect-preview.json` appears in the Firefox 162 pref list, `privacy-regression/known_prefs_162.txt`; the Marionette probe's judgement logic; the private-window plan's judgement on fabricated observations | No browser needed |
| Reproducible build | `repro/test_repro_diff.py`, `repro/test_repro_build.py`, `repro/test_docker_base_pinned.py` | The comparison logic in `repro_diff.py`; Docker base images pinned by digest | No browser needed |
| Extension logic | `extensions/proxy-manager/nodetests/*.nodetest.ts`, `extensions/ai-sidebar/nodetests/*.nodetest.ts` | Extension logic run from the real `.ts` sources through `tools/tsrun/run.sh` | Node 22; no npm dependencies. CI job `node-logic-tests`; release gate section "node:test regressions" |

### Outside the gate manifest

These files under `tests/` are not listed in `tests/gate-manifest.json`:

- `acceptance/private_window_acceptance.py` is a plan and harness. Its header reads `STATUS: NOT RUN`: no build existed where it was written. Do not cite it as evidence that private windows are protected. Its judgement logic is tested by `test_private_window_plan.py`, which is gated.
- `acceptance/proxy_leak_gate.py` and `acceptance/ai_provider_gate.py` are the installed-candidate harnesses for the `proxy-live-leak-capture` and `ai-provider-integration` gates; `candidate-acceptance.sh` runs them. They need Docker, root, `nsenter` and a built candidate, and exit 77 with the missing prerequisite otherwise. They have not been run against a candidate built from this tree. Their judgement logic, capture-validity rule and result documents are tested offline by `release/test_extension_gate_verdicts.py`, and the wiring by `release/test_acceptance_extension_gates.py`; both are gated. Which uid runs what (harnesses as root, browser gates unprivileged, ADR-0060) is observed by `release/test_acceptance_privilege.py`.
- `release/test_release_gate_privilege.py` observes which privilege `release-gate.sh` gives the root-only `install-upgrade/test_rehearse_update.py` (an ordinary user with passwordless sudo: `sudo -n`, as CI does; nothing else is escalated; no sudo leaves the gate at exit 77, a FAIL; ADR-0062). It is fixture evidence about the wiring, not a run of the gate.
- `acceptance/ai-session-key-firefox.py` and `acceptance/l10n-render-firefox.py` are runtime probes. Run them by hand against an installed Firefox with `FIREFOX_BIN` and `GECKODRIVER` set. `candidate-acceptance.sh` does not invoke them.
- `leak/test_first_run_egress.py` is a specification scaffold. It exits 77 unless `OPENBOOK_BIN` names a built browser. CI runs it with `OPENBOOK_BIN` empty and asserts the 77. `release-gate.sh` does not run it.

### Caveat: `--clean` and root

`release-gate.sh --clean` re-runs the gates in a pristine export of `HEAD` (`git archive`, or a pruned copy when there is no `.git`), without `node_modules`. It proves the gates install what they need instead of silently borrowing a developer's leftover `node_modules`. If the working tree is dirty, the script copies the working tree instead and reports which source it used. The export has no git history, and its directory comes from `mktemp -d`, which is mode 0700.

Measured on the head of this branch, as root, with the CI packages installed (`fakeroot desktop-file-utils librsvg2-bin`):

- `--clean` FAILs five suites.
  - `test_build_provenance.py`: 1 of 40 checks. `pre-fix implementation loadable from git` needs commit `4dd1e17`, which an export without history does not contain.
  - `test_release_gate_evidence.py`: 1 of 19 checks. `an all-PASS run whose revision/dirtiness cannot be determined is BLOCKED, not PASS` gets PASS. On an export of `origin/main`, the same test fails a different check (`all-pass with exit 0 is PASS`), so its result depends on where it runs.
  - `test_evidence_manifest_guard.py`: 1 of 16 checks. In the export, the two gates above exit 1, so the committed PASS rows for `build-provenance-trust` and `desktop-and-launcher` are stale.
  - `test_desktop_and_launcher.py`: 2 of 34 checks. As root, the test runs the launcher as `nobody` through `setpriv`. The export directory is 0700, so `nobody` cannot reach the launcher, and it exits 126 (`Permission denied`).
  - `test_deb_build.py`: exit 77 as root (247 checks ran, 1 skipped). CI runs it without `sudo` (`ci.yml:143`), as a non-root user. Run that way, it passes (249 checks). (Re-measured after the Depends-derivation, `postrm`, icon and launcher changes of the desktop-integration branch; the earlier figures were 39 + 1 skipped as root and 41 as a user. The suite also needs `librsvg2-bin` — or inkscape or ImageMagick — because a release `.deb` build now fails closed without a rasterizer; without one the suite runs only its pure checks and exits 77.)
- The working-tree run as root has two FAILs, both caused by running as root:
  - `test_deb_build.py`, as above.
  - `test_evidence_manifest_guard.py`: the committed row for `desktop-and-launcher` records 43 checks. An ordinary user gets 43 (`OK: desktop entry + launcher arg-safety — 43 checks passed.`). Root gets 35, because `main()` runs different functions for each uid (`tests/desktop-integration/test_desktop_and_launcher.py:487-506`).

CI does not call `release-gate.sh`; it runs each suite directly. For CI parity, run the `.deb` and desktop suites as an ordinary user, and run `test_rehearse_update.py` under `sudo`, as `ci.yml` does at line 146. Run as an ordinary user with passwordless sudo, `release-gate.sh` now does that last step itself (ADR-0062); the root figures above are unchanged. Set `OPENBOOK_REQUIRE_TOOLS=1` as CI does (`ci.yml:84-86`). Each `--clean` FAIL is an owner decision: fixing one changes a gate, a test, or a protected evidence record.

## Tier 2: installed-browser acceptance

Not part of CI. Run on a build host against a built artifact:

```bash
build/scripts/candidate-acceptance.sh --candidate <.tar.xz|.deb> [--descriptor <manifest.json>]
```

The script runs these directly (verified in its source):

- `build/scripts/verify_payload.py` checks the unpacked payload: ELF validity and architecture, product name, vendor and version, that the included extension XPIs are present, and that no excluded component is present.
- `tests/acceptance/marionette_probe.py` with `tests/acceptance/expect-preview.json` asks the running browser, over Marionette, whether each expected preference is present and locked, and whether the add-ons are active.
- `tests/leak/netns_egress_observer.py` runs the browser in a dedicated network namespace with a default-deny egress filter and records the capture. It needs root and exits 77 (BLOCKED) when a prerequisite is missing. It uses `tests/leak/capture/harness.py`, `pcap.py` and `scenarios.py`.
- With `--descriptor`, it also runs `build/scripts/build_provenance.py --verify-package` for an archive, or `build/scripts/deb_binding.py --verify` for a `.deb`.

`tests/acceptance/installed-extension-boundary.md` is a manual procedure for the installed add-on boundary.

`tests/acceptance/keyboard-a11y/` drives an unpacked candidate with the keyboard only (welcome page, proxy controls, assistant with a local mock provider) and records focus order, accessible names, focus visibility and status-region changes. It collects evidence for ADR-0072; it is not a gate and CI does not run it (it needs a built browser and root).

## Tier 3: manual and experimental

- `install-upgrade/apt-enrollment-rehearsal.sh` rehearses the client-side APT steps from `docs/INSTALL.md`, using a throwaway key and a placeholder package served from `127.0.0.1`. It proves the command sequence and nothing about the real repository.
- The excluded components (`extensions/vault-ui`, `native/vault-host`, `native/vpn-helper`) are not in the preview. `.github/workflows/experimental.yml` runs `npm ci`, `npm run build` and `npm test` for the vault UI, and `cargo test` and `cargo clippy` with `-D warnings` for each native crate. A green run is not evidence about shipped code.
- `build/docker/vault-harness.Dockerfile` runs the vault host's tests in a disposable container. Its default `CMD` is `cargo test --locked --manifest-path native/vault-host/Cargo.toml`:

  ```bash
  docker build -f build/docker/vault-harness.Dockerfile -t openbook-vault-harness .
  docker run --rm openbook-vault-harness
  ```

## Helpers, not tests

| File | Role |
|---|---|
| `privacy-regression/cfgparse.py` | Strips JavaScript comments from an AutoConfig file without corrupting `//` inside string literals |
| `leak/capture/harness.py`, `pcap.py`, `scenarios.py` | Components of the egress observer. `pcap.py` is a standard-library-only pcap reader |
| `lib/result_contract.py` | The machine-readable result contract: four outcomes and their exit codes. Used by the leak tests and `netns_egress_observer.py` |
| `repro/repro_diff.py` | The reproducible-build comparison that `test_repro_diff.py` exercises |

## Conventions

- Run Python suites as `python3 <path>`. Do not rely on the executable bit: CI and the release gate both invoke them that way.
- Fixtures must be synthetic: throwaway keys, inert payloads, crafted packets, and placeholder values that are visibly fake (the APT rehearsal's package uses `Maintainer: Test <t@invalid>`).
- Never commit a captured pcap, a browser profile, or a session store. `.gitignore` blocks `*.pcap`, `*.pcapng`, `*.mozlz4` and `*.jsonlz4`. It cannot recognise a profile directory, so check `git status` before every commit.
- `release/evidence/` is protected record, not test fixture. Do not regenerate or edit it to make a test pass.
- A failing gate is reported as FAIL with its log. Do not skip, weaken, or delete it to get a green run.
