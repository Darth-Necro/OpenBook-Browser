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
| 1. Component gates | Any machine, offline; CI job `python-gates` | The sources, settings, packaging logic and fixtures agree with each other | `build/scripts/release-gate.sh` |
| 2. Installed-browser acceptance | A build host, against an installed candidate | Observed behaviour of a real binary built from the pinned upstream | `build/scripts/candidate-acceptance.sh` |
| 3. Experimental and manual | `.github/workflows/experimental.yml` (excluded components), or by hand | Excluded components compile and pass their own tests. Manual probes check one thing on one machine | See below |

Exit code `77` means **SKIP**. A SKIP is not a pass, and the project's gates do not treat it as one.

## Tier 1: component gates

Run the complete set:

```bash
build/scripts/release-gate.sh            # working tree; npm steps need registry access
build/scripts/release-gate.sh --clean    # pristine git-archive export (see the caveat below)
```

CI does not call `release-gate.sh`. Its `python-gates` job runs the same Python suites, with the
same globs, each as `python3 <path>`, on a full checkout. It also runs shell checks and the
first-run egress scaffold. The node:test suites run in their own CI job.

| Suite | What it checks | Requirements and notes |
|---|---|---|
| `phase0/test_phase0_structure.py` | Required directories and files exist; build scripts are executable; key strings in the fetch-verify and CI files | None |
| `phase1/test_phase1_config.py` | Structure and content of config, patches and scripts | None |
| `privacy-regression/test_*.py` (8 files) | AutoConfig and policy hardening, telemetry endpoints, branding selection, mozconfigs, fail-closed build wiring | Static: reads `config/` and `build/`. The shared helper `cfgparse.py` is imported by five of them |
| `release/test_*.py` (16 files, globbed) | Release-layer gates: scope-manifest agreement, versioning and changelog (`test_release_layer.py`), CI parity and documentation honesty (`test_ci_workflows.py`, `test_doc_consistency.py`), patch scope and series (`test_patch_scope.py`, `test_apply_patches.py`), fetch and signer pinning (`test_fetch_verify_upstream.py`, `test_pin_signer.py`), `.deb` listing (`test_deb_listing.py`), private-window coverage (`test_private_window_coverage.py`), egress scenario definitions (`test_leak_scenarios.py`), MFSA tracker failure classes (`test_mfsa_track.py`), promotion, provenance, package identity, permission validators | `test_build_provenance.py` replays a pre-fix commit from git history and needs a checkout with history |
| `desktop-integration/test_desktop_and_launcher.py` | The `.desktop` entry and launcher argument safety | As root, pass-through checks run as `$SUDO_USER` or `nobody`, so the working directory must be traversable by that user. `desktop-file-validate` runs only if installed |
| `install-upgrade/test_deb_build.py` | The `.deb` recipe, on an inert payload | Needs `dpkg-deb` and `fakeroot` |
| `install-upgrade/test_component_assembly.py` | Extension XPI assembly and dependency closure | Needs the locked parser: `npm ci --prefix tools/gate-deps`. Without it the suite exits 77 |
| `install-upgrade/test_apt_repo.py` | APT publisher controls, using throwaway keys and inert packages | Needs `dpkg-deb`, `apt-ftparchive` or `dpkg-scanpackages`, and `gpg` |
| `leak/failclosed_sim.py`, `leak/leak_assertions.py`, `leak/test_egress_classifier.py` | Fail-closed logic simulation on loopback; four static leak controls; typed egress verdicts | Offline |
| `leak/test_first_run_egress.py` | Scaffold for a first-run egress capture | Exits 77 unless `OPENBOOK_BIN` names a built browser. CI asserts the 77 |
| `repro/test_repro_diff.py`, `repro/test_docker_base_pinned.py` | The reproducible-build diff logic; Docker base images pinned by digest | Offline |
| `extensions/proxy-manager/nodetests/*.nodetest.ts`, `extensions/ai-sidebar/nodetests/*.nodetest.ts` | Extension logic, run from the real `.ts` sources through `tools/tsrun/run.sh` (Node type transform and `node:test`) | Node only, no npm dependencies. CI job "Extension logic (deps-free node:test)"; release gate section "node:test regressions" |

### Ungated suites

These two offline suites **pass today but no CI job or local gate executes them**:

- `leak/test_capture_parser.py` (18 checks). `release/evidence-manifest.json` cites it as a command, which is why it is listed here.
- `acceptance/test_expectations_are_real_prefs.py` (33 asserted preferences). It checks `acceptance/expect-preview.json` against `privacy-regression/known_prefs_162.txt`.

Run them by hand with `python3 tests/leak/test_capture_parser.py` and `python3 tests/acceptance/test_expectations_are_real_prefs.py`.
Adding them to the gate lists requires a change to `.github/workflows/ci.yml` and to `build/scripts/release-gate.sh`.

### Caveat: `--clean` has no history

`--clean` is the only proof that the gates install their own dependencies. It exports `HEAD` with `git archive`, which contains no history, and creates the export directory with `mktemp -d`, which is mode 0700. Two gates therefore FAIL in that run, and the release gate reports both as FAIL:

- `test_build_provenance.py`: the check that loads a pre-fix revision from git (`pre-fix implementation loadable from git`) cannot find it in an export without history (1 of 33 checks).
- `test_desktop_and_launcher.py`: run as root, it drops to `nobody` to execute the launcher from the export. `nobody` cannot traverse the 0700 directory (`Permission denied`; 2 of 33 checks).

Fixing either one changes the release gate or a test, so it is an owner decision. The working-tree run passes both, because the repository has history and its directories are traversable. Use the working-tree run for day-to-day work.

## Tier 2: installed-browser acceptance

Not part of CI. Run on a build host against an installed candidate:

```bash
build/scripts/candidate-acceptance.sh --candidate <artifact>
```

The script invokes these directly (verified in its source):

- `build/scripts/verify_payload.py`: checks the installed or staged payload for product identity and scope. It rejects a non-ELF or wrong-architecture binary, a wrong product name, vendor or version, a missing included extension, and any excluded component that leaked into the tree.
- `acceptance/marionette_probe.py` with `acceptance/expect-preview.json`: asks the running browser, from chrome context, whether each expected preference is present and locked, and whether the add-ons are active.
- `leak/netns_egress_observer.py`: runs the browser in its own network namespace with a default-deny egress filter and records the capture. It uses `leak/capture/harness.py`, `pcap.py` and `scenarios.py`. It exits 77 (BLOCKED) when a prerequisite is missing.

Runtime probes that the acceptance script does **not** invoke. Run them by hand against an installed Firefox, with geckodriver:

- `acceptance/ai-session-key-firefox.py`: session-only storage of the AI assistant's key.
- `acceptance/l10n-render-firefox.py`: renders the English and Spanish UI.

`acceptance/installed-extension-boundary.md` is a manual procedure for the installed add-on boundary.

## Tier 3: manual and experimental

- `install-upgrade/apt-enrollment-rehearsal.sh`: rehearses the client-side APT steps from `docs/INSTALL.md`, using a throwaway key and a placeholder package served from `127.0.0.1`. It proves the command sequence and nothing about the real repository.
- Experimental components (`extensions/vault-ui`, `native/vault-host`, `native/vpn-helper`) are excluded from the preview. `.github/workflows/experimental.yml` runs their `npm test` and their `cargo test` and `cargo clippy -D warnings`. A green run is not evidence about shipped code.
- `build/docker/vault-harness.Dockerfile` runs the vault host's destructive test suite in a disposable container. Its default `CMD` is `cargo test --locked` for the crate:

  ```bash
  docker build -f build/docker/vault-harness.Dockerfile -t openbook-vault-harness .
  docker run --rm openbook-vault-harness
  ```

## Helpers, not tests

| File | Role |
|---|---|
| `privacy-regression/cfgparse.py` | Strips JavaScript comments from AutoConfig without corrupting `//` inside string literals |
| `leak/capture/harness.py`, `pcap.py`, `scenarios.py` | Components of the egress observer. `pcap.py` is a standard-library-only pcap reader |
| `repro/repro_diff.py` | The reproducible-build comparison tool that `test_repro_diff.py` exercises |

## Conventions

- Run Python suites as `python3 <path>`. Do not rely on the executable bit: CI and the release gate both invoke them that way.
- Fixtures must be synthetic: throwaway keys, inert payloads, crafted packets, and placeholder values such as `fixture-key-not-real`. Never commit a captured pcap, a profile, or a session store. `.gitignore` blocks those extensions.
- `release/evidence/` is protected record, not test fixture. Do not regenerate or edit it to make a test pass.
- A failing gate is reported as FAIL with its log. Do not skip, weaken, or delete it to get a green run.
