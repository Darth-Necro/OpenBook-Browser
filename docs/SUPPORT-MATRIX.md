<!-- SPDX-License-Identifier: MPL-2.0 -->

# Support matrix

What OpenBook is checked on, and how each statement can be checked. Written
2026-12-12 against the Firefox 162.0 pin (`VERSION`, `release/scope-manifest.json`).

**No accepted OpenBook build of the current pin exists**, and this page does not
describe anything you can download. "Supported" here means "exercised by a check
you can point at". The scope of the preview is defined by
`release/scope-manifest.json`, and per-gate status by
`release/evidence-manifest.json`; where this page and those files disagree, the
files win and this page is wrong.

## How to read this

Every positive statement names one of three kinds of proof. Anything without one
is marked **unverified**, which means exactly that, not "probably works".

| Proof | Meaning |
|---|---|
| **CI job** | A job in `.github/workflows/ci.yml` or `.github/workflows/experimental.yml`. It runs on a GitHub-hosted `ubuntu-latest` runner and checks the source layer. It never builds or launches a browser. |
| **Repository test** | A script in this repository that you can run from a clone. |
| **Recorded observation** | An observation of one built browser, written down in `docs/remediation/STATUS.md` and `docs/remediation/ledger.json`. It was true for that one artifact. It is not re-checked by CI, and it is not acceptance evidence. |

Status words: **current** means in the preview scope and backed by a proof of
the kind named; **experimental** means the source is in the tree and tested, but
it does not ship; **planned** means a project goal with nothing to test;
**unavailable** means deliberately absent from the preview.

## Operating system and architecture

| Target | Status | Proof |
|---|---|---|
| Linux x86-64, source layer (settings, patches, extensions, packaging logic) | **current** | CI jobs in `ci.yml` on `ubuntu-latest`. Repository test: `build/scripts/release-gate.sh` (`tests/README.md` describes what it covers and how its result differs when run as root). |
| Linux x86-64, built browser | **unverified as an accepted build** | The build image is `build/docker/build.linux.Dockerfile`, an Ubuntu 24.04 base pinned by digest (repository test: `python3 tests/repro/test_docker_base_pinned.py`). Recorded observation: two Firefox 162.0 linux-x64 candidates, both signed with a disposable test key, were driven in a real browser during remediation (a pre-wave candidate, and a rebuild at `e91744c`). `docs/remediation/ledger.json` marks six entries as observed on them (F01, F7, F9, G2A-1, OBS-01, OBS-02; printed by `python3 tests/release/test_ledger.py`) and states that no accepted candidate exists and that the rebuilt candidate predates the current tree, so it must be rebuilt before any acceptance. `docs/remediation/STATUS.md` notes that the evidence directories are outside the repository and not durable. Every installed-candidate row in `release/evidence-manifest.json` is `NOT_RUN` or `BLOCKED`. |
| Other Linux distributions and desktops | **unverified** | Nothing in the repository records a run on them. The `.deb` recipe in `build/scripts/package.sh` declares `libgtk-3-0`, `libdbus-glib-1-2`, `libx11-6`, `libxcb1`, `libxext6` and `fontconfig`; whether that list is complete on any distribution is untested. |
| Linux arm64 | **planned** | No mozconfig, no CI job, no test. Out of scope for the preview. |
| Windows x64, macOS universal | **planned**, out of scope for the preview | `build/mozconfig/mozconfig.win-x64` and `build/mozconfig/mozconfig.macos-universal` exist. No job or test builds, signs or packages those targets; the scope manifest's target is `linux-x64`. |

## Toolchains

| Toolchain | Status | Proof |
|---|---|---|
| Source gates on Python 3.11 and Node.js 22 | **current** | CI jobs `python-gates`, `extension-tests` and `node-logic-tests` in `ci.yml` set those versions. |
| Source gates on other Python or Node.js versions, or on macOS or Windows hosts | **unverified** | `CONTRIBUTING.md` and `docs/BUILD.md` name Python 3.9 as the floor. No job exercises it. |
| Browser build toolchain: the Rust and rustup versions pinned in `build/docker/build.linux.Dockerfile` | **unverified for the current pin** | The Dockerfile's own comment says the Rust version was raised from the verified 162.0 source's minimum and that the image had not been rebuilt with it when that comment was written. No accepted build records the toolchain. |
| Experimental native hosts on Rust 1.90.0 | **experimental** | CI job `native-crates` in `experimental.yml` (`cargo test` and `clippy -D warnings`), path-filtered to changes in those components. |

## Package formats and update path

| Format | Status | Proof |
|---|---|---|
| `tar.xz` (linux-x86_64) | **current as tooling; no accepted artifact** | `release/scope-manifest.json` declares `package_format: tar.xz`. Packaging, identity and permission logic are covered by repository tests under `tests/release/` over fixtures. The installed-candidate gates are `NOT_RUN` in `release/evidence-manifest.json`. |
| `.deb` | **experimental** | The recipe is fixture-tested: `python3 tests/install-upgrade/test_deb_build.py` (needs `fakeroot` and `dpkg-deb`, and skips when run as root; CI runs it as an ordinary user). No OpenBook `.deb` of the current pin has been recorded as installed and observed. |
| Signed APT repository | **experimental** | The publisher is fixture-tested with throwaway keys: `python3 tests/install-upgrade/test_apt_repo.py`. `docs/UPDATE-CHANNEL.md` is a design; no approved signing key exists (`docs/remediation/open-claims.md` C9). |
| Upgrade from version N to N+1 over the signed channel | **blocked** | `signed-update-n-to-n1` is `BLOCKED` in `release/evidence-manifest.json`: it needs a previously published signed build to upgrade from. `build/scripts/promote.sh` refuses a candidate without it (`docs/PROMOTION.md`). |
| Any other package format | **planned**, out of scope for the preview | `build/scripts/package.sh` accepts further format names. Nothing tests or ships them. |

## Features

`release/scope-manifest.json` is the authority for these rows, and the README
section "Preview scope" explains them. This table only adds where the proof is.

| Capability | Status in the preview | Proof and limit |
|---|---|---|
| Hardening settings (AutoConfig and enterprise policy) | **current as source** | CI job `python-gates` (`tests/privacy-regression/`). In a running browser: `runtime-hardening-effective` is `NOT_RUN`; see `docs/remediation/open-claims.md` C16 for the one recorded probe and why it must be repeated. |
| No telemetry and no unattributed connection on first run | **current as configuration; runtime proof blocked** | Static gates in CI. `release/scope-manifest.json` records `zero_telemetry.runtime_proof` as `BLOCKED`, and `independent-egress-capture` is `NOT_RUN`. Open claim C1. |
| Proxy manager (browser-local, fail closed) | **current as source; live leak capture not run** | CI jobs `extension-tests` and `node-logic-tests`; `python3 tests/leak/failclosed_sim.py`. `proxy-live-leak-capture` is `NOT_RUN`. It is browser-local routing, not a VPN, and does not hide your IP address. `docs/PROTECTED-MODE.md` says where it stops. Open claims C3, C4, C13. |
| AI assistant (off by default, opt-in) | **current as source; installed integration not run** | CI jobs `extension-tests` and `node-logic-tests`. `ai-provider-integration` is `NOT_RUN`. Open claim C6. |
| Safe Browsing | **unavailable** | No API key is shipped and the related preferences are locked off (`config/autoconfig/openbook.cfg`). Open claim C5. |
| Firefox profile encryption; hardware-backed lockout; cryptographic erasure | **unavailable** | `extensions/vault-ui` and `native/vault-host` are experimental and excluded from the artifact. Open claim C7. |
| System-wide VPN or kill switch | **unavailable** | `native/vpn-helper` is excluded from the artifact. There is no OS tunnel and no system firewall rule. |

## What the SBOM and provenance records cover

| Record | Produced by | Covers | Does not cover |
|---|---|---|---|
| CycloneDX SBOM for the shipping extensions | `ci/sbom.sh` | The npm dependency tree of the components the scope manifest ships. Both shipping extensions declare `devDependencies` only, so this lists their build and test toolchain, not code bundled into the XPIs. | The Gecko runtime and everything Firefox vendors, the compiler and system libraries of the build image, `tools/gate-deps`, and the excluded components. There is no SBOM for the browser binary. |
| Build provenance attestation | `build/scripts/build_provenance.py`, signed on maintainer hardware | The identity of one browser build: its source, patch set, configuration and the files in the built tree (`docs/BUILD.md`). | Anything until an approved signing key exists. Open claim C9: there is none, and no candidate hash for the current pin. |
| Reproducibility | `ci/repro-diff.sh`, `tests/repro/` | Deterministic repacking of the component artifacts and the comparison harness. | An independent byte-identical rebuild of the browser. Open claim C8. |

No SLSA level is claimed.
