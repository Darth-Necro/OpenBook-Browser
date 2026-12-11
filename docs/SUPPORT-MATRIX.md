<!-- SPDX-License-Identifier: MPL-2.0 -->

# Support matrix

What OpenBook is tested on, and how each statement is known. Written
2026-12-10 against `main` at `b660a8d`, which pinned **Firefox 156.0**
(`VERSION` = `156.0-1`). **Update 2026-12-11:** `main` now pins **Firefox 162.0**
(`VERSION` = `162.0-1`). The dated records below that name 156.0 are history
for the previous pin and must be re-earned for 162.0
(`docs/NEXT-MILESTONE.md`).

**No build of OpenBook is published.** "Supported" here means "exercised by a
check you can point at", not "available to download".

## How to read this

Every positive statement carries one of three kinds of proof. Anything without
one is marked **unverified**, which means exactly that — not "probably works".

| Proof | Meaning |
|---|---|
| **CI job** | A job in `.github/workflows/` that runs on every pull request. It runs on GitHub's `ubuntu-latest` x86-64 image and tests the source layer; it never builds or launches a browser. |
| **Reproducible test** | A script in this repository you can run from a clone. |
| **Dated record** | An observation of a real built browser, recorded in `release/evidence-manifest.json` with the artifact hash it was made against. It was true for that artifact on that date; it is not re-checked by CI. |

Status words: **current** — in the preview scope and backed by proof;
**experimental** — source is in the tree and tested, but it does not ship and
makes no user-facing promise; **planned** — a project goal with no
implementation to test; **unavailable** — deliberately absent from the preview.

## Operating system and architecture

| Target | Status | Proof |
|---|---|---|
| Linux x86-64, built and run in the pinned Ubuntu 24.04 build image | **current** | Dated record: a Firefox 156.0 + OpenBook build was packaged, launched and observed on 2026-09-18 (`release/evidence-manifest.json`, candidate `openbook-156.0.en-US.linux-x86_64.tar.xz`, sha256 `b8f7f128…1185`, signed with a disposable key — not a release). Base image pinned by digest: reproducible test `python3 tests/repro/test_docker_base_pinned.py`. |
| Other Linux distributions and desktops (Debian, Fedora, Arch, …; GNOME, KDE, Wayland, X11) | **unverified** | Nothing has been run on them. The `.deb` recipe declares `libgtk-3-0`, `libdbus-glib-1-2`, `libx11-6`, `libxcb1`, `libxext6`, `fontconfig`; whether that list is complete on any given distribution is untested. |
| Linux arm64 | **planned** | Named in the build plan only. No mozconfig, no CI, no test. |
| Windows x64, macOS universal | **planned — out of scope for the preview** | `build/mozconfig/mozconfig.win-x64` and `mozconfig.macos-universal` exist, but nothing builds, tests, signs or packages those targets (ADR-0020, `release/scope-manifest.json` target `linux-x64`). |

## Toolchains

| Toolchain | Status | Proof |
|---|---|---|
| Source gates: Python 3.11, Node.js 22 | **current** | CI job `Privacy / leak / packaging / repro gates (Python)` and `Extension (<name>)` in `ci.yml` (`python-version: "3.11"`, `node-version: "22"`). |
| Source gates: Python 3.13.18, Node.js 22.23.5, npm 10.9.9 on Ubuntu 24.04.5 x86-64 | **current** | Reproducible test: `build/scripts/release-gate.sh` from a clean clone ended `COMPONENT GATES: PASS` on 2026-12-10. |
| Source gates on Python 3.9 / 3.10, Node.js other than 22, macOS or Windows hosts | **unverified** | `CONTRIBUTING.md` states Python 3.9 as the floor; no job or record exercises it. |
| Browser build: Rust 1.90.0, rustup 1.27.1, in `build/docker/build.linux.Dockerfile` | **current for Firefox 156.0** | Dated record: the 2026-09-18 build (`environment` in `release/evidence-manifest.json`; it needed `OPENBOOK_BUILD_JOBS=4` and `--disable-debug-symbols` on a 16 GB host). The 162.0 pin raised the build image to Rust 1.95.0; no dated 162.0 build record is committed to `release/evidence-manifest.json` yet. |
| Experimental native hosts: Rust 1.90.0 | **experimental** | CI job `<crate> (experimental Rust)` in `experimental.yml` (`cargo test` + `clippy -D warnings`), path-filtered. |

## Package formats and update path

| Format | Status | Proof |
|---|---|---|
| `tar.xz` (linux-x86_64) | **current** | Dated record: the 2026-09-18 candidate is a `tar.xz`; permissions, identity/seal, launch, hardening, extension activation and egress gates are PASS against its hash. `release/scope-manifest.json` declares `package_format: tar.xz`. |
| `.deb` | **experimental** | The recipe is fixture-tested — CI job `python-gates`, reproducible test `python3 tests/install-upgrade/test_deb_build.py`. No real OpenBook `.deb` has been installed and observed: **installed behavior is unverified**. |
| Signed APT repository | **experimental** | The publisher is fixture-tested — `python3 tests/install-upgrade/test_apt_repo.py`. No repository is live and no release key exists. |
| Upgrade from version N to N+1 over the signed channel | **blocked** | `signed-update-n-to-n1` is `BLOCKED` in `release/evidence-manifest.json`: it needs a previously published signed build to upgrade from. Promotion refuses on it. |
| rpm, Flatpak, AppImage, dmg, pkg, exe, msi | **planned — not produced** | `build/scripts/package.sh` accepts the format names; nothing tests or ships them and they are out of scope for the preview. |

## Features

These rows follow `release/scope-manifest.json` — that file wins if the two
ever disagree.

| Capability | Status in the preview | Proof / note |
|---|---|---|
| Hardening settings (AutoConfig + enterprise policy) | **current** | CI job `python-gates` (`tests/privacy-regression/`). In force in a running browser: dated record `runtime-hardening-effective` PASS, 2026-09-18. |
| No telemetry on first run | **current, with a caveat** | Static gates in CI. Live capture: dated record `independent-egress-capture` PASS, 2026-09-18, for the 156.0 candidate. `release/scope-manifest.json` still lists `zero_telemetry.runtime_proof` as `BLOCKED`; the two files disagree and the stricter reading applies until a release candidate is captured. |
| Proxy manager (browser-local, fail-closed) | **current as source; live leak capture blocked** | CI jobs `Extension (proxy-manager)` and `Extension logic (deps-free node:test)`; `python3 tests/leak/failclosed_sim.py`. `acceptance_status: BLOCKED` in the scope manifest: a packet capture of DNS/WebRTC/IPv6/direct-bypass on an installed browser has not been recorded. It is browser-local routing, **not a VPN**, and does not hide your IP address. |
| AI assistant (off by default, opt-in) | **current as source; installed integration blocked** | CI job `Extension (ai-sidebar)` and the node:test suites. `acceptance_status: BLOCKED` in the scope manifest for installed-browser provider integration. |
| Safe Browsing (malware/phishing protection) | **unavailable** | No Google Safe Browsing API key is shipped, so the browser disables it at runtime (verified on the 156.0 build, 2026-09-18). |
| Firefox profile encryption | **unavailable** | The profile is not encrypted at rest. `extensions/vault-ui` and `native/vault-host` are experimental and excluded from the artifact. |
| Hardware-backed lockout (TPM 2.0 / Secure Enclave), cryptographic erasure | **unavailable** | Unimplemented skeletons; excluded from the artifact. |
| System-wide VPN / kill switch | **unavailable** | `native/vpn-helper` is a deferred scaffold; excluded from the artifact. There is no OS tunnel and no system firewall rule. |
| In-app updater | **unavailable by design** | Disabled (`DisableAppUpdate`); updates are meant to arrive through the signed package channel, which is not live. |

## What the provenance and SBOM records cover

A release is meant to carry two kinds of record. They cover different things,
and neither covers the whole browser.

| Record | Produced by | Covers | Does not cover |
|---|---|---|---|
| CycloneDX SBOM (`npm-proxy-manager.cdx.json`, `npm-ai-sidebar.cdx.json`) | `ci/sbom.sh`, via `build/scripts/package-components.sh --with-sbom` in the release workflow | The npm dependency tree of the two shipping extensions (314 and 306 components at `b660a8d`). Both extensions declare `devDependencies` only, so this is an inventory of the **build and test toolchain** (TypeScript, Jest, type packages), not of code bundled into the XPIs. | The Gecko runtime and everything Firefox vendors (Rust crates, C/C++ libraries, bundled fonts and dictionaries); the compiler, linker and system libraries in the build image; `tools/gate-deps`; the excluded components. There is no SBOM for the browser binary. |
| `SHA256SUMS` + `ASSET-MANIFEST` (component set) | `build/scripts/package-components.sh` | The two XPIs, the settings overlay tarball and the SBOM files; re-assembly is checked byte-identical in the release workflow. | The browser `tar.xz` and `.deb`, which come from a build host. |
| Build provenance attestation (`openbook-build-provenance.json`) | `build/scripts/build_provenance.py` at build time, signed on maintainer hardware | The identity of one browser build: source revision, upstream Firefox version and source hash, ordered patch-set hash, mozconfig hash, toolchain, build flags, and a seal over every file in the built application tree (stripped binaries bound by GNU build-id, ADR-0027). | Where the toolchain and the build image's packages came from; the hosted-CI component artifacts; whether an independent rebuild matches. Without an approved signature it is `UNVERIFIED` — and no release key exists yet, so no verified attestation has been produced. The one attestation on record was signed with a disposable key. |
| Reproducibility | `ci/repro-diff.sh`, `tests/repro/` | Deterministic repacking of the component artifacts; the diff harness self-test. | A byte-identical independent rebuild of the browser has not been performed. |

No SLSA level is claimed, and no attestation is published to a transparency log.
