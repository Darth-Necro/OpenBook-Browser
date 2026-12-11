<!-- SPDX-License-Identifier: MPL-2.0 -->

# OpenBook release pipeline (Build Plan §9)

This is the authoritative description of the end-to-end pipeline that turns a
pinned, verified upstream Firefox release into signed, reproducible OpenBook
artifacts. It is intentionally **fail-hard** at the trust-critical steps: a hash
mismatch, a patch conflict, or a missing signing key **stops the release**.

Pinned upstream: **Firefox 162.0** (`FIREFOX_VERSION` in
`build/scripts/fetch-verify-upstream.sh` is the only definition; `ci/mfsa-track.sh`
reads it from there rather than keeping its own copy).

Shipping scope is the **Linux x64 developer preview** defined in
`release/scope-manifest.json`. Everything below describes that one target.

## Versioning and triggering (ADR-0017)

Releases are versioned `<upstream-firefox-version>-<openbook-build>`
(e.g. `162.0-1`; a rebuild over the same upstream increments the suffix, a
re-pin resets it to `-1`). The single source of truth is the **`VERSION`** file
at the repo root; `tests/release/test_release_layer.py` fails CI if it drifts
from the upstream pin or the changelog, and the release workflow
(`.github/workflows/release.yml`) refuses a `v*` tag that does not match it.

Pushing tag `v<VERSION>` runs every offline gate and assembles the component
artifacts this repo can build on hosted runners — extension XPIs, linux-x64
native hosts + manifests, the settings overlay tarball
(`build/scripts/package-components.sh`, deterministic), a strict CycloneDX
SBOM, and `SHA256SUMS` — into a **draft** GitHub release. Signing never runs
in CI; full browser packages come from the per-OS build hosts. The draft is
published only after `docs/RELEASE-CHECKLIST.md` is fully checked.

## Stages

```
fetch -> verify (FAIL HARD) -> apply patches (FAIL on conflict) -> matrix build
      -> tests -> package -> sign -> publish (checksums + signatures + SBOM)
```

1. **Fetch.** `build/scripts/fetch-verify-upstream.sh` downloads the exact pinned
   `firefox-162.0.source.tar.xz` plus Mozilla's SHA-256 manifest and detached
   signature.
2. **Verify — FAIL HARD.** Verify the SHA-256 against Mozilla's manifest **and**
   the detached GPG signature against Mozilla's signing key. Any mismatch aborts
   the entire pipeline with a nonzero exit; nothing downstream runs. (Security
   invariant: source integrity is non-negotiable.)
3. **Apply patches — FAIL on conflict.** `build/scripts/apply-patches.sh` applies
   the ordered OpenBook patch series (branding / privacy / features). A patch that
   does not apply cleanly **stops the build and alerts** — we never force or
   partially apply a series (a half-applied privacy patch is a silent security
   regression).
4. **Build.** `build/scripts/build.sh` runs `mach` with the pinned `mozconfig`
   inside the pinned container. The preview builds **one** target:

   | Target      | Arch   | Build host / runner           |
   |-------------|--------|-------------------------------|
   | `linux-x64` | x86_64 | Linux (containerized, pinned) |

   `build/mozconfig/` also carries `win-x64` and `macos-universal` files, but
   those targets are **out of scope** for this preview: no Windows or macOS
   build, package or channel is produced or advertised, and nothing here is
   blocked on them. Release builds are full and containerized, with pinned
   toolchains and `SOURCE_DATE_EPOCH` set for reproducibility.

   Before staging `mach`, `build/scripts/stage-branding.sh` copies
   `branding/openbook/` into the source tree and renders its rasters; there is no
   branding patch.
5. **Tests.** Run the gates:
   - Native (Rust): `cargo test` for `native/vault-host` and `native/vpn-helper`
     (+ the fuzz/property targets where configured).
   - Extensions (TS): jest unit + web-ext/Marionette/Playwright-Firefox integration.
   - Privacy regression: telemetry-off, RFP-on (static gates, automated today).
   - **First-run egress capture** (fails on any unexpected outbound connection):
     this is a **candidate-acceptance** stage, not a CI stage. CI runs the
     static pref/policy gates only; the live capture observes a *built* browser
     from outside it and runs via `build/scripts/candidate-acceptance.sh`
     against a packaged candidate. It has been executed against the last built
     candidate, which was built from the previous upstream pin (zero routable
     flows on first launch, with a deliberately leaking negative control
     proving the collector was not blind). It has NOT been executed against a
     build of the current pin; that run is BLOCKED on a 162.0 candidate.
   - Leak suite: `tests/leak/failclosed_sim.py` and `tests/leak/leak_assertions.py`
     offline gates now; the live WebRTC/DNS/IPv6/tunnel-failure harness on a real
     build (see `tests/leak/README.md`).
   - Reproducible-build diff: rebuild in a clean container and
     `ci/repro-diff.sh REBUILD PUBLISHED` (see `tests/repro/README.md`).
6. **Package.** `build/scripts/package.sh --source DIR --target T --format F` runs
   `mach package` then the per-OS packager on the matching host. It **fails closed**
   if a packaging tool is missing. Privileged files (`openbook.cfg`,
   `defaults/pref/*.js`, the native host binary + manifest) MUST be packaged
   **root-owned and not user-writable** (§11) — a packaging-time invariant and a
   release blocker if violated.
7. **Sign.** `build/scripts/sign.sh --target T --artifact PATH`. For the preview
   this is **Linux only**: a GPG detached signature plus SHA-256 checksums, and
   the APT repository metadata is GPG-signed at publish time.
   Platform code-signing (Windows Authenticode, macOS codesign/notarization) is
   **out of scope** for this preview — those targets are not built, so there is
   nothing to sign.
   Keys live **only** in HSM / hardware tokens / platform signing services. The
   script **refuses (nonzero)** if the required key handle is unset — never embeds
   or generates a key. (§11 signing-key management.)
8. **Accept, then publish.** `build/scripts/candidate-acceptance.sh` runs the
   runtime gates against the packaged candidate, and `build/scripts/promote.sh`
   refuses to promote unless every gate in `release/mandatory-gates.json` is PASS
   **against that one artifact hash** — a missing, `SKIPPED`, `NOT_RUN`,
   `BLOCKED` or `PARTIAL` gate refuses exactly like a `FAIL` (see
   `docs/PROMOTION.md`). That list carries every pre-ship acceptance gate the
   scope manifest assigns to a shipping component (`proxy-live-leak-capture`,
   `ai-provider-integration`); promotion cross-checks the two files and refuses
   if they disagree. Only then are artifacts uploaded with their **SHA-256
   checksums**, **detached signatures** and a **CycloneDX SBOM** (`ci/sbom.sh`).
   The SBOM is **required per release** (§11 supply chain) and is scoped to the
   components the preview actually ships — it is not a full shipped-runtime
   (Gecko) inventory.

## Patch maintenance & upstream security tracking (§9)

- **Rebase on upstream stable.** The patch series is rebased onto every new
  Firefox stable. CI tests patch application on each upstream release; a conflict
  is triaged immediately.
- **MFSA tracking.** `ci/mfsa-track.sh` reports Mozilla Foundation Security
  Advisories at/after the pin so maintainers always know the **CVE coverage gap**
  between the current build and upstream. Run it in CI (it degrades gracefully
  offline).
- **SLA.** Forks like LibreWolf run ~**1–2 days** behind upstream stable; that is
  the target SLA for rebuilding on a security release.

## Update distribution (§9 recommendation)

**What the preview actually ships:** a `linux-x64` `tar.xz` and a `.deb`, plus a
GPG-signed **APT** repository (`build/scripts/make-apt-repo.sh`). That is the
whole delivery surface; see `docs/UPDATE-CHANNEL.md`.

**Deferred, not offered (out of scope for this preview):** other Linux package
formats and stores, and any Windows or macOS channel. None is built, signed or
advertised.

**Deferred to v2 — self-hosted Firefox-native updates (AUS/Balrog with signed MAR
files)** if/when security patches must move faster than a package channel allows;
that needs running update infrastructure and MAR signing keys in an HSM.

## Trust-critical fail-hard summary

| Step | On failure |
|---|---|
| Source hash/signature verify | **Abort the release** (nonzero). |
| Patch series apply | **Abort + alert** on any conflict (no partial apply). |
| Privacy static gates | **Fail the build** on a missing/regressed hardening pref. |
| First-run egress capture (candidate acceptance) | **Refuse the candidate** on any unexpected outbound connection (`build/scripts/candidate-acceptance.sh`; not a CI stage). |
| Packaging prerequisite missing | **Fail closed** (no half-package). |
| Signing key handle missing | **Refuse** (nonzero); keys only in HSM. |
| Reproducible-build diff | **Fail** on MISMATCH; investigate before publish. |
