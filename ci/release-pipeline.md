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
artifacts this repo can build on hosted runners — extension XPIs, the settings overlay tarball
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
   does not apply cleanly **stops the build** (a failed job; no alert route exists, see
   `docs/PROMOTION.md`) — we never force or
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
   - Native (Rust): none ship in the preview (`native_hosts: []` in the scope manifest).
     `cargo test` for the excluded `native/*` crates only keeps segregated source compiling
     (`experimental.yml`); it is not a gate on anything shipped.
   - Extensions (TS): per-extension `npm ci && npm run build && npm test` (jest and the
     deps-free node tests). There is NO web-ext, Playwright-Firefox or Marionette integration
     suite in CI; the only Marionette use is the manual acceptance probe on a built candidate.
   - Privacy regression: telemetry-off, RFP-on (static gates, automated today).
   - **First-run egress capture** (fails on any unexpected outbound connection):
     this is a **candidate-acceptance** stage, not a CI stage. CI runs the
     static pref/policy gates only; the live capture observes a *built* browser
     from outside it and runs via `build/scripts/candidate-acceptance.sh`
     against a packaged candidate. It has been executed against the last built
     candidate, which was built from the previous upstream pin. Historical and
     not current-pin evidence: its first observation was invalid (the browser
     never launched), the later valid run saw five security-service connections
     (not zero), with a deliberately leaking negative control proving the
     collector was not blind; raw captures were not retained. It has NOT been executed against a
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
   `docs/PROMOTION.md`). Only then are artifacts uploaded with their **SHA-256
   checksums**, **detached signatures** and a **CycloneDX SBOM** (`ci/sbom.sh`).
   The SBOM is **required per release** (§11 supply chain) and is scoped — it
   is not a full shipped-runtime (Gecko) inventory. Its product document
   (`openbook-browser.cdx.json`) names upstream Firefox as one component and
   states what is covered and omitted; the SBOM this hosted workflow attaches
   carries no upstream archive SHA-256, because no verified archive exists on
   the runner (`docs/ARTIFACT-TRACE.md`).

## Patch maintenance & upstream security tracking (§9)

- **Rebase on upstream stable.** The patch series is rebased onto every new
  Firefox stable. The `patch-apply-smoke` job in `ci.yml` is manual (`workflow_dispatch`
  only; it downloads the upstream tarball) and is NOT run on each upstream release.
- **MFSA tracking.** `ci/mfsa-track.sh` reports Mozilla Foundation Security
  Advisories at/after the pin so maintainers always know the **CVE coverage gap**
  between the current build and upstream. Run it in CI (it degrades gracefully
  offline). The scheduled `ci.yml` pin-currency job is daily; a failure is a red check on the
  Actions page and nobody is notified (no alert owner exists; the 8 weekly scheduled runs on
  `main` from 2026-10-19 to 2026-12-07 failed unacted). `release.yml` job
  `scheduled-pin-check-fresh` refuses a release when the last successful scheduled run is older
  than 48 hours; it does not alert anyone sooner.
- **Target.** Forks like LibreWolf run ~**1–2 days** behind upstream stable; that is an
  aspiration for rebuilding on a security release, not a commitment: no owner, alert or
  published channel stands behind it.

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
| Patch series apply | **Abort** on any conflict (no partial apply); no alert route exists. |
| Privacy static gates | **Fail the build** on a missing/regressed hardening pref. |
| First-run egress capture (candidate acceptance) | **Refuse the candidate** on any unexpected outbound connection (`build/scripts/candidate-acceptance.sh`; not a CI stage). |
| Packaging prerequisite missing | **Fail closed** (no half-package). |
| Signing key handle missing | **Refuse** (nonzero); keys only in HSM. |
| Reproducible-build diff | **Fail** on MISMATCH; investigate before publish. |
