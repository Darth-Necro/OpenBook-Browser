<!-- SPDX-License-Identifier: MPL-2.0 -->

# OpenBook release checklist

The human gate for cutting a release. Pipeline detail lives in
`ci/release-pipeline.md`; this is the ordered checklist a release manager walks
through. Every box is a blocker — there is no "ship anyway."

Versioning (ADR-0017): `<upstream-firefox-version>-<openbook-build>`, e.g.
`162.0-1`; tag `v162.0-1`. The single source of truth is the `VERSION`
file; the release workflow refuses a tag that does not match it.

Scope: the **Linux x64 developer preview** (`release/scope-manifest.json`). No
other platform is built, signed, packaged or advertised.

## 1. Decide and pin

- [ ] Upstream pin is current: check `ci/mfsa-track.sh` output; any MFSA at or
      after the pinned version that is fixed upstream means **re-pin first**
      (SLA: ~1–2 days behind upstream stable on security releases).
- [ ] The pin agrees in its **two** places: `FIREFOX_VERSION` in
      `build/scripts/fetch-verify-upstream.sh` and the `VERSION` file prefix.
      (`ci/mfsa-track.sh` reads the fetch script rather than holding its own
      copy, and `release/scope-manifest.json` is checked against both by
      `tests/release/test_scope_manifest.py`.)
- [ ] `VERSION` bumped (`-<n+1>` for a rebuild over the same upstream; reset to
      `-1` on a new upstream).
- [ ] `CHANGELOG.md` has a section for this exact version.
- [ ] New decisions since the last release are recorded in `docs/DECISIONS.md`.

## 2. Offline gates (anywhere)

- [ ] `python3 tests/phase0/test_phase0_structure.py`
- [ ] All `tests/privacy-regression/test_*.py` green.
- [ ] `python3 tests/leak/failclosed_sim.py` and `tests/leak/leak_assertions.py` green.
- [ ] `python3 tests/repro/test_repro_diff.py` green.
- [ ] `cargo test --locked` + `cargo clippy --locked -- -D warnings` for
      `native/vault-host` and `native/vpn-helper`. Both crates are
      **experimental and excluded from the preview artifact** — this keeps the
      segregated source compiling; it is not a gate on anything that ships.
- [ ] `npm ci && npm run build && npm test` for the extensions. The two that
      ship are `proxy-manager` and `ai-sidebar`; `vault-ui` is experimental and
      excluded from the artifact.
- [ ] `bash -n` clean for `build/scripts/*.sh` and `ci/*.sh`.

## 3. Full build (linux-x64 build host — not a laptop, not this repo's CI)

- [ ] Fetch + verify upstream: `build/scripts/fetch-verify-upstream.sh`
      (Mozilla SHA-256 manifest **and** detached signature verified; any
      mismatch aborts the release).
- [ ] Patch series applies cleanly: `build/scripts/apply-patches.sh` (a
      conflict aborts — never force or partially apply).
- [ ] Branding staged into the source tree:
      `build/scripts/stage-branding.sh --source <dir>` (there is no branding
      patch; it fails closed if a referenced asset or the rasterizer is missing).
- [ ] `build/scripts/build.sh --target linux-x64` (full build, pinned
      container, `SOURCE_DATE_EPOCH` set).
- [ ] Live first-run egress capture on the built browser, observed from
      **outside** it (`tests/privacy-regression/FIRST_RUN_EGRESS.md`, run by
      `build/scripts/candidate-acceptance.sh`): **zero** unexpected outbound
      connections, with a deliberately leaking negative control proving the
      collector is not blind. CI does not run this; it runs the static
      pref/policy gates only.
- [ ] Effective hardening confirmed by asking the **running** browser, not by
      reading a profile's `prefs.js`: `tests/acceptance/marionette_probe.py`
      checks each expected pref value *and* `prefIsLocked()`, the AddonManager
      state of the first-party extensions, and the active policies against
      `tests/acceptance/expect-preview.json`.
- [ ] **Effective default search engine is DuckDuckGo** on the built stable
      browser (ADR-0019). The `SearchEngines` policy is ESR-only and no-ops on
      the pinned rapid-release channel, so this MUST be verified against a real
      build (open a fresh profile, confirm the address-bar default), not assumed
      from the static policy check. If it is not DuckDuckGo, land the
      build-host search-configuration override before shipping.
- [ ] Live leak harness on a built browser (`tests/leak/README.md`): WebRTC,
      DNS, IPv6, and tunnel-failure vectors all hold, including fail-closed on
      proxy drop. This is the mandatory promotion gate
      `proxy-live-leak-capture`; it must be recorded by
      `build/scripts/candidate-acceptance.sh` against the candidate's hash.
      It is run by `tests/acceptance/proxy_leak_gate.py` (needs Docker, root
      and, for the IPv6 check, a host with IPv6 — without one the gate is
      BLOCKED, not passed). **Not passed today:** FAIL on the 162.0 test-key
      candidate (ADR-0046).
- [ ] AI assistant on a built browser: no provider contact and no host
      permission before opt-in, the browser's own permission prompt, and no
      action without per-action confirmation. This is the mandatory promotion
      gate `ai-provider-integration`, run by
      `tests/acceptance/ai_provider_gate.py` against a local mock provider.
      **Not passed today:** FAIL on the 162.0 test-key candidate (ADR-0046).
- [ ] Lockout acceptance in the disposable VM harness (never on a host):
      N failures → data verifiably unrecoverable; counter survives
      power-cycle; software fallback labeled.

## 4. Package

- [ ] `build/scripts/package.sh --target linux-x64 --format tar.xz` and
      `--format deb`. These two are the whole delivery surface for the preview;
      no other format or platform is produced.
- [ ] **Tar release is two steps.** `package.sh` stops with exit 7 after writing
      `<archive>.packageseal.json` (a signed-inventory of every member of the final
      archive). Sign the seal with `sign.sh`, then run the
      `package_manifest.py --release` command `package.sh` prints. Do not rebuild
      the archive between the steps; the manifest refuses any member the seal does
      not cover (ADR-0035).
- [ ] **Permissions invariant audit** on every package:
      `build/scripts/verify-release-permissions.sh` — `openbook.cfg`,
      `defaults/pref/*.js`, native host binary + manifest are root-owned and
      not user-writable. A violation is a release blocker (§11).
- [ ] Component artifacts assembled: `build/scripts/package-components.sh`
      (the XPIs of the two included extensions, the settings overlay bundle,
      `ASSET-MANIFEST` and `SHA256SUMS`; **no native-host binaries or
      manifests** — the scope manifest includes none, so none are built) — this is what the tag-driven release workflow
      produces automatically as a draft.

## 5. Reproducibility, SBOM, signing

- [ ] Independent rebuild in a clean container; `ci/repro-diff.sh REBUILD
      PUBLISHED` reports MATCH (a MISMATCH is investigated before anything is
      published).
- [ ] SBOM generated with **no warnings**: `ci/sbom.sh` — a **scoped**
      CycloneDX inventory covering only the components the preview ships
      (excluded components are deliberately absent). It is **not** a full
      shipped-runtime (Gecko) inventory; that remains outstanding.
- [ ] Sign on maintainer hardware — keys only in HSM / hardware tokens, never
      in CI (§11): `build/scripts/sign.sh --target linux-x64 --artifact <path>`
      for the build attestation and the component artifacts (GPG detached
      signature + sha256). **Do not release-sign the browser package here:** its
      release signature is made by `build/scripts/promote.sh` in §6, after the
      mandatory gates pass, never by a direct `sign.sh` call. Windows Authenticode and
      macOS codesign/notarization are **out of scope** — those targets are not
      built, so there is nothing to sign.
- [ ] `SHA256SUMS` regenerated over the final artifact set and itself
      GPG-signed (`SHA256SUMS.asc`).

## 6. Accept the candidate

- [ ] `build/scripts/candidate-acceptance.sh` run against the packaged
      candidate with `--descriptor`, `--package-seal` and `--build-provenance`
      (and the approved key and keyring); results are recorded against that
      artifact's hash. Without the seal and attestation the package-identity gate
      cannot pass: it is `BLOCKED` with no descriptor and `FAIL` with a
      descriptor alone (ADR-0035). The command must exit `0` (`COMPLETE`). Exit
      `4` means a gate is `BLOCKED` — that is an unfinished run, not an accepted
      candidate — and `1`/`5` mean a gate failed.
- [ ] `build/scripts/promote.sh` approves the candidate, given that
      `<artifact>.acceptance.json` as `--evidence`. It refuses unless every gate
      in `release/mandatory-gates.json` is exactly `PASS` **for that exact
      hash** — missing, `SKIPPED`, `NOT_RUN`, `BLOCKED` and `PARTIAL` all refuse
      exactly like `FAIL` — and unless every evidence document names the
      descriptor's `source_revision`. Absence is never consent
      (`docs/PROMOTION.md`). The list
      includes the two extension pre-ship gates from the scope manifest
      (`proxy-live-leak-capture`, `ai-provider-integration`) and
      `signed-update-n-to-n1` (produced by `signed_update_evidence.py run`,
      consumed by `candidate-acceptance.sh --signed-update-evidence`; the first
      release has no predecessor — see the owner decision in
      `docs/UPDATE-CHANNEL.md`); installed-candidate evidence must come from
      `candidate-acceptance.sh` and be no more than 30 days old. All three of
      those gates are BLOCKED today, so no candidate is promotable yet.

## 7. Publish

- [ ] Tag `v<VERSION>` pushed; the release workflow's draft release is green
      (gates re-ran on the tag; artifacts + SBOM + checksums attached).
- [ ] Signed artifacts and `.asc` signatures uploaded to the draft.
- [ ] Release notes pasted from `CHANGELOG.md`, including the upstream Firefox
      version and the MFSA coverage statement from `ci/mfsa-track.sh`.
- [ ] Verification instructions present (how users check `SHA256SUMS.asc` and
      per-artifact signatures against the published release key).
- [ ] Draft flipped to published only after all of the above.

## 8. Post-release

- [ ] The signed APT repository is re-published
      (`build/scripts/make-apt-repo.sh`) per `ci/release-pipeline.md` and
      `docs/UPDATE-CHANNEL.md`. No other package channel exists for this
      preview; other formats and stores are deferred and not advertised.
- [ ] `ci/mfsa-track.sh` re-run; next-release tracking issue opened with any
      already-known gap.
- [ ] `CHANGELOG.md` gets a fresh unreleased heading; `VERSION` stays until
      the next cut.
