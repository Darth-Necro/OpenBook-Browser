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
      (aspiration: ~1–2 days behind upstream stable on security releases; no person is alerted when the scheduled pin-currency job fails, see `docs/PROMOTION.md`).
- [ ] The pin agrees in its **two** places: `FIREFOX_VERSION` in
      `build/scripts/fetch-verify-upstream.sh` and the `VERSION` file prefix.
      (`ci/mfsa-track.sh` reads the fetch script rather than holding its own
      copy, and `release/scope-manifest.json` is checked against both by
      `tests/release/test_scope_manifest.py`.)
- [ ] `VERSION` bumped (`-<n+1>` for a rebuild over the same upstream; reset to
      `-1` on a new upstream).
- [ ] `CHANGELOG.md` has a section for this exact version.
- [ ] Security intake is real: the `security.txt` contact is monitored and GitHub
      private vulnerability reporting is enabled (`docs/remediation/owner-actions.md`).
      While the contact is still the `TODO-maintainer` placeholder, no public
      release is permitted.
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
      `build/scripts/candidate-acceptance.sh`): every observed connection
      matches a rule in `release/egress-policy.json` (approved security services
      may connect; "zero connections" is NOT the criterion and must not be
      recorded), with a deliberately leaking negative control proving the
      collector is not blind and a liveness assertion proving the browser ran.
      CI does not run this; it runs the static pref/policy gates only. This gate
      cannot PASS from a partial run (ADR-0047): every driven scenario must be
      automated or evidenced first; until then it is BLOCKED by design.
- [ ] **Private-window acceptance** (`tests/acceptance/installed-extension-boundary.md`,
      step 6): `browser.extension.isAllowedIncognitoAccess()` from the installed
      extension, observed private-window behavior, **and** captured traffic. An
      omitted `incognito` manifest key alone is not a failure and
      `"incognito":"spanning"` alone is not a pass.
- [ ] **Release-blocking claims list reviewed**: every entry in
      `docs/remediation/open-claims.md` is either closed by evidence or still
      absent from user-facing text. Wording changes do not close an entry.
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
      proxy drop.
- [ ] ~~Lockout acceptance in the disposable VM harness~~ — **not applicable to
      the preview.** Lockout, profile encryption and cryptographic erasure are
      EXCLUDED experiments (UNAVAILABLE); they are not release gates until they
      are brought back into scope in `release/scope-manifest.json`.

## 4. Package

- [ ] `build/scripts/package.sh --target linux-x64 --format tar.xz` and
      `--format deb`. These two are the whole delivery surface for the preview;
      no other format or platform is produced.
- [ ] **Every `package.sh` run replaces the archive.** Each run re-runs `mach package`,
      deletes the previous archive and its seal, and seals what it just made; `mach package`
      does not reproduce its own bytes (one 162.0 build: 86,895,904 bytes with SHA-256
      `9a0daca2…` after the `.deb` run, `cd53b629…` after the `--format tar.xz` run before
      it). The `.deb` run computes the `tar.xz` descriptor of the archive it stages from and
      throws it away, so the descriptor an earlier `--format tar.xz` run wrote names an
      archive that is gone, and promotion refuses it. After the LAST run, write the
      descriptor again for the archive that is there, with the arguments `certify_archive`
      in `package.sh` uses (`--version` and `--upstream-version` from `VERSION`,
      `--source-revision` and `--build-provenance` from the attestation, `--release`):

      ```bash
      python3 build/scripts/package_manifest.py --archive <archive> --target linux-x64 \
        --format tar.xz --version <version> --upstream-version <upstream> \
        --build-root <objdir>/dist/bin --scope-manifest release/scope-manifest.json \
        --source-revision <revision> --build-provenance <objdir>/dist/bin/openbook-build-provenance.json \
        --package-inventory <archive>.packageseal.json --approved-key <fingerprint> \
        --approved-keyring <keyring> --release --out <archive without .tar.xz>.manifest.json
      ```

      Then confirm `sha256sum <archive>` equals `content_sha256` in that descriptor, and
      that the `.deb` was staged after the last archive was made (its signed inventory
      names the seal that is now on disk). Do this before anything is signed or accepted
      (ADR-0068).
- [ ] **Tar release binds the final archive through ONE signed seal.** `package.sh`
      writes `<archive>.packageseal.json` (the signed package inventory: every member
      of the final archive with type, size, sha256, mode, owner and link target, pinned
      to the attestation and the archive's own hash). With `OPENBOOK_GPG_KEY_ID` naming
      the approved key it signs the seal in the same run; without it, it stops with
      exit 7: sign the seal with `sign.sh`, then run the `package_manifest.py --release`
      command `package.sh` prints. Do not rebuild the archive between the steps; the
      manifest refuses any member the seal does not cover, verifies the attestation and
      seal signatures itself (there is no `--provenance-verified` flag), and for a
      `.deb` the signed deb inventory binds the package to that same seal (ADR-0035,
      ADR-0041, ADR-0044, ADR-0053).
- [ ] **Permissions invariant audit** on every package:
      `build/scripts/verify-release-permissions.sh` — `openbook.cfg`,
      `defaults/pref/*.js`, native host binary + manifest are root-owned and
      not user-writable. A violation is a release blocker (§11).
- [ ] Component artifacts assembled: `build/scripts/package-components.sh`
      (extension XPIs, settings overlay bundle, SHA256SUMS; no native host
      ships in the preview) — this is what the tag-driven release workflow
      produces automatically as a draft.

## 5. Reproducibility, SBOM, signing

- [ ] Independent rebuild in a clean container; `ci/repro-diff.sh REBUILD
      PUBLISHED` reports MATCH (a MISMATCH is investigated before anything is
      published).
- [ ] SBOM generated with **no warnings**: `ci/sbom.sh` — a **scoped**
      CycloneDX inventory (excluded components are deliberately absent). It
      is **not** a full shipped-runtime (Gecko) inventory; that remains
      outstanding. `openbook-browser.cdx.json` is present and its
      `openbook:sbom:omissions` has been read: Firefox is one component and
      its vendored code, the toolchain and system libraries are not listed.
- [ ] On the build host, an SBOM that carries the verified upstream digest:
      `ci/sbom.sh --upstream-record <dest>/.openbook-verified.json`, then
      `python3 -I ci/sbom_coverage.py --verify <sbom>/openbook-browser.cdx.json
      --attestation <openbook-build-provenance.json>` reports OK (same source
      revision and upstream archive). The release workflow's SBOM has no
      upstream SHA-256 and does not pass this comparison.
- [ ] Sign on maintainer hardware — keys only in HSM / hardware tokens, never
      in CI (§11): `build/scripts/sign.sh --target linux-x64 --artifact <path>`
      per artifact (GPG detached signature + sha256). Windows Authenticode and
      macOS codesign/notarization are **out of scope** — those targets are not
      built, so there is nothing to sign.
- [ ] `SHA256SUMS` regenerated over the final artifact set and itself
      GPG-signed (`SHA256SUMS.asc`).

## 6. Accept the candidate

- [ ] `build/scripts/candidate-acceptance.sh` run against the packaged
      candidate with `--descriptor`, `--package-seal` and `--build-provenance`
      (and the approved key and keyring); results are recorded against that
      artifact's hash. Without the seal and attestation the package-identity gate
      is BLOCKED.
- [ ] `build/scripts/promote.sh` approves the candidate. It refuses unless
      every gate in `release/mandatory-gates.json` is PASS **for that exact
      hash** — missing, `SKIPPED`, `NOT_RUN`, `BLOCKED` and `PARTIAL` all refuse
      exactly like `FAIL`. Absence is never consent (`docs/PROMOTION.md`).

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
