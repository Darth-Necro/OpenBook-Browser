<!-- SPDX-License-Identifier: MPL-2.0 -->

# `ci/` — pipelines and release gates

Index of the CI scripts and what each enforces. The full end-to-end flow,
build matrix, patch-maintenance/MFSA SLA, and update-distribution choice are in
[`release-pipeline.md`](release-pipeline.md).

| Script / doc | Purpose | Gate it enforces |
|---|---|---|
| [`sbom.sh`](sbom.sh) | Generate a **scoped** CycloneDX SBOM into `sbom/`: only the components `release/scope-manifest.json` marks as included — today the npm dependencies of `extensions/proxy-manager` and `extensions/ai-sidebar`. The excluded native hosts (`native/vault-host`, `native/vpn-helper`) and `extensions/vault-ui` are deliberately absent, and it is **not** an inventory of the shipped Gecko runtime. | **Supply chain (§11):** a release must publish a complete SBOM. Degrades gracefully (warns, continues) when a tool or component is missing; treat warnings as gaps on a real release. |
| [`repro-diff.sh`](repro-diff.sh) | Thin wrapper over `tests/repro/repro_diff.py`. | **Reproducible builds (§5/§10):** a clean-room rebuild must be byte-identical to the published artifact. Exit 0 MATCH, 1 MISMATCH, 2 usage. |
| [`mfsa-track.sh`](mfsa-track.sh) | Two modes. `--check-pin` is a **hard gate**: the pin must equal `LATEST_FIREFOX_VERSION` from Mozilla's release index. With no flag it reports every advisory in `mozilla/foundation-security-advisories` whose `fixed_in` names a Firefox **newer than the pin** (id, announced, impact, title, CVE count). The pin is read from `build/scripts/fetch-verify-upstream.sh`, never duplicated. | **Upstream security tracking (§9):** maintainers always know the CVE coverage gap and meet the ~1–2 day rebase SLA. Run by `.github/workflows/ci.yml` on every change **and weekly**. Only a genuine connectivity failure (curl 6/7/28) is a skip; an HTTP error, schema drift, or a stale pin exits nonzero. |
| [`release-pipeline.md`](release-pipeline.md) | The authoritative §9 pipeline doc: fetch→verify(fail-hard)→patch(fail-on-conflict)→matrix build→tests→package→sign→publish, plus matrix, SLA, and update strategy. | Documentation of the trust-critical fail-hard points. |

## Related scripts outside `ci/`

These are invoked by the pipeline but live with the build/test layers:

- `build/scripts/fetch-verify-upstream.sh` — pin + **fail-hard** source verification.
- `build/scripts/apply-patches.sh` — ordered patch series, **fail on conflict**.
- `build/scripts/build.sh` — `mach` build wrapper, per target.
- `build/scripts/package.sh` — per-OS packaging, **fails closed** on missing tools.
- `build/scripts/sign.sh` — per-OS signing; **keys only in HSM**, refuses if unset.
- `tests/leak/` — proxy/VPN leak gates (`failclosed_sim.py`, `leak_assertions.py`).
- `tests/repro/` — reproducible-build diff (`repro_diff.py`, `test_repro_diff.py`).

## Invariants these gates protect

- **Zero telemetry / no unexpected egress** — enforced today by the static
  privacy-regression gates; the first-run egress capture (`FIRST_RUN_EGRESS.md`)
  is a release-blocking gate that needs a built, installed browser and belongs to
  `build/scripts/candidate-acceptance.sh`, not to CI. `ci.yml` asserts the
  scaffold still exits 77 (SKIP) so the gap stays visible (see `docs/BUILD.md`).
- **Fail-closed proxy/VPN** — `tests/leak/failclosed_sim.py` (logic) +
  `leak_assertions.py` (config) + the live harness.
- **Signing keys never in repo/CI plaintext** — `build/scripts/sign.sh` references
  HSM/hardware-token handles only and fails closed when absent.
- **Reproducibility** — `ci/repro-diff.sh` + the pinned containers in `build/docker/`.
- **Supply chain** — `ci/sbom.sh` per release.
- **Upstream CVE coverage** — `ci/mfsa-track.sh` (report) and
  `ci/mfsa-track.sh --check-pin` (blocking pin-currency gate in `ci.yml`).
