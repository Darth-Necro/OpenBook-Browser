<!-- SPDX-License-Identifier: MPL-2.0 -->

# `ci/` — pipelines and release gates

Index of the CI scripts and what each enforces. The full end-to-end flow,
build matrix, patch-maintenance/MFSA SLA, and update-distribution choice are in
[`release-pipeline.md`](release-pipeline.md).

| Script / doc | Purpose | Gate it enforces |
|---|---|---|
| [`sbom.sh`](sbom.sh) | Generate a scoped CycloneDX SBOM into `sbom/`: one npm document per shipping extension (development-only packages; the Rust native hosts are excluded by the scope manifest) and the product document `openbook-browser.cdx.json`. | **Supply chain (§11):** a release must publish this scoped SBOM; it is not a full shipped-runtime (Gecko) inventory, and the product document says so (`openbook:sbom:omissions`). Degrades gracefully (warns, continues) when a tool or component is missing; treat warnings as gaps on a real release. Exit 6 when the scope manifest is malformed or the product document cannot be written truthfully. |
| [`sbom_coverage.py`](sbom_coverage.py) | Called by `sbom.sh`: writes `openbook-browser.cdx.json` (upstream Firefox as one component from the pin definition, the shipping extensions, and the coverage statement). `--upstream-record` adds the verified archive SHA-256; `--upstream-source` lists what a verified tree declares. `--verify BOM --attestation FILE` compares an SBOM with a build attestation. | Refuses (exit 6) an upstream record for another version or signer, and a source tree that does not match its record. Tested by `tests/release/test_sbom_coverage.py`. |
| [`repro-diff.sh`](repro-diff.sh) | Thin wrapper over `tests/repro/repro_diff.py`. | **Reproducible builds (§5/§10):** a clean-room rebuild must be byte-identical to the published artifact. Exit 0 MATCH, 1 MISMATCH, 2 usage. |
| [`mfsa-track.sh`](mfsa-track.sh) | Two modes. `--check-pin` is a **hard gate**: the pin must equal `LATEST_FIREFOX_VERSION` from Mozilla's release index. With no flag it reports every advisory in `mozilla/foundation-security-advisories` whose `fixed_in` names a Firefox **newer than the pin** (id, announced, impact, title, CVE count). The pin is read from `build/scripts/fetch-verify-upstream.sh`, never duplicated. | **Upstream security tracking (§9):** maintainers can see the CVE coverage gap (a ~1–2 day turnaround is an aspiration; nobody is alerted when this job fails). Run by `.github/workflows/ci.yml` on every change **and daily**. Only a genuine connectivity failure (curl 6/7/28) is a skip; an HTTP error, schema drift, or a stale pin exits nonzero. |
| [`ipv6-preflight.sh`](ipv6-preflight.sh) | Observes whether this host has IPv6 where the acceptance captures need it: in the kernel, on a container on Docker's default bridge (global address and default route), and as a packet between two containers on an `--internal --ipv6` network. `--configure` (root, disposable runners only) may enable IPv6 in the Docker daemon and retry. | **No assumed prerequisite:** exit 0 available, 1 no IPv6 (names the failed check), 77 BLOCKED (a check could not run; not a pass). Run by `.github/workflows/hosted-candidate-acceptance.yml` before the build (ADR-0059). |
| [`disposable-signing-key.sh`](disposable-signing-key.sh) | Generates a one-day, unprotected OpenPGP key in a fresh GnuPG home and exports its public keyring, for the evidence-gathering workflow only. | **Never a release key:** the user ID says DISPOSABLE; a candidate signed with it is not promotable. `build/scripts/sign.sh` still generates nothing. |
| [`acceptance-summary.py`](acceptance-summary.py) | Renders a `candidate-acceptance.sh` report as Markdown and writes `hosted-run.json` for the uploaded artifact. Reads only; decides nothing. | **No silent skips:** every gate promotion requires is listed, from promotion's own derivation (`promote_candidate.required_gate_ids`); one with no row in the report (or every gate, when acceptance never ran) is shown BLOCKED with the reason. |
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
