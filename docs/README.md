# OpenBook documentation index

This index lists the documents in `docs/`, the status each one declares for itself, and the
source that is authoritative for each subject. Component documentation lives beside the code it
describes and is linked from the tables below where it applies.

The Status column is this index's classification of each document by kind. Where a document states
its own status, the summary repeats that status, and the document's own text governs. Read it before
relying on what the document describes: for example, `CLICK-TO-LAUNCH.md` records runtime acceptance
as partly BLOCKED, and `UPDATE-CHANNEL.md` is a design.

## Where to start

| Reader | Start with |
| --- | --- |
| Installing the Linux x64 developer preview | [INSTALL.md](INSTALL.md), then the "Preview scope" section of [../README.md](../README.md) |
| Deciding what protection the preview does and does not give | [PROTECTED-MODE.md](PROTECTED-MODE.md), [THREAT-MODEL.md](THREAT-MODEL.md) |
| Contributing code or documentation | [../CONTRIBUTING.md](../CONTRIBUTING.md), [BUILD.md](BUILD.md), [../tests/README.md](../tests/README.md), [../tools/README.md](../tools/README.md) |
| Reporting a vulnerability | [SECURITY.md](SECURITY.md). It states that no monitored security contact exists yet |
| Cutting or accepting a release | [RELEASE-CHECKLIST.md](RELEASE-CHECKLIST.md), [ACCEPTANCE.md](ACCEPTANCE.md), [PROMOTION.md](PROMOTION.md), [../ci/release-pipeline.md](../ci/release-pipeline.md) |
| Checking what is tested on which platform, toolchain and package format | [SUPPORT-MATRIX.md](SUPPORT-MATRIX.md) |
| Finding what is next and what is blocked | [remediation/CHECKPOINT.md](remediation/CHECKPOINT.md) ("Next"), [remediation/open-claims.md](remediation/open-claims.md), [remediation/owner-actions.md](remediation/owner-actions.md) |
| Reporting a bug | The bug-report form, [`.github/ISSUE_TEMPLATE/bug_report.yml`](../.github/ISSUE_TEMPLATE/bug_report.yml); [../CONTRIBUTING.md](../CONTRIBUTING.md) says what to redact |
| Reviewing design decisions and their history | [DECISIONS.md](DECISIONS.md), [OpenBook-Browser-Build-Plan.md](OpenBook-Browser-Build-Plan.md), [REMEDIATION-HISTORY.md](REMEDIATION-HISTORY.md) |

## Authoritative source by subject

| Subject | Authoritative source | Related material |
| --- | --- | --- |
| Shipping scope: what the preview includes and excludes | [`release/scope-manifest.json`](../release/scope-manifest.json), which the release and packaging scripts read | "Preview scope" in [../README.md](../README.md); [INSTALL.md](INSTALL.md) |
| Upstream Firefox pin | `FIREFOX_VERSION` in [`build/scripts/fetch-verify-upstream.sh`](../build/scripts/fetch-verify-upstream.sh) | [`VERSION`](../VERSION) (OpenBook version and build number); [CHANGELOG](../CHANGELOG.md) |
| Goals, invariants and operating guardrails | [OpenBook-Browser-Build-Plan.md](OpenBook-Browser-Build-Plan.md), which declares itself the authoritative reference | [`CLAUDE.md`](../CLAUDE.md); [THREAT-MODEL.md](THREAT-MODEL.md) |
| Recorded design decisions | [DECISIONS.md](DECISIONS.md) | Documents that cite an ADR by number |
| Building from source | [BUILD.md](BUILD.md) | [../tests/README.md](../tests/README.md); [../tools/README.md](../tools/README.md) |
| Installing the preview | [INSTALL.md](INSTALL.md) | [CLICK-TO-LAUNCH.md](CLICK-TO-LAUNCH.md) |
| Click-to-install and click-to-launch behavior | [CLICK-TO-LAUNCH.md](CLICK-TO-LAUNCH.md) | [INSTALL.md](INSTALL.md) |
| Protected mode: what is enforced, by whom, and where it stops | [PROTECTED-MODE.md](PROTECTED-MODE.md) | [THREAT-MODEL.md](THREAT-MODEL.md); [`extensions/proxy-manager/README.md`](../extensions/proxy-manager/README.md) |
| Threat model and assumptions | [THREAT-MODEL.md](THREAT-MODEL.md) | Build Plan sections cited within it |
| Vulnerability reporting policy | [SECURITY.md](SECURITY.md) | [`.well-known/security.txt`](../.well-known/security.txt) (RFC 9116 contact fields) |
| Release procedure | [RELEASE-CHECKLIST.md](RELEASE-CHECKLIST.md) | [`ci/release-pipeline.md`](../ci/release-pipeline.md) (pipeline detail) |
| What counts as an accepted candidate | [ACCEPTANCE.md](ACCEPTANCE.md) | [RELEASE-CHECKLIST.md](RELEASE-CHECKLIST.md) |
| Promotion to the consumer channel | [PROMOTION.md](PROMOTION.md) | [RELEASE-CHECKLIST.md](RELEASE-CHECKLIST.md) |
| Authenticated update channel | [UPDATE-CHANNEL.md](UPDATE-CHANNEL.md) | Its own maintainer checklist |
| Tested platforms, toolchains and package formats, with the proof for each | [SUPPORT-MATRIX.md](SUPPORT-MATRIX.md) | [`release/scope-manifest.json`](../release/scope-manifest.json); [`release/evidence-manifest.json`](../release/evidence-manifest.json) |
| Test suites and their tiers | [`tests/README.md`](../tests/README.md) | [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) |
| Release-by-release changes | [CHANGELOG.md](../CHANGELOG.md) | [REMEDIATION-HISTORY.md](REMEDIATION-HISTORY.md) |
| Audit remediation history (rounds before tester6) | [REMEDIATION-HISTORY.md](REMEDIATION-HISTORY.md) | [DECISIONS.md](DECISIONS.md) |
| Recurring security audit process | [SECURITY-AUDIT-PROCESS.md](SECURITY-AUDIT-PROCESS.md) | [`.github/workflows/experimental.yml`](../.github/workflows/experimental.yml) |

## Documents in `docs/`

| Document | Status | Summary |
| --- | --- | --- |
| [OpenBook-Browser-Build-Plan.md](OpenBook-Browser-Build-Plan.md) | Plan | Complete build plan and phased gates for the Firefox fork. |
| [DECISIONS.md](DECISIONS.md) | Decision log | Records non-trivial decisions. Check it before changing a guarantee. |
| [BUILD.md](BUILD.md) | Guide | Build host requirements and build commands. Frontend-only iteration uses artifact builds. |
| [INSTALL.md](INSTALL.md) | Guide | Installation of the Linux x64 developer preview. |
| [CLICK-TO-LAUNCH.md](CLICK-TO-LAUNCH.md) | Partly blocked | Click-to-install and click-to-launch. Implemented. Its status line records runtime acceptance as partly BLOCKED, and no Firefox 162.0 build exists yet. |
| [ACCEPTANCE.md](ACCEPTANCE.md) | Procedure | The two-command acceptance model: source gates and installed-browser acceptance are separate checks. |
| [RELEASE-CHECKLIST.md](RELEASE-CHECKLIST.md) | Procedure | Ordered release checklist for a release manager. Every box is a blocker. |
| [PROMOTION.md](PROMOTION.md) | Procedure | Promotion of a candidate to the consumer channel. |
| [UPDATE-CHANNEL.md](UPDATE-CHANNEL.md) | Design | Authenticated update channel design and maintainer checklist. Records the N→N+1 upgrade gate as BLOCKED. |
| [PROTECTED-MODE.md](PROTECTED-MODE.md) | Scope statement | What protected mode enforces, where that enforcement runs, and where it stops. |
| [THREAT-MODEL.md](THREAT-MODEL.md) | Threat model | Assets, invariants, and threats from source integrity through release and supply chain, with an out-of-scope section. States that it is a design target, not implemented in the Linux x64 preview. |
| [SUPPORT-MATRIX.md](SUPPORT-MATRIX.md) | Reference | Operating systems, toolchains, package formats and features, each tied to a CI job, a repository test or a recorded observation, otherwise marked unverified. States that no accepted build of the current pin exists. |
| [SECURITY.md](SECURITY.md) | Policy | Private vulnerability reporting and handling. States that no monitored security contact exists yet. |
| [SECURITY-AUDIT-PROCESS.md](SECURITY-AUDIT-PROCESS.md) | Procedure | Checklist for the recurring security audit. Its own status line says the audit is not demonstrated to be running. |
| [REMEDIATION-HISTORY.md](REMEDIATION-HISTORY.md) | Historical | Register of hostile-audit remediation rounds before tester6. Dispositions are preserved under their original identifiers. |

`docs/` also holds two subdirectories of records rather than guides: `adr-pending/` (pending design records) and `remediation/` (the machine-readable remediation ledger).

## Component documentation

| Location | Covers |
| --- | --- |
| [`tests/README.md`](../tests/README.md) | Test tiers, suites, and how each is run |
| [`tools/README.md`](../tools/README.md) | Repository-local helper tools and their dependencies |
| [`release/README.md`](../release/README.md) | Release manifests and the evidence layout |
| [`branding/README.md`](../branding/README.md) | Branding layer |
| [`patches/README.md`](../patches/README.md) | The OpenBook patch series over the upstream Firefox tree |
| [`config/autoconfig/README.md`](../config/autoconfig/README.md) | AutoConfig preference layer |
| [`config/policies/README.md`](../config/policies/README.md) | Enterprise policy layer |
| [`extensions/proxy-manager/README.md`](../extensions/proxy-manager/README.md) | Proxy manager WebExtension (shipping) |
| [`extensions/ai-sidebar/README.md`](../extensions/ai-sidebar/README.md) | AI sidebar WebExtension (shipping, off by default) |
| [`extensions/vault-ui/README.md`](../extensions/vault-ui/README.md) | Vault interface WebExtension (excluded from the preview) |
| [`native/vault-host/README.md`](../native/vault-host/README.md) | Vault native host (excluded from the preview) |
| [`native/vpn-helper/README.md`](../native/vpn-helper/README.md) | VPN helper native host (excluded from the preview) |
| [`tests/acceptance/installed-extension-boundary.md`](../tests/acceptance/installed-extension-boundary.md) | Acceptance criteria for the first-party extension boundary in an installed browser |
| [`tests/leak/README.md`](../tests/leak/README.md) | Proxy and VPN leak test harness |
| [`tests/repro/README.md`](../tests/repro/README.md) | Reproducible-build comparison |
