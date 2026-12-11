<!-- SPDX-License-Identifier: MPL-2.0 -->

# Next milestone: the first developer-preview candidate

This is the one place that says what the project is trying to finish next.
Written 2026-12-10 against `main` at `b660a8d`. Other documents describe
mechanisms (`docs/RELEASE-CHECKLIST.md`, `docs/PROMOTION.md`,
`docs/ACCEPTANCE.md`); this one says where things stand and what is in the way.

## Where things stand

- **Update 2026-12-11:** `main` now pins **Firefox 162.0** (`VERSION` =
  `162.0-1`); the rebase, the AI streaming work and several AI-settings and
  localization changes merged on 2026-12-10. The next bullet describes `main`
  before that merge and is kept as history.
- `main` pinned **Firefox 156.0** (`VERSION` = `156.0-1`). Mozilla has shipped
  newer stable releases since, so the pin-currency gate
  (`ci/mfsa-track.sh --check-pin`) has made the weekly scheduled run of
  `ci.yml` red since 2026-09-28, and the Dependabot pull requests with it. In
  the runs inspected (2026-09-28, 2026-10-12, 2026-10-29, 2026-12-07) it was the
  only failing job. The gate is doing its job: a build from this pin would be
  missing upstream security fixes.
- **Nothing is published**: no tags, no releases, no packages, no APT
  repository, no release signing key.
- A real 156.0 build was packaged and observed once, on 2026-09-18, with a
  disposable signing key (`release/evidence-manifest.json`): six mandatory
  gates PASS against that artifact, one (`signed-update-n-to-n1`) BLOCKED.
  That evidence belongs to that artifact and that pin. It does not carry over
  to a rebased build.
- There is no monitored security contact. `docs/SECURITY.md` says so; the
  `Contact:` in `security.txt` is a placeholder, and GitHub private
  vulnerability reporting is off for the repository.

## The milestone

**A Linux x86-64 developer-preview candidate, built from the current Firefox
stable, that `build/scripts/promote.sh` accepts for everything except the one
gate that cannot pass before a first release exists — with that exception
recorded as an explicit maintainer decision.**

It is a candidate, not a public release. Publishing is the milestone after
this one.

### Deliverables

1. `main` pins the current Firefox stable; the patch series applies; the
   pref inventory, mozconfig and docs agree with the new version.
2. The release-enforcement fixes are merged, including a working
   `build/scripts/release-gate.sh --clean`.
3. One `linux-x86_64` `tar.xz` candidate built in the pinned build image from
   the merged `main`, with a build attestation.
4. `build/scripts/candidate-acceptance.sh` results recorded against that
   candidate's hash, and `release/evidence-manifest.json` regenerated for it.
5. `docs/RELEASE-NOTES-DRAFT.md` updated to the candidate's version and hash.
6. A monitored private security contact in `docs/SECURITY.md` and
   `security.txt`.

### Prerequisites, in order

| # | Prerequisite | Who | State |
|---|---|---|---|
| 1 | Rebase the pin and patch series from 156.0 to the current stable | Branch `claude/happy-wright-x0lj5a-firefox-rebase` | Merged 2026-12-10 (pin is 162.0) |
| 2 | Release-enforcement fixes (acceptance, promotion, release gate) | Branch `claude/happy-wright-x0lj5a` | In progress, not merged |
| 3 | AI sidebar streaming work | Branch `claude/happy-wright-x0lj5a-ai-streaming` | Merged 2026-12-10 |
| 4 | Maintenance: CI bounds, contributor docs, issue forms, this document | Branch `claude/happy-wright-x0lj5a-maintenance` | This change |
| 5 | Decide the three open Dependabot pull requests (#64 ai-sidebar, #65 proxy-manager, #67 Actions) | Maintainer | Open; their CI is red only on pin-currency, so they become mergeable on evidence after 1 |
| 6 | A build host with the pinned image and at least 16 GB RAM | Maintainer | Was available on 2026-09-18; not available to hosted CI |
| 7 | A real release signing key on maintainer hardware, and its published fingerprint | Maintainer | Does not exist |
| 8 | A monitored security contact, or private vulnerability reporting switched on | Maintainer | Does not exist |

Merge order matters for 1–3: the rebase changes `VERSION`, the changelog
heading and version strings across the docs, so the other branches should be
rebased onto it (or it onto them) deliberately rather than merged blind.

### Acceptance criteria

- `ci.yml` is green on `main`, **including** `Upstream pin is the CURRENT
  Firefox stable`.
- `build/scripts/release-gate.sh` and `build/scripts/release-gate.sh --clean`
  both end `COMPONENT GATES: PASS` from a clean clone of `main`.
- The patch-apply smoke (`workflow_dispatch` on `ci.yml` with
  `run_patch_apply_smoke`) passes against the new pin.
- `candidate-acceptance.sh` records PASS, for the candidate's exact hash, on:
  `release-permissions-invariant`, `package-identity-and-seal`,
  `installed-candidate-launch`, `runtime-hardening-effective`,
  `installed-extension-activation`, `independent-egress-capture`.
- `promote.sh --dry-run` refuses on `signed-update-n-to-n1` **and on nothing
  else**.
- `release/scope-manifest.json` and `release/evidence-manifest.json` agree with
  each other and with the candidate (today they disagree on whether the
  first-run capture has been run).
- `docs/SUPPORT-MATRIX.md` has its dated records re-pointed at the new
  candidate.

### Decisions only the maintainer can make

1. **The first-release update gate.** `signed-update-n-to-n1` needs a
   previously published signed build, so the first release can never satisfy
   it and `promote.sh` will always refuse. Either the first build is published
   under a documented one-time exception and the gate is proven by the second,
   or a throwaway "N" is published to a staging repository first. Promotion
   must not be loosened silently to get past it.
2. **The security contact** (prerequisite 8). Issue forms and
   `CONTRIBUTING.md` already send sensitive reports to "the private channel in
   `docs/SECURITY.md`"; that channel has to exist before anything is public.
3. **The release key** (prerequisite 7): where it lives, who holds it, how its
   fingerprint is published.
4. **Whether the first candidate includes a `.deb`.** The scope manifest
   declares `tar.xz`; the `.deb` and APT paths are fixture-tested only.
5. **The vault-host advisory.** The weekly `cargo audit` job has failed every
   week since 2026-10-24; in the runs inspected (2026-11-28, 2026-12-05) the
   finding was `ctutils` 0.4.2 (RUSTSEC-2026-0385, fixed in 0.4.4) in
   `native/vault-host/Cargo.lock`. A local `cargo audit` (0.23.0) on
   2026-12-10 additionally reports three `serde_json` 1.0.151 advisories
   (RUSTSEC-2026-0649, -0650, -0659; fixed in 1.0.157) in both
   `native/vault-host` and `native/vpn-helper`. Neither crate ships, so this
   does not block the milestone, but a permanently red scheduled job stops
   being read.

### Not in this milestone

Publishing; a live APT repository; any platform other than Linux x86-64;
profile encryption, hardware-backed lockout, cryptographic erasure and the
system VPN (all UNAVAILABLE in the preview); a full-browser SBOM; an
independent reproducible rebuild; the external audit.

## Status text this supersedes

Nothing below was deleted. These passages describe an earlier state or a
longer horizon; where they disagree with this page about *what is next*, this
page is the current one.

| Where | What it says | Status |
|---|---|---|
| `docs/OpenBook-Browser-Build-Plan.md` §12, "Phased roadmap" | Phases 0–6, with acceptance on all three operating systems | Still the long-range plan. **Superseded as a statement of what is next**: the preview is Linux x86-64 only (ADR-0020, ADR-0024), and phases 2 (lockout) and the VPN half of 3 are not in it. |
| `CHANGELOG.md`, `## 156.0-1 (unreleased)` | The work done against the 156.0 pin | Accurate history. **Superseded as the candidate's version** once the rebase lands: 156.0-1 will never be released. |
| `release/evidence-manifest.json` | Gate results for the 2026-09-18 candidate | Accurate for that artifact. **Superseded as evidence for the next candidate**, which must earn its own. |
| `release/scope-manifest.json`, `capabilities.zero_telemetry.runtime_proof: BLOCKED` ("not yet run") | That no live first-run capture has been run | **Superseded by** the 2026-09-18 capture recorded in the evidence manifest; needs reconciling by the release-enforcement work. |
| `README.md` before 2026-12-10, "Status: pre-release, under active development" | Generic status | **Superseded by** the README status block and this page. |
| `docs/UPDATE-CHANNEL.md`, "Status: design + maintainer checklist" | The update route is designed, not demonstrated | Still accurate; decision 1 above is what unblocks it. |
