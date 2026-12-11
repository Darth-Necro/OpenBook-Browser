<!-- SPDX-License-Identifier: MPL-2.0 -->

# Remediation checkpoint (continuity record)

Written for source head `ad5cbac` (local tag `lead-base9`; reviewed snapshot `c3631cd`). Nothing here
is a release. Detail per finding is in `docs/remediation/ledger.json`; a reader's summary is in
`docs/remediation/STATUS.md`.

## What has merged

| Wave | Content | ADR |
|---|---|---|
| Phase A, Track C, Track B | skipped checks are never a pass; credential binding and round-trippable state; release gates bind package bytes | ADR-0034, 0035, 0036 |
| Wave 1 (A2, B2, C2, D2, E) | proxy state contract; AI owner, credential identity and locality; source chain, promotion trust model, staged rehearsal, repro entry point; per-connection capture attribution; claims bounded | ADR-0037 .. 0041 (+ ADR-0042 lead decision) |
| Wave 2 | G1 real `mach package` archive; G2a real-browser preference findings (DoH-only, Safe Browsing UNAVAILABLE, locked prefs, Marionette contamination); G2b F7 (stale compiled output shipped) and F9 (WebRTC livelock); A3 proxy review fixes; B3 AI review fixes; C3 release review fixes (R3-01..R3-12); D3 capture validity and gate wiring | pending files in `docs/adr-pending/` (G1, G2a, G2b, A3, B3, C3, D3); the lead renumbers them |
| Wave 3 (E2) | this documentation, ledger and validator pass | none |

## State

- Observed in a real browser: one pre-wave Firefox 162.0 linux-x64 candidate (archive sha256
  `8159ef07...`, built from 704446c) was driven by streams F, G2a, G2b and A3. That candidate is
  being rebuilt; every observation must be repeated on the rebuilt candidate. The ledger marks
  exactly six entries `installed-candidate-observed` (F01, F7, F9, OBS-01, OBS-02, G2A-1) and cites
  their evidence directories by path and sha256. Nothing else is claimed at that boundary.
- Not accepted: no candidate, no release, no signed N to N+1 upgrade, no approved signing key.
  `release/evidence-manifest.json` has no PASS installed-candidate row.
- Two commands, never conflated: `build/scripts/release-gate.sh` (sources) and
  `build/scripts/candidate-acceptance.sh` (a real browser; exits 0 only if every gate PASSED, 1 on
  FAIL, 77 when only BLOCKED).

## Next

1. Rebuild the candidate (the packaged proxy-manager XPI must come from a fresh `dist/`;
   `package-components.sh --release` now verifies this) and repeat the ledger's installed-candidate
   observations on it, including the real `mach package` plus a source chain in the attestation.
2. Owner actions (`docs/remediation/owner-actions.md`): private vulnerability reporting, a monitored
   contact, an alert owner for the pin-currency job, DoH-only and add-on-update confirmations, the
   AI `data_collection_permissions` decision, the CLAUDE.md invariant 1 wording.
3. Automate the six driven egress scenarios (ADR-0042) so `independent-egress-capture` can pass.
4. Renumber the pending ADRs into `docs/DECISIONS.md` (it holds two ADR-0031 headings, see STATUS.md).
