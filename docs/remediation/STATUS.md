<!-- SPDX-License-Identifier: MPL-2.0 -->

# Remediation status (short)

Source head `ad5cbac`; reviewed snapshot `c3631cd`. Machine-readable detail: `docs/remediation/ledger.json`
(validated by `tests/release/test_ledger.py`). Implementation and verification are separate columns of
the ledger and are never merged.

## Verification vocabulary

source review < component test (production code, fakes) < integration fixture (real tools over real
fixtures) < installed candidate (observed in a real running browser) ; or BLOCKED. Only the last says
anything about a browser, and none of it is a release or a gate PASS.

## What was observed in a real browser

All on ONE pre-wave candidate: archive sha256
`8159ef0725707c436f8f7d2e3c2253f3cc82548a5f39495db650524e33ef83b7`, compiled from repository 704446c,
DISPOSABLE-TEST-KEY only. Its extension XPIs predate the sources, and it is being rebuilt, so every item
below is to be repeated on the rebuilt candidate. Evidence directories (outside the repository, not
durable; sha256 of each file cited in the ledger):

| Item | Ledger | Evidence |
|---|---|---|
| Kill switch persistence after restart under "normal" (F7): the candidate XPI lost it (stale `dist/`); an XPI rebuilt from lead-base2 sources kept it | F01, F7 | `/tmp/claude-0/s/271080201924/scratchpad/g2b/evidence/` (before-/after-proxy1/2.json) |
| WebRTC enforcement livelock (F9): `applyCount` 19033 and `webRtcControlFailed` stuck true before; false from the first poll after the fix | F9 | same directory (`dbg-diag-proxy.json`, `fix-diag-proxy.json`) and `.../candidate/runtime/37-diag-proxy.json` |
| Healthy proxy path (loopback SOCKS5 plus TLS canary): traffic reached the canary through the proxy in a normal and a private window; persisted across restart | OBS-02 | `.../g2b/evidence/hp-1.json`; `/tmp/obrun-a3/out/a3-hp.json` (A3 XPI) |
| Fail closed with the proxy dead: 0 direct canary hits, also after restart, with the kill switch off, and in a private window | OBS-02 | `.../candidate/runtime/35-*.json`, `36-*.json`; `.../g2b/evidence/hp-1.json` |
| Preference/policy probe, 37 ok / 0 failed (taken with Marionette's recommended prefs ON); then G2a with them OFF and the new `openbook.cfg` | OBS-01, G2A-1 | `.../candidate/logs/20-probe.json`; `.../g2a/after.json` |

Not observed: packet-level DNS/WebRTC/IPv6/direct-bypass capture (`proxy-live-leak-capture` NOT_RUN),
AI provider flow and per-action confirmation (`ai-provider-integration` NOT_RUN), session restore of real
tabs, the independent egress capture gate (BLOCKED by design, ADR-0042), the signed N to N+1 upgrade
(BLOCKED), root ownership in a real package, private-window protection beyond one case.

## Wave-2 facts that docs and owners must keep

- DNS is DoH-only (`network.trr.mode` 3, `DNSOverHTTPS.Fallback: false`). Owner confirmation pending (B1).
- Background add-on update checks are off (`extensions.update.enabled` locked false, `ExtensionUpdate: false`).
  Owner confirmation pending (B1a).
- Safe Browsing is UNAVAILABLE and its prefs are locked off. Owner decision B2 pending.
- Marionette contaminates a probe: `remote.prefs.recommended=false` is required, and Firefox 162 needs
  `MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1` rather than the flag.
- The shipped update channel is `release` (`MOZ_UPDATE_CHANNEL`), which is why Marionette's dummy
  Remote Settings server was ignored.
- A `.deb` is accepted only with a signed deb inventory plus the signed archive inventory it was staged
  from; any other candidate type is refused.
- `candidate-acceptance.sh` exit contract: 0 only if every gate PASSED, 1 on FAIL, 77 when nothing failed
  but a gate is BLOCKED.
- `data_collection_permissions` in the ai-sidebar manifest declares `required: ["none"]` although an opted-in
  user's prompt text goes to a third party: an owner decision (B3 ADR), unchanged.

## Known inaccuracies deliberately NOT edited here

- `release/evidence-manifest.json` is rewritten only by its guard (`tests/release/test_evidence_manifest_guard.py
  --refresh`, which refreshes counts and never statuses). Its prose still says `generated_for` "tester6", that
  `promote.sh --dry-run` "REFUSES on that gate alone", and carries the 156.0 candidate hash on NOT_RUN rows;
  its `source_revision` is `c3631cd`. None of these rows is a PASS of an installed candidate.
- `docs/DECISIONS.md` holds two headings numbered ADR-0031 (re-pin to 162.0, and AI settings grant
  revocation) and three unnumbered entries (the T5 audit remediation, a hygiene note on committed `node_modules`
  symlinks, and "AI sidebar - a response is finished ..."). The lead renumbers; this pass only records it.
- `CLAUDE.md` invariant 1 reads "no unsolicited outbound connections", while the README, SECURITY.md and
  `release/egress-policy.json` define it as "no telemetry and no unattributed connection". The owner
  decides the wording.
- Unverifiable here: `security@openbook.browser` and the `openbook.browser` domain (proxy 403); whether
  GitHub notifies anyone about failed scheduled runs; the MFSA list and severity counts in CHANGELOG.md;
  Ollama `-cloud` behaviour; the lockfile counts in design-decisions.md.
