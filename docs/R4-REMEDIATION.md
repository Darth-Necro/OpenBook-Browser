# OpenBook — R4 remediation + click-to-launch handoff

**Verdict: still NOT-GO for production.** This round implements and unit/gate-tests
the component-level defects (R4-01/02/03/04/06/07), reconciles the shipping scope,
adds the click-to-launch packaging slices, and — via an adversarial red-team pass —
found and fixed **9 additional validator bypasses** the first implementation
missed. It does **not** produce a validated installed/updatable browser candidate:
there is no build host, VM, or signing key in this environment, so the full-build,
install, egress, and update gates remain BLOCKED. **No candidate hash exists** — none
was manufactured.

Machine-readable scope: `release/scope-manifest.json`. Per-gate evidence:
`release/evidence-manifest.json` (no blanket `production_ready` flag).

## Environment / what ran

| | |
|---|---|
| Python 3.12 | offline gates RAN (green) |
| Node 22.22 | R4-04/06/07 behavior tests RAN via `--experimental-transform-types` + `node:test` (dev-transpile with mocks — **not** the locked Jest suite, **not** a real browser) |
| npm registry | **BLOCKED** (`ENOTCACHED` offline) — `npm ci && npm test` NOT RUN |
| cargo/rustc | absent — Rust tests NOT RUN |
| dpkg-deb + fakeroot | present — `.deb` recipe RAN (inert stub) |
| SVG rasterizers | absent — icon PNG/ICO/icns NOT RUN (SVG shipped) |
| Firefox build host / clean VM / signing keys | absent — build/install/egress/update/sign BLOCKED |

## Test evidence (runnable here)

```
python3 tests/release/test_verify_permissions.py     # 24 tests / 44 checks  (R4-01/02 + red-team)
python3 tests/release/test_package_identity.py        # 17 tests / 28 checks  (R4-03 + red-team)
python3 tests/release/test_scope_manifest.py          # 41 checks             (Gate A consistency)
python3 tests/desktop-integration/test_desktop_and_launcher.py  # 16 checks   (CTL-2/§3)
python3 tests/install-upgrade/test_deb_build.py       # 12 checks (dpkg-deb under fakeroot)
tools/tsrun/run.sh extensions/*/nodetests/*.nodetest.ts   # 49 node:test (R4-04:22, R4-06/07:27)
# plus all pre-existing offline gates: green
```

## R4 dispositions

| ID | Priority | Disposition |
|---|---|---|
| **R4-01** Archive validator regressed / accepts unsafe layouts | P1 | **FIXED (tested).** Replaced `tar -tvf`+awk with a structured `tarfile`/`os.lstat` inventory model in `build/scripts/verify_release_permissions.py` (the `.sh` now delegates). One install root; exact required-file positions; canonicalized paths (no absolute/traversal/backslash); rejects unsafe types, duplicate normalized names, symlink/hardlink substitution, symlinked/writable/user-owned ancestors, **setuid/setgid** bits, and **concatenated multi-stream xz**. 24 tests incl. every representative fixture. |
| **R4-02** `--root` verifier ignores extra pref JS | P1 | **FIXED (tested).** The structured validator enumerates every `defaults/pref/*.js`; `install-config.sh --require-root` mirrors it on the installed tree. |
| **R4-03** Package identity / manifest not validated | P1 | **FIXED (tested).** New `package_manifest.py`: real-compression magic-byte check, exact name contract (per-target markers, exact upstream version, no foreign version/decoy `application.ini`/symlink required file/multi-stream), serializer-generated + re-parsed manifest bound to `content_sha256`. `package.sh` staging validated end-to-end with a fake `mach`. Real package evidence: **NOT RUN** (needs build host). |
| **R4-04** Proxy stale/async enforcement drift | P1 | **FIXED (tested, source).** Serialized, epoch-versioned `WebRtcEnforcement` (`enforcement.ts`) — stale results discarded, drift `onChange` blocks-then-reasserts; schema-validated state + safe migration (`statestore.ts`) never resets a protected profile to direct; `background.ts` re-verifies before committing a healthy state. 22 node:tests. Live packet WebRTC/DNS/IPv6 capture: **BLOCKED**. |
| **R4-05** Egress scaffold can't establish the contract | P1 | **PARTIAL + BLOCKED.** Added versioned `release/egress-policy.json` (telemetry prohibited; documented security services allowed) and honest loopback-only caveat in the scaffold. Independent netns/VM observation of a real build: **BLOCKED** (checklist in docs/CLICK-TO-LAUNCH.md). |
| **R4-06** Streaming tail bypass + unit mislabel | P2 | **FIXED (tested).** Shared `streaming.ts`: normal + final frames route through ONE parser + ONE accountant; total output capped in **UTF-8 bytes** (exact 16,777,216+tail rejected; CJK cannot slip a byte cap), buffer capped in code units (labeled). 13 node:tests incl. multibyte + reader cancel/release. |
| **R4-07** Consent cleanup + IPv6 permission mismatch | P2 | **FIXED (tested).** `confirmgate.ts` — immutable identity, settled state, symmetric removal of BOTH handlers; listener counts return to baseline (6 tests). `[::1]` rejected (WebExtension match patterns can't grant it) so acceptance matches permissions (8 tests). |
| **R4-08** Vault profile-encryption + hardware guarantees | P0 (for shipping) | **EXCLUDED from preview.** vault-ui XPI + vault-host native host removed from the artifact, policy, and permissions (scope manifest + packaging + `policies.json`); source segregated. README states profile encryption / hardware lockout / erasure UNAVAILABLE. Capability itself: still unimplemented (out of preview scope). |
| **R4-09** VPN helper is a scaffold | P0 (for shipping) | **EXCLUDED from preview.** vpn-helper removed from the artifact; README states VPN / system kill switch UNAVAILABLE and the proxy is "not a VPN". |
| **R4-10** No demonstrated installed browser release | P0 | **PARTIAL + BLOCKED.** Implemented + tested: FHS `.deb` recipe (staging + §11 perms + `dpkg-deb`), desktop entry, safe launcher, icon pipeline, scope-limited component assembly. Real build → install on clean VM → launch: **BLOCKED** (maintainer checklist in docs/CLICK-TO-LAUNCH.md). |
| **R4-11** Authenticated update delivery | P0 | **DESIGN + BLOCKED.** `docs/UPDATE-CHANNEL.md` defines the signed package channel, identity binding to `content_sha256`, recovery, and advisory ownership. Signed N→N+1 demonstration: **BLOCKED** (needs two signed builds + keys). |
| **R4-12** Regression prevention below claimed scope | P1 | **FIXED.** All adversarial fixtures committed as intent-level tests wired into CI (`ci.yml`, `release.yml`), incl. a **deps-free `node:test` job** that can't be satisfied by npm being unavailable. SBOM required-list scoped to shipped components; obsolete DRM/EME explanatory text reconciled (OB-21). |

## Adversarial red-team pass (workflow)

A 5-angle attack + independent verify workflow against the rewritten validators
confirmed **9 real bypasses** in my first implementation; **all 9 fixed + locked
with regression tests**: setuid/setgid blindness on privileged files/dirs
(LPE via a setuid-root native host), a symlink required-file type-confusion, a
`startswith` version allowance (foreign 4th-component / wrong-patch), a
false-reject of legit `macos` names, a decoy `application.ini`, and concatenated
multi-stream xz (hidden second stream). This is the "partial fix leaves a hole"
pattern the audit repeatedly flagged — caught before shipping.

## Original OB-01..OB-21 dispositions

| ID | Disposition |
|---|---|
| OB-01 old pin | Source pin retained (155.0.1); rebase/build NOT RUN. |
| OB-02 Rust MSRV | Source-fixed; cargo NOT RUN. |
| OB-03 components vs browser | → R4-10 (partial + BLOCKED). |
| OB-04 extension/native integration | proxy+AI retained & trust model documented; vault/VPN excluded; installed handshake BLOCKED. |
| OB-05 installer formats/signing | `.deb` recipe implemented+tested; other formats fail-closed; signing BLOCKED. |
| OB-06 replacement updates | → R4-11 (design + BLOCKED). |
| OB-07 vault ≠ profile protection | EXCLUDED from preview; README explicit. |
| OB-08 hardware/erasure | EXCLUDED from preview (unimplemented). |
| OB-09 vault lifecycle/secrets | EXCLUDED from preview. |
| OB-10 egress false passes | → R4-05 (policy added; independent observer BLOCKED). |
| OB-11 package permissions | → R4-01/02 FIXED (tested), incl. red-team hardening. |
| OB-12 stale artifact packaging | → R4-03 FIXED (tested). |
| OB-13 zero-telemetry vs zero-egress | README + egress-policy separate security services from telemetry; runtime proof BLOCKED. |
| OB-14 malformed proxy input | FIXED (tested): whole-state schema validation + migration (`statestore.ts`). |
| OB-15 ignored WebRTC failures | → R4-04 FIXED (tested). |
| OB-16 VPN / OS kill switch | EXCLUDED from preview. |
| OB-17 AI disable/controller race | prior fixes preserved; consent cleanup → R4-07 FIXED. |
| OB-18 assistant scope/endpoints/streams | → R4-06/07 FIXED (tested). |
| OB-19 branding | icon pipeline + desktop identity added; installed visual QA BLOCKED. |
| OB-20 reproducibility/SBOM | component-XPI determinism retained; SBOM scoped to shipped set; full-browser repro BLOCKED. |
| OB-21 DRM contradiction | reconciled: openbook.cfg GMP/EME comments now state Widevine/EME is `--disable-eme`'d + locked (no DRM-video trigger); policy/cfg agree; gates green. |

## Separation of work

- **Tested fixes (ran here):** R4-01, R4-02, R4-03, R4-04, R4-06, R4-07, R4-12, OB-11/12/14/15/18/21, the 9 red-team fixes, `.deb` recipe + desktop/launcher.
- **Source/design fixes (not runtime-verified here):** R4-05 policy, R4-11 update channel, CTL first-run UI + home-page fork patch.
- **Missing implementation (out of scope, excluded):** R4-08 vault/profile-encryption/hardware, R4-09 VPN.
- **External blockers (NOT RUN/BLOCKED):** full Firefox build, upstream fetch/verify/patch, real package identity on a built artifact, clean-VM graphical install/launch/uninstall, live first-run + proxy leak egress capture, AI provider integration, signed N→N+1 update, signing/notarization, full-browser reproducibility. Exact commands + required hosts/inputs/outputs in `release/evidence-manifest.json`, `docs/UPDATE-CHANNEL.md`, and `docs/CLICK-TO-LAUNCH.md`.
- **Deferred/excluded features:** vault UI + native host, VPN helper — source retained, segregated, absent from the artifact/policy/permissions.

## Candidate hash

**None.** No Firefox build was produced in this environment; no artifact is
eligible for promotion. A real candidate + its evidence must come from the
build-host/VM/signing pipeline per the maintainer checklists.
