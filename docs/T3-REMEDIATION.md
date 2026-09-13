# OpenBook — tester3 (T3) hostile-audit remediation

**Verdict unchanged: NO-GO for production.** This round fixes the three
reproduced T3 P0s (welcome page could not initialize; packaging accepted a
20-byte non-browser; the signed APT repo was rejected by APT) plus the T3 P1
integration/hygiene defects, each with a regression test. It does NOT produce a
built/installed/updatable browser candidate — no build host, VM, or signing keys
here — so the installed-lifecycle, live-egress, and authenticated-upgrade gates
remain honestly BLOCKED and **no candidate hash exists**.

Legend: **FIXED✓** code fixed + regression test runs here; **CODE✓** real code +
logic test, GUI/runtime BLOCKED; **DESIGN** script/design, run BLOCKED;
**PARTIAL** fixed in part; **BLOCKED** needs build host / VM / signing keys.

## Evidence that ran here
21 Python gates + 69 `node:test` + shell syntax, all pass. New/updated gates:
`test_package_identity` (41 tests/53 checks), `test_deb_build` (23),
`test_component_assembly` (12, isolated in a temp worktree copy),
`test_apt_repo` (9), `test_egress_classifier` (10), `welcome.nodetest` (6).
Locked `npm ci && npm run build && npm test` (strict tsc + Jest): BLOCKED
(registry ENOTCACHED) — run via `build/scripts/release-gate.sh` on a networked host.

## T3 dispositions
| ID | Disposition |
|---|---|
| **T3-01** welcome cannot initialize | **FIXED✓/CODE✓** — `welcome.html` loads `dist/welcome.js` as `type="module"`; `welcome.ts` self-bootstraps in a page (builds real DOM + `browser.runtime` adapters and calls `wireWelcome`), and `background.ts` opens it on first install. `welcome.nodetest.ts` parses the HTML for `type=module` and drives the bootstrap. Rendered display in a *built* browser: BLOCKED. |
| **T3-02** welcome dismisses on failure | **FIXED✓** — only dismisses on a typed `ok` whose persisted state is `connectionChoice:"normal"` (`isNormalConfirmed`); `!ok`/reject/unconfirmed keep it visible with an error + retry; duplicate submissions blocked. |
| **T3-03** shortcuts are a model, not a UI | **CODE✓ + BLOCKED** — sanitizer/CRUD (`frontend/home/shortcuts.ts`) tested; the rendered new-tab page (fork patch) + storage + restart/upgrade persistence remain BLOCKED (need a built browser). Docs say so. |
| **T3-04** 20-byte non-browser accepted | **FIXED✓** — one contract (`package_manifest.py` tar + `verify_payload.py` dist): require a complete ELF64 ET_EXEC/ET_DYN `openbook` **with an exec bit**, a non-empty ELF `libxul.so`, `application.ini` Name/Vendor/Version/**ID**/**14-digit BuildID**, real hardened `openbook.cfg` (≥10 `lockPref` + markers) and non-empty `policies.json`, and real XPIs (ZIP + declared add-on id). Negatives: ET_REL, truncated, empty/non-ELF libxul, comment-only cfg, `{}` policies, wrong ID/BuildID, non-ZIP XPI — all rejected. |
| **T3-05** `openbook/` root ≠ executable | **FIXED✓** — the top-level dir entry has rel `""` and is never mistaken for `<root>/openbook`; an `openbook/` root layout passes. |
| **T3-06** tar path skipped `--full` | **FIXED✓** — `package.sh` tar branch runs `verify-release-permissions --archive --full` (whole-payload ownership/mode/setuid), and the binary must carry an exec bit. |
| **T3-07** build/provenance identity | **FIXED✓** — a name build suffix `155.0.1-999 != 155.0.1-1` is rejected; a `--release` manifest without `--source-revision` is refused (no null provenance for a promotable candidate). |
| **T3-08** scope not shared by tar | **FIXED✓** — `package_manifest.py` enforces included-XPI presence + excluded-absence under `--scope-manifest`, same as the `.deb` path. |
| **T3-09** test overwrote real dist | **FIXED✓** — `test_component_assembly.py` runs in an isolated worktree copy and asserts the real `extensions/*/dist` hashes are unchanged before/after; ships seeded compiled output verbatim. |
| **T3-10** no dynamic/transitive closure | **FIXED✓** — `build_xpi` validates every shipped HTML page's resources (incl. dynamically-opened `welcome.html`) and recursively resolves JS `import`/`export from`/`import()`/bare-import graphs. |
| **T3-11** stale/extra checksummed | **FIXED✓** — assembly tracks an explicit produced-asset set, rejects any other file in the output dir, and checksums only that set. |
| **T3-12** APT repo missing hash chain | **FIXED✓** — `make-apt-repo.sh` emits a `SHA256:` section over `Packages`/`Packages.gz` (size+hash); `test_apt_repo.py` verifies the hashes match the index and detects tampering. A real `apt-get update` + signed enrollment + N→N+1 upgrade remain BLOCKED. |
| **T3-13** APT path/fallback/timestamp | **FIXED✓** — `--out` absolutized before `cd`; `apt-ftparchive`/`dpkg-scanpackages` used consistently; a deliberate `SOURCE_DATE_EPOCH` is required; metadata staged + promoted atomically. |
| **T3-14** SBOM traverses excluded | **FIXED✓** — `ci/sbom.sh` derives components from the scope manifest; a no-native preview needs no Rust tooling and inventories no vault/vpn/vault-ui. Full-runtime SBOM remains a separate BLOCKED deliverable. |
| **T3-15** egress observer is a stub | **CODE✓ + BLOCKED** — a real policy `classify_flow` (prohibited/allowed/unattributed incl. DoH-fallback) is implemented + unit-tested (`test_egress_classifier.py`); the netns packet-capture pipeline remains BLOCKED (root/netns/built browser) and returns exit 77. |
| **T3-16** extension trust path | **BLOCKED** — a deliberate fork extension-trust/signing model + staged, trusted, active XPIs in a built browser are not demonstrable without a build. `installation_mode:"allowed"` is documented as NOT force-install. |
| **T3-17** extension-lifetime security | **BLOCKED** — startup/disable/crash/update/private/conflict lifecycle protection needs installed-browser observation. Enforcement stays bound to the config generation (fixed + tested); the claim is scoped, not asserted. |
| **T3-18** graphical recovery / runtime | **PARTIAL + BLOCKED** — launcher/desktop/icons + safe-arg handling done; graphical startup-failure recovery + clean-VM dependency closure + window-identity/default-browser remain BLOCKED. |
| **T3-19** split gate coverage | **FIXED✓** — CI, release, and `release-gate.sh` now run the SAME set (incl. component-assembly, apt, egress classifier); release `assemble` depends on `node-logic-tests`. |
| **T3-20** finding-ID traceability | **FIXED (docs)** — canonical T2 appendix below preserves original IDs/titles; overclaims corrected (welcome/shortcuts are code, not shipped UI; payload authenticity is stronger but not a real-build pass). |
| **T3-21** no accepted candidate | **BLOCKED (acknowledged)** — no build/install/upgrade was run; no candidate hash. End-to-end pipeline + promotion of the exact tested bytes required. |
| **T3-22** repro/full-SBOM scope | **PARTIAL** — component-repacking determinism + scoped SBOM only; independent full-browser rebuild + complete runtime inventory remain BLOCKED and are stated as bounded claims. |

## Canonical tester2 (T2) disposition appendix (original IDs/titles preserved)
| Orig ID | Original issue | Current status | Now tracked by |
|---|---|---|---|
| T2-01 | Strict TS errors / overwritten error response | FIXED (ok:false + real reason); locked compile BLOCKED | T3-01/19 |
| T2-02 | Old proxy health certifies a new proxy | FIXED (recheck after enforcement await) | T3 (proberace) |
| T2-03 | Malformed saved state becomes direct | FIXED (strict validation + migration) | T3 |
| T2-04 | Welcome + shortcut frontend missing | Welcome caller CODE✓; shortcut UI BLOCKED | T3-01/02/03 |
| T2-05 | Debian accepts a non-browser | FIXED (real ELF/runtime/XPI/identity contract) | T3-04 |
| T2-06 | Dev package mislabeled release | FIXED (explicit classification) | T3 |
| T2-07 | Archive identity only labels | FIXED (ELF/arch/ID/BuildID/provenance) | T3-04/07 |
| T2-08 | Permissions omit trusted payload | FIXED (`--full` on tar + .deb) | T3-06 |
| T2-09 | Exclusion not enforced in package | FIXED (scope in tar + .deb) | T3-08 |
| T2-10 | Empty native array breaks assembly | FIXED (emit-zero) | T3-14 |
| T2-11 | Stale checksummed output | FIXED (explicit asset set + reject extras) | T3-11 |
| T2-12 | Overlay missing build inputs | FIXED (release/ + packaging/ in overlay) | T3-16 |
| T2-13 | Extension install/trust incomplete | BLOCKED (trust model needs a build) | T3-16 |
| T2-14 | Fail-closed extension lifetime | BLOCKED at installed boundary | T3-17 |
| T2-15 | Authenticated updates only design | FIXED metadata hash chain; upgrade BLOCKED | T3-12/13/21 |
| T2-16 | Atomic-rollback overclaim | Corrected; runtime recovery BLOCKED | T3-21 |
| T2-17 | Independent egress observation absent | classifier CODE✓; capture BLOCKED | T3-15 |
| T2-18 | UTF-8 surrogate undercount | FIXED (lone-surrogate accounting) | T3 |
| T2-19 | Graphical errors / icon acceptance | PARTIAL (launcher/icons); GUI recovery BLOCKED | T3-18 |
| T2-20 | Node regression not required by release | FIXED (assemble needs node-logic-tests) | T3-19 |
| T2-21 | SBOM/repro not full browser | PARTIAL (scoped); full runtime BLOCKED | T3-14/22 |
| T2-22 | Experimental vault/VPN not production | Excluded across artifact/policy/SBOM | T3-08/14 |
| T2-23 | Operational/docs placeholders | PARTIAL (docs corrected); intake/ownership operational | T3-20 |
| T2-24 | No evidence-bearing candidate | BLOCKED (no build/install/upgrade run) | T3-21 |

## Still NOT done (must precede any production claim)
A real Firefox build; a real package with observed identity; clean-VM graphical
install/launch/uninstall; the rendered welcome + new-tab surfaces and their
in-browser behavior; a signed APT channel accepted by `apt-get update` with a
demonstrated profile-preserving N→N+1 upgrade and interrupted-update recovery;
extension trust/signing in the installed fork; installed proxy leak + lifecycle
observation via the netns capture pipeline; full-runtime SBOM + independent
reproducible rebuild; and real operational security/update ownership (replace
`security.txt` placeholders). Each has an exact command/host/input in
`release/evidence-manifest.json`, `docs/UPDATE-CHANNEL.md`, and
`docs/CLICK-TO-LAUNCH.md`.
