# OpenBook — tester2 (T2) hostile-audit remediation

**Verdict unchanged: NOT production-ready.** This round fixes the reproduced
integration defects the T2 audit found in `OpenBook-Browser-tester2.zip`, adds
regression tests for each, implements the previously-missing frontend caller +
shortcut logic as real code, corrects the documentation over-claims, and keeps
the build-host/VM/signing gates honestly BLOCKED. No Firefox build, installed
run, or signed update was executed; **no candidate hash exists.**

Legend: **FIXED✓** = code fixed + regression test runs here; **CODE✓** = real
code + logic test, GUI/runtime BLOCKED; **DESIGN** = script/design, run BLOCKED;
**PARTIAL** = fixed in part, remainder noted; **BLOCKED** = needs build host / VM
/ signing keys.

## Evidence that ran here
- Python gates: **21** (all pass) — incl. `test_verify_permissions` (28 tests/50 checks),
  `test_package_identity` (26 tests/37 checks), `test_deb_build` (23 checks),
  `test_component_assembly`, `test_scope_manifest` (41 checks).
- `node:test`: **66** (all pass) — proxy, AI, welcome, shortcuts.
- Shell syntax: all `.sh` pass. Locked `npm ci && npm run build && npm test`
  (strict tsc + Jest): **BLOCKED** (registry ENOTCACHED) — run via
  `build/scripts/release-gate.sh` on a networked host.

## Gate A — compilable, consistent release graph
| ID | Disposition |
|---|---|
| **T2-01** overwritten `ok` + unused local | **FIXED✓** — `background.ts` uses a discriminated result (`baseResponse`/`okResponse`/`errResponse`); a rejected proxy now returns `ok:false` + the real reason (proxy `invalid-controller-response` node test). `statestore.ts` `VALID_HEALTH` is now USED (strict health validation), removing the unused-local. Locked strict `tsc` run = BLOCKED offline; the two reported errors + a newly-introduced unused import are eliminated. |
| **T2-10** empty native array required Cargo | **FIXED✓** — scope extraction emits ZERO lines for an empty list + filters empties; empty native scope skips Cargo. `test_component_assembly.py` builds with no native hosts and no Cargo. |
| **T2-20** `rust-.cdx.json` + separable node job | **FIXED✓** — same empty-list root cause; the SBOM required-list is derived from the (now-empty) native set. `release.yml` `assemble` now **depends on** `node-logic-tests`; one reusable gate `build/scripts/release-gate.sh` runs python + node + (when online) locked compile+Jest. |

## Gate C — one payload identity + classification (tar and .deb)
| ID | Disposition |
|---|---|
| **T2-05** linux-i686 accepted for linux-x64 | **FIXED✓** — target marker sets: linux-x64 = `{linux-x86_64,linux64}` only. `test_linux_i686_name_rejected`. |
| **T2-06** non-browser accepted | **FIXED✓** — `package_manifest.py` (tar) + `verify_payload.py` (dist) require a real **ELF x86-64** `openbook`, the Gecko runtime `libxul.so`, and `application.ini` Name/Vendor/Version = OpenBook/OpenBook/155.0.1. Negatives tested: shell stub, PE/MZ, 32-bit ELF, symlink binary, missing binary, missing libxul, wrong Name/Vendor. |
| **T2-07** partial-payload permissions | **FIXED✓** — `verify_release_permissions.py --full` checks EVERY file/dir (executable, libs, extensions, launcher) root-owned, non-writable, no setuid/setgid, no special files. `.deb` recipe uses `--full`; model + `.deb` setuid tests. |
| **T2-08** `--dev` mislabeled release | **FIXED✓** — classification passed EXPLICITLY to the manifest serializer; never inferred from an unexported `RELEASE_MODE`. |

## Gate D — proxy state ownership + migration
| ID | Disposition |
|---|---|
| **T2-02** proxy A certifies unresolved B | **FIXED✓** — `runProbe` rechecks the configuration generation AFTER `enforcement.request()` before committing health; a superseded probe is discarded. `proberace.nodetest.ts` drives the exact race against the real controller. |
| **T2-03** malformed state → direct | **FIXED✓** — strict whole-record validation + explicit migration in `statestore.ts`: non-boolean `proxyEnabled`, enabled-with-null-proxy, unknown/newer schema, inconsistent choice → corrupt/fail-closed. Direct is reachable ONLY via an explicit, coherent `normal` choice. The 3 auditor cases + 3 more are tested. |
| **T2-14** enforcement lifecycle boundary | **PARTIAL / BLOCKED** — serialized epoch enforcement, drift `onChange`, fail-closed load/init are done + tested; startup/disable/crash/update/conflict/private-browsing behavior in a *built* browser is BLOCKED. "allowed policy ≠ force-installed" documented (see T2-22). |

## Gate B — shipped artifact matches scope
| ID | Disposition |
|---|---|
| **T2-09** excluded present / included missing | **FIXED✓** — `verify_payload.py` requires INCLUDED extension XPIs and rejects any EXCLUDED component (vault-ui/host, vpn-helper) anywhere in the tree. `.deb` negatives: excluded-vault leak rejected; missing-included rejected. |
| **T2-11** any `dist/*.js` accepted | **FIXED✓** — `build_xpi` validates the manifest's declared entrypoints ship AND that each `<script src>/<link href>` in shipped HTML resolves (dependency closure). |
| **T2-12** validate final `.deb` | **PARTIAL** — staging is validated (identity + scope + `--full` perms) and the `.deb` is built verbatim from it via `--root-owner-group`; a post-build re-extraction check of the assembled `.deb` is a noted follow-up. |
| **T2-13** stale leftovers checksummed | **FIXED✓** — `package-components.sh` reconciles the output dir to a clean per-version artifact set before assembling. |
| **T2-21** overlay incomplete | **FIXED✓** — the settings overlay now includes `release/` + `packaging/` (the inputs `package.sh` depends on). |

## Gate E — graphical experience + AI
| ID | Disposition |
|---|---|
| **T2-04** welcome caller missing | **CODE✓** — `extensions/proxy-manager/welcome.html` + `src/welcome.ts` invoke the REAL `chooseNormal` command for Start Browsing and open proxy config for Configure Proxy; `background.ts` opens it on first install. `welcome.nodetest.ts`. The rendered surface + auto-display in a *built* browser is BLOCKED; docs corrected to say so. |
| **T2-19** local shortcuts | **CODE✓** — `frontend/home/shortcuts.ts` sanitizer + create/open/edit/reorder/delete; rejects `javascript:`/`data:`/`file:`/internal schemes, no remote deps. `shortcuts.nodetest.ts`. The new-tab page itself (fork patch) is BLOCKED. |
| **T2-18** utf8 surrogate accounting | **FIXED✓** — `utf8ByteLength` matches `TextEncoder` for lone/paired surrogates (lone = 3 bytes, no skip); property test incl. the audit case `\ud800一`. |

## Gate F — independent egress + authenticated maintenance
| ID | Disposition |
|---|---|
| **T2-15** independent egress observer | **DESIGN / BLOCKED** — `tests/leak/netns_egress_observer.py` (netns + capture + evaluate against `release/egress-policy.json`); fails closed (exit 77) without root + a real build. DoH-fallback inconsistency reconciled in the policy. |
| **T2-16** APT trust + dpkg rollback claim | **DESIGN / FIXED-claim** — `build/scripts/make-apt-repo.sh` produces SIGNED repo metadata (InRelease/Release.gpg), fails closed without a key; a `.deb.asc` ≠ APT trust is documented. The unconditional dpkg atomic-rollback claim is corrected (half-installed/half-configured states; tested recovery required). N→N+1 = BLOCKED. |
| **T2-17** SBOM excluded / repro / intake | **PARTIAL** — SBOM required-list scoped to shipped components; reproducibility scoped to component XPIs + overlay; full-payload SBOM + real security intake/ownership = operational, noted here and in the evidence manifest. |
| **T2-22** extension trust/lifetime unproven | **DESIGN / BLOCKED** — `installation_mode:"allowed"` documented as NOT force-install; a deliberate fork extension-signing/trust model + installed handshake test remain BLOCKED (needs a built browser). |
| **T2-23** operational + doc over-claims | **PARTIAL** — CLICK-TO-LAUNCH/INSTALL corrected to mark welcome/shortcut surfaces DESIGNED/BLOCKED (not delivered); stale `firefox-145.0.2` commands → `155.0.1`; release identity kept consistent by `test_scope_manifest.py`. Security-reporting intake + signing/update ownership are operational tasks (real contacts/keys must replace placeholders). |
| **T2-24** stale version commands / platforms | **FIXED✓ (docs)** — build commands updated to 155.0.1; supported platform is the single Linux x64 preview; other platforms explicitly not advertised. |

## What is still NOT done (must precede any production claim)
A real Firefox build; a real package with observed identity; clean-VM graphical
install/launch/uninstall; the rendered welcome + new-tab surfaces and their
in-browser behavior; independent egress capture; installed proxy leak + lifecycle
tests; a signed APT channel with a demonstrated N→N+1 upgrade and interrupted-
update recovery; extension signing/trust in the installed fork; full-payload SBOM
+ reproducible browser rebuild; and real operational security/update ownership.
Each is listed with its exact command/host/input in `release/evidence-manifest.json`,
`docs/UPDATE-CHANNEL.md`, and `docs/CLICK-TO-LAUNCH.md`.
