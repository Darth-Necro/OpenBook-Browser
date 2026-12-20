<!-- SPDX-License-Identifier: MPL-2.0 -->

# OpenBook remediation history

One register for every hostile-audit round before tester6. It replaces the five
per-round remediation documents (rounds R4, T2, T3, T4 and T5), which are now
deleted: the per-round prose is gone, every **disposition is preserved verbatim
in substance** under its original id.
Nothing was renumbered, merged or dropped to make unrelated work look closed.

**Standing verdict: NOT production-ready.** Rounds R4–T5 ran with no build host,
no VM and no signing keys, so every installed-browser claim was BLOCKED. That
changed in tester6 (a real OpenBook build was produced, packaged and observed,
from the upstream pin of that round — not the current one; no build of the
current Firefox 162.0.1 pin exists yet); entries below still describe the state **at the time of their
round**. Current per-gate truth lives in `release/evidence-manifest.json`, and
current scope in `release/scope-manifest.json` — those two, not this file, are
authoritative today.

Priority column: P0 ship-blocker, P1 major, P2 minor. Disposition legend:
**FIXED** code fixed + regression test ran that round; **PARTIAL** source fixed
and component-tested, installed boundary still open; **CODE** real code + logic
test, rendered/GUI behaviour open; **DESIGN** script/design only; **EXCLUDED**
removed from the preview artifact; **DOCUMENTED** bounded-claim correction;
**BLOCKED** needed a build host / VM / signing key.

Evidence pointers name the gate that proved the fix; run them from the repo root.

## Historical-evidence correction (first-run egress, N09)

Earlier summaries of this history, the README and the pipeline doc said the first-run egress capture
showed "zero routable flows". That summary is corrected here and must not be repeated:

- The **original first observation was invalid.** The subject image had no GTK, the browser exited on
  startup, and the wrapper still exited 0, so every scenario recorded zero flows and "passed". Silence
  from a browser that never ran is not evidence of silence.
- A **later valid run** (browser alive, profile written, negative control seeing DNS/TCP/UDP/IPv6)
  against the same previous-pin candidate observed **five connections, all security services**:
  encrypted DNS to the pinned resolver, Remote Settings delivery, and its content-signature chain.
  No telemetry, Normandy, Pocket, Accounts/Sync or crash-report traffic appeared.
- **Availability limits:** the raw captures and command transcripts were not retained (they were removed
  as redundant with the ledger narrative); only the prose in `release/tester6-ledger.json` and
  `CHANGELOG.md` survives. The candidate identity is recorded in `release/evidence-manifest.json`
  (`independent-egress-capture`, previous-pin candidate). It was **not** re-run on the current pin.
- Every installed-browser result from that era (the capture, the active add-on probe, the locked-pref
  probe, the dead-pref sweep, the add-on scope observation) is **historical and not applicable to the
  current pin**. This is a correction of a summary, not new acceptance.

## R4 — first remediation round

| ID | Pri | Disposition | Evidence |
|---|---|---|---|
| R4-01 | P1 | FIXED — archive validator rewritten to a structured `tarfile`/`os.lstat` inventory: one install root, exact required-file positions, canonicalized paths; rejects unsafe types, duplicate normalized names, symlink/hardlink substitution, writable/user-owned ancestors, setuid/setgid, concatenated multi-stream xz. | `tests/release/test_verify_permissions.py` |
| R4-02 | P1 | FIXED — validator enumerates every `defaults/pref/*.js`; `install-config.sh --require-root` mirrors it on the installed tree. | `tests/release/test_verify_permissions.py` |
| R4-03 | P1 | FIXED — `package_manifest.py`: compression magic bytes, exact name contract, per-target markers, no decoy `application.ini`; manifest bound to `content_sha256`. Real package evidence NOT RUN that round. | `tests/release/test_package_identity.py` |
| R4-04 | P1 | FIXED (source) — serialized, epoch-versioned `WebRtcEnforcement`; stale results discarded; schema-validated state never resets a protected profile to direct. Live packet capture BLOCKED. | `extensions/proxy-manager/nodetests/` |
| R4-05 | P1 | PARTIAL + BLOCKED — versioned `release/egress-policy.json` added; loopback-only caveat stated. Independent netns/VM observation BLOCKED. | `release/egress-policy.json` |
| R4-06 | P2 | FIXED — shared `streaming.ts`: normal and final frames route through one parser and one accountant; output capped in UTF-8 bytes. | `extensions/ai-sidebar/nodetests/` |
| R4-07 | P2 | FIXED — `confirmgate.ts` immutable identity, settled state, symmetric removal of both handlers; `[::1]` rejected so acceptance matches WebExtension match patterns. | `extensions/ai-sidebar/nodetests/` |
| R4-08 | P0 | EXCLUDED — vault-ui XPI + vault-host removed from artifact, policy and permissions; source segregated. Profile encryption remains unimplemented and is advertised UNAVAILABLE. | `release/scope-manifest.json` |
| R4-09 | P0 | EXCLUDED — vpn-helper removed from the artifact; VPN / system kill switch advertised UNAVAILABLE; the proxy is documented as "not a VPN". | `release/scope-manifest.json` |
| R4-10 | P0 | PARTIAL + BLOCKED — `.deb` recipe, desktop entry, safe launcher, icon pipeline, scoped component assembly implemented. Build → clean-VM install → launch BLOCKED. | `tests/install-upgrade/test_deb_build.py` |
| R4-11 | P0 | DESIGN + BLOCKED — `docs/UPDATE-CHANNEL.md` defines the signed package channel, identity binding to `content_sha256`, recovery and advisory ownership. Signed N→N+1 BLOCKED. | `docs/UPDATE-CHANNEL.md` |
| R4-12 | P1 | FIXED — adversarial fixtures committed as intent-level tests wired into CI, including a deps-free `node:test` job that npm unavailability cannot satisfy; SBOM list scoped to shipped components. | `build/scripts/release-gate.sh` |

A red-team pass that round found and fixed **9 further validator bypasses** in the
first R4 implementation: setuid/setgid blindness on privileged files and dirs,
symlink required-file type confusion, a `startswith` version allowance, a
false-reject of legitimate macOS names, a decoy `application.ini`, and hidden
concatenated multi-stream xz. All are locked by the tests above.

The original OB-01..OB-21 intake folded into R4 as: OB-01→pin retained;
OB-02→Rust source-fixed (cargo NOT RUN); OB-03→R4-10; OB-04→proxy+AI retained,
vault/VPN excluded; OB-05→`.deb` implemented, other formats fail closed;
OB-06→R4-11; OB-07/08/09→excluded; OB-10→R4-05; OB-11→R4-01/02; OB-12→R4-03;
OB-13→egress policy separates security services from telemetry; OB-14→FIXED
(state schema + migration); OB-15→R4-04; OB-16→excluded; OB-17→R4-07;
OB-18→R4-06/07; OB-19→icon/desktop identity added, visual QA BLOCKED;
OB-20→component determinism retained, full-browser repro BLOCKED; OB-21→DRM
contradiction reconciled (EME `--disable-eme`'d and locked).

## T2 — tester2

| ID | Disposition | Evidence |
|---|---|---|
| T2-01 | FIXED — `background.ts` uses a discriminated result; a rejected proxy returns `ok:false` with the real reason; `VALID_HEALTH` now used for strict health validation. | `extensions/proxy-manager/nodetests/` |
| T2-02 | FIXED — `runProbe` rechecks the configuration generation after `enforcement.request()`; a superseded probe is discarded, so proxy A cannot certify unresolved proxy B. | `nodetests/proberace.nodetest.ts` |
| T2-03 | FIXED — strict whole-record validation + explicit migration; non-boolean `proxyEnabled`, enabled-with-null-proxy, unknown schema and inconsistent choice all fail closed. Direct is reachable only via an explicit coherent `normal` choice. | `extensions/proxy-manager/nodetests/` |
| T2-04 | CODE — `welcome.html` + `src/welcome.ts` invoke the real `chooseNormal`; `background.ts` opens it on first install. Rendered auto-display BLOCKED that round. | `nodetests/welcome.nodetest.ts` |
| T2-05 | FIXED — target marker sets narrowed: linux-x64 accepts `{linux-x86_64,linux64}` only, so linux-i686 is rejected. | `tests/release/test_package_identity.py` |
| T2-06 | FIXED — tar and dist paths require a real ELF x86-64 `openbook`, the Gecko `libxul.so` and matching `application.ini` identity. Shell stub, PE/MZ, 32-bit ELF, symlink and missing-runtime negatives all rejected. | `tests/release/test_package_identity.py` |
| T2-07 | FIXED — `--full` checks every file and dir root-owned, non-writable, no setuid/setgid, no special files; the `.deb` recipe uses it. | `tests/release/test_verify_permissions.py` |
| T2-08 | FIXED — classification passed explicitly to the manifest serializer, never inferred from an unexported `RELEASE_MODE`, so `--dev` cannot be labelled release. | `tests/release/test_package_identity.py` |
| T2-09 | FIXED — `verify_payload.py` requires included extension XPIs and rejects any excluded component anywhere in the tree. | `tests/install-upgrade/test_deb_build.py` |
| T2-10 | FIXED — scope extraction emits zero lines for an empty list; an empty native scope skips Cargo entirely. | `tests/install-upgrade/test_component_assembly.py` |
| T2-11 | FIXED — `build_xpi` validates declared entrypoints ship and that each `<script src>`/`<link href>` in shipped HTML resolves. | `tests/install-upgrade/test_component_assembly.py` |
| T2-12 | PARTIAL — staging validated (identity + scope + `--full` perms) and the `.deb` built verbatim from it via `--root-owner-group`; post-build re-extraction of the assembled `.deb` noted as follow-up. | `tests/install-upgrade/test_deb_build.py` |
| T2-13 | FIXED — `package-components.sh` reconciles the output dir to a clean per-version artifact set before assembling. | `tests/install-upgrade/test_component_assembly.py` |
| T2-14 | PARTIAL / BLOCKED — serialized epoch enforcement, drift `onChange` and fail-closed init done; startup/disable/crash/update/private-browsing lifetime in a built browser BLOCKED. | `extensions/proxy-manager/nodetests/` |
| T2-15 | DESIGN / BLOCKED — `tests/leak/netns_egress_observer.py` written; fails closed (exit 77) without root and a real build. | `tests/leak/netns_egress_observer.py` |
| T2-16 | DESIGN — `make-apt-repo.sh` produces signed repo metadata and fails closed without a key; `.deb.asc` is documented as not equal to APT trust; the unconditional dpkg atomic-rollback claim corrected. N→N+1 BLOCKED. | `tests/install-upgrade/test_apt_repo.py` |
| T2-17 | PARTIAL — SBOM required-list scoped to shipped components; reproducibility scoped to component XPIs + overlay; full-payload SBOM and real security intake remain operational work. | `ci/sbom.sh` |
| T2-18 | FIXED — `utf8ByteLength` matches `TextEncoder` for lone and paired surrogates (lone = 3 bytes, no skip). | `extensions/ai-sidebar/nodetests/` |
| T2-19 | CODE — shortcut sanitizer + create/open/edit/reorder/delete rejecting `javascript:`/`data:`/`file:`/internal schemes, no remote deps. The new-tab page itself was BLOCKED that round; it now ships in the proxy-manager XPI. | `extensions/proxy-manager/nodetests/shortcuts.nodetest.ts` |
| T2-20 | FIXED — release `assemble` depends on `node-logic-tests`; one reusable `release-gate.sh` runs python + node + locked compile/Jest. | `build/scripts/release-gate.sh` |
| T2-21 | FIXED — settings overlay now includes `release/` and `packaging/`, the inputs `package.sh` depends on. | `tests/install-upgrade/test_component_assembly.py` |
| T2-22 | DESIGN / BLOCKED — `installation_mode:"allowed"` documented as NOT force-install; fork extension-signing/trust and the installed handshake BLOCKED. | `tests/acceptance/installed-extension-boundary.md` |
| T2-23 | PARTIAL — click-to-launch/install docs corrected to mark welcome and shortcut surfaces designed/BLOCKED rather than delivered; stale build commands re-pinned; security intake and signing ownership remain operational tasks. | `tests/release/test_doc_consistency.py` |
| T2-24 | FIXED (docs) — build commands re-pinned and the supported platform narrowed to the single Linux x64 preview; other platforms explicitly not advertised. | `tests/release/test_doc_consistency.py` |

## T3 — tester3

| ID | Disposition | Evidence |
|---|---|---|
| T3-01 | FIXED — `welcome.html` loads `dist/welcome.js` as `type="module"`; `welcome.ts` self-bootstraps in a page and calls `wireWelcome`. Rendered display BLOCKED that round. | `nodetests/welcome.nodetest.ts` |
| T3-02 | FIXED — welcome dismisses only on a typed `ok` whose persisted state is `connectionChoice:"normal"`; failures keep it visible with retry; duplicate submissions blocked. | `nodetests/welcome.nodetest.ts` |
| T3-03 | CODE + BLOCKED — shortcut sanitizer/CRUD tested; the rendered new-tab page, storage and restart/upgrade persistence BLOCKED that round. | `nodetests/shortcuts.nodetest.ts` |
| T3-04 | FIXED — one identity contract: complete ELF64 `openbook` with exec bit, non-empty ELF `libxul.so`, `application.ini` Name/Vendor/Version/ID/14-digit BuildID, real hardened cfg and non-empty policy, real XPIs. ET_REL, truncated, comment-only cfg, `{}` policy and non-ZIP XPI all rejected. | `tests/release/test_package_identity.py` |
| T3-05 | FIXED — the top-level dir entry has rel `""` and is never mistaken for `<root>/openbook`. | `tests/release/test_package_identity.py` |
| T3-06 | FIXED — the tar branch runs `verify-release-permissions --archive --full` and the binary must carry an exec bit. | `tests/release/test_verify_permissions.py` |
| T3-07 | FIXED — a mismatched build suffix is rejected and a `--release` manifest without `--source-revision` refused (no null provenance for a promotable candidate). | `tests/release/test_package_identity.py` |
| T3-08 | FIXED — `package_manifest.py` enforces included-XPI presence and excluded-absence under `--scope-manifest`, matching the `.deb` path. | `tests/release/test_package_identity.py` |
| T3-09 | FIXED — `test_component_assembly.py` runs in an isolated worktree copy and asserts the real `extensions/*/dist` hashes are unchanged. | `tests/install-upgrade/test_component_assembly.py` |
| T3-10 | FIXED — `build_xpi` validates every shipped HTML page's resources and recursively resolves the JS import graph. | `tests/install-upgrade/test_component_assembly.py` |
| T3-11 | FIXED — assembly tracks an explicit produced-asset set, rejects any other file in the output dir, and checksums only that set. | `tests/install-upgrade/test_component_assembly.py` |
| T3-12 | FIXED — `make-apt-repo.sh` emits a `SHA256:` section over `Packages`/`Packages.gz`; hashes verified and tampering detected. | `tests/install-upgrade/test_apt_repo.py` |
| T3-13 | FIXED — `--out` absolutized before `cd`; index tooling used consistently; a deliberate `SOURCE_DATE_EPOCH` required; metadata staged then promoted atomically. | `tests/install-upgrade/test_apt_repo.py` |
| T3-14 | FIXED — `ci/sbom.sh` derives components from the scope manifest; a no-native preview needs no Rust tooling and inventories no excluded component. Full-runtime SBOM remains BLOCKED. | `ci/sbom.sh` |
| T3-15 | CODE + BLOCKED — real policy `classify_flow` implemented and unit-tested; the netns packet-capture pipeline remained BLOCKED (exit 77). | `tests/leak/test_egress_classifier.py` |
| T3-16 | BLOCKED — fork extension-trust/signing model and staged, trusted, active XPIs in a built browser were not demonstrable; `installation_mode:"allowed"` documented as NOT force-install. | `tests/acceptance/installed-extension-boundary.md` |
| T3-17 | BLOCKED — startup/disable/crash/update/private/conflict lifecycle needs installed-browser observation; enforcement stays bound to the config generation. | `tests/acceptance/installed-extension-boundary.md` |
| T3-18 | PARTIAL + BLOCKED — launcher, desktop entry, icons and safe-arg handling done; graphical startup-failure recovery, clean-VM dependency closure and window identity BLOCKED. | `tests/desktop-integration/test_desktop_and_launcher.py` |
| T3-19 | FIXED — CI, release and `release-gate.sh` run the same gate set; release `assemble` depends on `node-logic-tests`. | `build/scripts/release-gate.sh` |
| T3-20 | FIXED (docs) — original finding ids and titles preserved across rounds; overclaims corrected (welcome/shortcuts are code, not shipped UI). | this file |
| T3-21 | BLOCKED (acknowledged) — no build, install or upgrade was run; no candidate hash. | `release/evidence-manifest.json` |
| T3-22 | PARTIAL — component-repacking determinism and scoped SBOM only; independent full-browser rebuild and complete runtime inventory BLOCKED, stated as bounded claims. | `release/evidence-manifest.json` |

## OBT4 — tester4

| ID | Pri | Disposition | Evidence |
|---|---|---|---|
| OBT4-01 | P0 | FIXED — release requires `--build-provenance`; shipped `openbook`/`libxul.so`/`application.ini` bytes must hash-match the recorded build. `elf_reason()` validates whole-file ELF structure, so a 64-byte stub is rejected and a renamed real ELF fails the hash bind. | `tests/release/test_build_provenance.py` |
| OBT4-02 | P1 | FIXED — comments stripped before counting `lockPref` (block-commented cfg rejected); `autoconfig.js` must actively register the loader; XPIs must carry real declared code. | `tests/release/test_package_identity.py` |
| OBT4-03 | P1 | FIXED — the `.deb` path refuses a release manifest with a null `source_revision`, at parity with tar. | `tests/install-upgrade/test_deb_build.py` |
| OBT4-04 | P1 | FIXED — XPIs indexed by canonical path, so a required XPI parked elsewhere fails; excluded native-host filenames rejected anywhere in the tar. | `tests/release/test_package_identity.py` |
| OBT4-05 | P1 | FIXED — the shipped binary must be world read+exec; root-owned `0744`/`0700` rejected. Installed second-user launch remained a BLOCKED build-host check. | `tests/release/test_verify_permissions.py` |
| OBT4-06 | P1 | PARTIAL — a failed `storage.set` no longer returns `ok:true`; a monotonic generation stops a stale initial read clobbering a newer committed choice. Rendered display BLOCKED. | `nodetests/txnwrite.nodetest.ts` |
| OBT4-07 | P1 | FIXED — the manifest declares `options_ui` → packaged `options.html`; welcome awaits `openOptionsPage()` and surfaces a recoverable error. | `nodetests/options.nodetest.ts` |
| OBT4-08 | P1 | PARTIAL — real local home/new-tab renderer, injectable storage adapter, migration and a no-network-on-open trip-wire. Installed rendering and restart/upgrade persistence BLOCKED. | `nodetests/home.nodetest.ts` |
| OBT4-09 | P1 | FIXED — candidate snapshot built aside, signing required before promotion, single same-fs atomic pointer swap; no-key or failed move leaves the prior signed repo intact. | `tests/install-upgrade/test_apt_repo.py` |
| OBT4-10 | P1 | FIXED — `Valid-Until` anchored to publication time with a bounded window; stale metadata rejected. Real `apt-get` enroll and N→N+1 BLOCKED. | `tests/install-upgrade/test_apt_repo.py` |
| OBT4-11 | P1 | FIXED — typed protocol/port/host/resolver/trigger policy; a hostname match no longer erases restrictions; DNS only over DoH-HTTPS or the declared fallback; unknown defaults to deny. | `tests/leak/test_egress_classifier.py` |
| OBT4-12 | P0 | BLOCKED — the classifier evaluates supplied flows; the netns/packet-capture pipeline was unimplemented (exit 77). | `tests/leak/netns_egress_observer.py` |
| OBT4-13 | P1 | FIXED — comment/string-aware scanner catches multiline named imports, backtick/dynamic imports and unresolved bare imports; interpolated specifiers rejected. | `tests/install-upgrade/test_component_assembly.py` |
| OBT4-14 | P1 | FIXED — the reconcile enumerates every entry, not just regular files; an unexpected symlink is fatal. An explicit `ASSET-MANIFEST` drives the upload, no glob. | `tests/install-upgrade/test_component_assembly.py` |
| OBT4-15 | P2 | FIXED — a present-but-malformed scope exits 6 instead of silently emitting an empty SBOM. | `ci/sbom.sh` |
| OBT4-16 | P2 | FIXED — one authoritative `release-gate.sh`; a non-network `npm ci` failure is a FAIL, not excused as BLOCKED; per-run isolated log dir. | `build/scripts/release-gate.sh` |
| OBT4-17 | P0 | BLOCKED — source→built-XPI→trusted-installed-extension and lifecycle enforcement needed a built browser + VM. Claim not widened. | `tests/acceptance/installed-extension-boundary.md` |
| OBT4-18 | P0 | BLOCKED — no build host, VM or signing keys; no evidence-bearing candidate. Component-test PASS is explicitly not this. | `release/evidence-manifest.json` |
| OBT4-19 | P2 | DOCUMENTED — deterministic component repacking is not full-browser reproducibility, and the scoped SBOM is a component, not shipped-runtime, inventory. | `release/evidence-manifest.json` |
| OBT4-20 | P1 | FIXED — statuses distinguish FIXED / PARTIAL / BLOCKED and cite the tested boundary; partial fixes labelled PARTIAL. | this file |

T4 tightened boundaries T3 had only partly closed: T3-04→OBT4-01/02,
T3-06→OBT4-05, T3-07→OBT4-03, T3-08→OBT4-04, T3-10→OBT4-13, T3-11→OBT4-14,
T3-13→OBT4-09/10, T3-14→OBT4-15/19, T3-15→OBT4-11/12, T3-16/17→OBT4-17.

## T5 — tester5

| ID | Pri | Disposition | Evidence |
|---|---|---|---|
| T5-01 | P0 | FIXED — provenance de-circularized: `build.sh` emits the attestation, `sign.sh` signs it on maintainer hardware, `package.sh` consumes and signature-verifies it. The packager can no longer self-certify; without the approved key a verified release is unreachable (honest BLOCKED). | `tests/release/test_build_provenance.py` |
| T5-02 | P1 | FIXED — loader, cfg, policy and XPIs bound to the attestation inventory; `if(false)`-guarded cfg/loader rejected as dead code; comment-only background script rejected. | `tests/release/test_package_identity.py` |
| T5-03 | P1 | FIXED — serialized mutation queue with a `committedState` anchor; rollback only to acknowledged durable state; never allow-direct while pending or failed. | `nodetests/txnqueue.nodetest.ts` |
| T5-04 | P1 | PARTIAL — home registered via `chrome_url_overrides.newtab` in the proxy-manager XPI with visible add/open/rename/reorder/remove controls. Rendering in a built browser BLOCKED that round. | `nodetests/home.nodetest.ts` |
| T5-05 | P2 | FIXED — read-error, absent-API and ok distinguished (a read error never overwrites); conflict-aware compare-and-set across windows; success only after persist. | `nodetests/home.nodetest.ts` |
| T5-06 | P1 | FIXED — index by parsed control metadata, not the `--arch` filename filter, so the real emitted `.deb` indexes. | `tests/install-upgrade/test_apt_repo.py` |
| T5-07 | P1 | FIXED — publication tree normalized to serving-account-readable (dirs o+rx, files o+r) instead of mktemp 0700. | `tests/install-upgrade/test_apt_repo.py` |
| T5-08 | P0 | FIXED — whole publish/retention transaction under flock; never prunes another publisher's active candidate; post-swap reachability check. | `tests/install-upgrade/test_apt_repo.py` |
| T5-09 | P1 | FIXED — detects and atomically replaces a legacy real dists/pool dir, then verifies the public path resolves to the new candidate. | `tests/install-upgrade/test_apt_repo.py` |
| T5-10 | P2 | FIXED — real `es-module-lexer` replaces the regex scanner; regex-literal false-negative and string false-positive both fixed; fails closed with no parser. | `tests/install-upgrade/test_component_assembly.py` |
| T5-11 | P1 | FIXED — draft reconcile deletes only component-owned artifact types; browser packages, signatures and evidence preserved; delete errors fatal. | `tests/install-upgrade/test_component_assembly.py` |
| T5-12 | P2 | FIXED — strict flow schema: real booleans, bounded integer ports, required destination; malformed denies rather than crashing or allowing. | `tests/leak/test_egress_classifier.py` |
| T5-13 | P1 | BLOCKED — the netns capture pipeline was unimplemented (exit 77); needed root/netns and a built browser. | `tests/leak/netns_egress_observer.py` |
| T5-14 | P1 | BLOCKED — XPIs bound to the signed attestation (source chain), but activation and lifecycle enforcement in the installed fork needed a built browser + VM. | `tests/acceptance/installed-extension-boundary.md` |
| T5-15 | P1 | BLOCKED — needed a full build, clean-VM GUI install/launch and an authenticated N→N+1 upgrade. Not produced that round. | `release/evidence-manifest.json` |
| T5-16 | P2 | FIXED (partial unification) — `release-gate.sh` persists per-gate logs; CI gained phase1 and packaging/tools parity. A single machine-readable gate graph shared by all workflows remained follow-up. | `build/scripts/release-gate.sh` |
| T5-17 | P2 | DOCUMENTED — scoped SBOM is not a shipped-runtime inventory and component repacking is not an independent full-browser rebuild; both BLOCKED. | `release/evidence-manifest.json` |
| T5-18 | P1 | FIXED — stale `commit()` read-back comment corrected; provenance comments describe the real signed-consume model; the security-contact placeholder stays flagged as operational work. | `security.txt` |

### The 40-item release-readiness roadmap

T5 also carried a 40-item roadmap. It is **release readiness, not source defects**,
and is overwhelmingly gated on infrastructure: a build host, clean desktop VMs,
real GPUs, real websites, HSM signing keys and human beta testers.

Advanced at the source/contract level in T5, still needing a built candidate to
*accept*: **#2** real browser identity (the signed attestation records git commit,
upstream and patch-set SHAs, toolchain, flags and per-file hashes, originating
from the builder); **#3/#10/#11** privacy and hardening posture bound to the
attestation, with a strict egress schema (runtime capture was blocked);
**#19** built-in extension trust chain (source→locked-deps→build→XPI→hash→
signature); **#31/#40** fail-preserving publication and bounded freshness, with
`production_ready` staying `false` and never inferred from green CI.

Blocked on infrastructure, not closed by any source change: **#1** end-to-end
candidate; **#4–#9** built-browser startup, crash, safe-mode, profile migration,
password manager and certificate behaviour; **#10–#11** sandbox and ELF/package
hardening inspection of a real build; **#12–#13** clean-machine dependency
closure and supported-version matrix; **#14–#16** GPU, media and DRM; **#17**
search strategy; **#18** Firefox-extension compatibility; **#20** CSP review of
built internal pages; **#21** fuzzing; **#22–#25** performance, battery,
accessibility and localization; **#26–#29** About page, diagnostics,
crash-report consent and uninstaller; **#30** coexistence; **#32–#34**
signing-key rotation, emergency update and advisory-blocker process;
**#35–#39** per-feature threat models, settings matrix, release channels, beta
program and support model.

## What these rounds never established

Across R4–T5 there was no Firefox build, no installed run and no signed update,
so **no candidate hash existed** and none was manufactured. Tester6 produced the
first real build; what it did and did not establish is recorded in
`release/evidence-manifest.json` and `docs/PROMOTION.md`, not here.
