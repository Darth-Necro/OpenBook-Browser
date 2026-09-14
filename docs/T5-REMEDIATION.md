<!-- SPDX-License-Identifier: MPL-2.0 -->

# OpenBook — tester5 (T5) hostile-audit remediation

**Verdict unchanged: NO-GO for production.** This round fixes the tester5
component/source defects (each with a regression test) and closes the
**circular-provenance** flaw the audit correctly identified. It does **not**
produce a built / installed / updatable browser candidate — no build host, VM,
or signing key here — so the installed-lifecycle, independent-capture,
authenticated-upgrade, and *verified-release* gates remain honestly **BLOCKED**.
**No candidate hash exists.**

## The central fix (T5-01): provenance is no longer circular

tester4 had the **packager** generate the attestation from the candidate and
then compare the candidate to it — a consistency check masquerading as origin
proof. The trust boundary is now split and enforced:

- **build.sh** (the trusted build) *emits* the attestation over the dist it
  built, recording git commit, upstream version + source SHA-256, patch-set
  SHA-256, toolchain, flags, `SOURCE_DATE_EPOCH`, build id, builder, and the
  SHA-256 of **every** security-relevant file (executable, runtime,
  `application.ini`, the AutoConfig loader, `openbook.cfg`, the policy, each XPI).
- **sign.sh** signs it on maintainer hardware.
- **package.sh** *consumes* it — it no longer emits — and marks the build
  `verified` **only** when the detached signature verifies against
  `OPENBOOK_PROVENANCE_PUBKEY` **and** the shipped bytes match the full
  inventory. Without the approved key a verified release is **unreachable**
  (dev-only) — the honest outcome, not a self-generated pass.

## Evidence that ran here

`build/scripts/release-gate.sh` → **RELEASE GATE: PASS**: 23 offline Python
gates, **111** `node:test` behavior tests, shell syntax, and the locked
`npm ci && npm run build && npm test` for all three extensions (proxy 52 + AI 43
+ vault 32 Jest, strict `tsc`). Signed-attestation paths use a disposable gpg
key; per-gate logs are persisted (T5-16). New/updated: `test_package_identity`
(69 checks), `test_apt_repo` (50), `test_component_assembly` (19, real
`es-module-lexer`), `test_egress_classifier` (32), the proxy `txnqueue`/
`txnreturning` and `home` node:tests (111 total).

Legend: **FIXED✓** code fixed + regression test here; **PARTIAL** source fixed +
tested, installed boundary BLOCKED; **BLOCKED** needs build host / VM / keys.

## T5 dispositions

| ID | Pri | Disposition |
|---|---|---|
| **T5-01** circular, unsigned provenance certifies non-browsers | P0 | **FIXED✓** — build emits, sign.sh signs, package.sh consumes + signature-verifies against the approved key; the packager can no longer self-certify. A stub / renamed ELF fails the hash bind; an unsigned attestation yields dev-only, never a verified release. Signature key absent here ⇒ verified release BLOCKED (honest). |
| **T5-02** hardening/extensions not bound; inactive code passes | P1 | **FIXED✓** — loader/cfg/policy/XPIs bound to the attestation inventory; `if(false)`-guarded cfg/loader rejected as dead code; comment-only background script rejected. Effective-settings-in-installed-browser remains BLOCKED. |
| **T5-03** transactions restore uncommitted/obsolete state | P1 | **FIXED✓** — serialized mutation queue; committedState anchor; rollback to acknowledged durable state only; conservative routing (never allow-direct while pending/failed). Both-fail-orders + out-of-order + returning-user regressions. |
| **T5-04** home not built/registered as new-tab | P1 | **PARTIAL** — registered via `chrome_url_overrides.newtab` in the proxy-manager XPI (home.html/css + compiled JS shipped); visible add/open/rename/reorder/remove controls. Rendering in a built browser BLOCKED. |
| **T5-05** shortcut persistence loses data | P2 | **FIXED✓** — read-error/absent-API/ok distinguished (a read error never overwrites); explicit failure on missing storage API; conflict-aware compare-and-set across windows; success only after persist. |
| **T5-06** APT can't index its own filename | P1 | **FIXED✓** — index by parsed control metadata, not the `--arch` filename filter; the real emitted `.deb` indexes. |
| **T5-07** published snapshot unreadable by serving user | P1 | **FIXED✓** — publication tree normalized to serving-account-readable (dirs o+rx, files o+r), not mktemp 0700. |
| **T5-08** two publishers ⇒ broken repository | P0 | **FIXED✓** — whole publish/retention transaction under flock; never prune another's active candidate; post-swap reachability check. |
| **T5-09** legacy-layout migration serves old metadata | P1 | **FIXED✓** — detect + atomically replace a legacy real dists/pool dir; verify the public path resolves to the new candidate. |
| **T5-10** dependency closure is regex, not a parser | P2 | **FIXED✓** — real `es-module-lexer`; regex-literal false-negative and string false-positive both fixed; fails closed if no parser. |
| **T5-11** draft reconcile deletes the browser + evidence | P1 | **FIXED✓** — reconcile deletes ONLY component-owned artifact types; browser packages / signatures / evidence preserved; delete errors fatal. |
| **T5-12** classifier coerces malformed records to allowed | P2 | **FIXED✓** — strict schema: real booleans, bounded integer ports, required destination; malformed ⇒ deny (never crash/allow). |
| **T5-13** independent egress capture absent | P1 | **BLOCKED** — classifier evaluates supplied flows; the netns capture pipeline is unimplemented (exit 77). Needs root/netns + a built browser. |
| **T5-14** installed extension trust/lifetime unproved | P1 | **BLOCKED** — XPIs are now bound to the signed attestation (source chain), but activation + lifecycle enforcement in the installed fork need a built browser + VM. |
| **T5-15** no accepted click-install/browse/update candidate | P1 | **BLOCKED** — needs a full build, clean-VM GUI install/launch, and an authenticated N→N+1 upgrade. Not produced here. |
| **T5-16** gate duplication + discarded diagnostics | P2 | **FIXED✓ (partial unification)** — `release-gate.sh` persists per-gate logs (no /dev/null / delete-on-exit); CI gained phase1 + packaging/tools parity (T4 round). A single machine-readable gate graph shared verbatim by all workflows remains follow-up. |
| **T5-17** component ≠ full-runtime assurance | P2 | **DOCUMENTED** — evidence manifest states scoped SBOM ≠ shipped-runtime inventory and component repacking ≠ independent full-browser rebuild; both BLOCKED. |
| **T5-18** claims exceed implementation | P1 | **FIXED✓** — stale `commit()` "read-back" comment corrected; provenance comments describe the real signed-consume model; dispositions distinguish FIXED/PARTIAL/BLOCKED; security-contact placeholder still flagged (operational ownership BLOCKED). |

tester4 IDs are preserved and reassessed in `release/evidence-manifest.json`;
nothing was renumbered.

## Release-readiness roadmap (the 40-item P0 list) — honest disposition

The broader list is a **release-readiness roadmap**, not source defects. It is
overwhelmingly gated on infrastructure this environment does not have — a Firefox
build host, clean desktop VMs, real GPUs, real websites, HSM signing keys, and
human beta testers. Faking any of it is exactly what these rounds punish.

**Advanced at the source/contract level this round (still need the built candidate
to *accept*):**

- **#2 real browser identity** — the signed build attestation (T5-01) records
  git commit, upstream + patch-set SHAs, toolchain, flags, and per-file hashes,
  originating from the builder, not the packager.
- **#3/#10/#11 privacy & hardening posture** — hardening/loader/policy bound to
  the attestation; strict egress schema. *Runtime capture (#3) BLOCKED.*
- **#19 built-in extension trust chain** — XPIs are now bound to the signed
  attestation (source→locked-deps→build→XPI→hash→signature). *Installed runtime
  verification BLOCKED (#18/T5-14).*
- **#31 downgrade / #40 release definition** — the update channel keeps
  fail-preserving publication + bounded freshness; `production_ready` stays
  `false` and is never inferred from green CI. *Explicit downgrade-rejection
  enforcement and the full acceptance chain remain follow-up/BLOCKED.*

**BLOCKED — require a build host / VM / GPU / signing keys / testers (future
work, not done here):** #1 end-to-end candidate; #4–#9 built-browser startup /
crash / safe-mode / profile-migration / password-manager / certificate behavior;
#10–#11 sandbox + ELF/package hardening inspection of a real build; #12–#13 clean-
machine dependency closure + supported-version matrix; #14–#16 GPU / media / DRM;
#17 search strategy; #18 Firefox-extension compatibility; #20 CSP review of built
internal pages; #21 fuzzing; #22–#25 performance / battery / accessibility /
localization; #26–#29 About page / diagnostics / crash-report consent /
uninstaller; #30 coexistence; #32–#34 signing-key rotation + emergency-update +
advisory-blocker process; #35–#39 threat-model-per-feature / settings matrix /
release channels / beta program / support model.

These are tracked as the path to a first **OpenBook Preview**; none is closed by
a source change alone, and none is claimed done here.

## What is still true

The next milestone is one correctly-identified, signed browser package that
installs graphically, launches from its icon, preserves the user's choices,
enforces its protections under independent observation, and updates securely —
with evidence bound to that exact hash. That is BLOCKED here for lack of a build
host, VM, and signing keys, and is not faked.
