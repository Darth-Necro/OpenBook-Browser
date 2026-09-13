<!-- SPDX-License-Identifier: MPL-2.0 -->

# OpenBook — tester4 (T4 / OBT4) hostile-audit remediation

**Verdict unchanged: NO-GO for production.** This round fixes the tester4
component/source defects — each with a regression test — and, for the first
time, actually **runs** the locked `npm ci && npm run build && npm test` gate
that every prior round reported BLOCKED (it now passes). It does **not** produce
a built / installed / updatable browser candidate: there is no build host, VM,
or signing key here, so the installed-lifecycle, independent-capture, and
authenticated-upgrade gates remain honestly **BLOCKED** and **no candidate hash
exists**.

The central correction is the one the audit demanded: packaging no longer tries
to prove product identity from the *shape* of bytes. It binds to a **verified
build** — the build records the SHA-256 of the exact runtime artifacts it
produced (`build_provenance.py`), and release packaging refuses anything whose
bytes do not hash-match. A 64-byte ELF-looking stub and a renamed `/usr/bin/true`
are both rejected. That manifest must be **signed** on maintainer hardware; the
signature check is the release gate and is BLOCKED without the key.

## Evidence that ran here

`build/scripts/release-gate.sh` → **RELEASE GATE: PASS**:

- 23 offline Python gates,
- 92 `node:test` behavior tests (proxy + AI + home),
- **locked `npm ci && npm run build && npm test`: proxy-manager 52 + ai-sidebar
  43 + vault-ui 32 Jest, strict `tsc` clean** — the gate prior rounds could not
  run,
- shell syntax over `build/scripts ci tests branding packaging tools`.

New/updated gates: `test_package_identity` (66 checks — build-provenance binding,
stub/renamed-ELF/commented-cfg/loader/XPI negatives, canonical-path scope,
ordinary-user exec), `test_deb_build` (23), `test_component_assembly` (17 — incl.
multiline/backtick/bare closure bypasses + symlink asset), `test_apt_repo` (27 —
atomic/fail-preserving + freshness), `test_egress_classifier` (25 — typed
policy), plus the new proxy `txnwrite`/`txnstaleread`/`options` and `home`
node:tests.

Legend: **FIXED✓** code fixed + regression test runs here; **PARTIAL** source
fixed + component-tested, installed boundary BLOCKED; **BLOCKED** needs build
host / VM / signing keys — not faked.

## OBT4 dispositions

| ID | Pri | Disposition |
|---|---|---|
| **OBT4-01** release packaging accepts a non-browser | P0 | **FIXED✓** — release requires `--build-provenance`; shipped `openbook`/`libxul.so`/`application.ini` bytes must hash-match the recorded build. `elf_reason()` also validates whole-file ELF structure (program-header table in-bounds, entry point), so the 64-byte stub is rejected even in dev; a renamed real ELF fails the hash bind. Signature verification of the provenance is BLOCKED (no key). |
| **OBT4-02** "hardening verified" = string match | P1 | **FIXED✓** — comments stripped before counting `lockPref` (block-commented cfg rejected); `autoconfig.js` must actively register the loader; XPIs must carry `manifest_version`/`name`/`version` + real declared code (manifest-only / missing-key XPI rejected). |
| **OBT4-03** Debian permits null provenance | P1 | **FIXED✓** — the `.deb` path refuses a release manifest with a null `source_revision` (parity with tar) and records build-provenance status. |
| **OBT4-04** tar vs installed-tree scope disagree | P1 | **FIXED✓** — XPIs indexed by canonical path (`distribution/extensions/`), so a required XPI in `unused-xpis/` fails; excluded native-host filenames rejected anywhere in the tar. |
| **OBT4-05** exec-bit ≠ ordinary-user launch | P1 | **FIXED✓** — the shipped binary must be world read+exec; a root-owned `0744` (or `0700`) is rejected. Installed second-user launch remains a BLOCKED build-host check. |
| **OBT4-06** welcome not transactional | P1 | **FIXED✓ (installed BLOCKED)** — a failed `storage.set` no longer returns `ok:true`; a monotonic generation prevents a stale initial read from clobbering a newer committed choice; onboarding stays visible on failure. Rendered display in a built browser BLOCKED. |
| **OBT4-07** Configure Proxy → undeclared page | P1 | **FIXED✓** — manifest declares `options_ui` → packaged `options.html`; `welcome` awaits `openOptionsPage()` and surfaces a recoverable error. |
| **OBT4-08** click-and-browse UI unfinished | P1 | **PARTIAL** — real local home/new-tab renderer + injectable storage adapter + migration + a no-network-on-open trip-wire, reusing `shortcuts.ts`. Installed rendering, restart/upgrade persistence, and graphical recovery remain BLOCKED. |
| **OBT4-09** APT publication destroys prior repo | P1 | **FIXED✓** — candidate snapshot built off to the side, signing required before promotion, single same-fs atomic pointer swap; no-key / failed-move leaves the prior signed repo intact; pool objects retained. |
| **OBT4-10** no bounded update freshness | P1 | **FIXED✓** — `Valid-Until` anchored to publication time (distinct from `SOURCE_DATE_EPOCH`) with a bounded window; stale metadata rejected. Renewal/rotation/recovery documented. Real `apt-get` enroll + N→N+1 upgrade remain BLOCKED. |
| **OBT4-11** egress classifier violates its policy | P1 | **FIXED✓** — typed protocol/port/host/resolver/trigger policy; a hostname match no longer erases restrictions; DNS only over DoH-HTTPS or the exact fallback resolver under a declared outage; telemetry-tag denied; GMP user-trigger honored; unknown → default-deny. |
| **OBT4-12** independent egress capture missing | P0 | **BLOCKED** — the classifier evaluates supplied flows; the netns/packet-capture pipeline is unimplemented and returns exit 77. Needs root + netns + a built browser. Not faked. |
| **OBT4-13** dependency closure is regex-only | P1 | **FIXED✓** — comment/string-aware scanner catches multiline named imports, backtick/dynamic imports, and unresolved bare imports; non-static dynamic imports and interpolated specifiers are rejected. |
| **OBT4-14** exact-asset set ignores symlinks | P1 | **FIXED✓** — the reconcile enumerates every entry (not just `-type f`); an unexpected symlink/non-regular entry is fatal. An explicit `ASSET-MANIFEST` drives the release upload (no glob), with stale draft-asset reconciliation. |
| **OBT4-15** malformed SBOM scope → empty success | P2 | **FIXED✓** — a present-but-malformed scope exits 6 instead of a silent empty SBOM; a scope listing extensions must yield a non-empty inventory. Full shipped-runtime SBOM remains BLOCKED (OBT4-19). |
| **OBT4-16** gate coverage/classification drift | P2 | **FIXED✓** — one authoritative `release-gate.sh` (CI now also runs phase1 + `packaging`/`tools` shell scan); a non-network `npm ci` failure is a FAIL, not excused as BLOCKED; per-run isolated log dir. |
| **OBT4-17** installed extension trust unproved | P0 | **BLOCKED** — proxy state/regression tests pass, but source→built-XPI→trusted-installed-extension and lifecycle enforcement need a built browser + VM. Claim not widened. |
| **OBT4-18** no installed+updatable candidate | P0 | **BLOCKED** — no build host / VM / signing keys; no evidence-bearing candidate produced. Component-test PASS is explicitly not this. |
| **OBT4-19** component ≠ full-browser assurance | P2 | **DOCUMENTED** — evidence manifest states deterministic component repacking is not full-browser reproducibility and the scoped SBOM is a component, not shipped-runtime, inventory. Full-runtime SBOM + independent rebuild remain BLOCKED. |
| **OBT4-20** remediation labels overstate closure | P1 | **FIXED✓** — statuses now distinguish FIXED / PARTIAL / BLOCKED and cite the exact tested boundary + command; partial fixes (OBT4-06/08) are labeled PARTIAL, not FIXED; installed/capture/candidate stay BLOCKED. |

## tester3 (T3) reassessment

The T3 dispositions in `docs/T3-REMEDIATION.md` stand; T4 tightened the boundaries
several of them only partially closed. The mapping is: T3-04→OBT4-01/02,
T3-06→OBT4-05, T3-07→OBT4-03, T3-08→OBT4-04, T3-10→OBT4-13, T3-11→OBT4-14,
T3-13→OBT4-09/10, T3-14→OBT4-15/19, T3-15→OBT4-11/12, T3-16/17→OBT4-17.
Original IDs are preserved; nothing was renumbered to make unrelated work look
closed.

## What is still true

No blanket `production_ready` flag (`false`), and none is inferred from
compilation or offline-test success. The next milestone remains **one correctly
identified browser package** that installs, launches from its icon, preserves
the user's choices, enforces its protections under independent observation, and
updates securely — with evidence tied to that exact package hash. That work is
BLOCKED here for lack of a build host, VM, and signing keys.
