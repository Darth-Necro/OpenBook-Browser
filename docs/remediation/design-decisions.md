<!-- SPDX-License-Identifier: MPL-2.0 -->

# Remediation design decisions (summary)

A reader's map of the design decisions behind this remediation round, written for a reviewer who needs
to know **who owns what state and what each gate trusts**. It summarizes decisions already merged
into `docs/DECISIONS.md` (ADR-0035 .. ADR-0042; wave 1 pending files A2, B2, C2, D2 and E are
ADR-0037, 0038, 0039, 0040 and 0041) and points at decisions still pending in
`docs/adr-pending/` (wave 2: G1, G2a, G2b, A3, B3, C3, D3). Status of each finding, separate for
implementation and for verification, is `docs/remediation/ledger.json`; `docs/remediation/STATUS.md` is the
short reading. It adds no behavior: every statement was checked against the source at the time of
writing, and anything not yet merged is marked pending. If this file and an ADR disagree, the ADR and the
code win.

Decisions from other streams are linked by path. (Historical note: when this summary was first written
`docs/adr-pending/` held only one stream's file and other streams were marked "pending stream X"; those
files now exist.)

## 1. Proxy state ownership

Source: ADR-0035 (extension state is round-trippable), `extensions/proxy-manager/src/background.ts`,
`src/statestore.ts`.

- The background page is the single owner of the proxy state. Durable intent is written through one
  serialized queue and anchored on the last acknowledged durable state; revocation (a synchronous safety
  latch and two epoch-stamped health records) deliberately lives outside that queue (`docs/PROTECTED-MODE.md`).
- Every write is validated with the **loader's own rules** (`unloadableReason(next)`) before any live
  state or storage change, so the running state can never differ from what a restart would load. The loader
  never weakens a saved choice; a paused proxy (`connectionChoice: "proxy"`, disabled) always blocks.
- "Disable proxy" means pause, never direct. The only proxy-to-direct path is the explicit `chooseNormal`.
- UI status is derived from `routingDecision()`, the same value both request callbacks use.
- Limit (recorded in the ADR): none of this protects before the extension loads or after it is disabled;
  that boundary is documented, not closed (`docs/remediation/open-claims.md` C3).
- Pending: any further proxy-state changes by the proxy stream are in `docs/adr-pending/` (pending
  stream B/C1/C2 files; none present when written).

## 2. Credential identity

Source: ADR-0035, `extensions/ai-sidebar/src/storage.ts`, `src/registry.ts`.

- A credential, its egress acknowledgement and its endpoint are one identity, not three settings. The
  session key is stored as `{ key, origin }` and is handed to a provider only when the stored endpoint's
  origin matches; a bare string from an older build is not trusted.
- The acknowledgement records the origin it was given for (`acknowledgedOrigin`); changing host or
  provider clears the key field and the acknowledgement.
- `getActiveProvider` requires the origin to be on the BYOK allowlist or the loopback pair; the
  allowlist constant is tested equal to the manifest's `optional_permissions`.
- A model name with a `cloud` segment counts as off-device; a name without it is **not proven local**.
  "Remember on this device" stores the key in plaintext in an unencrypted profile (open claim C6).

## 3. Probe certification

Source: ADR-0035 and `docs/PROTECTED-MODE.md` (OB6-04), `background.ts` (`configEpoch`).

- A health probe certifies only the configuration it was aimed at. Both the enforcement result and the
  probe result carry a `configEpoch`, and the epoch is re-checked when a queued write executes, not only
  when it was enqueued.
- A rollback re-requests enforcement and bumps `configEpoch` so a probe aimed at a pending proxy cannot
  certify the restored one. A failed health write is rolled back in memory rather than displayed.
- Limits recorded in ADR-0035: any 2xx still counts as healthy; a redirecting check URL is never certified;
  nothing here was observed in an installed browser.
- Since this section was written: A3 (`docs/adr-pending/A3.md`) made the corrective WebRTC apply independent of
  the durable write, numbered probes so an older OK cannot re-certify after a newer FAIL, refused partial setters
  on a corrupt record, and G2b fixed an enforcement livelock observed in the real browser (`docs/adr-pending/G2b.md`).

## 4. Final-payload authentication

Source: ADR-0036 (release gates), `build/scripts/build_provenance.py`, `build/scripts/package.sh`.

- The bytes that ship are authenticated, not the bytes that were built. After `mach package` transforms
  the tree, the packaging host emits a signed inventory of **every archive member** (hash, mode, type,
  owner), bound to the attestation and archive hashes, and verification is an exact two-way diff plus
  consistency with the signed seal. The GNU build-id is now diagnostic, never an authentication factor.
- A release attestation is release-grade unconditionally for packages (clean tree, upstream digest,
  patch receipt, builder, flags).
- `.deb` candidates are bound through staged-tree payload verification, not an inventory.
- Residual limits (from the ADR): the inventory and attestation are signed by the same packaging host and
  key, so a compromised packaging host is not detected; `omni.ja` content with no loose sealed counterpart
  is bound only by the signed inventory. Superseded since this paragraph was written: ADR-0039 makes
  `build.sh` refuse an upstream digest that disagrees with the verified source chain, and stream G1 checked the
  layout assumptions against ONE real `mach package` archive (offline, disposable key; `docs/adr-pending/G1.md`).
  Still open: the attestation of that archive has no `source_chain`, and a rebuilt candidate has not been packaged.

## 5. Evidence-policy trust

Source: ADR-0036, `build/scripts/promote_candidate.py`, `release/mandatory-gates.json` (owned by
stream C2), `docs/PROMOTION.md`.

- Promotion derives the required gate set (mandatory gates plus the acceptance gates of every INCLUDED
  component) and refuses an empty policy, a missing `gates` key, or a rule without `allowed_kinds`.
- The approval records `policy_sha256`, `scope_manifest_sha256`, `required_gate_ids`, `evidence_sha256`,
  `attestation_sha256` and `package_inventory_sha256`; the APT publisher recomputes the required set from
  the checkout and rejects a mismatch. Promotion re-verifies the attestation signature, identity and (for
  archives) the signed inventory rather than trusting descriptor booleans.
- Evidence is trusted by kind: a `unit` row cannot satisfy an `installed-candidate` gate. The egress
  harness rejects vacuous captures and requires a canary seen at both ends and a liveness assertion.
- Limits: the update-rehearsal record is validated but self-attested; the egress observation still
  trusts names carried by the traffic unless the policy pins addresses; no installed-candidate evidence
  exists for the current pin, so promotion is correctly refused.
- Policy and promotion semantics changes are in ADR-0039 (wave 1) and `docs/adr-pending/C3.md` (R3-01..R3-12: .deb
  binding, frozen inputs, no policy overrides, freshness at publication). The pending files are renumbered by the lead.

## Dependency review (scope and time)

Reviewed 2026-12-11 against the lockfiles on this branch.

| Lockfile | Direct dependencies | Notes |
|---|---|---|
| `extensions/proxy-manager/package-lock.json` | dev only: `@types/firefox-webext-browser`, `@types/jest`, `jest`, `ts-jest`, `typescript` | no runtime dependency ships in the XPI; 351 lock entries, all with integrity hashes, all from `registry.npmjs.org` |
| `extensions/ai-sidebar/package-lock.json` | same set | 343 entries, same properties |
| `extensions/vault-ui/package-lock.json` | same set plus `web-ext` | EXCLUDED component; 634 entries |
| `tools/gate-deps/package-lock.json` | dev: `es-module-lexer` 2.3.2 (exact) | needed by the release-gate import scanner to replace a regex parser; one package, integrity `sha512-poHGpORA...tLQmdyw==`, MIT |

Install-script packages in the extension locks are `@parcel/watcher` and `unrs-resolver`; the release
workflow runs `npm ci --ignore-scripts`. A matching integrity hash proves the tarball is the one that was
locked; it is **not** a vulnerability assessment and none is claimed from it.

Advisory check: `registry.npmjs.org`'s bulk advisory endpoint was reachable and queried with the locked
versions. `es-module-lexer` 2.3.2 returned no advisories. The extension locks (proxy-manager,
ai-sidebar, vault-ui) returned advisories whose affected ranges include locked versions of
`brace-expansion`, `glob`, `minimatch`, `browserslist`, `baseline-browser-mapping`, `cross-spawn`
(7.0.6) and `handlebars` (4.7.9), all of which the lockfiles mark `dev` (test and build toolchain, not
in the shipped XPI). Reachability in that toolchain was **not** assessed here; this is a list for the
dependency owner, not a finding of exploitability. **Not reachable** from this session: the GitHub
Advisory Database via `gh api /advisories` (blocked: session limited to repository-scoped endpoints),
Dependabot alerts for this repository (disabled), and OSV/NVD.

## Technical references

Checked from this session where reachable. The network is an allowlist; unreachable references were not
guessed at.

| Reference | Result |
|---|---|
| GNU ld build-id (sourceware.org) | **unreachable** (proxy 403) |
| WHATWG server-sent events (html.spec.whatwg.org) | **unreachable** |
| MDN manifest `incognito` and `extension.isAllowedIncognitoAccess` | **unreachable** |
| Ollama cloud / FAQ docs (docs.ollama.com) | **unreachable**; the "`cloud` name segment" behavior in `extensions/ai-sidebar/README.md` is therefore **not re-verified** here |
| CSP3 (w3.org, w3c.github.io) | **unreachable**; port/source matching claims not re-verified |
| npm registry advisory endpoint | reachable (used above) |

The private-window and extension-lifetime wording in this documentation set rests on the code and on
the prior ADR text, not on a fetched MDN page.
