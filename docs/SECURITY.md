# Security Policy

OpenBook is a privacy/security project; this policy is part of the product. It is consistent with the
invariants in `CLAUDE.md`, the threat model in `docs/THREAT-MODEL.md`, and Build-Plan §11.

## Reporting vulnerabilities

Report privately — **do not** open public issues for security vulnerabilities. See
`.well-known/security.txt` (RFC 9116) for the contact.

> **TODO-maintainer: there is no monitored security contact yet.** The `Contact:` value in
> `security.txt` is a placeholder marked `TODO-maintainer`; nobody is currently reading it. A real,
> monitored, ideally PGP-encrypted channel owned by the funding entity must replace it before any
> public release. This repository deliberately does not invent an address.
>
> Repository state when this was written (read-only check of the GitHub repository settings):
> GitHub **private vulnerability reporting is disabled**, Dependabot alerts are disabled, and the
> repository has no maintainer named for security intake. So today there is **no** private channel
> at all, and a report sent anywhere cannot be promised an acknowledgement.

### Intake process (OWNER-ACCEPTANCE-PENDING)

Everything in this subsection is a **proposal awaiting owner acceptance**. It is not a commitment
and nobody should rely on it until the owner has made the decisions listed in
`docs/remediation/owner-actions.md` and removed this marker.

| Step | Proposed expectation |
|---|---|
| Channel | GitHub private vulnerability reporting on this repository, and/or a monitored mailbox named by the owner (placeholder: `TODO-maintainer`). Public issues are never used for vulnerabilities. |
| Acknowledgement | Within 5 business days of receipt. |
| Triage | Initial severity and affected-version assessment within 14 days of acknowledgement. |
| Supported versions | Only the current preview build over the currently pinned upstream Firefox (see `release/scope-manifest.json`) is supported. Previous pins and previous builds are not patched; the fix is to update. |
| Fix target | Maintainer-handled fixes: high/critical within 30 days, others in the next scheduled build. Upstream Firefox advisories follow the MFSA tracking SLA below, which is a target, not a guarantee. |
| Coordinated disclosure | 90 days from acknowledgement, earlier by agreement once a fixed build is published, extendable by mutual agreement. Reporters are credited unless they decline. |
| Role | **Security intake and upstream-advisory owner: role unfilled, awaiting the owner.** Until a person is named, nobody is monitoring upstream Mozilla advisories or release failures, and this policy does not claim otherwise. |

The 5/14/30/90-day figures are placeholders chosen for realism, not commitments, and are the exact
numbers the owner must accept or change.

## Release-blocking security requirements

A release is blocked if any of these is not satisfied:

1. **Source integrity.** Upstream Firefox source is hash- and signature-verified before patching or
   building; patch application fails hard on conflict.
2. **Zero telemetry, no unattributed egress.** No telemetry, analytics, crash-reporting,
   advertising, Sync/Accounts, Pocket or Normandy traffic, and no connection that the typed policy
   `release/egress-policy.json` cannot attribute to an approved purpose. This is **not** a promise of
   network silence: the approved security services (certificate revocation, Remote Settings security
   collections, the DoH resolver, with no plaintext fallback by default) may connect. Configured by the
   AutoConfig locks and the `policies.json` duplicates, and **to be proven** for any given candidate by
   the live first-run egress capture, which observes a built browser from outside it
   (`tests/privacy-regression/FIRST_RUN_EGRESS.md`, run by `build/scripts/candidate-acceptance.sh`).
   CI runs the static pref/policy gates only; a static gate cannot observe traffic, so it is not a
   substitute. Effective hardening is confirmed by querying the running browser
   (`tests/acceptance/marionette_probe.py` checks each value **and** `prefIsLocked()`), never by
   reading a profile's `prefs.js`. No such proof exists for the current pin; the only recorded
   capture is historical (previous pin, raw captures not retained) and is not acceptance evidence.
3. **Fail-closed networking.** Proxy/VPN behavior blocks traffic on tunnel loss; never silent direct
   fallback. The leak suite (`tests/leak/`) is a model-and-fixture check: `failclosed_sim.py` still
   tests a model defined in the test, so a green suite is not proof about the extension or the browser.
   Live leak capture in an installed browser (`proxy-live-leak-capture`) is NOT_RUN. The browser-local gate is a
   WebExtension and carries **no** claim in private windows until proven, or for non-browser / system
   traffic. Before it loads, and after it is disabled or removed, the only cover is the pref-level
   start-up block (ADR-0058: every launch starts with all traffic pointed at a dead loopback proxy,
   lifted by the extension only for an explicit normal-browsing choice). That block is an unlocked
   default, component-tested, and not yet observed on a built browser (`docs/PROTECTED-MODE.md`).
4. **Cryptographic erasure.** "Erase" invalidates keys (instantaneous crypto-erasure); deletion or
   overwrite is never relied upon (NIST SP 800-88).
5. **Hardware-enforced lockout where available.** TPM 2.0 / Secure Enclave enforces the attempt
   counter; the no-hardware fallback requires a strong Argon2id passphrase and is labeled weaker.
6. **Permissions invariant.** `openbook.cfg`, `defaults/pref/*.js`, and each native host binary +
   manifest install **root-owned and not user-writable**. A user-writable privileged-JS config or
   native host is a local privilege-escalation hole and is a release blocker. Installed by
   `install-config.sh` (mode 0444) and verified on the staged package by
   `verify-release-permissions.sh` (root-owned, not group/other-writable; `--require-root` on
   `install-config.sh` does the same post-install check).
7. **AI off by default.** No provider, network calls, or telemetry until explicit opt-in; read-only by
   default; per-action confirmation for any action; model output never auto-executed.
8. **Destructive tests are sandboxed.** Lockout/erasure/mount tests run only in disposable
   VMs/containers against throwaway profiles.

**Scope of items 4 and 5.** Cryptographic erasure and hardware-enforced lockout are **EXCLUDED
experiments**, not preview features: profile encryption, the vault UI and native hosts, hardware
lockout and the system VPN are UNAVAILABLE (`release/scope-manifest.json`). Items 4 and 5 are design
requirements that gate those features **if and when** they ship; they are not satisfied today and the
preview makes no such claim. The profile is not encrypted at rest.

## Supply chain & key management

- **Dependencies pinned**; lockfiles committed; a **scoped CycloneDX SBOM** is generated per
  release (`ci/sbom.sh`). It inventories the components the preview ships, **not** the complete
  shipped runtime (Gecko); the full-runtime inventory is outstanding.
- **Reproducible builds — bounded claim, measured 2026-12-20 (ADR-0056).** The build is
  containerized with pinned toolchains and `SOURCE_DATE_EPOCH`, and hashes are published.
  - *Extension XPIs:* byte-identical across rebuilds (deterministic component repacking,
    `ci/repro-diff.sh`, `tests/repro/`).
  - *Full browser, shipped `tar.xz`:* **repeatable on one host across two build directories;
    not independently reproduced.** The 162.0.1 point release with the OpenBook layer was built
    twice, each time from a freshly extracted and patched tree, in two directories of different
    length on one host with the same toolchain and `SOURCE_DATE_EPOCH`. The two shipped archives
    are byte-identical (SHA-256
    `63dc9f08d9f1e200ad6854af9b2615c34071ced23698ad3270855a403e338d9c`): 44 of 44 files, and
    neither build directory occurs in them. Two changes made the difference to the earlier
    measurement on the 162.0 candidate source (43 of 44 packaged files, `omni.ja` differing): a
    source patch stops an upstream generator from printing absolute input paths into
    `modules/RFPTargetConstants.sys.mjs`, and `package.sh` rewrites the archive with fixed
    member times, order and compression before it is sealed.
  - *Limits of that measurement:* one host, one day, same user, same `MOZBUILD_STATE_PATH`
    (the string `/root/.mozbuild` is in `buildconfig.html` inside `omni.ja`, so it is a declared
    input, as are `SOURCE_DATE_EPOCH` and the xz version); no second machine, container image,
    or independent party has rebuilt it; the build attestation (not part of the archive) still
    differs between the two builds; the `.deb` was not compared. Do not read it as an
    independent-rebuild guarantee.
- **Signing keys** live only in HSM / hardware tokens / platform signing services — **never** in the
  repository or CI plaintext. `build/scripts/sign.sh` refuses to run without a key handle and never
  embeds or generates keys. Rotation is documented and keys are per-purpose (GPG repo signing,
  Authenticode, Apple Developer ID).
- **CVE tracking**: `ci/mfsa-track.sh` maps Mozilla Foundation Security Advisories to the pinned
  Firefox version so maintainers always know the coverage gap. A ~1–2 day turnaround behind upstream is
  an aspiration with no owner, alert or published channel behind it, not a commitment. A failed pin-currency job shows as a red check on the repository's Actions page. No person or channel is notified automatically and no alert owner exists (owner action pending, `docs/remediation/owner-actions.md` A2). On `main` the scheduled job failed every week from 2026-10-19 to 2026-12-07 (8 consecutive runs) without anyone acting.

## Audit

An external security audit is required before a stable release (Build-Plan §11/§12 Phase 6). The native
host (key handling + untrusted IPC parsing) and the permissions/installer model are the priority audit
surfaces.
