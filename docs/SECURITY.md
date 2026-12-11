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

Please allow coordinated-disclosure time before publishing details.

A vulnerability-disclosure policy and bug-bounty program are planned (Build-Plan §11, Phase 6).

## Release-blocking security requirements

A release is blocked if any of these is not satisfied:

1. **Source integrity.** Upstream Firefox source is hash- and signature-verified before patching or
   building; patch application fails hard on conflict.
2. **Zero telemetry.** No unsolicited telemetry or first-run network egress. Configured by the
   AutoConfig locks and the `policies.json` duplicates, and **proven** by the live first-run egress
   capture, which observes a built browser from outside it
   (`tests/privacy-regression/FIRST_RUN_EGRESS.md`, run by `build/scripts/candidate-acceptance.sh`).
   CI runs the static pref/policy gates only; a static gate cannot observe traffic, so it is not a
   substitute. Effective hardening is confirmed by querying the running browser
   (`tests/acceptance/marionette_probe.py` checks each value **and** `prefIsLocked()`), never by
   reading a profile's `prefs.js`.
3. **Fail-closed networking.** Proxy/VPN behavior blocks traffic on tunnel loss; never silent direct
   fallback. The leak suite passes on WebRTC/DNS/IPv6/fail-open. Two properties hold below the
   proxy extension, at the preference level (ADR-0048): **block until chosen** — AutoConfig starts
   every launch with all traffic pointed at a dead loopback SOCKS endpoint, lifted only by the
   proxy extension and only for a stored, explicit normal-browsing choice, so a missing or
   not-yet-started extension means an offline browser, not a direct one; and **strict DoH** —
   `network.trr.mode` 3 / `DNSOverHTTPS.Fallback: false`, no plaintext DNS fallback, and no direct
   connection to the DoH resolver while a proxy is expected (names resolve at the proxy).
   The start-up block is a default that the extension may change, not a lock: an extension or
   local software with the same privileges could change it too. It closes the start-up window and
   the extension-failed case; it is not a defence against code already running in the profile.
4. **Cryptographic erasure.** "Erase" invalidates keys (instantaneous crypto-erasure); deletion or
   overwrite is never relied upon (NIST SP 800-88).
5. **Hardware-enforced lockout where available.** TPM 2.0 / Secure Enclave enforces the attempt
   counter; the no-hardware fallback requires a strong Argon2id passphrase and is labeled weaker.
6. **Permissions invariant.** `openbook.cfg`, `defaults/pref/*.js`, and each native host binary +
   manifest install **root-owned and not user-writable**. A user-writable privileged-JS config or
   native host is a local privilege-escalation hole and is a release blocker. Installed by
   `install-config.sh` (mode 0644) and verified on the staged package by
   `verify-release-permissions.sh` (root-owned, not group/other-writable; `--require-root` on
   `install-config.sh` does the same post-install check).
7. **AI off by default.** No provider, network calls, or telemetry until explicit opt-in; read-only by
   default; per-action confirmation for any action; model output never auto-executed.
8. **Destructive tests are sandboxed.** Lockout/erasure/mount tests run only in disposable
   VMs/containers against throwaway profiles.

## Supply chain & key management

- **Dependencies pinned**; lockfiles committed; a **scoped CycloneDX SBOM** is generated per
  release (`ci/sbom.sh`). It inventories the components the preview ships, **not** the complete
  shipped runtime (Gecko); the full-runtime inventory is outstanding.
- **Reproducible builds — bounded claim.** The build is containerized with pinned toolchains and
  `SOURCE_DATE_EPOCH`, and hashes are published. What is *demonstrated* today is deterministic
  **component** repacking (`ci/repro-diff.sh`, `tests/repro/`). An independent full-browser rebuild
  producing a byte-identical Gecko has **not** been performed; do not read the component gate as
  that stronger claim.
- **Signing keys** live only in HSM / hardware tokens / platform signing services — **never** in the
  repository or CI plaintext. `build/scripts/sign.sh` refuses to run without a key handle and never
  embeds or generates keys. Rotation is documented and keys are per-purpose (GPG repo signing,
  Authenticode, Apple Developer ID).
- **CVE tracking**: `ci/mfsa-track.sh` maps Mozilla Foundation Security Advisories to the pinned
  Firefox version so maintainers always know the coverage gap; SLA target ~1–2 days behind upstream.

## Audit

An external security audit is required before a stable release (Build-Plan §11/§12 Phase 6). The native
host (key handling + untrusted IPC parsing) and the permissions/installer model are the priority audit
surfaces.
