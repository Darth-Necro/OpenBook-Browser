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
   fallback. The leak suite passes on WebRTC/DNS/IPv6/fail-open.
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
- **Reproducible builds — bounded claim, measured 2026-12-11 (ADR-0052).** The build is
  containerized with pinned toolchains and `SOURCE_DATE_EPOCH`, and hashes are published.
  - *Extension XPIs:* byte-identical across rebuilds (deterministic component repacking,
    `ci/repro-diff.sh`, `tests/repro/`).
  - *Full browser:* **not reproducible yet.** Firefox 162.0 with the OpenBook layer was built in
    two different directories on one host with the same toolchain and `SOURCE_DATE_EPOCH`.
    `dist/bin`: **8,159 of 8,162 files identical, 3 differ**. Packaged tree (`mach package`,
    what ships): **43 of 44 files identical, 1 differs** (`omni.ja`). `libxul.so` is identical in
    both trees (SHA-256 `98d03cfc611f74f2c06308901fd084c3c662e8d4f86880737141d1087e2a148b`
    unstripped, `1f16f0210fd99f2e1ecd15b13ec2ca71a7cc959ad82fe010c01e25be2fc77b63` packaged).
    The remaining differences all carry the build directory: `modules/RFPTargetConstants.sys.mjs`
    (an upstream generator prints its absolute input paths into a comment; this is the member
    that makes `omni.ja` differ), `.lldbinit` (a debugger helper that is not packaged) and
    `openbook-build-provenance.json` (it records the absolute targets of `dist/bin` symlinks).
  - *Limits of that measurement:* one host, one day, same user, same `MOZBUILD_STATE_PATH`; the
    final pair was rebuilt in place after a configuration change, not from freshly extracted
    trees; no second machine, container image, or independent party has rebuilt it. Do not read
    it as an independent-rebuild guarantee.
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
