# Security Policy

OpenBook is a privacy/security project; this policy is part of the product. It is consistent with the
invariants in `CLAUDE.md`, the threat model in `docs/THREAT-MODEL.md`, and Build-Plan §11.

## Reporting vulnerabilities

**There is currently no working private route for reporting a vulnerability in OpenBook.** That is
a known gap, tracked as a release blocker, and stated here plainly so that nobody sends a report
somewhere it will not be read.

> **TODO-maintainer: the reporting route is pending.** No monitored security mailbox exists, and
> GitHub private vulnerability reporting is not enabled on this repository (checked 2026-12-10). A
> real, monitored channel owned by the funding entity must be set up before any public release.
> This repository deliberately does not invent an address.

Until a route is published here:

- **Do not** email `security@openbook.browser`. Earlier revisions of `security.txt` listed it as a
  placeholder; it is not a monitored mailbox and a report sent there reaches no one.
- **Do not** put vulnerability details in a public issue, pull request or discussion.
- If you have found something, please hold the details and watch this file: the route will be
  published here and in `.well-known/security.txt` (RFC 9116) the moment it exists. A public issue
  that says only "I have a security report, how do I send it?" — with **no technical detail** — is
  welcome and tells the maintainer someone is waiting.

OpenBook is a fork of Firefox. A vulnerability in upstream Firefox itself should go to Mozilla
through its own security process, not here.

Once a route exists, please allow coordinated-disclosure time before publishing details. A
vulnerability-disclosure policy and bug-bounty program are planned (Build-Plan §11, Phase 6).

## Release-blocking security requirements

A release is blocked if any of these is not satisfied. Requirements 4 and 5, and the native-host
half of 6, govern profile encryption, hardware-backed lockout and cryptographic erasure. Those
capabilities are **UNAVAILABLE** in the Linux x64 developer preview — the vault UI and both native
hosts are excluded from it (`release/scope-manifest.json`) — so the preview makes no such claim;
they block any release that ships those components.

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
   fallback. The offline leak suite (logic simulation, configuration assertions, the extension's
   unit tests against a mocked browser) passes in CI. Two properties hold below the
   proxy extension, at the preference level (ADR-0048): **block until chosen** — AutoConfig starts
   every launch with all traffic pointed at a dead loopback SOCKS endpoint, lifted only by the
   proxy extension and only for a stored, explicit normal-browsing choice, so a missing or
   not-yet-started extension means an offline browser, not a direct one; and **strict DoH** —
   `network.trr.mode` 3 / `DNSOverHTTPS.Fallback: false`, no plaintext DNS fallback, and no direct
   connection to the DoH resolver while a proxy is expected (names resolve at the proxy).
   The start-up block is a default that the extension may change, not a lock: an extension or
   local software with the same privileges could change it too. It closes the start-up window and
   the extension-failed case; it is not a defence against code already running in the profile.
   The proof on an **installed** browser — a
   packet capture showing no DNS/WebRTC/IPv6/direct bypass — is the mandatory promotion gate
   `proxy-live-leak-capture` (`release/mandatory-gates.json`), run by
   `tests/acceptance/proxy_leak_gate.py` from `candidate-acceptance.sh`. It has **not passed** on
   any candidate: on the first 162.0 test-key build, which predates ADR-0048, it recorded **FAIL**
   (direct connections during first-launch start-up and to the DoH bootstrap resolver; the
   extension never certified a working proxy) and its IPv6-on-the-wire check was BLOCKED for want
   of a host with IPv6 — see ADR-0046.
   `build/scripts/promote.sh` refuses to promote without a PASS. In the preview this
   is browser-local proxy routing, not a VPN and not a system-wide kill switch.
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
   default; per-action confirmation for any action; model output never auto-executed. Proven by
   unit tests against a fake browser and fake provider; the installed-browser proof is the
   mandatory promotion gate `ai-provider-integration`, run by `tests/acceptance/ai_provider_gate.py`
   from `candidate-acceptance.sh` against a local mock provider. It has **not passed** on any
   candidate: on the 162.0 test-key build the off-by-default, permission-prompt and revocation
   checks held, but a request to the local provider failed inside the extension, so the gate is
   **FAIL** and the confirmation boundary could not be observed (ADR-0046).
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
