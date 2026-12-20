# OpenBook Browser Threat Model

This document covers the build/source-integrity pipeline (Phase 0) and the runtime features added in
Phases 1–6. It is kept consistent with `docs/OpenBook-Browser-Build-Plan.md` (§5.3, §6, §7, §11) and
`CLAUDE.md`. Record changes that affect guarantees in `docs/DECISIONS.md`.

## Assets

- The verified upstream Firefox source tarball and the ordered OpenBook patch series.
- Build scripts, mozconfigs, CI workflows, release artifacts, and signing inputs.
- Privileged runtime files: AutoConfig (`openbook.cfg`, `defaults/pref/*.js`), enterprise
  `policies.json`, the native messaging host binaries and their manifests.
- User data at rest in the profile (cookies, history, credentials, tokens) and the vault keys.
- User network metadata (real IP, DNS queries) when a proxy/tunnel is in use.

## Invariants carried into all phases

- No telemetry and no unattributed network egress. This is **not** network silence: the approved
  security services in `release/egress-policy.json` (certificate revocation, Remote Settings
  security collections, the DoH resolver) may connect. It is to be proven by observing a built
  browser from outside it, never by reading its own prefs — a value in a profile's `prefs.js` says
  nothing about whether a pref is locked. No current-pin proof exists (see the Phase 1 row).
- Source tarballs verified by hash **and** detached signature before patching; patch application
  fails hard on conflict.
- Privileged config and native-host files are root-owned and not user-writable in release packages.
- Proxy/VPN behavior fails closed. Erasure is cryptographic (key invalidation), not deletion.
- Lockout counters are hardware-enforced where available; the no-hardware fallback is labeled weaker.
- AI is off by default; page content is untrusted; action-taking requires per-action confirmation.
- Destructive lockout / encryption / mount work runs only in disposable harnesses.

## Phase 0 — Build & source integrity

| Adversary | Capability | Mitigation |
|---|---|---|
| Network attacker | Modifies downloads in transit | HTTPS + Mozilla SHA256 manifest and detached-signature verification (`gpgv`). |
| Malicious mirror / stale cache | Serves the wrong source tarball | Exact version pin (Firefox 162.0.1, defined once in `build/scripts/fetch-verify-upstream.sh`) + SHA256 entry matching the requested source path. |
| Patch drift | Causes silent partial patching | `apply-patches.sh` exits on the first failed patch. |
| CI misconfiguration | Skips verification / builds wrong target | Matrix workflow runs static checks on every push; full builds are an explicit manual gate. |
| Supply-chain (deps) | Compromised crate/npm package | Pinned dependencies, lockfiles, per-release SBOM (CycloneDX). |

## Phase 1 — Privacy hardening (settings layer)

| Adversary | Capability | Mitigation |
|---|---|---|
| Default telemetry / phone-home | Browser emits data without consent | Three distinct layers, not one: telemetry reporting is **compiled out** (`MOZ_TELEMETRY_REPORTING` exported empty); Normandy and Health Report are **not** compiled out but are neutralized by `lockPref` in `openbook.cfg` plus patched endpoints; `policies.json` duplicates the locks (defense in depth). The release-blocking proof is the live first-run egress capture (`build/scripts/candidate-acceptance.sh`, specified in `FIRST_RUN_EGRESS.md`) — CI runs only the static pref/policy gates, which cannot observe traffic. The only recorded capture is historical (previous upstream pin; its first run was invalid because the browser never launched, the valid rerun saw five security-service connections, raw captures not retained) and is not evidence for the current pin. |
| Fingerprinter | Correlates users across sites | `resistFingerprinting` (unlocked default, ADR-0014), `fingerprintingProtection`, tracking protection, cookie partitioning. |
| Local privilege escalation | Writes privileged JS into a user-writable install dir | **Permissions invariant (§11):** `openbook.cfg` and `defaults/pref/*.js` ship root-owned, not user-writable. Treated as a release blocker. |
| Pref/policy drift | New upstream pref re-opens a leak | Privacy-regression suite asserts the hardened values; rebased and re-run on every upstream stable. |

## Phase 2 — Cryptographic lockout (data at rest)

> **UNAVAILABLE in the Linux x64 preview; status: design target, NOT implemented.** Nothing below is shipped or
> enforced today. The hardware key providers are skeletons: `probe()` in
> `native/vault-host/src/hardware.rs` (TPM and Secure Enclave, around L419 and L480) does not seal
> or unseal a key, so no "hardware-bound" guarantee exists. `vault-host` and `vault-ui` are excluded
> from the preview scope (`release/scope-manifest.json`) and carry no release gate. Read every
> "Defeated" in the table as "defeated **by the design, once built and verified**", and treat the
> offline-attacker row as depending on the unbuilt hardware path. Without hardware the only
> guarantee is the weaker Argon2id passphrase fallback, which this project labels as weaker.

This feature addresses a **lost or stolen device / unauthorized physical access**. STRIDE-style summary
(Build-Plan §5.3):

| Adversary | Capability | Result under this design |
|---|---|---|
| Casual finder | Pokes at a running/locked app | Defeated by lock + counter. |
| Offline disk-imaging adversary | Images disk, attacks offline | Defeated: ciphertext + hardware-bound key make offline exhaustive search infeasible; the app counter is irrelevant because crypto-erasure already protects the data. With no hardware, the guarantee degrades to Argon2id over a forced strong passphrase and is labeled weaker. |
| Counter-reset attacker | Power-cycles to reset attempt count | Defeated: counter is monotonic, incremented before each attempt and persisted; resets only on success. |
| "Erase = delete" assumption | Recovers deleted/overwritten data | Defeated: erasure invalidates the hardware-sealed key first (instantaneous crypto-erasure); SSD overwrite is explicitly not relied upon (NIST SP 800-88). |
| Compelled disclosure | Forces the user to unlock | **Out of scope** — documented honestly; no software defeats a user being compelled to enter their secret. |
| Cold-boot / memory scrape | Reads RAM for keys | Mitigated by short lock timeout + key zeroization (`zeroize`); residual risk noted. |
| Malformed-IPC attacker | Sends hostile frames to the native host | Length-capped (1 MiB) framing; fuzzed JSON parser; never panics; returns `invalid-request`. |

Guardrail: all erasure/mount/lockout testing runs only against disposable VMs/containers and throwaway
profiles — never the developer host (Build-Plan §5.4).

## Phase 3 — Proxy/VPN leak protection

The browser owns per-profile proxying + leak prevention, not a system tunnel (ADR-0010). Without **all
four** controls it is theater:

| Vector | Adversary capability | Mitigation |
|---|---|---|
| WebRTC | ICE candidates expose real IP | `peerConnectionEnabled` / `webRTCIPHandlingPolicy` forced to proxy-only or disabled. |
| DNS | OS resolver leaks queries around the proxy | SOCKS with `proxyDNS`/`socks_remote_dns`; DoH only by default (`trr.mode` 3, `DNSOverHTTPS.Fallback: false`, Quad9, user-editable): no plaintext fallback, so DNS fails closed when the resolver is unreachable; owner confirmation pending. |
| IPv6 | v4-only tunnel leaks via v6 | Disable v6 when the tunnel is v4-only; surface a warning. |
| Fail-open | Tunnel drops, traffic goes direct | Blocking `webRequest` kill-switch cancels all requests when the health-check fails or the kill-switch is engaged; never silent direct fallback. |

The leak suite (`tests/leak/`) is a model-and-fixture check (`failclosed_sim.py` still tests a model defined in the test); it is not evidence about an installed browser, where live leak capture (`proxy-live-leak-capture`) is NOT_RUN. IPv6 disabling is only a user-changeable default (`defaultPref`).

**Extension-lifetime boundary.** The fail-closed gate is a WebExtension (`docs/PROTECTED-MODE.md`).
Before the extension has loaded, and after it is disabled or removed, the only cover is the
pref-level start-up block (ADR-0058): an unlocked default that code already running in the profile
can change, not yet observed on a built browser; the user is not told why the browser is offline.
The threat model makes **no claim** about: private windows, until
`browser.extension.isAllowedIncognitoAccess()`, observed behavior and captured traffic all agree
(a manifest `incognito` key alone, present or absent, proves neither protection nor failure);
and traffic from non-browser or system processes, which this feature never touched. Items outside
the claim are tracked in `docs/remediation/open-claims.md`.

## Phase 4 — AI sidebar

| Adversary | Capability | Mitigation |
|---|---|---|
| Unwanted data exposure | Browsing context sent to a third party | Off by default; opt-in assistant whose provider location (local, cloud or unknown) is not verified, with every provider requiring explicit acknowledgement; no provider/network/host-permission until explicit opt-in; BYO-key path surfaces the egress implication. |
| Prompt injection | Malicious page content steers the assistant | Page content is wrapped as untrusted data, not instructions; assistant is read-only by default; **every action requires explicit per-action confirmation**; model output is never auto-executed. |
| Telemetry creep | Assistant phones home | No telemetry; the assistant makes no network call until opt-in (unit-tested), and the first-run egress test (release-gated, feature enabled) is specified to confirm it. API keys are held in session memory by default or, if the user chooses "remember", in **plaintext** extension storage in an unencrypted profile. |

Prompt injection is a live, unsolved attack class — the mitigation is containment (read-only +
confirmation), not a claim of prevention.

## Phase 5/6 — Release & supply chain

| Adversary | Capability | Mitigation |
|---|---|---|
| Tampered release artifact | Ships a backdoored binary | Reproducible builds (pinned toolchains, `SOURCE_DATE_EPOCH`), published hashes, repro-diff — **bounded claim:** only deterministic component repacking is demonstrated; an independent full-browser rebuild has not been performed (`docs/SECURITY.md`); per-OS signing (GPG/Authenticode/Developer ID + notarization). |
| Signing-key theft | Signs malicious builds | Keys only in HSM/hardware tokens, never in repo/CI plaintext; documented rotation. |
| Stale CVE exposure | Ships known-vulnerable Gecko | MFSA tracking maps advisories to the pinned version; a ~1–2 day turnaround is an aspiration with no owner or alert route (a failed pin-currency job is only a red check on the Actions page). |

## Out of scope

- Compelled disclosure / rubber-hose attacks (documented, not defeated).
- A fully malicious OS or compromised hardware root of trust.
- Defeating a global passive network adversary's traffic analysis (mitigated, not eliminated).
