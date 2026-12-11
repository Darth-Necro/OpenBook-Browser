# OpenBook Browser

A cross-platform, free, open-source, privacy-hardened fork of **Firefox stable**, in the
LibreWolf / Mullvad Browser / Tor Browser model. OpenBook is **not** a rewrite of Gecko — it is a
patch, branding, settings, WebExtension, native-host, build, and release layer over a pinned and
cryptographically verified upstream Firefox source tarball.

> **Status: pre-release developer preview — nothing is published yet.** There are no tags, no
> GitHub releases, no downloadable packages and no live APT repository. Two things work today:
> verifying the source layer from a clean clone (next section, about two minutes), and building
> the browser yourself on a suitable build host (`docs/BUILD.md`). Builds, signing and
> installed-browser acceptance need real build hosts and maintainer hardware; they are not run by
> hosted CI.
>
> - What is tested, on which platform, and what is not: [`docs/SUPPORT-MATRIX.md`](docs/SUPPORT-MATRIX.md)
> - What stands between today and a downloadable preview: [`docs/NEXT-MILESTONE.md`](docs/NEXT-MILESTONE.md)
> - Draft release notes for the first candidate: [`docs/RELEASE-NOTES-DRAFT.md`](docs/RELEASE-NOTES-DRAFT.md)

## Start here: verify the source layer

This is the one result a newcomer can reproduce today. It checks the OpenBook layer — hardening
settings, policies, patch scope, packaging logic, and the two extensions that ship — and says
nothing about a running browser, because no browser is built.

**You need** (Linux x86-64; other platforms are unverified — see the support matrix):
`git`, `bash`, Python 3.9 or newer, Node.js 22 with `npm`, network access to the npm registry
(three locked `npm ci` installs), and the usual packaging tools `dpkg-deb`, `xz`, `zip`, `unzip`,
`tar` and `gpg`. On Debian/Ubuntu those come from the packages `git`, `python3`, `dpkg`,
`xz-utils`, `zip`, `unzip`, `tar` and `gnupg`; Node.js 22 comes from wherever you normally get it.

```bash
git clone https://github.com/Darth-Necro/OpenBook-Browser.git
cd OpenBook-Browser
build/scripts/release-gate.sh
```

It takes one to two minutes and should end like this (the middle is elided; every line is
`PASS`, `PASS-INTEGRATION`, or the run has failed):

```text
== Gate dependencies (locked parser for the packaging closure gate) ==
  PASS-INTEGRATION npm ci --prefix tools/gate-deps (es-module-lexer 2.3.2)

== Offline Python gates (logs: /tmp/openbook-gate.XXXXXX) ==
  PASS tests/phase0/test_phase0_structure.py
  PASS tests/privacy-regression/test_autoconfig_hardening.py
  ...
== node:test regressions (deps-free) ==
  # tests 226
  # pass 226
  # fail 0

== Shell syntax ==
  PASS

== Locked extension build + test (strict compiler + Jest) ==
  PASS-INTEGRATION extensions/proxy-manager (npm ci + build + test)
  PASS-INTEGRATION extensions/ai-sidebar (npm ci + build + test)
  ...
COMPONENT GATES: PASS — component layer only (locked compile + Jest + packaging fixtures).
Installed-browser acceptance is NOT covered: run build/scripts/candidate-acceptance.sh on a build host.
```

Anything else is a finding: `COMPONENT GATES: FAIL` names the failing gate and its log file, and
`BLOCKED` / `INCOMPLETE` mean a gate could not run (usually no npm registry) — neither is a pass.
Run it as an ordinary user from a directory other users can traverse (a clone under your home
directory is fine): the launcher test drops privileges when it is run as root and then cannot
read a checkout inside a private directory. If the result surprises you, file it with the bug
form — and read [`CONTRIBUTING.md`](CONTRIBUTING.md) if you want to fix it.

## Preview scope (Linux x64 developer preview)

The current shipping target is a **narrowly scoped Linux x64 developer preview**, defined
machine-readably in [`release/scope-manifest.json`](release/scope-manifest.json) and enforced by
`tests/release/test_scope_manifest.py`. Per-gate evidence (PASS / FAIL / NOT RUN / BLOCKED) lives in
[`release/evidence-manifest.json`](release/evidence-manifest.json) — there is **no blanket
"production ready" flag**, and none is inferred from compilation or offline test success.

**Shipped in the preview:** hardened Firefox 162.0 (AutoConfig + enterprise policy + branding),
the fail-closed **proxy manager**, and the opt-in, **off-by-default AI assistant**, plus one
package/update path. Retained features ship only after their live acceptance gates pass; those
gates are currently BLOCKED pending a real build host + VM.

**No OpenBook build of the current pin exists yet.** The pin moved to Firefox 162.0 on
2026-12-10 (source verified, patch series refreshed, settings layer re-swept against the 162.0
source tree). Every runtime observation recorded in this repository — the first-run egress
capture, the active-add-on and locked-pref probes, the built-browser dead-pref sweep — was made
on the last built candidate, which was built from the previous upstream pin. None of them has
been repeated on a 162.0 build, and none is inferred from source.

**Explicitly NOT available in this preview** (source retained but segregated — excluded from the
artifact, its UI, permissions, native-host registration, and policy entries):

- **Firefox profile encryption — UNAVAILABLE.** The profile is **not** encrypted at rest. The
  experimental vault manages its own key material and does not protect Firefox
  history / cookies / sessions.
- **Hardware-backed lockout (TPM 2.0 / Secure Enclave) and destructive cryptographic erasure —
  UNAVAILABLE** (unimplemented skeletons).
- **VPN / system-wide kill switch — UNAVAILABLE.** The browser-local proxy is **not a VPN and does
  not hide your IP address**; there is no OS tunnel or system firewall.

Background security services (certificate revocation, Remote Settings security collections, the
pinned DoH resolver) are retained because they protect users and are **not** telemetry; they are
documented in `config/autoconfig/openbook.cfg` and separated from the zero-telemetry contract.

> **Safe Browsing is UNAVAILABLE in this preview.** Firefox only enables malware/phishing
> protection when the build carries a Google Safe Browsing API key; OpenBook ships none, so the
> browser disables it at runtime (verified against the built candidate). The prefs stay on and
> unlocked so a maintainer build configured with a key works unchanged, but this preview does
> **not** provide Safe Browsing protection.

## What OpenBook is for

- **Zero telemetry and no tracking.** No usage analytics, crash reporters, advertising signals, or
  fingerprinting endpoints. Telemetry reporting is compiled out (`MOZ_TELEMETRY_REPORTING` is
  exported empty); Normandy and Health Report are **not** compiled out — they are neutralized by
  locked prefs plus patched endpoints. Background security services (certificate revocation,
  Remote Settings security collections, resolver confirmation) are retained because they protect
  users and are not telemetry; Safe Browsing is unavailable in this preview (see Preview scope).
  All of it is documented and auditable in `config/autoconfig/openbook.cfg`.

  The first-run egress claim is checked in **two different places, and they are not
  interchangeable**: CI runs the static pref/policy gates, and the **live capture** observes a
  *built* browser from outside it via `build/scripts/candidate-acceptance.sh`
  (specified in `tests/privacy-regression/FIRST_RUN_EGRESS.md`). The static gates do not
  substitute for the capture. The capture has been run against the last built candidate
  (built from the previous upstream pin): **five connections** on first launch, every one a
  security service (encrypted DNS to the pinned resolver, the Remote Settings blocklist
  delivery and its content-signature chain), and none to telemetry, Normandy, Pocket, accounts,
  Sync or crash reporting. A deliberately leaking negative control proved the collector was not
  blind. These are **not** zero connections, and the claim is "nothing unsolicited that is not a
  security service", not "no network traffic". It has **not** been re-run on a build of the
  current pin, because no such build exists yet (see `CHANGELOG.md` for the observation).
- **Privacy hardening** via Firefox AutoConfig (`openbook.cfg`) and enterprise policy (`policies.json`).
- **Cryptographic lockout** — hardware-bound, data-at-rest protection for a lost or stolen device,
  in the model of iOS Data Protection / OS full-disk encryption. "Erase" means cryptographic erasure
  (invalidate the key), never best-effort file deletion. _(Project goal; **not** in the Linux x64
  preview — see Preview scope above.)_
- **User-controlled proxy** with fail-closed leak protection (WebRTC / DNS / IPv6 / kill-switch).
  This is browser-local routing, **not a VPN** and not a system-wide kill switch.
- **Opt-in AI assistant**, **off by default**, local-first, with page content treated as untrusted
  and every action gated behind explicit per-action confirmation.

## Security invariants (non-negotiable)

These are enforced across all phases and are release blockers if violated. See `CLAUDE.md` and
`docs/SECURITY.md`.

1. Zero telemetry / no tracking egress (patch + policy; background security services such as
   revocation are permitted and documented — Safe Browsing is unavailable in this preview). The
   live first-run egress capture is a release-blocking **candidate-acceptance** gate
   (`build/scripts/candidate-acceptance.sh`), not a CI gate; CI runs the static gates.
2. Proxy/VPN fails **closed** — tunnel loss blocks traffic, never silent direct fallback.
3. Erasure = cryptographic erasure (invalidate keys); deletion/overwrite is not the guarantee.
4. Lockout counters hardware-enforced (TPM 2.0 / Secure Enclave) where available; otherwise a strong
   Argon2id passphrase is required and the weaker guarantee is labeled.
5. AI is off by default — no provider, network, or telemetry until explicit opt-in.
6. Privileged files (`openbook.cfg`, `defaults/pref/*.js`, native host binary + manifest) are
   root-owned and not user-writable in release packages.
7. Destructive lockout / encryption / mount work runs only in disposable VMs/containers against
   throwaway profiles.

## Repository layout

```
build/       mozconfig/ scripts/ docker/        # fetch-verify, stage-branding, build, package, sign
patches/     branding/ privacy/ features/       # ordered, rebaseable patch series over upstream
branding/    openbook/                          # OpenBook identity, STAGED (not patched) into the tree
config/      autoconfig/ policies/              # the settings + hardening layer
extensions/  proxy-manager/ ai-sidebar/ vault-ui/ # first-party WebExtensions; vault-ui is EXCLUDED
native/      vault-host/ vpn-helper/            # Rust native hosts — both EXCLUDED from the preview
ci/          sbom, repro-diff, MFSA tracking, pipeline docs
tests/       acceptance/ privacy-regression/ leak/ release/ install-upgrade/ repro/ phase0/ phase1/
docs/        Build-Plan, THREAT-MODEL, BUILD, SECURITY, DECISIONS (ADR log), SUPPORT-MATRIX, NEXT-MILESTONE
release/     scope-manifest.json, evidence-manifest.json, mandatory-gates.json
```

## Build & verify (quick start)

Full detail in `docs/BUILD.md`. Phase 0 static checks and the offline test gates run anywhere:

```bash
# Repo structure + shell syntax
python3 tests/phase0/test_phase0_structure.py
find build/scripts -type f -name '*.sh' -print0 | xargs -0 -n1 bash -n

# Privacy / leak / repro offline gates
python3 tests/privacy-regression/test_autoconfig_hardening.py
python3 tests/leak/failclosed_sim.py
python3 tests/repro/test_repro_diff.py

# Extensions (TypeScript) — proxy-manager is one of the two that actually ship
npm --prefix extensions/proxy-manager ci && npm --prefix extensions/proxy-manager test

# Everything above at once — the same gates CI runs (see "Start here" above)
build/scripts/release-gate.sh
```

The Rust hosts under `native/` are **excluded from the preview artifact**; they are
kept compiling, but nothing that ships depends on them.

Fetching, verifying, patching, and building actual Firefox happens on a suitable build host:

```bash
OPENBOOK_UPSTREAM_GPG_KEYRING=/path/to/mozilla-release.gpg \
  build/scripts/fetch-verify-upstream.sh --dest /tmp/openbook-upstream
build/scripts/apply-patches.sh --source /tmp/openbook-upstream/firefox-162.0
build/scripts/build.sh   --source /tmp/openbook-upstream/firefox-162.0 --target linux-x64
```

## Releases

Versioning is `<upstream-firefox>-<openbook-build>` (e.g. `162.0-1`; ADR-0017), with the
`VERSION` file as the source of truth. Pushing tag `v<VERSION>` runs the release workflow:
all gates re-run, and the component artifacts (extension XPIs, the settings overlay tarball, a
scoped CycloneDX SBOM, `SHA256SUMS`) are assembled deterministically into a **draft** GitHub
release. The browser package itself comes from a linux-x64 build host, not from CI.

The preview delivers **one target**: a `linux-x64` `tar.xz` and `.deb`, served from a GPG-signed
APT repository. Signing happens only on maintainer hardware (`build/scripts/sign.sh`).

A draft is published only after `build/scripts/candidate-acceptance.sh` has run against the
packaged candidate and `build/scripts/promote.sh` approves it: promotion refuses unless every
gate in `release/mandatory-gates.json` is PASS **for that one artifact hash**, with missing,
`SKIPPED`, `NOT_RUN`, `BLOCKED` and `PARTIAL` all refusing exactly like `FAIL`
(`docs/PROMOTION.md`). Profile encryption, hardware lockout and VPN acceptance are **not** on
that list — those capabilities are UNAVAILABLE in this preview, not pending.

**No release has been published and no release key has been announced**, so there is nothing to
download or verify yet. Once one is: check `SHA256SUMS.asc` against the OpenBook release key, then
`sha256sum -c SHA256SUMS --ignore-missing`. `CHANGELOG.md` records what changed, and
`docs/RELEASE-NOTES-DRAFT.md` is the draft of what the first candidate's notes will say.

## License

OpenBook's own code is licensed **MPL-2.0** (see `LICENSE`), matching upstream Firefox to ease patch
interchange. Upstream Firefox code remains under its own MPL-2.0 terms. The Firefox name and logo are
Mozilla trademarks; OpenBook ships its own branding (`branding/`) and no Firefox marks.

## Security reporting

See `docs/SECURITY.md` and `.well-known/security.txt`. Do not file public issues for vulnerabilities.
Ordinary bugs go through the issue form, which asks for the commit, platform and a minimal
reproduction and tells you what to redact first.

> **There is currently no monitored security contact.** The `Contact:` address in
> `security.txt` is a placeholder that does not resolve to a mailbox; a report sent there is
> not read. Use GitHub's private vulnerability reporting on this repository if it is enabled.
> A monitored channel is a release requirement (`docs/RELEASE-CHECKLIST.md`).

## Funding posture

Independence first: a nonprofit / donations / grants model (no ad/search/telemetry monetization),
recorded in `docs/DECISIONS.md` (ADR-0004). This protects the zero-telemetry invariant.
