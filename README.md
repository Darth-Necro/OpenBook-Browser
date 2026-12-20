# OpenBook Browser

A cross-platform, free, open-source, privacy-hardened fork of **Firefox stable**, in the
LibreWolf / Mullvad Browser / Tor Browser model. OpenBook is **not** a rewrite of Gecko — it is a
patch, branding, settings, WebExtension, native-host, build, and release layer over a pinned and
cryptographically verified upstream Firefox source tarball.

> **Status:** pre-release, under active development. Builds, hardware-backed features, signing, and
> audits require real build hosts and hardware and are orchestrated by CI / release engineering —
> they are not run from a developer's interactive session. See `docs/OpenBook-Browser-Build-Plan.md`.

## Start here

**The one result you can reproduce today** is the component gate run, from a
clone on Linux x86-64. It checks the OpenBook layer (hardening settings,
policies, patch scope, packaging logic and the two extensions that ship). It
says nothing about a running browser, because it builds none.

```bash
git clone https://github.com/Darth-Necro/OpenBook-Browser.git
cd OpenBook-Browser
build/scripts/release-gate.sh
```

The last line is the verdict: `COMPONENT GATES: PASS`, `FAIL` or `INCOMPLETE`.
Only `PASS` is green; a `BLOCKED` line means a gate could not run (usually no
npm registry). Run it as an ordinary user: `tests/README.md` lists the suites
whose result changes as root or outside a git clone, and `CONTRIBUTING.md` lists
the tools it needs.

**The first thing to do with the result:** if it is not what the documentation
says, file it with the bug-report form (`.github/ISSUE_TEMPLATE/bug_report.yml`),
which asks for the commit, the platform and a minimal reproduction and tells you
what to redact. To change something, read `CONTRIBUTING.md`. What is checked on
which platform is in `docs/SUPPORT-MATRIX.md`; what is open before a preview can
be released is in `docs/remediation/open-claims.md` and
`docs/remediation/owner-actions.md`.

## Preview scope (Linux x64 developer preview)

The current shipping target is a **narrowly scoped Linux x64 developer preview**, defined
machine-readably in [`release/scope-manifest.json`](release/scope-manifest.json) and enforced by
`tests/release/test_scope_manifest.py`. Per-gate evidence (PASS / FAIL / NOT RUN / BLOCKED) lives in
[`release/evidence-manifest.json`](release/evidence-manifest.json) — there is **no blanket
"production ready" flag**, and none is inferred from compilation or offline test success.

**Shipped in the preview:** hardened Firefox 162.0 (AutoConfig + enterprise policy + branding),
the fail-closed **proxy manager**, and the opt-in, **off-by-default AI assistant**, plus one
package/update path.

**Supported desktop: one, and not yet verified.** The `.deb` targets **Ubuntu 24.04 LTS (noble),
amd64, stock GNOME** and nothing else. No graphical-installer walkthrough of a release `.deb` has
been recorded on any desktop, so that is the target, not a verified claim (`docs/INSTALL.md`,
"Supported desktop"; the walkthrough is `tests/desktop-integration/README.md`). Debian, other
Ubuntu releases and flavours, other desktops, Windows and macOS are outside this preview's claims. Retained features ship only after their live acceptance gates pass; every
installed-candidate gate is currently NOT_RUN or BLOCKED (see `release/evidence-manifest.json`; this is
the manifest's vocabulary, and no gate is a pass because a build exists). The independent egress-capture
gate passes only when every scenario ran, the launch scenarios and the eight that operate the browser
(ADR-0069), on a host that can capture IPv6; otherwise it is BLOCKED or FAILED and says what is missing
(ADR-0047).

**No accepted OpenBook build of the current pin exists.** The pin moved to Firefox 162.0 on
2026-12-10 (source verified, patch series refreshed, settings layer re-swept against the 162.0
source tree). One 162.0 linux-x64 candidate was compiled and driven in a real browser during
remediation (a pre-wave candidate: its extension XPIs and some preferences predate the current
sources, and it is being rebuilt). Those observations are listed in `docs/remediation/ledger.json`
and `docs/remediation/STATUS.md` with their evidence paths; they are not a release and not
acceptance evidence for the rebuilt candidate. Older runtime observations in this repository
(the historical first-run egress capture, the dead-pref sweep, the Safe Browsing probe) were made
on a Firefox 156 candidate and are context only.

**Explicitly NOT available in this preview** (source retained but segregated — excluded from the
artifact, its UI, permissions, native-host registration, and policy entries):

- **Firefox profile encryption — UNAVAILABLE.** The profile is **not** encrypted at rest. The
  experimental vault manages its own key material and does not protect Firefox
  history / cookies / sessions.
- **Hardware-backed lockout (TPM 2.0 / Secure Enclave) and destructive cryptographic erasure —
  UNAVAILABLE** (unimplemented skeletons).
- **VPN / system-wide kill switch — UNAVAILABLE.** The browser-local proxy is **not a VPN and does
  not hide your IP address**; there is no OS tunnel or system firewall.

**What "zero telemetry" means here (and what it does not).** OpenBook's contract is *no
telemetry, analytics, crash-reporting, advertising, Sync/Accounts, Pocket or Normandy egress, and no
connection that the typed policy cannot attribute to an approved purpose*. It is **not** a promise of
network silence. A small set of security services is approved and may connect on a fresh profile:
certificate revocation (OCSP/CRL), Remote Settings security collections (with their attachment CDN and
content-signature host), and the DoH resolver. The authoritative, machine-checked list (exact hosts,
protocols, ports, triggers and what is prohibited) is [`release/egress-policy.json`](release/egress-policy.json);
the rationale lives in `config/autoconfig/openbook.cfg`. Background add-on update checks are OFF
(`extensions.update.enabled` locked false, policy `ExtensionUpdate: false`; owner confirmation pending,
`docs/remediation/owner-actions.md` B1a). The OpenH264 download (only on WebRTC use) is a documented
exception; no capture of it exists.

**DNS is DoH-only by default (owner confirmation pending).** The default resolver is Quad9
(`https://dns.quad9.net/dns-query`) with `network.trr.mode` 3 and `DNSOverHTTPS.Fallback: false`: there is
**no plaintext fallback**, so name resolution fails while the resolver is unreachable (localhost and
`.local` still resolve natively). The setting is **user-editable** (`DNSOverHTTPS.Locked: false`). This was
a recommended product decision (`docs/adr-pending/G2a.md`); reverting means changing both mode 2 and
`Fallback: true`. It is not yet confirmed by the owner (`docs/remediation/owner-actions.md`) and has not
been exercised through a reachable resolver in a built browser.

> **Safe Browsing is UNAVAILABLE in this preview.** Google Safe Browsing needs a build-time API key;
> OpenBook ships none, so the Google providers have no update or lookup URLs (observed on the 162.0 build).
> The Firefox defaults are ON, so `openbook.cfg` locks the malware, phishing, blocked-URI, download,
> real-time and global-cache prefs off explicitly. A maintainer build that carries a key would need
> those locks reviewed. This preview does **not** provide Safe Browsing protection.

**Behaviour you might not expect (deliberate trade-offs).** Built-in Translations is blocked (Firefox
classes it as an AI feature; `openbook.cfg`). EME/DRM is compiled out, so DRM-protected video does not
play. IPv6 is off by default (a user-changeable default, not a lock). Geolocation is neutralized.
The updater is compiled out and background add-on update checks are off: updates arrive only through
the package channel. Safe Browsing and the DoH-only DNS behaviour are described above. The default
search engine is set by the `SearchEngines` policy; ADR-0019 says that policy is honoured only on
ESR, but the 162.0 candidate reported DuckDuckGo as the effective default
(`docs/remediation/STATUS.md`), so treat the ADR as unconfirmed for this pin.

## Where the protection stops

Read `docs/PROTECTED-MODE.md` before relying on the proxy manager. In short:

- **Blocked until you choose (ADR-0058).** `openbook.cfg` starts every launch with all traffic
  pointed at a dead loopback proxy (`127.0.0.1:9`). The browser is offline until you pick
  *Start Browsing* or set up a proxy on the welcome page; pages opened at start-up show a proxy
  error and are loaded again once the block is lifted; proxy settings typed into Firefox's own
  Network Settings are reset at the next start; and with the proxy manager disabled or removed
  the browser stays offline. A proxy must be given as an IP address (a host name cannot be looked
  up while a proxy is expected). This is a default, not a lock: `about:config` or another
  extension with the proxy permission can change it within a session, until the next start.
  The pref layer alone does not stop loopback (loopback is not sent to the proxy), but while
  the proxy manager is loaded it cancels every request, loopback included, until you choose.
  Implemented and component-tested, and seen once in a local 162.0 candidate installed from its
  `.deb` (a link opened from another application before the choice reached neither a loopback
  nor a private-address server; after the choice it reached both). That candidate used a
  disposable signing key and cannot be promoted: **not yet observed on an accepted build**
  (`release/evidence/2026-12-12-linux-x64-local-candidate/`).
- **Extension lifetime boundary.** The fail-closed routing gate (kill switch, health probe,
  WebRTC control) is a WebExtension. It makes **no claim** for non-browser / system traffic
  (other applications, the OS, anything outside this browser process). Before the extension has
  loaded, and after it is disabled or removed, only the pref and policy layers (`openbook.cfg`,
  `policies.json`) apply: the start-up block above, and the settings they lock.
- **Private windows are not proven.** `proxy-manager` declares `"incognito": "spanning"` and the
  enterprise policy sets `private_browsing: true` for it, but neither the manifest key nor the
  policy proves protection in a private window. Acceptance requires
  `browser.extension.isAllowedIncognitoAccess()` in the installed browser **plus** an observed
  block of private-window traffic **plus** a packet-level capture (see
  `tests/acceptance/installed-extension-boundary.md`, step 6). None of that has been run on a
  current-pin build. The AI assistant is not granted private-window access by policy.
- **Open release-blocking claims** and the owner decisions they need are tracked in
  `docs/remediation/open-claims.md` and `docs/remediation/owner-actions.md`.

## What OpenBook is for

- **Zero telemetry and no tracking.** No usage analytics, crash reporters, advertising signals, or
  fingerprinting endpoints. Telemetry reporting is compiled out (`MOZ_TELEMETRY_REPORTING` is
  exported empty); Normandy and Health Report are **not** compiled out — they are neutralized by
  locked prefs plus patched endpoints. Approved security services (certificate revocation,
  Remote Settings security collections, the DoH resolver) are retained because they protect
  users and are not telemetry, so the promise is "no telemetry and no unattributed connection",
  not "no network traffic" (see `release/egress-policy.json`); Safe Browsing is unavailable in this
  preview (see Preview scope). All of it is documented and auditable in
  `config/autoconfig/openbook.cfg`.

  The first-run egress claim is checked in **two different places, and they are not
  interchangeable**: CI runs the static pref/policy gates, and the **live capture** observes a
  *built* browser from outside it via `build/scripts/candidate-acceptance.sh`
  (specified in `tests/privacy-regression/FIRST_RUN_EGRESS.md`). The static gates do not
  substitute for the capture.

  **Historical evidence, previous upstream pin only.** The first observation of that harness
  reported zero flows, but it was *invalid*: the subject image had no GTK, the browser never
  launched, and the wrapper still exited 0. A later, valid run against the last built candidate
  (built from the previous upstream pin) observed **five connections, every one a security
  service** (encrypted DNS to the pinned resolver, Remote Settings delivery and its
  content-signature chain), with a deliberately leaking negative control proving the collector was
  not blind. The raw captures were not retained (only the narrative in
  `release/tester6-ledger.json` and `CHANGELOG.md` survives), so that result cannot be re-audited
  and is **not acceptance evidence for the current pin**. The capture has **not** been re-run on a
  build of the current pin; no such build has been accepted.
  These are **not** zero connections: the claim is "nothing unsolicited that is not a security
  service" (and none to telemetry, Normandy, Pocket, accounts, Sync or crash reporting), not "no
  network traffic".
- **Privacy hardening** via Firefox AutoConfig (`openbook.cfg`) and enterprise policy (`policies.json`).
- **Cryptographic lockout** — hardware-bound, data-at-rest protection for a lost or stolen device,
  in the model of iOS Data Protection / OS full-disk encryption. "Erase" means cryptographic erasure
  (invalidate the key), never best-effort file deletion. _(Project goal; **not** in the Linux x64
  preview — see Preview scope above.)_
- **User-controlled proxy** with fail-closed leak protection (WebRTC / DNS / IPv6 / kill-switch).
  This is browser-local routing, **not a VPN** and not a system-wide kill switch.
- **Opt-in AI assistant**, **off by default**; the provider's location (local, cloud or unknown) is not verified, and every provider requires explicit acknowledgement; page content is treated as untrusted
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
docs/        README (index), Build-Plan, THREAT-MODEL, BUILD, SECURITY, DECISIONS (ADR log), SUPPORT-MATRIX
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

# Everything above at once, the way CI runs it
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

To verify a published release: check `SHA256SUMS.asc` against the OpenBook release key, then
`sha256sum -c SHA256SUMS --ignore-missing`. See `CHANGELOG.md` for what shipped.

## License

OpenBook's own code is licensed **MPL-2.0** (see `LICENSE`), matching upstream Firefox to ease patch
interchange. Upstream Firefox code remains under its own MPL-2.0 terms. The Firefox name and logo are
Mozilla trademarks; OpenBook ships its own branding (`branding/`) and no Firefox marks.

## Security reporting

See `docs/SECURITY.md` and `.well-known/security.txt`. Do not file public issues for vulnerabilities.
**There is currently no monitored private reporting channel**: the `security.txt` contact is a
labelled placeholder and GitHub private vulnerability reporting is not enabled. Until the owner
decisions in `docs/remediation/owner-actions.md` are made, a report cannot be promised a response. A monitored channel is a release requirement
(`docs/RELEASE-CHECKLIST.md`).

## Funding posture

Independence first: a nonprofit / donations / grants model (no ad/search/telemetry monetization),
recorded in `docs/DECISIONS.md` (ADR-0004). This protects the zero-telemetry invariant.
