<!-- SPDX-License-Identifier: MPL-2.0 -->

# OpenBook Browser changelog

OpenBook releases are versioned `<upstream-firefox-version>-<openbook-build>`
(ADR-0017), e.g. `162.0.1-1` is the first OpenBook build over Firefox 162.0.1.
Release tags are `v<version>`. Bundled components (extensions, native hosts)
carry their own semantic versions, listed per release.

## 162.0.1-1 (unreleased)

Upstream pin: **Firefox 162.0.1** (re-pinned 2026-12-20 from 162.0; ADR-0070). Firefox
162.0.1 was released 2026-12-15 and was the current stable on the day of the re-pin
(`LATEST_FIREFOX_VERSION` from product-details.mozilla.org). It carries one Mozilla
advisory, MFSA 2026-142 (impact **high**): CVE-2026-151049, an invalid pointer in Layout:
Generated Content, Lists, and Counters. `ci/mfsa-track.sh --check-pin` was failing on `main`
and on every open pull request, and passes with this pin.

**This is a source-level re-pin. No OpenBook 162.0.1 build exists, accepted or otherwise.**
Nothing in this entry was observed on a running 162.0.1 browser. The only candidate this
repository has built and recorded (`release/evidence/2026-12-12-linux-x64-local-candidate/`)
was built from Firefox 162.0, so it does not contain the MFSA 2026-142 fix; its evidence is
unchanged and is not evidence about a 162.0.1 build. Everything listed under 162.0-1 below
is unreleased too and ships with the first build of this pin.

- **Source verification.** `firefox-162.0.1.source.tar.xz` (827,675,080 bytes, SHA-256
  `7fd0dd43adb05edd1bb2b323d5779739fda959b65031ce55d5ddb388a108c76f`) was fetched and
  verified by `build/scripts/fetch-verify-upstream.sh`: good signature on `SHA256SUMS`
  from signing subkey `827E658608679618CD349F93678E455D76767AA3` of the pinned primary
  `14F26682D0916CDD81E37B6D61B7B526D98F0353`, then the manifest checksum. Mozilla's `KEY`
  file for 162.0.1 is byte-identical to the one for 162.0; the trust mechanism is unchanged
  and no key-rotation override was used.
- **Patch series.** All four patches apply to the verified 162.0.1 tree with `--fuzz=0`.
  Three target files are byte-identical to 162.0's. `modules/libpref/init/all.js` lost four
  lines above the telemetry hunks (two WebRTC pref blocks were rewritten upstream), so the
  privacy patch applied at an offset of -4; its two `all.js` hunk headers are refreshed and
  the series applies without offsets again. No hunk content changed.
- **Settings layer.** `openbook.cfg` and `policies.json` are unchanged. The pref-name sweep
  was re-run against the 162.0.1 source tree (195 names, none dead; recorded in
  `tests/privacy-regression/known_prefs_162.txt`), and every top-level policy key is in
  the 162.0.1 `policies-schema.json`, which is byte-identical to 162.0's.
- **Build toolchain.** Unchanged: `python/mozboot/mozboot/util.py` is byte-identical to
  162.0's, so `MINIMUM_RUST_VERSION` is still 1.95.0. Neither image has been rebuilt.
- **Stale-pin doc gate.** `tests/release/test_doc_consistency.py` now also rejects a bare
  162.0 in the owned documents. A line may still name 162.0 when the same line says it is
  the candidate or the previous pin, because the recorded candidate was built from it.

## 162.0-1 (unreleased)

Upstream pin: **Firefox 162.0** (re-pinned 2026-12-10 from 156.0). Firefox 162.0 was
released 2026-12-08 and was the current stable on the day of the re-pin
(`LATEST_FIREFOX_VERSION` from product-details.mozilla.org). The 156.0 pin was six
major releases and twelve weeks behind; eleven Mozilla advisories were published for
the releases in between (MFSA 2026-97, -104, -106, -111, -118, -123, -125, -130, -131,
-139 and -136), ten of them rated **high**.

**This is a source-level re-pin. No accepted OpenBook 162.0 build exists.** One 162.0
linux-x64 candidate was compiled and driven during remediation (a pre-wave candidate,
being rebuilt; observations are listed in `docs/remediation/STATUS.md` with evidence
paths). The first-run egress capture, the installed add-on activation probe, the
locked-pref probe and the built-browser dead-pref sweep recorded under 156.0-1 below
have not been repeated on an accepted build and are not carried forward as 162.0 evidence.

A later local candidate (2026-12-12, built with a disposable signing key, so it can never be
promoted) went through the whole chain: release build, `.deb` packaging, component gates,
installed-browser acceptance for both the `.tar.xz` and the `.deb`, a scripted install of the
`.deb` in an Ubuntu 24.04 container, and a promotion dry run. Result: 6 of 9 acceptance gates
PASS, `independent-egress-capture` FAIL (its negative control needs IPv6, which the build host's
kernel lacks), `signed-update-n-to-n1` and `proxy-live-leak-capture` BLOCKED; promotion REFUSED.
Nothing in this release is promotable until those gates pass on a build made from a commit that
contains ADR-0067. The record, with the hashes, is `release/evidence/2026-12-12-linux-x64-local-candidate/`.

Behaviour changes since the re-pin, all source and component-test level unless stated
(details: `docs/DECISIONS.md` ADR-0039..0047, `docs/adr-pending/`):

- **Proxy manager.** Explicit state contract (paused proxy, corrupt and unreadable
  records refuse partial setters and are never rewritten), route authorization and
  identity-keyed certification, WebRTC enforcement no longer livelocks (observed in the
  real browser), a clean build plus `npm run verify-dist` so stale compiled output cannot
  be packaged (the cause of a lost kill switch after restart in the candidate).
- **Block until chosen (ADR-0058, owner decision).** Every launch starts with all traffic
  pointed at a dead loopback proxy (`openbook.cfg`), so nothing is sent before the proxy
  manager has loaded or if it never loads. The proxy manager lifts it only for an explicit
  normal-browsing choice; in proxy mode it stays, so DNS-over-HTTPS has no direct route.
  User-visible: offline until a mode is chosen; start-up pages show a proxy error, then load;
  Firefox's own proxy settings reset each start; the browser stays offline with the proxy
  manager disabled or removed; a proxy must be an IP address. A default, not a lock.
  Component-tested, and seen once on a local 162.0 candidate that cannot be promoted: a link
  opened from another application before the choice reached no server, loopback included
  (the proxy manager cancels it as well as the dead proxy), and reached both after the choice.
  Not observed on an accepted build.
- **AI sidebar.** Settings schema v3, one owner for credential identity and ordering,
  every provider needs an explicit acknowledgement (provider location is not verified),
  fail-closed on unreadable storage, legacy consent is never carried over.
- **Settings layer.** DoH-only (`network.trr.mode` 3, owner confirmation pending), background
  add-on update checks off (owner confirmation pending), Safe Browsing prefs locked off
  (Safe Browsing is UNAVAILABLE), further telemetry-adjacent prefs locked.
- **Release and acceptance.** Promotion trust model (pinned policy, endorsed fresh evidence,
  signed pin-currency), `.deb` bound to a signed inventory, source chain recorded in the
  attestation, per-connection egress attribution, a partial egress run is BLOCKED, and
  `candidate-acceptance.sh` exits 0 only if every gate PASSED, 1 on FAIL, 77 when only
  BLOCKED.
- **Install and launch (ADR-0061).** The `.deb` installs one application-menu entry with
  the OpenBook icon (window class `openbook`, so a running window groups under it), declares
  the http, https and HTML handlers so a desktop's browser chooser can offer OpenBook, and
  never selects a default browser; removing the package removes the entry. Checked by script
  in a clean Ubuntu 24.04 container (Xvfb with a bare window manager, not GNOME): 23 PASS,
  0 FAIL, 5 NOT_RUN (graphical installer, app-menu search, dock pinning, browser-chooser GUI,
  mouse-driven first run). Nobody has yet done the install through a graphical package
  installer on a real desktop, so the one claimed desktop stays "target, not yet verified".
- **First window (ADR-0063, ADR-0064).** The OpenBook Proxy button sits on the toolbar and
  the assistant sidebar is closed at install, so a new profile opens on the welcome tab with
  nothing else in the way. AI stays off until you opt in.
- **Release gate evidence (ADR-0062, ADR-0067).** `release-gate.sh` runs as an ordinary
  user with sudo where the update rehearsal needs root, and its evidence document states the
  source revision at its top level, which promotion requires.
- **Egress observer (ADR-0069).** The eight scenarios that were listed as not run (proxy failure and
  reconfiguration, WebRTC, normal-mode idle, start-up window with a URL, resolver fallback, extension restart,
  a consented provider request) are driven by the repository, each in its own watched namespace, and every
  captured flow is judged by the one classifier in the mode of the phase it started in. They need root, Docker
  and the egress images (BLOCKED, with the reason, without them) and add about 11 minutes of scenario time,
  plus a browser start and a capture shutdown each, to acceptance; the hosted acceptance step timeout is
  90 minutes. Run on the disposable-key candidate's extracted tree as a
  diagnostic, all eight passed; that is not gate evidence, and the gate itself still needs a host that can
  capture IPv6.
- **Known issues in the local candidate, not fixed here.** The "OpenBook" wordmark on the New
  Tab page is white on a near-white background (the two wordmark SVGs hard-code
  `fill="#ffffff"`; upstream uses `context-fill`). A link opened from another application
  before the first-run choice shows a blank tab with no explanation. The toolbar button has no
  state badge. `pingsender`, `libonnxruntime.so` and `libmozinference.so` (upstream
  components) are still in the package. The details and the evidence are in ADR-0068.

- **Source verification.** `firefox-162.0.source.tar.xz` (822,339,352 bytes, SHA-256
  `a153aa09209517df35a7adf2c74a2b91d10f0a7f39603387e6cd926c3074d635`) was fetched and
  verified by `build/scripts/fetch-verify-upstream.sh`: good signature on `SHA256SUMS`
  from signing subkey `827E658608679618CD349F93678E455D76767AA3` of the pinned primary
  `14F26682D0916CDD81E37B6D61B7B526D98F0353`, then the manifest checksum. Mozilla has
  not rotated the release key since the last pin; the trust mechanism is unchanged.
- **Patch series.** Three of the four patches apply to 162.0 unchanged. The
  telemetry-endpoint patch did not: upstream deleted the pref that followed
  `toolkit.telemetry.server_owner`, which was the hunk's trailing context, so
  `--fuzz=0` rejected it. The hunk was refreshed against the new context and all line
  numbers updated; the series now applies with no fuzz and no offset.
- **Settings layer, swept against the 162.0 source.** Six preferences the config
  locked no longer exist upstream and were removed, because a lock on a preference the
  browser does not implement reads as protection while doing nothing: the coverage
  ping (two prefs — the ping itself is gone), the partner-link attribution endpoint,
  the two legacy web-compat reporter prefs, and the update-ping switch. Five were
  added for AI surfaces that are new or newly on in 162: explicit `blocked` locks for
  the new speech-recognition and generated-widgets AI controls, Web Speech recognition
  off (upstream flipped it on for desktop, backed by a downloadable on-device model),
  and generated widgets off with a blank endpoint. The two new AI controls were
  already blocked before this change: `browser.ai.control.default` was locked to
  `blocked` precisely so that a future upstream AI feature would arrive off.
- **Policies.** Every key in `policies.json` is still in the 162.0 policy schema and
  still has a handler. No policy change was needed.
- **Build toolchain.** Firefox 162.0 requires Rust 1.95.0 (156.0 required 1.90.0); the
  build and reproducibility images are bumped. Neither image has been rebuilt.

## 156.0-1 (unreleased)

Upstream pin: **Firefox 156.0** (re-pinned 2026-09-16; MFSA 2026-90, impact high).
The previous 155.0.1 pin was one day stale, and the check that should have caught
that was fetching a URL which had been returning 404.

**The browser was built, packaged and observed for the first time.** Every prior
round reasoned about a browser from its configuration files. This one compiled
Firefox 156.0 with the OpenBook layer, packaged it, launched it, and then asked
the running process what it believed. Three things that looked correct on paper
were false in practice:

- **The first-party extensions never loaded.** The application add-on scope is
  `<install>/browser/extensions/`, not the directory holding `application.ini`,
  and with the release-channel default the add-on manager silently skips any new
  add-on outside the profile scope — so the signature exemption alone could never
  have worked. Both are fixed; the browser is now asked whether the add-ons are
  active rather than whether the files are present.
- **Safe Browsing was never on.** Firefox enables it only when the build carries
  a Google API key, which OpenBook does not ship, so the browser disables it
  itself. The README, scope manifest and AutoConfig commentary all claimed the
  protection was retained. They now say UNAVAILABLE, with the flag a maintainer
  build needs to change that.
- **The `DisablePocket` policy no longer exists** in Firefox 156, so it read as
  protection while doing nothing. Pocket is disabled by a locked pref, verified
  on the running browser.

**What the browser actually sends, observed from outside it.** Packets are now
captured in a namespace the browser does not control. On first launch it makes
five connections, and every one is a security service: encrypted DNS to the
pinned resolver, the Remote Settings blocklist delivery, and the content-signature
chain that authenticates it. No telemetry, Normandy, Pocket, Firefox Accounts,
Sync or crash-reporting traffic appears at all. Twenty-four hardened preferences
were confirmed in force with both their effective value and their locked state,
and the policy engine was confirmed active.

Getting there took two corrections worth recording. The first run of the capture
reported *zero* connections and that was written up as proof — but it was an
artifact: the subject image had no GTK, so the browser died on startup while the
wrapper still exited 0. Re-running the same observation with the hardening layer
removed produced the same silence, which no real browser would, and that is what
exposed it. The harness now fails any scenario whose subject did not stay alive
and write a profile.

*Correction recorded later (documentation pass):* any summary that says this capture showed
"zero routable flows" is wrong. The original zero was the invalid observation above; the valid
run saw the five security-service connections described here. The raw captures were not
retained (see ADR-0030 below), so only this narrative and `release/tester6-ledger.json`
survive; the result is historical, tied to the previous-pin candidate, and is not evidence for
162.0.

The corrected capture then found two real defects. Before DoH could start, the
browser resolved the resolver's own name through the system resolver **in
cleartext** — the first thing an encrypted-DNS browser did was leak a lookup;
`network.trr.bootstrapAddr` now removes that query entirely. And the egress
policy had been written from documentation rather than observation: it allowed
one Remote Settings host over HTTPS, while the browser really uses an attachment
CDN, a content-signature host, and HTTP/3. The policy now describes what the
browser does.

**The release trust boundary.** The approved-signing-key check accepted any key
whose user ID merely contained the approved fingerprint; it now parses GPG status
records against an isolated keyring. The signed inventory covered six paths and
tolerated extra files; it now seals every member of the application tree and
rejects both unexpected and missing ones.

That inventory fix then had to be fixed. `mach package` **strips** the launcher
and `libxul.so`, so their shipped bytes legitimately differ from the build tree
and a hash comparison rejected a correct package. Exempting those two members
was the obvious workaround and the wrong one: it left the two largest and most
security-relevant files in the package bound to nothing, and the packager went on
to certify an unrelated executable as the launcher and a foreign library as the
Gecko runtime. A negative regression caught it, not review. The attestation now
records each ELF member's **GNU build-id** — computed by the linker over the
linked image and preserved byte-for-byte by `strip` — and the packager binds the
stripped members by that instead. Measured on the real build: the launcher's
hash changes as it goes from 727,616 to 578,512 bytes while its build-id does
not move. A correctly stripped binary is accepted; a swapped one, one with no
build-id, and an attestation that records no build-id are all refused. The build identity ignored
`patches/SERIES` order and invented a BuildID; it now records an ordered patch
receipt and reads the real one. Signing and publication took a key handle and a
path; promotion to the consumer channel now goes through one command that refuses
unless every mandatory gate passed **against that exact artifact hash**, with
missing, skipped, blocked and stale evidence all refusing exactly like a failure.

**Also fixed:** the APT publisher could not index two versions at once and
silently published a repository signed by an unrelated key when the named key was
absent; CI ran a parser-dependent gate before installing the parser and had been
red since 2026-09-11 on a lint failure in an excluded crate; the proxy's two
routing paths could disagree, letting one cancel a request while the other
allowed it direct; WebRTC safety revocation waited behind unrelated storage
writes; shortcut edits from two windows could silently lose one; and malformed
stored settings could activate the AI assistant without consent.

**Pre-publication security sweep (ADR-0029):** a `setup` request could hang the
vault host for well over a minute — while holding the exclusive per-vault lock,
blocking every other concurrently-spawned host process on the same vault — via
a crafted near-periodic passphrase driving the weak-secret check's periodicity
test quadratic; both a length cap and a linear-time rewrite close it. The raw
passphrase and wire frame are now zeroized after use (derived keys already
were); internal error messages no longer cross the native-messaging boundary
verbatim; vault-ui clears the passphrase input on success (it already did on
failure) and its pages now declare an explicit CSP; the one Dockerfile without
a pinned base image (the destructive crypto-test harness) is now digest-pinned
and `--locked`; `security.txt`'s disclosure-policy link pointed at the wrong
repository and is corrected.

**Documentation pruning (ADR-0030):** every doc file in the repo was read and
judged against one test — does a real end user, contributor, or maintainer
have concrete reason to read it — with an adversarial second pass on anything
flagged for removal (one such flag, on `docs/REMEDIATION-HISTORY.md`, was
correctly overturned: CI depends on it). 145 of 146 files under
`release/evidence/tester6/` — raw command-output transcripts and two frozen
repro scripts from a past audit round, verified to have zero functional
readers anywhere in the repo — were removed as redundant with the full
narrative already preserved in `release/tester6-ledger.json`. The one file in
that directory with ongoing value, the real-build dead-pref sweep script a
documented re-pin procedure depends on, was kept.

**Removed:** a byte-identical duplicate policy file, a dead branding patch, the
`frontend/` re-export shims, an unused packaging dependency and two orphaned test
runners.

**Scope unchanged** (`release/scope-manifest.json`): a Linux x64 developer
preview of hardened Firefox plus the fail-closed proxy manager and the opt-in,
off-by-default AI assistant. Profile encryption, hardware lockout, destructive
erasure and the VPN/system kill switch remain UNAVAILABLE. Still BLOCKED and
stated as such: the graphical install on a clean desktop VM, the signed N→N+1
upgrade, six egress scenarios that need the browser driven rather than launched,
and any verified release — no approved signing key exists outside maintainer
hardware. Per-gate status is in `release/evidence-manifest.json`; the per-finding
register is `release/tester6-ledger.json`.

## 145.0.2-1 (superseded)

First OpenBook release line, over pinned and verified Firefox 145.0.2
(ADR-0001).

### Browser layer

- Ordered patch series: branding (OpenBook brand directory, neutral default
  bookmarks/start page), privacy (default telemetry endpoints removed —
  `patches/privacy/0001-remove-default-telemetry-endpoints.patch`), features
  (bundled system extensions, native messaging host registration). Pocket and
  other services are disabled in the AutoConfig layer, not via a patch.
- AutoConfig hardening layer (`openbook.cfg`, 126 prefs): telemetry, data
  reporting, Normandy, studies, and captive-portal phone-home off and locked;
  `privacy.resistFingerprinting` on by default but user-changeable
  (ADR-0014); DoH default; SOCKS remote DNS.
- Enterprise policy layer (`distribution/policies.json`, 35 policies)
  mirroring the telemetry/studies/Pocket posture as defense in depth.
- Branding: OpenBook name, icons, and strings; no Firefox trademarks shipped.

### Bundled components

- `vault-host` 0.1.0 (Rust): cryptographic lockout — Argon2id (RFC 9106
  params), hardware-bound KEK (TPM 2.0 / Secure Enclave providers
  feature-gated; labeled software fallback), monotonic pre-attempt counter,
  cryptographic erasure by key invalidation, fuzzed native-messaging parser.
- `vpn-helper` 0.1.0 (Rust): exit-IP verification scaffold (status/verify).
- `vault-ui` 0.1.0: setup wizard with no-recovery acknowledgement, lock
  screen, attempt feedback with escalating delays.
- `proxy-manager` 0.1.0: per-profile proxy with fail-closed kill-switch and
  the four leak controls (WebRTC, DNS, IPv6, fail-closed).
- `ai-sidebar` 0.1.0: opt-in, off-by-default assistant; pluggable providers
  (local Ollama default, BYOK with egress warning); read-only by default;
  per-action confirmation; prompt-injection guard.

### Release engineering

- Fail-hard pipeline: fetch → verify (Mozilla SHA-256 manifest + detached
  signature) → patch → build → test → package → sign → publish.
- Offline CI gates: privacy regression, leak/fail-closed simulation,
  reproducible-diff self-test, native + extension suites.
- Tag-driven release workflow producing component artifacts (extension XPIs,
  linux-x64 native hosts, settings overlay bundle), CycloneDX SBOM, and
  SHA256SUMS as a draft release; signing stays on maintainer hardware
  (ADR-0017).

### Security fixes from the pre-release audit

- vault-host: a malformed attempt-counter file now fails closed to the erased
  state instead of reading as a fresh budget; counter/secret writes are atomic
  (temp + rename + dir fsync) so a power loss can never truncate them; `unlock`
  on an unlocked vault is a real re-authentication under the counter policy.
- vault-ui: native-messaging `id` is numeric per the host's i64 wire contract
  (string ids made every vault request time out); added the missing `idle`
  permission so auto-lock arms.
- proxy-manager: kill-switch and proxy handlers now register synchronously at
  startup (closing a session-restore leak window); the health probe is routed
  through the proxy and exempted from self-cancellation via a per-probe nonce
  (previously health could never become healthy); health-check URL is
  user-supplied — OpenBook ships no default probe endpoint; dropped the unused
  `dns` permission.
- ai-sidebar: the "local" Ollama provider refuses non-loopback endpoints.
- Updater: in-app updater disabled (ADR-0018) — it would poll Mozilla's AUS
  and could serve stock Firefox; updates ship via signed package channels.
  System-add-on pipeline locked off; remaining endpoints documented in
  `openbook.cfg` §12; release mozconfigs compile out the crash reporter and
  updater.
- Packaging/signing scripts: unimplemented per-OS recipes now fail closed
  instead of reporting success; `mach package` gets the right MOZCONFIG; the
  packaging manifest patch genuinely adds the hardening layer + distribution
  XPIs (it previously listed them as context, which could never apply);
  obsolete patches dropped (Pocket is gone upstream; bundled extensions use
  `distribution/extensions/`); patch application enforces `--fuzz=0`; the
  AutoConfig sandbox stays enabled (least privilege); §11 permission checks
  cover parent directories.

### Security fixes from the second pre-release audit

- vault-host: `status` no longer reports a fresh attempt budget when
  `counter.bin` is missing after setup (it now fails closed to 0 remaining,
  matching the unlock path that erases on that state); a correct secret against
  a corrupt/truncated `container.enc` resets the counter the moment the MK is
  proven, so it can never walk the budget to erasure; the erased state is
  re-checked under the exclusive lock (a concurrent erase reports `erased`, not
  `internal`); the weak-secret periodicity filter operates on Unicode scalar
  values, so a periodic non-ASCII passphrase can no longer bypass it.
- ai-sidebar: removed the blanket `https://*/*` optional host permission (a
  latent grantable all-HTTPS capability); host access is now a curated,
  least-privilege provider allowlist plus loopback, with a clear message when a
  BYOK host is outside it. A manifest regression test forbids any all-hosts
  pattern.
- proxy-manager: the WebRTC leak control is derived from the fail-closed block
  decision (not merely `proxy !== null`), closing a state where traffic was
  blocked yet peer connections stayed enabled; the background message relay
  rejects non-self senders and re-validates any incoming proxy config.
- vault-ui: the irreversible erase relay requires an explicit confirmation
  token in the message, never a bare `{cmd:"erase"}`.
- Build/CI/supply chain: all GitHub Actions are SHA-pinned (incl.
  `dtolnay/rust-toolchain`, no longer a moving branch); phase workflows are
  `contents: read`; a Dependabot config is added; `apply-patches.sh` fails
  closed on an empty patch set; the §11 packaging gate verifies the shipped
  archive's recorded ownership (root-owned, not user-writable) and is no longer
  bypassable by default (the env override is replaced by an explicit `--dev`
  flag); Docker base images are pinned by digest and CI asserts it; the Node and
  Rust toolchains install from checksum-verified artifacts (no `curl | bash`);
  the MFSA tracker fails closed on feed schema drift; `SOURCE_DATE_EPOCH`
  derivation is consistent across the build and component packagers.
- Config/tests: the telemetry-endpoint and DoH-resolver gates now use the
  string-aware comment lexer and assert the resolver URL (a re-enabled `https://`
  telemetry endpoint or a resolver swap previously passed green); Gecko's
  built-in AI/ML prefs are asserted off **and** `lockPref`'d; the fail-closed
  leak gate asserts the real `resolveProxyInfo`/`BLACKHOLE_PROXY` structure
  instead of grepping comments; the ESR-only `SearchEngines` policy no-op on the
  stable channel is documented (ADR-0019) with a real-build acceptance gate.
