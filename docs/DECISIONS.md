# OpenBook Browser Decision Log

## ADR-0001 — Firefox source pin for Phase 0

- **Date:** 2026-06-08
- **Decision:** Pin Phase 0 to Firefox `145.0.2` source tarball from Mozilla release infrastructure.
- **Options considered:** Track `latest/`; pin a numbered stable release; use ESR.
- **Rationale:** A numbered stable release gives reproducible source URLs and immutable verification inputs. `latest/` is convenient but not deterministic. ESR is valuable for long-lived maintenance but the kickoff asks for Firefox stable, and Phase 0 must first prove the unmodified stable build pipeline.
- **Follow-up:** Revisit ESR versus rapid stable as an explicit release-channel decision before Phase 1.

## ADR-0002 — Patch application mechanism

- **Date:** 2026-06-08
- **Decision:** Use an ordered git patch series applied with `git am --3way` when the extracted upstream source is a git worktree, otherwise fall back to `patch -p1`.
- **Options considered:** `git format-patch` series; quilt; ad-hoc file copies.
- **Rationale:** Ordered git patches are deterministic, auditable, and rebaseable across upstream Firefox stable releases. Quilt remains possible later, but git patches are simpler for initial CI.

## ADR-0003 — CI provider skeleton

- **Date:** 2026-06-08
- **Decision:** Start with GitHub Actions workflow files and keep full Firefox builds manually gated.
- **Options considered:** GitHub Actions; GitLab CI; self-hosted-only build scripts.
- **Rationale:** GitHub Actions offers a straightforward Linux, Windows, and macOS matrix for proving orchestration. Full Firefox builds are resource-intensive, so CI exposes a manual gate while local/static checks run on every push.

## ADR-0004 — Phase 0 governance/funding posture

- **Date:** 2026-06-08
- **Decision:** Document a nonprofit/donations/grants posture as the default sustainability model until a formal governance decision is made.
- **Options considered:** Nonprofit/donations/grants; parent commercial sponsor; ad/search/telemetry monetization.
- **Rationale:** The security invariants forbid telemetry and unwanted data exposure. Ad/search/telemetry-driven funding conflicts with the project mission. A parent sponsor may be viable later, but the initial public posture should preserve independence and user trust.

## ADR-0005 — OpenBook own-code license

- **Date:** 2026-06-08
- **Decision:** License OpenBook's own code under **MPL-2.0**.
- **Options considered:** MPL-2.0; GPL-3.0; Apache-2.0/MIT.
- **Rationale:** Upstream Firefox is MPL-2.0. Matching it removes friction when code moves between the patch layer and upstream, keeps file-level license headers consistent, and matches peer forks (LibreWolf). Copyleft at the file level fits a privacy project without the broader obligations of GPL-3.0 on the native host and tooling.

## ADR-0006 — Profile-at-rest encryption mechanism

- **Date:** 2026-06-08
- **Decision:** Ship **Option 1 (userspace AEAD-encrypted container)** for v1, with **Option 2 (OS-native FDE primitives: LUKS/fscrypt, encrypted APFS, BitLocker-backed VHDX)** as a per-platform hardening upgrade. Reject Option 3 (per-file AEAD patched into Gecko I/O) for v1; treat Option 4 (FDE-delegation + small vault) as a documented fallback only.
- **Options considered:** The four options in Build-Plan §5.2.
- **Rationale:** One portable codebase that the native host can encrypt/decrypt deterministically gives the cleanest cross-platform v1 and is testable in a disposable harness. OS-native FDE is better-audited but triples the code paths and needs elevated privileges, so it is a follow-up. Deep Gecko I/O patching is high-maintenance and brittle across upstream releases.
- **Follow-up:** Evaluate gocryptfs/FUSE vs a custom AEAD container and the OS-FDE upgrade per platform before the Phase 2 gate.

## ADR-0007 — Cryptographic-lockout key design

- **Date:** 2026-06-08
- **Decision:** `KEK = HKDF-SHA256( Argon2id(secret, salt, RFC-9106 params) XOR hardware_secret )`; KEK wraps a random 256-bit Master Key (AEAD); the MK encrypts the profile container. Attempt counter is monotonic, incremented **before** each attempt and persisted immediately, reset **only** on success. Cryptographic erasure **invalidates the hardware-sealed secret first** (making the wrapped MK permanently undecryptable), then best-effort deletes the container, then zeroizes memory. Escalating delays precede the irreversible step.
- **Options considered:** PIN-only KDF (rejected — offline brute-force of small keyspace); KDF without hardware binding (rejected — counter is bypassable on a disk image); deletion/overwrite as "erasure" (rejected — unreliable on SSDs per NIST SP 800-88).
- **Rationale:** Binding to a non-extractable hardware secret is what makes the offline attack and the bypassable-counter failure modes actually defeated (Build-Plan §5). Argon2id raises per-guess cost but cannot save a weak PIN alone.
- **Follow-up:** TPM 2.0 (`tss-esapi`, NV-index counter + sealed blob) and Secure Enclave providers are feature-gated and validated on real hardware in the Phase 2 harness.

## ADR-0008 — No-hardware fallback posture

- **Date:** 2026-06-08
- **Decision:** With no TPM 2.0 / Secure Enclave, fall back to Argon2id over a **forced strong passphrase** (block all-digit and length < 12), and **label the guarantee as weaker** in the UI and host status (`hardware: "software"`). The attempt limit is advisory against disk imaging in this mode.
- **Options considered:** Refuse to run without hardware; silently degrade; degrade with explicit labeling.
- **Rationale:** Invariant 4 requires hardware enforcement where available and an honest, labeled weaker guarantee otherwise. Refusing entirely would exclude users on hardware without a usable TPM; silent degradation would mislead.

## ADR-0009 — Native messaging transport

- **Date:** 2026-06-08
- **Decision:** Firefox native messaging framing: a 4-byte message length in **native byte order** followed by UTF-8 JSON, with a **1 MiB** per-message cap; malformed frames return `invalid-request` and never panic. Protocol verbs: `status`, `setup`, `unlock`, `lock`, `erase` (vault host); `status`, `verify` (vpn-helper).
- **Options considered:** Native messaging stdio (chosen); a local socket/HTTP daemon (rejected — larger attack surface, lifecycle/permission complexity).
- **Rationale:** Matches the Firefox-managed model where the browser validates the host manifest but does not manage the host — which drives the root-owned/not-user-writable permissions invariant (§11). The JSON parser is fuzzed.

## ADR-0010 — Proxy/VPN model

- **Date:** 2026-06-08
- **Decision:** Support **Option 1 (OS-level VPN; browser verifies exit IP)** as the real-tunnel model plus **Option 2 (per-profile SOCKS5/HTTP proxy via `browser.proxy`)** for in-browser convenience, gated by **all four leak controls** (WebRTC, DNS, IPv6, fail-closed). Defer `vpn-helper` to a verification-only scaffold. **Reject bundled userspace WireGuard (Option 3) for v1.**
- **Options considered:** The four options in Build-Plan §6.
- **Rationale:** A browser is the wrong layer to own a system tunnel (kernel networking). Per-profile proxying + leak prevention is what the browser can do correctly; shipping a network stack and a privileged `tun` device is disproportionate risk for v1.

## ADR-0011 — AI provider architecture

- **Date:** 2026-06-08
- **Decision:** **Option 3 (pluggable provider abstraction)** shipping **zero providers enabled**, defaulting to **Option 1 (local Ollama/llama.cpp on localhost)** when configured. Off by default (no provider, no network, no host permissions until opt-in). Read-only by default; page content treated as untrusted; every action requires explicit per-action confirmation; model output is never auto-executed.
- **Options considered:** The four options in Build-Plan §7.
- **Rationale:** Resolves the "no unwanted data exposure" vs cloud-AI contradiction by being local-first and opt-in, while the abstraction still permits an informed bring-your-own-key path with a surfaced egress warning.

## ADR-0012 — Extension manifest version and tooling

- **Date:** 2026-06-08
- **Decision:** Bundled extensions use **Manifest V2** with TypeScript and `web-ext`; each sets `browser_specific_settings.gecko.id`.
- **Options considered:** MV2; MV3.
- **Rationale:** Firefox supports MV2 fully, including persistent background pages, blocking `webRequest` (required for the fail-closed kill-switch), and `nativeMessaging`. MV3's blocking-request restrictions would undermine the fail-closed guarantee. Revisit if Firefox deprecates MV2.

## ADR-0013 — Update distribution

- **Date:** 2026-06-08
- **Decision:** Start with **Option 2 (OS package managers + Flatpak/Homebrew/winget/Chocolatey)**; migrate toward **self-hosted signed-MAR (Option 1) / hybrid (Option 3)** if security patches need to ship faster than package channels allow.
- **Options considered:** The four options in Build-Plan §9.
- **Rationale:** Lowest operational burden to start, matches LibreWolf, and avoids standing up Balrog + MAR signing infrastructure before it is warranted. SLA target ~1–2 days behind upstream stable, tracked via MFSA automation.

## ADR-0014 — `resistFingerprinting` ships unlocked

- **Date:** 2026-06-08
- **Decision:** Ship `privacy.resistFingerprinting` enabled via `defaultPref` (not `lockPref`), letting users opt out.
- **Options considered:** Lock it on; ship on but unlocked; leave it off.
- **Rationale:** RFP is a strong anti-fingerprinting control but imposes real UX costs (timezone, letterboxing, canvas prompts). Locking it would trap users who hit breakage; shipping it on-by-default-but-changeable preserves the privacy posture while respecting user control. Telemetry/Normandy/data-reporting prefs remain `lockPref` because there is no legitimate reason to re-enable them.

## ADR-0015 — Phase 1 preference hardening mechanism (carried from PR #2)

- **Date:** 2026-06-08
- **Decision:** Use Firefox AutoConfig (`defaults/pref/autoconfig.js` + `openbook.cfg`) for locked preferences, supplemented by Mozilla enterprise policies (`distribution/policies.json`).
- **Options considered:** AutoConfig only; enterprise policies only; `user.js` (erased on profile reset); compiled-in pref defaults.
- **Rationale:** AutoConfig's `lockPref()` prevents user override without UI changes; enterprise policies add a JSON audit trail and OS-management integration. Both are supported in unmodified Firefox stable. Compiled-in defaults require source patches and raise maintenance burden; a `user.js` offers no protection against modification.
- **Constraint:** `openbook.cfg` is privileged and must be root-owned, not user-writable, in releases (invariant 6).

## ADR-0016 — Phase 1 branding mechanism (carried from PR #2)

- **Date:** 2026-06-08
- **Decision:** Add `browser/branding/openbook/` via an ordered patch and select it with `--with-branding=browser/branding/openbook` in every per-platform mozconfig; binary brand assets live in `branding/` and are staged into the source tree by `build.sh` before the build.
- **Options considered:** Modify `browser/branding/official/` in place; add a separate brand directory; AutoConfig display strings only.
- **Rationale:** A separate branding directory isolates OpenBook identity from upstream and minimises rebase churn; mozconfig selection keeps the Firefox build system authoritative.
- **Note:** Supersedes the earlier `moz.configure`-default branding patch (removed in the PR #2 ↔ #3 merge) in favour of explicit mozconfig selection plus `build.sh` asset staging.

## ADR-0017 — Release versioning and tag-driven draft releases

- **Date:** 2026-06-11
- **Decision:** Version releases as `<upstream-firefox-version>-<openbook-build>`
  (e.g. `145.0.2-1`), single source of truth in the root `VERSION` file, release
  tags `v<VERSION>`. A `v*` tag triggers `.github/workflows/release.yml`, which
  re-runs every offline gate and assembles the artifacts hosted CI can honestly
  produce — deterministic extension XPIs, linux-x64 native-host binaries +
  manifests, the settings overlay tarball (`package-components.sh`), a strict
  CycloneDX SBOM, and `SHA256SUMS` — into a **draft** GitHub release. Signing
  stays exclusively on maintainer hardware (`sign.sh`; keys in HSM/tokens, §11),
  and full browser packages come from the per-OS build hosts; the draft is
  published only after `docs/RELEASE-CHECKLIST.md` is fully checked.
  `tests/release/test_release_layer.py` gates VERSION/pin/changelog/workflow
  consistency in CI.
- **Options considered:** Independent semver for the fork; upstream-version-suffix
  scheme (LibreWolf-style); fully automated publish on tag; signing in CI with
  repository secrets.
- **Rationale:** The fork tracks upstream stable, so the upstream version is the
  meaningful identity and the suffix the OpenBook iteration — matching the peer
  forks users already understand. Draft-not-publish keeps the human checklist and
  hardware-held signing as the final gate; publishing unsigned artifacts or
  holding signing keys as CI secrets would each violate §11.

## ADR-0018 — In-app updater off; remaining background egress disabled or documented

- **Date:** 2026-06-11
- **Decision:** Disable the in-app updater entirely (`DisableAppUpdate: true`,
  locked `app.update.*` prefs, and `--disable-updater`/`--disable-crashreporter`
  in the release mozconfigs; `--disable-default-browser-agent` on Windows).
  Updates ship via the signed package channels chosen in ADR-0013 on the
  MFSA-tracked 1–2 day SLA. Additionally: the system-add-on update pipeline is
  locked off (OpenBook's bundled extensions update with the browser package);
  the remaining fresh-profile endpoints are recorded as **documented
  exceptions** in `openbook.cfg` §12 (Remote Settings/OneCRL, Safe Browsing
  list updates, GMP fetches, AMO update checks for user-installed extensions,
  and the user-configured DoH resolver), which the first-run egress test
  enforces as the complete allowlist. Bundled extensions install via Mozilla's
  `distribution/extensions/` mechanism instead of a speculative source patch.
- **Options considered:** Keep the updater pointed at Mozilla (rejected:
  unsolicited egress on a timer, and it would offer stock Firefox MARs to an
  OpenBook install); stand up AUS/Balrog now (rejected: ADR-0013 already chose
  package channels first); disable Remote Settings/Safe Browsing/GMP too
  (rejected: each removes a security or core-function service — revoked-CA
  protection, malware-list updates, codec/DRM — which is a worse user outcome
  than their documented, history-free connections).
- **Rationale:** "Zero telemetry / no unsolicited egress" is only auditable if
  every endpoint is either off or explicitly justified; this ADR makes the
  config layer match the distribution strategy and gives the egress test a
  precise contract. Supersedes the earlier "keep updates on" posture in the
  cfg/policy tests, whose security goal (patches keep flowing) is met by the
  package channels instead.

## ADR-0019 — Default search engine on stable: `SearchEngines` policy is ESR-only

- **Date:** 2026-07-09
- **Decision:** Treat the enterprise `SearchEngines` policy (which sets
  `Default: "DuckDuckGo"`) as **advisory/ESR-only** and NOT the mechanism that
  sets the default search engine on the shipped build. The `SearchEngines` policy
  group is honored only on Firefox ESR / enterprise channels; OpenBook pins Firefox
  **stable** (ADR-0001), where the policy silently no-ops and Firefox's built-in
  default engine applies. The effective default engine on stable is delivered by a
  **build-host search-configuration override** (a bundled search default /
  `search.json.mozlz4` or a source patch to the built-in search defaults, in the
  LibreWolf model), tracked as a **release blocker** in
  `docs/RELEASE-CHECKLIST.md` §3 and confirmed by a real-build acceptance check.
  The `SearchEngines` policy is retained for parity with any ESR rebuild.
- **Options considered:** (a) rely on the `SearchEngines` policy (rejected: proven
  no-op on stable — a privacy browser silently defaulting to Google); (b) move the
  source pin to ESR so the policy takes effect (rejected here: revisiting ADR-0001
  is a larger decision; stable tracks security fixes faster); (c) ship the default
  via a build-host search-config override on stable (**chosen**).
- **Why this is an ADR:** a static, schema-valid `policies.json` gave false
  confidence — the JSON test and schema validation both pass while the policy has
  zero runtime effect on the shipped channel. Surfaced by the config-layer security
  audit (2026-07). The docs/tests are corrected to state the ESR-only caveat
  explicitly (`config/policies/README.md`, `tests/privacy-regression/test_policies_json.py`),
  and the effective-default check is now a release-blocking, real-build gate rather
  than an assumed consequence of the policy file.

## ADR-0020 — CI hosting for full Firefox builds

- **Date:** 2026-06-09
- **Decision:** Treat GitHub-hosted runners as suitable for static checks only.
  Full Firefox builds (the Phase 0 acceptance gate and the Phase 1 `build-path`
  matrix) require a self-hosted runner pool labeled `openbook-build` with ≥16 GB
  RAM and ≥50 GB free disk. The workflows are wired with `workflow_dispatch`
  gates and a comment documenting the runner requirement; the runner pool itself
  is out of scope.
- **Options considered:** GitHub-hosted only (proven impossible — insufficient
  resources); self-hosted only (correct but requires infra); managed third-party
  (Cirrus CI, BuildJet) with privacy-acceptable terms.
- **Rationale:** ADR-0003 hand-waved the resource constraint and the workflows
  shipped with steps that cannot succeed on hosted runners. Calling out the
  self-hosted-runner prerequisite explicitly closes the gap between the
  documented gate and the implemented pipeline. (Renumbered from PR #4's
  ADR-0007, which collided with the existing ADR-0007; renumbered again from
  ADR-0019 to avoid collision with the SearchEngines ADR added by main.)

## ADR-0021 — Compile-time disable of telemetry, crash reporter, updater, EME

- **Date:** 2026-06-09
- **Decision:** All platform mozconfigs pass `--disable-crashreporter`,
  `--disable-updater`, `--disable-eme`, and `mk_add_options MOZ_TELEMETRY_REPORTING=`,
  `MOZ_DATA_REPORTING=`, `MOZ_SERVICES_HEALTHREPORT=`, `MOZ_NORMANDY=`,
  `MOZ_CRASHREPORTER=0`. Windows additionally passes `--disable-default-browser-agent`.
  The runtime `lockPref` set in `openbook.cfg` (and ADR-0018's updater posture)
  is retained as a second line of defense. The artifact mozconfig is exempt and
  documents why (it reuses Mozilla's prebuilt internals and must never be released).
- **Options considered:** Runtime-only via AutoConfig (the original Phase 1
  posture); compile-time only; both.
- **Rationale:** Invariant 1 was enforced only at the pref layer; a single
  `openbook.cfg` regression (a `lockPref` downgraded to `defaultPref`, or a
  dropped key) would silently reintroduce telemetry while passing the structure
  tests. Compiling the code paths out removes that regression class. Complements
  ADR-0018 (in-app updater off; updates via signed package channels). (Renumbered
  from PR #4's ADR-0008, then from ADR-0020 due to SearchEngines ADR-0019 collision.)

## ADR-0022 — Hardening baseline: LibreWolf-equivalent (with OpenBook deviations)

- **Date:** 2026-06-09
- **Decision:** Adopt the LibreWolf-equivalent superset for the additive prefs
  `openbook.cfg` did not already cover (DNS prefetch/predictor/speculative connect
  off, link pings off, IDN punycode on, EME/Widevine off by default, system-addon
  and addon-recommendation surfaces off, formless capture off, battery API and
  PDF.js scripting off, AI/ML provider endpoints blanked) — see `openbook.cfg` §13.
  Two deliberate DEVIATIONS from stock LibreWolf: (1) Safe Browsing is KEPT
  ENABLED by default (openbook.cfg §4) — malware/phishing protection is a net
  user-safety win and Firefox's hash-list implementation is privacy-preserving;
  (2) `privacy.resistFingerprinting` ships ON by default but unlocked (ADR-0014),
  rather than LibreWolf's RFP posture.
- **Options considered:** LibreWolf-equivalent verbatim (incl. SafeBrowsing off);
  LibreWolf + Tor-style extras (RFP locked, FPI); the hybrid adopted here
  (LibreWolf baseline + SafeBrowsing kept + RFP-on-unlocked).
- **Rationale:** LibreWolf is the closest functional reference and ships a
  profile with known site-compatibility properties, but disabling Safe Browsing
  trades real-world malware protection for avoiding a hashed-list update that
  carries no browsing history — a trade OpenBook does not accept for its default
  users. RFP/FPI strictness is deferred to a future Mullvad/Tor-style profile.
  (Renumbered from PR #4's ADR-0009, which collided with the existing ADR-0009;
  renumbered again from ADR-0021 to avoid collision with the SearchEngines ADR-0019;
  reconciled with the merged §4 SafeBrowsing and ADR-0014 RFP decisions.)

## ADR-0023 — Hostile-audit security remediation (rounds 2 and 3, 2026-09-10)

- **Date:** 2026-09-10
- **Decision:** Apply two waves of fixes identified by a multi-agent hostile audit of the full codebase.
- **Round 2 (PR #44) — 8 fixes:**
  - **OB-02:** Rust toolchain bumped to 1.89.0 in release.yml and both Dockerfiles (vault-host MSRV is 1.89; `std::fs::File::lock()` stabilised there).
  - **OB-10:** Egress test gains `do_CONNECT` (407 response), HEAD/PUT/DELETE/OPTIONS handlers, and a 5-second liveness check. HTTPS tunnels were previously uncounted and a crashed browser silently passed.
  - **OB-11:** `verify-release-permissions.sh` archive mode now requires `autoconfig.js` and `policies.json` in the archive; checks all `defaults/pref/*.js` for group/other-writability.
  - **OB-12:** `package.sh` — hard-fail if `mach package` exits 0 but produced no archive. The silent fallback to a staged-tree check let CI believe a package existed when none was produced.
  - **OB-14:** `rejectProxyConfig()` validates `proxy.type` against `VALID_PROXY_TYPES`; rejects `"direct"` (would route without proxy while showing "protected") and enforces `proxyDNS:true` for SOCKS.
  - **OB-15:** `applyWebRtcPolicy()` returns `boolean`; on failure reads back the effective level-of-control; returns `false` when the WebRTC setting is in an unsafe effective state.
  - **OB-17:** AbortController race fixed in `sidebar.ts` (A's `finally` could clear B's controller); in-flight request is now aborted when AI is disabled via settings change.
  - **OB-21:** DRM contradiction resolved — `defaultPref` → `lockPref` for EME prefs in `openbook.cfg`; `EncryptedMediaExtensions` set to `{Enabled:false, Locked:true}` in `policies.json`.
- **Round 3 (PR #45) — 8 additional fixes:**
  - **OB-22:** `displayStatus()` added `"proxied-dns-local"` variant. HTTP/HTTPS proxy was showing "protected" while DNS leaked to the local OS resolver (Firefox ignores `proxyDNS` for HTTP CONNECT). Only SOCKS/SOCKS4 with `proxyDNS:true` now shows "protected".
  - **OB-25:** `package-components.sh` now replaces the `<INSTALL_PREFIX>` placeholder in native messaging manifests with `/usr/lib/openbook/` at assembly time. Shipping a literal placeholder made both native hosts non-functional.
  - **OB-26:** `DisableFirefoxAccounts` set to `true` in `policies.json` (was `false`, allowing Firefox Sync egress to Mozilla auth servers — invariant 1 violation). Added FxA/Sync lockPrefs in `openbook.cfg` section 14 including blank `tokenServerURI`.
  - **OB-27:** `byok.ts` and `ollama.ts` now compose `AbortSignal.timeout()` (2 min / 5 min) with the caller's signal; stalled servers no longer hang indefinitely.
  - **OB-28:** SSE/NDJSON buffer capped at 1 MiB (BYOK) and 4 MiB (Ollama); reader is cancelled on overflow.
  - **OB-29:** `JSON.parse` on untrusted SSE/NDJSON lines now wrapped in try/catch in both providers; malformed lines are skipped rather than propagating a SyntaxError.
  - **OB-31:** `handle_verify()` now parses both IP addresses with `std::net::IpAddr` before comparing; raw string comparison produced false Mismatch for semantically equal addresses. Unparseable strings return `invalid-ip` error.
  - **OB-32:** `background.ts` `persist()` failure now logs `console.warn` (was a silent empty catch); storage failures are now diagnosable.
- **Rationale:** A zero-disclosure release requires no known security-invariant violations. Each finding was verified against the invariants in `CLAUDE.md` before applying the fix.

## ADR-0024 — Fourth-audit (R4) remediation + Linux x64 preview scope + click-to-launch (2026-09-12)

- **Date:** 2026-09-12
- **Decision:** Scope the shipping product to a **Linux x64 developer preview** =
  hardened Firefox + branding + one package/update path + the fail-closed proxy +
  the opt-in (off-by-default) AI assistant. **Exclude** the vault UI/native host
  and the VPN helper from the artifact, its UI, permissions, native-host
  registration, and policy entries (source retained but segregated). Firefox
  profile encryption, TPM/Secure-Enclave lockout, destructive erasure, and VPN /
  system kill switch are **UNAVAILABLE** in the preview and stated as such.
  `release/scope-manifest.json` is the single source of truth; documentation,
  policies, and packaging consume it and `tests/release/test_scope_manifest.py`
  enforces agreement.
- **R4 fixes (implemented + unit/gate-tested):**
  - **R4-01/02:** structured-metadata inventory validator (`verify_release_permissions.py`)
    replaces `tar -tvf`+awk parsing; the `.sh` delegates. Enumerates all
    `defaults/pref/*.js`; rejects unsafe types, duplicates, symlink/hardlink
    substitution, unsafe ancestors, **setuid/setgid**, and **multi-stream xz**.
  - **R4-03:** `package_manifest.py` — real-compression + exact name contract +
    canonical `application.ini` + serializer manifest bound to `content_sha256`.
  - **R4-04:** serialized epoch-versioned WebRTC enforcement + drift `onChange` +
    schema-validated/migrated state (`enforcement.ts`, `statestore.ts`).
  - **R4-06/07:** unified stream parser + byte-accurate output cap (`streaming.ts`);
    symmetric-cleanup confirmation gate (`confirmgate.ts`); `[::1]` rejected to
    match grantable permissions.
  - **R4-12:** adversarial fixtures committed as CI-enforced tests incl. a
    dependency-free `node:test` job (`tools/tsrun/`).
- **Adversarial red-team:** a workflow attacking the rewritten validators found
  **9 real bypasses** in the first implementation (setuid/setgid blindness,
  symlink required-file confusion, a `startswith` version allowance, a `macos`
  false-reject, a decoy `application.ini`, multi-stream xz); all fixed + locked.
- **BLOCKED (require build host / clean VM / signing keys):** full Firefox build,
  real package identity, clean-VM graphical install/launch, live egress + proxy
  leak capture, AI provider integration, signed N→N+1 update, signing/notarization.
  Tracked in `release/evidence-manifest.json`, `docs/UPDATE-CHANNEL.md`,
  `docs/CLICK-TO-LAUNCH.md`. No candidate hash — none was produced.
- **Rationale:** ship the smallest defensible artifact with honest, machine-checked
  scope; never advertise or leave dead permissions for unimplemented capabilities;
  prove enforcement with runnable tests rather than inferring readiness from green
  offline checks.

## T5 audit remediation (tester5) — home/new-tab surface + persistence

- **T5-04 (home never shipped/registered):** the local home renderer existed but
  nothing packaged or registered it, and rename/reorder had no visible controls.
  Registered it as the browser new-tab surface via the **proxy-manager** extension
  (the simplest shipping path): `manifest.json` now sets
  `chrome_url_overrides.newtab = "home.html"`; the page ships as
  `extensions/proxy-manager/home.html` (+ `home.css`) loading `dist/home.js`, and
  the controller lives at `src/home.ts` (tsc emits `dist/home.js`). The sanitizer
  core moved to `src/shortcuts.ts` (single source of truth); `frontend/home/{home,
  shortcuts}.ts` are now thin re-export shims so the front-end fork patch and the
  release-gate `frontend/home/nodetests` keep resolving to the identical, packaged
  code. Rendered tiles expose visible, keyboard-focusable `<button>` controls for
  add/open/rename/reorder/remove; icons are LOCAL first-letter tiles (no favicon/
  remote fetch); titles render via `textContent`. The XPI closure gate ships
  `home.html`, `home.css`, `dist/home.js`, `dist/shortcuts.js` and verifies every
  HTML/JS reference resolves. **BLOCKED:** rendering inside a BUILT Firefox new-tab
  surface (no build host) — the shipping registration + packaging are real/tested.
- **T5-05 (shortcut persistence lost data):** the loader now distinguishes
  **ok / unreadable / unsupported** (`loadDoc`). A read error is NOT treated as an
  empty list — it disables mutations so an `add()` can never overwrite the unknown
  saved record. A missing `browser.storage.local` API surfaces an explicit error
  (no silent no-op). Writes are conflict-aware: every mutation re-reads the current
  doc, applies its single op onto that fresh base, and compare-and-sets on a
  monotonic `rev` (retrying a losing race), and `storage.onChanged` refreshes the
  grid — two windows MERGE instead of clobbering. Add/edit resolve success ONLY
  after the write persists; on failure the form is retained. **BLOCKED:** restart/
  upgrade persistence in a real profile (no build host).
- **Tests:** `extensions/proxy-manager/nodetests/home.nodetest.ts` (tsrun) +
  `src/__tests__/home.test.ts` (jest) cover the manifest override + ship set, the
  five controls, read-error-no-overwrite, missing-API explicit failure, two-window
  no-loss, write-failure-keeps-form, and a no-network-on-open trip-wire. All green;
  the XPI closure gate passes with the home page included.

## ADR-0025 — Application identity, first-party add-on scope, and staged branding for a real Firefox 156 build (2026-09-16)

- **Date:** 2026-09-16
- **Context:** the first real build attempt (Docker, verified 156.0 source)
  exposed that every identity/branding mechanism in the repo had been written
  against Firefox 145 folklore rather than the configure sources: the branding
  patch produced a directory with no packaged brand strings (Firefox 155+
  requires `content/jar.mn`, `locales/jar.mn` and `default{16..128}.png`);
  `mk_add_options MOZ_TELEMETRY_REPORTING=` never reached configure (make
  variable, not the `option(env=…)` configure reads); `MOZ_APP_VENDOR` and
  `MOZ_APP_ID` are *implied* project flags that a branding `configure.sh`
  cannot override (confvars-origin conflict); and unsigned first-party XPIs in
  `distribution/extensions/` install into the **profile** scope, which
  `MOZ_REQUIRE_SIGNING` (default on for a release-milestone tarball) refuses.
- **Decisions:**
  1. **Application ID stays Firefox's** (`{ec8030f7-c20a-464f-9b0e-13a3a9e97384}`).
     Remote Settings blocklists (OneCRL, add-on blocklist), GMP and search
     metadata are filtered by application ID; a private ID would silently
     switch those security services off. Product identity is asserted through
     `Vendor=OpenBook` / `Name=OpenBook` and the sealed inventory instead.
  2. **Vendor/name/basename** are set where configure actually reads them:
     `--with-app-name=openbook`, `--with-app-basename=OpenBook`,
     `--enable-update-channel=release` (remoting name = `openbook`, matching
     the `.desktop` `StartupWMClass`), and `patches/branding/0003` flips the
     implied `MOZ_APP_VENDOR` to OpenBook. `branding/openbook/configure.sh`
     carries only the two confvars keys upstream sets.
  3. **First-party XPIs ship in the application add-on scope**
     (`<install>/extensions/<addon_id>.xpi`, root-owned, sealed by the
     attestation) with `--with-unsigned-addon-scopes=app`; user-installed
     add-ons still require Mozilla signatures. `openbook.cfg` locks
     `extensions.autoDisableScopes=11` (application scope auto-enables; every
     other sideload scope stays disabled) and `extensions.enabledScopes=5`.
  4. **The brand directory is staged, not patched**:
     `build/scripts/stage-branding.sh` copies `branding/openbook/`, renders
     every raster from `content/icon.svg` with librsvg (deterministic), verifies
     completeness against the jar/moz.build references and scans assets for
     Mozilla/Firefox marks; it fails closed. The old patch 0001 is deleted.
  5. **Compile-time claims are limited to what configure honours**: crash
     reporter, updater and EME are compiled out; telemetry reporting via
     `export MOZ_TELEMETRY_REPORTING=`; Normandy and Health Report are
     *implied on* by `browser/moz.configure` and are neutralized by locked
     prefs plus the privacy patch that blanks their compiled-in endpoints —
     ADR-0021's "compiled out" wording is corrected accordingly.
  6. `--enable-bootstrap` makes configure fetch Mozilla's pinned toolchain for
     the exact source revision (recorded in the build attestation).
- **Consequences:** `package_manifest.py` expects Firefox's ID; the packaging
  patch lists exactly the scope-included XPIs at `extensions/`; tests and docs
  updated. The installed-boundary check (extension `location == app-global`,
  active on a fresh profile) is verified against the real candidate, not
  assumed.

## ADR-0026 — Upstream pin currency and signer pinning on the primary key (2026-09-16)

- **Date:** 2026-09-16
- **Context:** Firefox 156.0 shipped on 2026-09-15 with MFSA 2026-90 (impact
  high). The repo's pin-currency check (`ci/mfsa-track.sh`) was dead (404
  feed, run by no workflow), so the 155.0.1 pin went stale unnoticed. Separately,
  the first real run of `fetch-verify-upstream.sh` **rejected a genuine
  Mozilla signature**: Mozilla signs `SHA256SUMS` with a rotating signing
  subkey (`827E…7AA3`) bound to the pinned primary (`14F2…0353`), and the script
  compared only the subkey field of `VALIDSIG` with the allowlist.
- **Decisions:** (1) Re-pin to 156.0 before any candidate is built; the
  release checklist's "re-pin first" rule is now machine-checked — the pin must
  equal product-details `LATEST_FIREFOX_VERSION` (CI network job + weekly
  schedule) and the advisory tracker reads Mozilla's `foundation-security-
  advisories` repository. (2) Signer pinning is evaluated from gpgv **status
  records only** by `build/scripts/pin-signer.sh`: exactly one `VALIDSIG`,
  `GOODSIG` present, no BADSIG/ERRSIG/EXPSIG/EXPKEYSIG/REVKEYSIG/NO_PUBKEY,
  full 40-hex pins only, and a match on the signing-key **or the bound
  primary-key** fingerprint. Expired/revoked keys and signatures are rejected by
  policy. The same rules govern every other signature the pipeline verifies
  (build attestation, candidate approval).
- **Evidence:** `release/evidence/tester6/UPSTREAM-PIN-{before,after}.log`
  (real run), `tests/release/test_pin_signer.py` (ephemeral keys incl. a decoy
  UID containing the pinned fingerprint).

## ADR-0027 — Stripped release binaries are bound to the build attestation by GNU build-id (2026-09-18)

- **Date:** 2026-09-18
- **Context:** ADR-0023's whole-tree seal (OB6-02) binds every member of the
  build output. `mach package` then **strips** the launcher and `libxul.so`, so
  their packaged bytes cannot equal the sealed bytes — measured on the real
  156.0 build, the launcher goes 727,616 → 578,512 and `libxul.so`
  238,187,640 → 185,981,824. Comparing sha256 therefore rejected a *correct*
  package (`rc=6`). The first response was to **exempt** the two members from
  the attestation and rely on the archive's own `content_sha256`. That
  reasoning is circular: the archive hash binds the artifact to itself, so any
  bytes present before hashing are self-consistent. It establishes nothing
  about whether they came from the verified build. Under the exemption
  `package_manifest.py` certified an unrelated ELF as the launcher and a
  foreign shared object as the Gecko runtime, both `rc=0`. The component gate's
  negative regression caught it; code review did not.
- **Decision:** the build attestation records the **GNU build-id** of every ELF
  artifact, and the packager binds the stripped members by build-id rather than
  by sha256. The build-id is computed by the linker over the linked image and
  carried in a `PT_NOTE` segment that `strip` preserves byte-for-byte. It is
  parsed from **program headers**, never section headers: a stripped binary may
  carry no section table at all, and section names are attacker-controlled.
  Corollaries: (a) an attestation that records no build-id for a stripped
  member is **refused**, not exempted — there is nothing left that could bind
  it; (b) the AutoConfig loader is not exempt either, because `mach package`
  packs it into `omni.ja` verbatim, so it is extracted from the container and
  bound by hash; (c) a build-id binds the linked *image*, not the source —
  tying the image back to source remains `ci/repro-diff.sh`'s job and is a
  separate gate.
- **Evidence:** `tests/release/test_package_identity.py` — four negative cases
  (foreign build-id on the launcher, foreign build-id on `libxul.so`, a shipped
  binary carrying no build-id, an attestation recording none) and one positive
  (a correctly stripped binary is ACCEPTED). All five fail against the
  exemption and pass after. Demonstrated end to end: the attestation was
  regenerated with build-ids, re-signed, and the browser repackaged in release
  mode — `content_sha256 b8f7f128c3cb…`, §11 permissions verified, attestation
  authenticated, acceptance 6 PASS / 0 FAIL / 1 BLOCKED.

## ADR-0028 — RustCrypto stack bumped as one atomic generation, with cross-version output vectors (2026-09-18)

- **Date:** 2026-09-18 (commit `f46d480`; entry added retroactively during the
  2026-09-19 weekly security audit — CLAUDE.md requires every non-trivial
  decision to be logged here, and this one shipped without an entry).
- **Context:** Dependabot opened three independent PRs against
  `native/vault-host`: `hkdf` 0.12→0.13 (#53), `argon2` 0.5→0.6 (#54), and
  `hmac` 0.12→0.13 (#55). None could merge alone — their CI failures were
  misattributed to a pre-existing `vpn-helper` clippy error rather than to
  their own content. Applied individually, each bump pulls in `digest`
  0.11/`crypto-common` 0.2 while `sha2` 0.10 (left unbumped) still provides
  `digest` 0.10 types, so `Hkdf::<Sha256>` stops satisfying its own trait
  bounds (`E0277: CoreWrapper<...Sha256VarCore...>: CoreProxy` not
  satisfied). The four crates — `argon2`, `hkdf`, `hmac`, `sha2` — share one
  `digest`/`crypto-common` major generation and must move together; this
  is structural to that crate family's versioning scheme, not a one-time
  Dependabot mistake, and will recur on the next such bump.
- **The uncovered risk:** nothing in the existing test suite asserted the
  *derived bytes* of HKDF or HMAC output — the KEK tests checked only
  determinism (same input → same output) and difference (different input →
  different output), never a fixed expected value. `argon2id` already had a
  pinned known-answer vector; `hkdf` and `hmac` — the two crates actually
  being bumped — did not. Had this bump silently changed HKDF or HMAC
  output, every previously-created vault would have become permanently
  undecryptable while the entire test suite kept passing.
- **Decision:** treat `argon2`/`hkdf`/`hmac`/`sha2` as one version-locked unit
  for future bumps, never merge a Dependabot PR touching one of the four in
  isolation, and require the source change that follows from any such bump
  (in this instance, keyed MAC construction moving from the `Mac` trait to
  `KeyInit` in the new generation) to be reviewed alongside the version
  change, not separately. Close the untested-output-bytes gap permanently by
  pinning three known-answer vectors rather than relying on
  determinism/difference checks: (1) the vault's KEK, computed under the
  pre-bump crate versions, must still be reproduced bit-for-bit post-bump;
  (2) the policy-MAC key, same requirement; (3) HKDF-SHA256 is checked
  against RFC 5869 §A.1 and HMAC-SHA256 against RFC 4231 case 1, so the
  dependency is validated against the external standard, not merely against
  the project's own prior output (a self-referential vector cannot catch a
  bug that shifted between the pre-bump and post-bump code that produced
  it).
- **Evidence:** `native/vault-host/src/kdf.rs` — `kek_known_vector_across_dependency_bump`,
  `policy_mac_key_known_vector_across_dependency_bump`, plus the RFC
  5869/RFC 4231 external vectors. All three passed unchanged across the bump
  and were confirmed non-vacuous (flipping one hex digit of the KEK vector
  fails with an explicit "the KEK changed: every existing vault just became
  undecryptable" message). 84 tests pass; `cargo clippy --all-targets
  --locked -- -D warnings` clean; `cargo build --locked` succeeds. Locked
  versions after the bump: `argon2` 0.6.0, `hkdf` 0.13.0, `hmac` 0.13.0,
  `sha2` 0.11.0, `digest` 0.11.3 (per `native/vault-host/Cargo.lock`).
- **Follow-up carried by the 2026-09-19 audit:** `cargo-audit` is not
  currently installed or wired into CI for either native crate, so this and
  future bumps are cleared by manual RustSec cross-reference only, not a
  live advisory-database query — see the CI change in the same audit PR
  adding a scheduled `cargo audit --locked` job.

## Hygiene note — committed `node_modules` symlinks (found and already resolved, 2026-09-19 audit)

During the 2026-09-19 weekly security audit, full git history was reviewed
back to the initial commit. Commit `e5dd4412` ("fix(t6/ci): tester6
remediation — ci workstream") had briefly committed `node_modules` under each
extension as mode-120000 symlinks resolving to an absolute CI-host path
(`/workspace/openbook/extensions/<ext>/node_modules`) rather than real
vendored dependencies, and a later commit removed them. Nothing of value
(no credentials, no dependency source) was ever actually committed — only a
path string — and the symlinks are not present at `HEAD`, so no history
rewrite is warranted for this alone. Recorded here as a standing reminder:
`node_modules` must never be committed, symlinked or otherwise, and CI
checkout paths must not leak into tracked content.

## ADR-0029 — Pre-publication security sweep: one confirmed DoS, defense-in-depth fixes, no secrets found (2026-09-19)

- **Date:** 2026-09-19
- **Context:** Before making this repository public, every file was swept for
  hardcoded secrets/credentials, contributor-identifying PII, and exploitable
  vulnerabilities across four independent surfaces: (1) the full git history
  and working tree for secrets/PII, (2) `native/vault-host` + `native/vpn-helper`
  Rust source, (3) the three first-party WebExtensions, (4) `build/scripts/*`,
  `ci/*`, `.github/workflows/*` and the Dockerfiles. Every finding below was
  verified against the actual code (not just its comments) before being acted
  on; fixes were confirmed with `cargo build`/`cargo test`/`cargo clippy -D
  warnings` (86/86 Rust tests green), the vault-ui `tsc`/Jest suite (32/32
  green), and `tests/release/test_doc_consistency.py` (303/303 green).
- **Decisions:**
  1. **[HIGH, fixed] Algorithmic-complexity DoS in `check_software_secret_strength`
     (`native/vault-host/src/engine.rs`).** `is_periodic` doubled the candidate
     secret and linearly scanned every rotation offset — O(n²) — with no upper
     bound on the `setup` request's `secret` field (only the 1 MiB frame cap
     applied). Empirically confirmed: a ~1 MiB near-periodic secret hung the
     process for ~107s while holding `Engine::handle_setup`'s exclusive
     per-vault-directory lock, blocking every other concurrently-spawned host
     process's `setup`/`unlock`/`erase` on the same vault. Fixed two ways,
     independently: added `MAX_SOFTWARE_SECRET_LEN` (512 bytes, checked before
     any structural analysis), and rewrote `is_periodic` to compute the
     smallest period in O(n) via the KMP failure function. Regression tests
     added (`periodicity_detector_runs_in_linear_time_on_large_input`,
     `setup_rejects_oversized_secret_before_any_structural_check`).
  2. **[MEDIUM, fixed] Plaintext passphrase/wire-frame never zeroized.** Every
     *derived* secret (Argon2 output, KEK, MK) was already wrapped in
     `zeroize::Zeroizing`, but the raw `secret` field on `Request::Setup`/
     `Request::Unlock` (`native/vault-host/src/protocol.rs`) was a plain
     `String`, and the raw length-prefixed frame buffer (`main.rs`) was a plain
     `Vec<u8>` — both hold a plaintext passphrase copy that could survive in
     freed heap memory after the request completes. Fixed: the two `secret`
     fields deserialize directly into `Zeroizing<String>`
     (`deserialize_zeroizing_string`, a `#[serde(deserialize_with = ...)]`
     helper — the move into `Zeroizing::new` is a pointer/len/cap move, not a
     copy); `main.rs`'s `run_loop` explicitly `.zeroize()`s the frame buffer
     once `parse_frame` has returned an owned `Request`.
  3. **[LOW, fixed] Internal error messages crossed the wire verbatim.**
     `ErrorCode::Internal` messages are built from foreign error `Display` text
     (`std::io::Error`/`serde_json::Error`), the one category of message not
     authored by this codebase, and were sent to the (less-trusted) extension
     as-is. No secret material or paths were found leaking in practice, but
     this is now redacted defense-in-depth: `ErrorResponse::from_error`
     (`protocol.rs`) sends a fixed generic string for `Internal` and logs the
     real detail to stderr instead. Every other error code's message remains
     one of our own fixed, reviewed strings and is unaffected.
  4. **[LOW, fixed] vault-ui: plaintext passphrase left in the DOM after
     successful unlock/setup.** `lock.ts`'s bad-secret path already cleared the
     `#secret` input on failure; the success path did not. `setup.ts` had the
     same gap on both its `#secret` and `#confirm` inputs. Both now clear the
     input value(s) on success too.
  5. **[LOW, fixed] vault-ui pages carried no explicit CSP.** All four pages
     (`lock.html`, `options.html`, `setup.html`, `background.html`) now declare
     `default-src 'none'; script-src 'self'; style-src 'self'` via a `<meta
     http-equiv="Content-Security-Policy">` tag, matching the convention
     already used by `proxy-manager`'s pages. Not exploitable today (no remote
     content is loaded anywhere in vault-ui and Firefox's MV2 default is
     already reasonably strict) but cheap, consistent defense-in-depth.
  6. **[MEDIUM, fixed] `build/docker/vault-harness.Dockerfile` — the one
     Dockerfile with no base-image pin.** `build.linux.Dockerfile` and
     `repro.Dockerfile` pin `FROM ${BASE_IMAGE}` by digest and are asserted
     digest-pinned by `tests/repro/test_docker_base_pinned.py` (a CI gate);
     this Dockerfile — the disposable container that runs the destructive
     cryptographic-lockout/erasure test suite (CLAUDE.md invariant #7, Build
     Plan §5.4) — used a floating `rust:1.90-slim` tag with no CI check on it
     at all. Pinned to
     `rust@sha256:7fa728f3678acf5980d5db70960cf8491aff9411976789086676bdf0c19db39e`
     (the tag's current manifest-list digest, retrieved from the Docker Hub
     registry API) and added to `test_docker_base_pinned.py`'s `DOCKERFILES`
     list. Also dropped `--locked` from both `cargo build` and `cargo test` in
     the same file on a stale comment claiming no lockfile was committed —
     `native/vault-host/Cargo.lock` *is* committed and every other Rust
     invocation in the repo already enforces `--locked`; both commands now do
     too.
  7. **[Informational, fixed] `.well-known/security.txt` / `security.txt`
     `Policy:` URL pointed at a different, non-existent repository path**
     (`github.com/openbook-browser/openbook` instead of the actual
     `github.com/Darth-Necro/OpenBook-Browser`). A dead link in the disclosure
     policy, not a secret/privacy leak; corrected in both copies (kept
     identical, per `test_doc_consistency.py`). The intentionally-placeholder
     `security@openbook.browser` contact and `openbook.browser` canonical
     domain are untouched — that placeholder is deliberate and already
     explicitly disclosed (`TODO-maintainer`), tracked separately as
     operational work, not a defect of this sweep.
  8. **[Reviewed, no code change] Hardware-backed lockout (TPM 2.0 / Secure
     Enclave) has no functioning implementation today.**
     `TpmProvider::probe()`/`SecureEnclaveProvider::probe()`
     (`native/vault-host/src/hardware.rs`) unconditionally return
     `hardware-unavailable`, so `detect()` always falls back to
     `SoftwareFallback` even when built with `--features tpm`/
     `--features secure-enclave`. This is honestly disclosed in the module's
     own comments and already reflected in `docs/THREAT-MODEL.md` ("the
     no-hardware fallback is labeled weaker") and `docs/SECURITY.md`
     ("hardware-enforced lockout where available"). Flagged here loudly, with
     no code change, because "hardware-enforced lockout" is a headline
     invariant (CLAUDE.md #4) and must not be assumed functional pre-launch;
     implementing real TPM 2.0 / Secure Enclave backing is tracked as
     substantial follow-up work, not a fix-in-place.
  9. **[Reviewed, no code change] `ai-sidebar` BYOK API key is stored
     unencrypted in `browser.storage.local`.** Already disclosed directly to
     the user in `settings.html`'s copy ("stored in this browser profile's
     extension storage in plain text"), and correctly uses the extension
     storage API rather than `localStorage`. Accepted as a disclosed risk;
     sealing it behind the vault-host's hardware-backed key material is a
     candidate future enhancement, not required for this sweep.
  - **What was checked and found clean, with no action needed:** no secrets,
    private keys, or credentials anywhere in the working tree or the full
    `git log --all -p` history; no real contributor names/emails/addresses
    (all commit identities are GitHub noreply aliases or `dependabot[bot]`); no
    identifying real-world IPs/hostnames in `release/evidence/tester6/*`; the
    1 MiB frame cap is enforced before allocation on both native hosts; no
    `unsafe` code in either Rust crate; no command injection or path traversal
    surface in the native hosts; no XSS/`eval`/unvalidated-`postMessage`
    surface in any WebExtension; the AI-off-by-default, per-action
    confirmation, and proxy fail-closed invariants all hold under direct code
    reading; no GitHub Actions script-injection pattern, no `pull_request_target`,
    no `tarfile.extractall`-style archive-extraction vulnerability, and no
    `curl | sh`-style unverified download-and-execute anywhere in the build/CI
    tooling.
- **Evidence:** `native/vault-host` — `cargo test --locked` (86 passed),
  `cargo clippy --locked --all-targets -- -D warnings` (clean); `extensions/vault-ui`
  — `npx tsc --noEmit` (clean), `npx jest` (32 passed); `python3
  tests/repro/test_docker_base_pinned.py` and `python3
  tests/release/test_doc_consistency.py` (303 checks, all green).

## ADR-0030 — Pruned 145 raw tester6 evidence transcripts as redundant audit-trail noise (2026-09-19)

- **Date:** 2026-09-19
- **Context:** Asked to remove AI-generated documentation that does not serve
  a human user. Every `.md`/`.txt` doc in the repo (39 files: `docs/*.md`,
  every `README.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `security.txt`, etc.)
  was read and classified against one rubric — does a real end user,
  contributor, maintainer, or security evaluator have concrete forward-looking
  reason to read this — with an independent adversarial second pass on every
  file an initial pass flagged for removal. 38 of 39 were confirmed KEEP
  outright (substantive, specific, still-accurate technical content, not
  generic filler). The one REMOVE verdict, `docs/REMEDIATION-HISTORY.md`, was
  overturned on adversarial review: `tests/release/test_doc_consistency.py`
  (run by both CI and `release-gate.sh`) hard-asserts that file exists and
  that all 96 historical disposition IDs appear in it — a real, enforced
  dependency the first pass missed. It stays, unmodified.
- **What was actually removed:** 145 of the 146 files under
  `release/evidence/tester6/` — 143 raw `.log`/`.json` command-output
  transcripts from the tester6 audit round (`AUDIT-*`, `OB6-*`, `P-*`,
  `GATE-*`, `report-*.json`, etc.) plus two frozen manual bug-reproduction
  scripts (`OB6-06-before.repro.ts`, `OB6-06-before.surface-probe.ts`,
  each headed "kept verbatim as evidence... NOT part of the gate glob").
  Verified before deletion, not assumed: grepped every `.py`/`.sh`/`.ts`/
  `.js`/`.yml` file in the repo for every one of the 145 filenames — zero
  functional reads (no test/build/CI script opens, parses, or executes any
  of them; the only hits were false-positive substring matches, e.g. a
  finding-ID literally named `AUDIT-a` in `test_ci_workflows.py`, unrelated
  to the log file `AUDIT-a-before.log`). The narrative content a human would
  actually need — root cause, the exact failing-before/passing-after
  behavior, changed files, remaining risk — already lives in full, per
  finding, in `release/tester6-ledger.json` (44 structured entries, kept)
  and in this file's own ADR history; the raw transcripts were a second,
  redundant copy with no future reader. The two `.ts` scripts' behavioral
  assertions are permanently covered by the maintained
  `extensions/proxy-manager/nodetests/home.nodetest.ts` and are not
  referenced anywhere else in the repo.
- **What was kept despite being in the same directory:**
  `release/evidence/tester6/P-d-realbuild_check.py` is not a log — it is the
  one implementation anywhere in the repo of the "RE-PIN PROCEDURE" that
  `tests/privacy-regression/known_prefs_156.txt` (now `known_prefs_162.txt`) explicitly instructs a
  future maintainer to re-run "deliberately on every upstream bump." Deleting
  it would leave a documented, standing maintenance procedure with no tool to
  execute it. It remains in place under `release/evidence/tester6/` for this
  change; relocating it to `build/scripts/` or `tools/` so it does not read
  as evidence-directory debris is worthwhile follow-up, out of scope here.
- **Not touched:** `release/evidence-manifest.json`,
  `release/scope-manifest.json`, `release/mandatory-gates.json`,
  `release/egress-policy.json`, `release/tester6-ledger.json` — all four are
  functional manifests actively read by build/release scripts and tests
  (confirmed by grep), not documentation, and `evidence-manifest.json`
  specifically does not cite any of the 145 removed filenames at all.
  `egress-policy.json` and `tester6-ledger.json` do still cite a handful of
  the removed filenames inline inside historical `evidence`/`passing_after`/
  `failing_before` prose strings (e.g. `"...(release/evidence/tester6/
  OB6-08-observed-flows.log)"`); these are receipts embedded in an otherwise
  complete narrative, not fields any code validates for existence (grepped;
  none), and were left as-is rather than hand-edited across dozens of
  citations — the full technical narrative each citation supports is already
  present in the same record, so the citation going stale loses nothing a
  human reader needs. This entry is the record of why, for anyone who
  follows one of those paths and finds it gone.
- **Evidence:** file count before/after (`find release/evidence/tester6 -type
  f | wc -l`: 146 → 1); zero hits grepping all 145 removed filenames across
  `.py`/`.sh`/`.ts`/`.js`/`.yml`; `tests/release/test_doc_consistency.py`
  (303 checks) and the full `tests/release/*.py` + `tests/repro/test_*.py` +
  `tests/privacy-regression/*.py` + `tests/phase0/*.py` + `tests/phase1/*.py`
  gate suite green before and after removal.

## ADR-0031a — Re-pin to Firefox 162.0; settings layer re-swept against source; no build yet (2026-12-10)

- **Date:** 2026-12-10
- **Context:** `main` pinned Firefox 156.0 (released 2026-09-15). On 2026-12-10
  `https://product-details.mozilla.org/1.0/firefox_versions.json` reported
  `LATEST_FIREFOX_VERSION` 162.0, `LAST_RELEASE_DATE` 2026-12-08; the release
  history lists 156.0.1, 157.0(.1), 158.0(.1), 159.0(.1), 160.0(.1), 161.0(.1)
  and 162.0 after the pin. Mozilla's known-vulnerabilities page lists eleven
  desktop advisories for those releases — MFSA 2026-97 (157, high), -104
  (157.0.1, moderate), -106 (158, high), -111 (158.0.1, high), -118 (159, high),
  -123 (159.0.1, high), -125 (160, high), -130 (160.0.1, high), -131 (161,
  high), -139 (161.0.1, high), -136 (162, high). (MFSA 2026-116 is Firefox for
  Android 158.0.2 and does not apply.) The pin-currency gate
  (`ci/mfsa-track.sh --check-pin`) was therefore failing on `main`.
- **Decisions:**
  1. **Baseline = 162.0**, the latest stable, with no dot release published yet.
     An older line (e.g. 161.0.1) would knowingly omit MFSA 2026-136, and the
     ESR line is a different product decision (ADR-0001). `VERSION` is
     `162.0-1`.
  2. **Trust mechanism unchanged.** Mozilla's `KEY` file for 162.0 carries the
     same primary `14F26682D0916CDD81E37B6D61B7B526D98F0353` and the same active
     signing subkey `827E658608679618CD349F93678E455D76767AA3` (created
     2026-08-06, expires 2028-08-05) that signed the previous pin. No key
     rotation, so `MOZ_RELEASE_KEY_FPR` / `DEFAULT_EXPECTED_KEY_FPRS` and
     `pin-signer.sh` are untouched. The repository still stores no tarball
     digest: the digest is taken from the signed `SHA256SUMS` at fetch time,
     which is the existing design (ADR-0026).
  3. **Patch refresh, not patch rewrite.** Only
     `privacy/0001-remove-default-telemetry-endpoints.patch` needed work: the
     trailing context line of its first hunk (`toolkit.telemetry.debugSlowSql`)
     was deleted upstream, and `--fuzz=0` correctly rejected the hunk. The
     changed lines are byte-identical; only context and line numbers moved. All
     four patches now apply with no fuzz and no offset. `apply-patches.sh`
     itself was not changed: it was exercised against a rejecting hunk, a
     fuzz-only hunk and an already-applied patch and exits non-zero on each.
  4. **Dead prefs are removed, not kept "just in case".** Six names
     `openbook.cfg` locked do not exist in 162.0
     (`browser.partnerlink.attributionURL`,
     `extensions.webcompat-reporter.enabled`,
     `extensions.webcompat-reporter.newIssueEndpoint`,
     `toolkit.coverage.endpoint.base`, `toolkit.coverage.opt-out`,
     `toolkit.telemetry.updatePing.enabled`). Consistent with the 156 re-pin
     (finding P-d), a lock on a pref the browser does not implement is removed
     and the name is recorded as dead (`DEAD_IN_162`) so it cannot be re-added.
     `toolkit.telemetry.updatePing.enabled` is the judgment call: the string
     still appears once in `TelemetryUtils.sys.mjs` as a constant, but its
     declaration and its only consumer (`UpdatePing.sys.mjs`) are gone, so
     nothing reads it.
  5. **New AI surfaces are pinned explicitly even though they were already
     blocked.** 162.0 adds `browser.ai.control.speechRecognition` and
     `browser.ai.control.generatedWidgets`. Both resolve to the locked
     `browser.ai.control.default` = `"blocked"` when left at `"default"`
     (verified in `dom/media/webspeech/recognition/SpeechRecognition.cpp` and
     `browser/components/widgets/GeneratedWidgetsFeature.sys.mjs`), so invariant
     5 held across the jump without any change. They are now locked by name,
     together with the underlying feature prefs
     (`media.webspeech.recognition.enable`, which upstream flipped from false to
     true on desktop, `browser.widgets.generated.enabled` and
     `browser.widgets.generated.endpoint`), matching how every other AI feature
     is handled. Cost, stated plainly: the Web Speech recognition API is
     unavailable to web pages.
  6. **Not added, deliberately.** New or changed 162.0 prefs that are gated by a
     control already locked off were left alone rather than accumulating locks
     that prove nothing: the `browser.smartwindow.*` sub-features that now
     default true (gated by `browser.smartwindow.enabled` and the Smart Window
     AI control), `browser.ml.llama.hwInference` (gated by `browser.ml.enable`),
     the `extensions.formautofill.useml.*` family, the new-tab widget family
     (the new tab page is replaced by the proxy-manager extension), the
     `telemetry.fog.*` additions (all default off), and
     `network.http.akamai_waf_telemetry.enabled` (records a local Glean counter
     from response headers; makes no request of its own). These are listed in
     the pull request for review; whether any deserves a lock is a judgment a
     running 162.0 browser should inform.
  7. **The built-browser evidence is not carried forward.** Everything observed
     on the 156.0 candidate (egress capture, add-on activation, locked prefs,
     built-browser pref sweep) stays recorded as what it is. Docs that named the
     pin now name 162.0 and say that no 162.0 build exists; the stale-pin doc
     gate forbids naming 156.0 in user-facing docs from here on.
     `release/evidence-manifest.json` still describes the 156.0 candidate and
     was not edited in this change.
  8. **Build image Rust 1.90.0 -> 1.95.0** (`MINIMUM_RUST_VERSION` in the 162.0
     tree; `rust.configure` rejects older). Changed from source evidence; the
     images have not been rebuilt. The experimental workflow's separate 1.90.0
     pin for the native hosts is left as it is (it builds the Rust hosts, not
     Firefox) and is no longer "the same compiler as the build image".
- **Evidence:** `build/scripts/fetch-verify-upstream.sh` on 162.0 (exit 0;
  `firefox-162.0.source.tar.xz`, 822,339,352 bytes, SHA-256
  `a153aa09209517df35a7adf2c74a2b91d10f0a7f39603387e6cd926c3074d635`; SHA-512
  from the signed `SHA512SUMS` also matched, and the tarball's own detached
  signature verified against the same key); `build/scripts/apply-patches.sh` on
  the pristine 162.0 tree (4/4 applied, exit 0, no offsets);
  `OPENBOOK_UPSTREAM_SRC=<162.0> python3 tests/release/test_patch_scope.py`
  (39 checks); source-tree pref sweep (173 names: 152 declared, 21
  runtime-referenced, 0 dead); all 35 `policies.json` top-level keys present in
  the 162.0 `policies-schema.json` with a handler in `Policies.sys.mjs`;
  `ci/mfsa-track.sh --check-pin` PASS.

## ADR-0031b — AI settings: verified grant revocation and a commit-then-prune permission transaction (2026-12-10)

- **Original behavior (reproduced on b660a8d):** `pruneStaleOrigins()` ignored
  the boolean returned by `permissions.remove()` and swallowed every
  exception, so "Forget saved settings" printed "Host access revoked" whenever
  the record was deleted, whatever Firefox held. Switching provider A -> B
  pruned A's grant right after B's request was granted and before B's
  `storage.local.set`; a failed write then pruned *everything* and printed
  "Nothing was changed" while A's record remained on disk without its grant.
- **Decision:** all grant changes go through `src/grants.ts`, which verifies
  against `permissions.getAll()` and returns one of `revoked | nothing |
  still-granted | unknown`; only the first two may be reported as done.
  Forget reports record deletion and revocation independently and shows a
  "Retry revoking host access" control that recomputes what the persisted
  settings need, so it works after the record is gone and after a page
  reopen (the page audits grants on open). Enabling a provider is ordered
  request(new origin) -> commit settings -> prune obsolete; a failed commit
  releases only origins this attempt acquired, and if the prior grant state
  was unreadable nothing is released on a guess. A denied request, a
  non-allowlisted host and a thrown request now change nothing (they
  previously persisted an *off* record and revoked everything).
  Disabling is deliberately unchanged in order (revoke first, then write):
  if the write fails the assistant fails closed, and the message now says so.
- **Rejected:** prune-then-save (the bug); a try/catch around the old helper
  (still unverified); revoking "anything not in the old record" on failure
  (breaks A when B and A share an origin).
- **Verification level:** real `settings.ts`/`grants.ts` against the fake
  `browser` in `nodetests/harness.ts`, not a Firefox runtime.

## ADR-0032 — AI settings: session-only API key via storage.session, explicit key-storage choice (2026-12-10)

- **Original behavior:** the BYOK API key was always stored in plain text in
  `storage.local`; the settings page disclosed it but offered no alternative.
- **Decision:** add a saved preference `keyStorage: "session" | "remember"`
  (default `session` for new setups). Session keys live only in
  `browser.storage.session` under `assistantSessionApiKey`; `toStoredSettings`
  strips the key from the persisted record in session mode, and `saveSettings`
  orders the writes so no failure leaves the key somewhere the user did not
  choose (session: store key, then record, restore on failure; remember: record,
  then drop the session copy). If `storage.session` is missing, session mode is
  refused, never downgraded to `storage.local`. Legacy records that hold a key
  migrate as `remember` (no silent move or drop); a legacy record with no key
  gets `session`. The schema stays at v2 (additive field), so a rollback to an
  older build still reads the record and fails closed without a key.
  Disabling the assistant discards a session key (least retention). The page
  shows the saved preference and whether a key is currently held as separate
  facts.
- **Verified in a real runtime (Firefox 162.0, MV2 temporary add-on):**
  `storage.session` exists; the key is absent from `storage.local` and from every
  profile file after shutdown; present after reopening the page; absent after
  extension reload, disable/enable and browser restart; remember survives a
  restart; switching remember -> session removes it from `storage.local`.
  Firefox binary was fetched over the session proxy and not signature-verified;
  it is a throwaway probe, not a build input.
- **Rejected:** encrypting the remembered key with a key held in the same
  profile (no real protection); a silent fallback to `storage.local`; moving
  legacy keys to session without asking.

## ADR-0033 — English and Spanish localization of first-party extension UI (2026-12-10)

- **Original behavior:** welcome, popup and AI settings strings were hard-coded
  English literals in HTML and TypeScript.
- **Decision:** use the WebExtension mechanism only: `_locales/{en,es}/messages.json`
  with `default_locale: "en"`, resolved by `browser.i18n.getMessage`. A small
  `src/i18n.ts` per extension applies `data-i18n` / `data-i18n-attr` to static
  markup and builds `<code>`/`<strong>` fragments as DOM nodes (no innerHTML). A
  missing key renders the key itself, so a gap is visible in tests rather than
  blank. Placeholders are positional and validated at generation time.
- **Privacy-bearing terms** (browser-local proxy, connection blocked, send page
  content, remember this key, use for this session, permission still granted) are
  kept as distinct phrases in both languages. Saved preference, granted
  permission and observed runtime state keep separate wording and separate
  elements; no string merges them.
- **Packaging:** `build/scripts/package-components.sh` ships `_locales/*` and
  fails if the default-locale catalog is missing or invalid JSON.
- **Deployment fact:** Spanish is shown only when the browser UI locale resolves
  to es (es-ES language pack or `intl.locale.requested`). Without a language
  pack Firefox stays en-US and extensions stay English.
- **Sidebar (integration branch, stacked on the streaming PR):** sidebar.html and
  sidebar.ts now use the same mechanism, including the stream-ending states.
  Only the full-stop success label (`sb_done`) means the provider finished;
  interrupted, timed-out, cancelled and failed each keep a distinct string.
  Provider-originated error text inside "Request failed" stays as the provider
  layer produced it.
- **Deferred:** proxy-manager options and home pages, background-originated
  error strings and `provider.label` values. These remain English.
- **Verified:** node tests with a Firefox-faithful getMessage fake (lookup,
  placeholders, fallback); real Firefox 162.0 render of welcome, popup and AI
  settings in en and es at 1000 and 360 px (lang, title, no raw keys, no
  overflow) with screenshots reviewed. Not verified on an installed OpenBook build.

## AI sidebar — a response is finished only when the provider says so; framing is independent of read boundaries (2026-12-10)

- **Date:** 2026-12-10
- **Context:** Two reviewed defects in `extensions/ai-sidebar`, plus two found
  while reproducing them against the built pages.
  1. *Interrupted responses.* Both providers returned normally when the body
     ended, whatever had been received. A stream that delivered one text frame
     and then disconnected was therefore shown as “Done.” — and offered for
     copying — exactly like a finished answer.
  2. *Chunk-boundary dependence.* The buffer limit was checked on everything a
     read appended, before the complete frames in it were consumed. The same
     bytes passed when delivered a frame at a time and failed with “buffer
     exceeded … without a line delimiter” when delivered in one read (BYOK:
     1,000 frames of 1,024 characters).
  3. *Found:* the providers stored `fetch` in a field and called it as
     `this.fetchImpl(...)`. The platform `fetch` rejects any receiver but the
     global object (“Illegal invocation”), so with the default `fetch` no
     request could be issued from a real page at all; every existing test
     injected an arrow function, which has no receiver to check.
  4. *Found (accessibility, component-level):* the confirmation dialog had no
     accessible name, did not take focus, did not contain Tab, ignored Escape
     and dropped focus on close; pressing Stop from the keyboard dropped focus
     to `<body>`; and the proxy popup said nothing at all when the background
     refused a command.
- **Decisions:**
  1. **One terminal signal per wire format.** Ollama: the final object's
     `"done": true`. OpenAI-compatible SSE: the `data: [DONE]` line.
     `finish_reason` is deliberately *not* accepted as completion: it reports
     why the model stopped, arrives on a content chunk and may be followed by
     more chunks, so treating it as the end would reintroduce a “Done.” that the
     transport never confirmed. Cost, accepted: an endpoint that omits `[DONE]`
     is labelled interrupted even when its text is whole. Whether every host on
     the BYOK allowlist sends `[DONE]` has **not** been verified against the
     real services (no provider credentials are used in this repository's
     tests); if one does not, the fix is a per-host decision, not a silent
     relaxation here.
  2. **Endings are a typed error, not a return value.** A provider stream
     returns normally only after its terminal signal; otherwise it throws
     `StreamError` with `kind` ∈ `interrupted | cancelled | timeout |
     provider-error | limit`. Throwing (rather than yielding a status object)
     keeps the `AsyncIterable<string>` contract and makes it impossible for a
     consumer to finish a `for await` loop without noticing. Text already
     yielded is partial output: the sidebar keeps it on screen, labels it
     incomplete, and offers the copy action only for a completed response.
  3. **Limits apply to frames.** Complete frames are consumed incrementally;
     the per-frame limit (UTF-16 code units; unchanged values) applies to each
     complete frame and to the unfinished remainder, with distinct messages.
     The total-output cap (UTF-8 bytes; unchanged values), cancellation and
     reader cleanup are kept. The decoder is flushed at end of input so a
     truncated multibyte character is not silently dropped.
  4. **One loop, not two.** The Ollama and BYOK read loops were copies and had
     both defects; they are now a single `streamCompletion()` in
     `providers/streaming.ts`, with only the per-format frame parser left in
     each provider.
  5. **`fetch` is called detached.**
- **Compatibility:** `Provider.complete()` keeps its signature. Callers that
  relied on a truncated stream returning normally now receive a `StreamError`
  after the same pieces. Error messages for non-2xx responses and for the
  total-output and undelimited-input limits keep their wording; the per-frame
  limit has a new message. Four existing test fixtures that served a body with
  no terminal signal were updated to end their stream properly (two) or to
  assert the interruption explicitly while keeping their original assertions
  (two); no assertion was removed.
- **Evidence and its limits:** provider behaviour is covered by Jest
  (`stream-completion`, `chunk-boundaries`, `fetch-binding`) and the sidebar by
  `node:test` suites that drive the real page controllers. The accessibility
  work was additionally observed in Chromium against the built pages with a
  stubbed WebExtension API and a local mock model. That is **component-level
  evidence only**: nothing here was run in an installed OpenBook/Firefox build
  or with a screen reader, and the `ai-provider-integration` acceptance gate
  remains blocked on that.
- **Not changed:** the response box remains a live region that receives one
  mutation per chunk (screen-reader verbosity unmeasured); `finish_reason:
  "length"` followed by `[DONE]` is still shown as “Done.”; settings/proxy form
  errors are announced but do not move focus to, or mark, the offending field;
  the proxy *options* page announces a refused kill-switch change but leaves
  the checkbox showing the unapplied value.

## ADR-0034 — Proxy manager: saved kill switch survives reload, mutations wait for the initial load, private windows covered (2026-12-11)

- **Origin:** a ten-angle review of `c3631cd` (findings 1, 2, 5 and F4). Each
  item below was reproduced or confirmed against source before it was changed,
  and each has a test that fails on the previous code.
- **Kill switch under "normal" (finding 1).** `parseStoredState` forced
  `killSwitch = false` for `connectionChoice: "normal"`, discarding a saved
  `killSwitch: true` that `setKillSwitch` had durably written. After a restart
  the no-proxy kill switch (block everything) became plain direct browsing.
  Decision: an explicit stored boolean is honoured; only a legacy record with
  no `killSwitch` key still means direct. The alternative (reject
  `setKillSwitch` while normal) was not chosen because the popup and options
  page already offer the control in that state and the routing code already
  blocks on it.
- **Startup race (F2, F3).** A popup message or a WebRTC drift event that
  arrived before the first storage read completed reduced over the fail-closed
  default and replaced the saved proxy configuration, and the real read was then
  discarded as stale. Decision: `commit()` and `persistDerived()` await the
  initial load before reducing. The in-memory revocation in the drift handler
  is unchanged and still synchronous, so traffic stays blocked while the read
  is pending. Consequence: a mutation sent during startup now completes only
  after the read does (a hung read delays it; it fails closed meanwhile).
  `txnstaleread.nodetest.ts` previously asserted that a choice made during the
  read completes immediately and wins over the late read; it now asserts the
  same outcome (the newer choice wins, nothing is written ahead of the load)
  through ordering instead of discarding. The guarantee was kept, not weakened.
- **Probe against a stale view (F4).** `setProxy` bumps the configuration epoch
  synchronously but its commit can queue behind another slow write, so a probe
  in that window used the old proxy's check URL under the new epoch. Decision:
  `runProbe` returns while a proxy change is pending. The guard counts proxy
  changes only, because probes also verify WebRTC enforcement and must keep
  running while an unrelated write is held open (OB6-04); a first version that
  counted every commit broke three `revocation` tests and was narrowed.
- **Private windows (finding 2).** Added `"incognito": "spanning"` to the
  proxy-manager manifest and `private_browsing: true` for it in
  `config/policies/policies.json`, with a static gate
  (`tests/release/test_private_window_coverage.py`). The AI sidebar is
  deliberately not given private-window access. **Not verified in a live
  Firefox:** the gate proves the declarations exist, not that a private window
  is blocked; `tests/acceptance/installed-extension-boundary.md` Step 6 remains
  the live check and needs an installed build.
- **Not done here:** the extensions are still `installation_mode: "allowed"`,
  so a user can disable or remove the proxy manager. Pinning them needs the
  exact Mozilla policy semantics for bundled add-ons (`normal_installed` and
  `force_installed` require an install URL), which could not be checked offline.


## ADR-0035 — Release integrity: a signed package seal over the final archive, strict promotion, root-readable debs (2026-12-11)

- **Origin:** ten-angle review of `c3631cd`, findings 3 and 4 (angle 4 F1-F6).
  Defects reproduced before the change; each has a test that fails on the old code.
- **Tar identity bound two files, not the package.** ADR-0027 binds the stripped
  launcher and `libxul.so` by GNU build-id because `mach package` strips them and
  packs prefs into `omni.ja`, so the pre-package seal cannot match the shipped
  archive. A build-id is a note copied into any ELF: a repack with the same
  build-id but different code, plus extra `.so`, prefs and executables, passed.
  Decision: a second **package seal** (`build_provenance.py --seal-package`)
  inventories EVERY member of the final archive (type, size, sha256, mode, link
  target), is pinned to the sha256 of the attestation it was cut from, and is
  signed by the release key. `package_manifest.py --release` requires it,
  authenticates seal and attestation itself with the isolated-keyring `gpgv` +
  `pin-signer.sh` path, and diffs the archive against the seal in both
  directions (missing, extra, changed; modes directional). The build-id check
  stays as a cross-check. The bare `--provenance-verified` flag is removed: any
  caller could pass it. The manifest revision is now derived from the verified
  attestation and a contradicting `--source-revision` is refused.
- **Two-step release.** `package.sh` builds the archive and the seal, then exits 7
  until `${archive}.packageseal.json.asc` exists (sign it with `sign.sh`, keys on
  the owner's hardware), then `package_manifest.py --release` produces the
  manifest. The archive must not be rebuilt between the steps. **Unproven end to
  end:** the producing side was tested against synthetic archives and a throwaway
  key; the first run on a real `mach package` output happens on the build host.
- **Acceptance gate trusted an unsigned descriptor.** `candidate-acceptance.sh`
  checked two booleans in a descriptor anyone can write. It now takes
  `--package-seal` and `--build-provenance`, re-verifies the archive against the
  seal and both signatures itself, and requires the descriptor revision to equal
  the signed attestation's. Without them the gate is BLOCKED, never PASS. It also
  passes the attestation to `verify_payload.py`.
- **Promotion evaluator.** Refuses empty or missing `gates`, a rule with empty
  `allowed_kinds`, any status other than exactly `PASS`, a missing `--version`,
  and evidence whose `source_revision` is absent or differs from the
  descriptor's. Duplicate evidence for one gate now also disagrees on `kind`.
  `promote.sh` passes `VERSION`; the acceptance gate writes the revision.
- **Hardlinks.** Targets resolve from the archive root and must name a regular
  file inside it; previously a hardlink to `etc/shadow` resolved relative to its
  own directory and passed.
- **Debs.** `package.sh` now sets `umask 022` and `chmod -R u+rwX,go+rX,go-w`
  (a restrictive builder umask produced a 0700 `/usr/bin`), and
  `verify_deb_listing.py` asserts owners and modes on the deb that ships.
- **Test gaps closed:** `status` values other than PASS, `verify_seal` hash
  comparison (same size and mode, different bytes), XPI `gecko.id`, and the
  `pin-signer.sh` VALIDSIG count (asserted by reason, since a later parse also
  rejected the input and hid a weakened count). Each was re-mutated and killed.
- **Not done here:** the apt-side `pin-signer` primary-prefix cases and any change
  to the `.deb` manifest path beyond the permission assertion; `promote_candidate.py`
  still trusts descriptor fields it can recompute only when the archive is present.

## ADR-0036 — Supply chain: pinned signer is not overridable by environment, clean extraction, verified-upstream record, exact-context patches (2026-12-11)

- **Origin:** ten-angle review of `c3631cd`, angle 3 (SI-1 to SI-5). Each item
  has a test that fails on the previous scripts.
- **Signer pin (SI-4).** `OPENBOOK_EXPECTED_KEY_FPRS` replaced the pinned Mozilla
  fingerprint whenever it was set, so a stray CI variable re-rooted source trust.
  It is now honoured only with `--allow-key-rotation`; set without the flag the
  script exits 2, and a rotation is recorded in the verified record and warned
  about. `docs/DECISIONS.md` must record any real rotation before a release.
- **Dirty destination (SI-2).** The tarball was extracted over whatever already
  sat in the destination, and the script then reported "Verified". It now
  extracts into a fresh staging directory, requires exactly one safe top-level
  directory, replaces any existing tree, and removes the staging directory.
  Consequence: re-running the fetch discards applied patches; run
  `apply-patches.sh` again afterwards.
- **Verified record (SI-1).** `build.sh` took the upstream digest from
  `OPENBOOK_UPSTREAM_SHA256`, so a release attestation depended on a variable
  nobody verified. `fetch-verify-upstream.sh` now writes
  `.openbook-verified.json` (tarball digest, `SHA256SUMS` digest, signer
  fingerprint, rotation flag, extracted directory) atomically and only after the
  signature, pin and checksum all pass, and removes any previous record first.
  `build.sh` reads the digest from the record next to the source directory and
  only if version and directory match; the environment variable is gone.
  A record is evidence about the TARBALL, not about the patched tree; the patch
  receipt in the attestation covers the patches.
- **Patch application (SI-3, SI-5).** In a git tree `git am --3way` fell back to
  a three-way merge when context had drifted, defeating the `--fuzz=0` rule the
  non-git path enforces. It is now `git apply --check` then `git apply`
  (exact context, tree untouched on failure, exit 5). `patches/SERIES` is
  authoritative in both directions: a patch on disk it omits, an entry that is
  absolute or contains `..`, and a duplicate entry all fail with exit 4. The
  earlier decision (line 14, `git am --3way`) is superseded for the git path.
- **Not done here:** hermetic builds (SI-6, SI-7) and a stale-config check need
  the build host; the real Mozilla fetch has not been run from this session
  (the network policy blocks `ftp.mozilla.org`), so the fetch path is tested
  with a local `curl` shim and a throwaway key only.

## ADR-0037 — CI and release workflow: write token isolated from package managers, release provenance gates, no silent skips (2026-12-11)

- **Origin:** ten-angle review of `c3631cd`, angle 7 (CI-01 to CI-06). Each has a
  structural check in `tests/release/test_ci_workflows.py` that fails on the old
  workflows.
- **Token separation (CI-01).** The `assemble` job held `contents: write` while it
  ran `npm ci` and `npm run build`, so any compromised dependency or lifecycle
  script could write to the repository and its releases. `assemble` now has
  `contents: read`, a checkout with `persist-credentials: false`, and installs with
  `npm ci --ignore-scripts` (both extensions still build). Draft-release creation
  moved to a new `publish` job: tag builds only, `environment: release`
  (configure required reviewers on it in repository settings), `contents: write`
  and `actions: read`, no package manager and no repository code. It fetches this
  run's artifact set with `gh run download` rather than a new action, because
  every action here is SHA-pinned and a third pin could not be verified offline,
  then re-checks `SHA256SUMS` before uploading.
- **Release provenance (CI-02).** `verify-version` now fetches full history,
  requires the tag commit to be an ancestor of `origin/main`, and runs
  `ci/mfsa-track.sh --check-pin`, the same hard gate `ci.yml` has, so a pin that
  went stale between merge and tag cannot ship.
- **No silent skips (CI-04).** `test_deb_build.py` and `test_apt_repo.py` printed
  SKIP and exited 0 without `fakeroot`, `dpkg-deb` or `gpg`; with
  `OPENBOOK_REQUIRE_TOOLS=1` (set on both `python-gates` jobs, which now install
  `fakeroot` and `dpkg-dev`) a missing tool is a failure. Local runs without the
  variable keep skipping. Note that `test_deb_build.py` reports 0 checks on a host
  without `fakeroot`; only the CI run exercises it.
- **Concurrency (CI-03).** `cancel-in-progress` applies to pull requests only; a
  push to `main` or a scheduled run is no longer cancelled by the next push.
- **Patch-apply smoke (CI-05).** Also runs on the weekly schedule. It needs the
  `OPENBOOK_UPSTREAM_GPG_KEYRING_B64` secret and fails until it is set; that is
  deliberate, and the owner must add the secret.
- **Gate accounting (CI-06).** `release-gate.sh` printed BLOCKED when it reused an
  already-installed parser it could not verify against the lockfile, yet the run
  could still end green. It now records `blocked=1`.
- **Not done here:** the `release` environment and its reviewers, and the keyring
  secret, are repository settings I cannot create. The new workflow is
  unrun: it is parsed and structurally checked, not executed on a runner.

## ADR-0038 — Egress scenarios, documentation honesty, apt enrollment hardening, deliberate non-changes (2026-12-11)

- **Origin:** ten-angle review of `c3631cd`: angles 5, 8, 9 and 10.
- **Leak scenarios (A5-5).** `returning-profile` created a second NEW profile, so
  services that start only after a first run were never observed. It now launches
  twice against one profile; a new `newtab-and-preferences` scenario opens
  `about:newtab` and `about:preferences`, which an `about:blank` launch never
  touches; `ai-disabled-default` opens `about:addons` so it is no longer the same
  command as the first scenario. `tests/release/test_leak_scenarios.py` checks the
  definitions. They run only on the build host; nothing here observed a browser.
- **Documentation (D1, D2, D4 to D6).** The README said "zero routable flows" while
  the CHANGELOG records five connections, each a security service; the README now
  states the five and what the claim does and does not mean. `THREAT-MODEL.md`
  Phase 2 is marked a design target that is not implemented (the TPM and Secure
  Enclave `probe()` are skeletons). The README says plainly that there is no
  monitored security contact. `release/evidence-manifest.json` is marked STALE
  for 162.0 (it records the 156.0 candidate; the promotion evaluator already
  refuses it for any other revision). A dangling `tests/native/run.sh` reference
  was removed, the stale `known_prefs_156.txt` pointer corrected, and the second
  "ADR-0031" renamed `ADR-0031a` / `ADR-0031b` so the numbering is unambiguous.
- **Apt enrollment (angle 10 F2, F3, F5).** The documented bootstrap and the
  rehearsal now require exactly one key in the downloaded file (`Signed-By`
  trusts every key in the keyring and only the first fingerprint was checked), a
  recommended `/etc/apt/preferences.d/openbook` origin pin is documented, and the
  docs no longer say `--rollback` returns clients to the older version: it changes
  what the repository serves and downgrades nobody.
- **AI sidebar survivors (angle 8).** Added tests that only the boolean `true`
  enables the assistant and counts as egress consent; the truthiness mutant now
  fails.
- **Deliberately NOT changed, and why.**
  - *Egress prefs as `defaultPref` rather than `lockPref` (A5-2).* The cfg
    documents these as user-overridable on purpose (a user who needs OpenH264 can
    re-enable the GMP check). Locking more prefs, blanking discoverystream
    endpoints and choosing a DoH fallback cannot be verified without a running
    Firefox 162 and the egress capture, so they wait for the build-host
    observation instead of being guessed at here.
  - *CLAUDE.md invariant 1 wording (A5-1).* The retained security services
    (Remote Settings, OCSP, DoH) are real first-run connections; whether to amend
    the invariant or add an opt-out is the owner's decision. CLAUDE.md was not
    edited.
  - *BYOK port restriction (AI-3), dropping the key on disable (AI-1), binding the
    key to its host (AI-2), manifest CSP (AI-4).* Low severity; each changes
    user-visible behaviour (self-hosted endpoints on non-default ports, a
    remembered key surviving "disable") and needs a product decision, not a
    silent edit. The grant is already limited to the one endpoint host.
  - *Security contact and release-key publication.* Owner-only: no address or
    fingerprint was invented.

> Numbering note: ADR-0031 to ADR-0033 were each assigned by more than one branch
> merged on 2026-12-10, and ADR-0034 to ADR-0038 above were assigned on `main`
> while the release-enforcement branch was open. That branch's decisions
> therefore start at ADR-0039, and its 162.0 build record, first numbered 0038,
> is ADR-0049. ADR-0047 and ADR-0048 were assigned on the fail-closed branch
> (merged afterwards) and are placed in number order, after ADR-0046.

## ADR-0039 — Promotion enforces the scope manifest's pre-ship gates; the two manifests are cross-checked (2026-12-10)

- **Date:** 2026-12-10
- **Context:** `release/scope-manifest.json` assigns each shipping extension a
  pre-ship acceptance gate — `proxy-live-leak-capture` (proxy-manager) and
  `ai-provider-integration` (ai-sidebar) — both `BLOCKED`. The list
  `build/scripts/promote.sh` actually enforces, `release/mandatory-gates.json`,
  omitted both, and so did the evidence manifest and
  `candidate-acceptance.sh`. Reproduced against the pre-change scripts: a
  candidate whose evidence had no record of either gate, or recorded either as
  `BLOCKED` or `FAIL`, was **approved** (`promote.sh --dry-run`, exit 0). The
  README sentence "retained features ship only after their live acceptance
  gates pass" described no control. Tracing the whole path turned up four more
  ways a non-pass could become an approval: two records for one gate that
  differed only in `kind` (a `unit` PASS filed beside an installed-candidate
  PASS) were accepted, last one winning; a non-record row in `gates` was
  skipped silently; a document of any `manifest_kind` was read as evidence; and
  `make-apt-repo.sh --approval`, the publisher's independent re-check, accepted
  any signed approval listing at least one gate, so an approval issued under an
  older, shorter list still published.
- **Decision:**
  1. Both gates are mandatory, `installed-candidate` only, and each names its
     `scope_component`. All eight existing gates and their `allowed_kinds` are
     unchanged, `signed-update-n-to-n1` included.
  2. **The two manifests are cross-checked, not merged.** A new
     `build/scripts/promotion_policy.py` requires every `acceptance_gates`
     entry of an included scope component to be a mandatory,
     installed-candidate-only gate naming that component, and every mandatory
     gate with a `scope_component` to still be claimed by it. A mismatch
     refuses. Deriving the mandatory list purely from the scope was rejected:
     six of the ten gates (launch, egress, permissions, seal, …) belong to no
     single component, and a derived list has no place to record `why` or
     `allowed_kinds`. The same function is called by the promotion decision, by
     the publisher, by `candidate-acceptance.sh` and by
     `tests/release/test_scope_manifest.py`, so none can hold an older idea of
     what is required.
  3. **Installed-candidate evidence must name its producer and its time.**
     `evidence_rules.installed-candidate` requires `producer ==
     build/scripts/candidate-acceptance.sh` and an `observed_utc`. Like `kind`,
     `producer` is a declared field, not a signature: it stops a unit or
     fixture result being mis-filed as an observation, it does not stop
     forgery. The release key signing the approval is still the trust anchor.
  4. **Freshness.** The repository had no time-based rule: "stale" meant only
     "bound to a different hash". That rule is kept, and the minimal addition
     the schema already supports is made: installed-candidate evidence that is
     undated, dated in the future (beyond 10 minutes of skew), or older than
     `max_age_days` refuses. **30 days** was chosen as one upstream Firefox
     release cycle — a candidate observed longer ago is behind on upstream
     security fixes regardless of what its evidence says. This is a policy
     number in one JSON field; the owner can change it without touching code.
     The clock used is the promoting machine's, never the caller-supplied
     `--approved-utc`, which could otherwise be backdated.
  5. **Every record must pass on its own.** Evidence is no longer merged
     last-writer-wins. Each record offered for a mandatory gate is judged
     separately, across all `--evidence` documents, and records that differ in
     status, kind or hash refuse in either order. Malformed documents and rows
     refuse instead of being skipped. An acceptance document recorded for a
     different candidate refuses as a whole.
  6. **Evidence generation never omits a scope gate.**
     `candidate-acceptance.sh` derives the scope gates from the manifest and
     records each one it has no harness for as `BLOCKED`, by name. It has no
     harness for either today, so it cannot emit a `PASS` for them.
  7. **The publisher derives the required set itself.** `make-apt-repo.sh`
     runs the same cross-check on its own checkout and refuses (exit 8) an
     approval that does not cover every currently mandatory gate with an
     allowed kind. The policy paths are deliberately not arguments there.
  8. `promote.sh` now passes this checkout's `VERSION` to the decision, so the
     descriptor's version is actually compared (the check existed but the
     wrapper never supplied a value).
- **What was not changed, and why:** no gate's real status. Both new gates and
  `signed-update-n-to-n1` remain `BLOCKED` in the scope and evidence manifests;
  the two rows added to `release/evidence-manifest.json` say `NOT RUN` and why.
  `build/scripts/sign.sh --purpose release` can still be run by hand on any
  file — the same command signs build attestations, so it cannot require an
  approval — and publishing the GitHub draft release is a human click. Both are
  now stated as procedural in `docs/PROMOTION.md`, and the checklist no longer
  tells the maintainer to release-sign the browser package before acceptance.
- **Consequence for maintainers:** the installed-candidate rows already in
  `release/evidence-manifest.json` predate the producer/time requirement and
  are historical record, not promotion evidence. Promotion takes the
  candidate's own `<artifact>.acceptance.json`. No tool yet generates the
  `component-gates` record for a candidate hash; it is still written by hand.
- **Evidence:** `tests/release/test_promotion.py` — 191 checks through
  `promote.sh --dry-run`, each refusal matched on its stated reason: each new
  gate absent alone, `BLOCKED`, `FAIL`, `SKIPPED`, `NOT_RUN`, `PARTIAL`; wrong
  artifact; no hash; stale, undated, future-dated, unparsable date; `unit` and
  `fixture-integration` evidence for an installed gate; wrong or missing
  producer; contradictory records in one document and across two; malformed
  documents and rows; drift in each direction; `signed-update-n-to-n1` absent,
  `BLOCKED`, `FAIL`; plus the evidence document a real
  `candidate-acceptance.sh` run writes for an archive with no browser in it.
  Run against the pre-change scripts and policy the same file reports 123
  failures of 191, 53 of them a required refusal that was instead approved
  (exit 0) — each new gate absent, `BLOCKED` and `FAIL` among them. Against the
  pre-change scripts with the corrected policy file it still reports 75
  (freshness, producer, contradictory kinds, malformed rows, drift). `tests/install-upgrade/test_apt_repo.py` adds four publisher
  refusals (an approval omitting either new gate or the signed-update gate, and
  an installed gate filed under `fixture-integration`).
  `tests/release/test_scope_manifest.py` runs the cross-check offline and
  requires each scope gate's evidence row to agree with the component's
  `acceptance_status`.

## ADR-0040 — The pre-fix provenance module is a hash-pinned fixture, so the clean export verifies it without git (2026-12-10)

- **Date:** 2026-12-10
- **Context:** `build/scripts/release-gate.sh --clean` runs the component
  gates in a `git archive` export. `tests/release/test_build_provenance.py`
  reproduces OB6-01/OB6-02 against the implementation that had them, which it
  read from git at test time (`git show 4dd1e17…:build/scripts/build_provenance.py`).
  The export has no `.git`, so the gate failed: `FAIL: pre-fix implementation
  loadable from git`. Three separate facts were involved. (1) **No git
  metadata** in the export — the direct cause. (2) The clone was **not**
  shallow; that was not the cause. (3) Commit `4dd1e17` is **not an ancestor of
  `main`** (GitHub compare: diverged, 94 behind) and is on no branch, so no
  clone of any depth contains it: every checkout, CI's `fetch-depth: 0`
  included, was satisfying this gate by fetching one unreferenced commit from
  the remote at test time. That fetch was `--depth=1`, which silently converted
  a developer's complete clone into a shallow one as a side effect of running a
  test (observed here). The gate also depended on GitHub continuing to serve an
  unreferenced object.
  A second, unrelated `--clean` failure appeared when run as root: `mktemp -d`
  creates the export `0700`, and the launcher gate drops to an unprivileged
  user who then cannot traverse into it (`Permission denied`, 2 of 33 checks).
- **Decision:** commit the pre-fix module as a byte-exact fixture,
  `tests/release/fixtures/build_provenance_pre_fix.py.txt`, and pin it in the
  test to its source commit (`4dd1e17ef80d32e7eb28786476c4d92610556e31`), its
  git blob id (`ca75aa7fa6c189ba7df88c6f8cfb7cbf6d5060b0`) and its SHA-256
  (`3fbba1851dd9…`). A git blob id is a hash of the content, so the test
  recomputes it from the fixture's bytes on every run, with or without a
  repository; the fixture cannot change without failing the gate. Where the
  source commit is in the local object store the test additionally requires
  `git rev-parse 4dd1e17…:build/scripts/build_provenance.py` to equal the
  pinned blob id (`GIT-VERIFIED`); a mismatch fails. Where it is not, the test
  says the cross-check was **NOT RUN** (`HASH-PINNED`) rather than failing or
  staying silent. Under GitHub Actions (detected by the test) and wherever
  `OPENBOOK_PROVENANCE_REQUIRE_GIT=1` is set, the commit is fetched and a
  cross-check that cannot run is a failure, so CI's assertions are a superset
  of what they were without any workflow change. No
  assertion was removed: all defect reproductions run in every mode, and the
  ones that were silently skipped when the module could not be loaded
  (`if old is not None`) now always run. The export directory is made `0755`.
  The `.py.txt` suffix keeps a known-vulnerable historical module from being
  imported, linted or mistaken for live code.
- **Rejected:** shipping `.git` in the export (defeats the purpose of an
  export); having `--clean` fetch history (network in an offline gate, and
  still dependent on an unreferenced remote object); skipping the reproduction
  when history is absent (a silent skip of the assertions that prove the fix).
- **Evidence:** `release-gate.sh --clean` before: `COMPONENT GATES: FAIL`
  (provenance 32 checks / 1 failure; launcher 2 of 33). After: see the pull
  request's verification section for the exact run on the final head.

## ADR-0041 — No private vulnerability-reporting route exists; the files no longer present one (2026-12-10)

- **Date:** 2026-12-10
- **Context:** `security.txt` published `Contact:
  mailto:security@openbook.browser` and a `Canonical:` URL on the same domain.
  The comments beside it said the mailbox was a placeholder nobody reads, but
  RFC 9116 consumers read the field, not the comment, and `docs/SECURITY.md`
  told reporters to "see security.txt for the contact". GitHub private
  vulnerability reporting was checked through the API on 2026-12-10 and is
  disabled. There is therefore no verified private route at all.
- **Decision:** do not invent one. Until the owner establishes a channel, the
  only `Contact` is the policy section that says the route is pending and that
  reports must not be sent to the old mailbox or filed publicly with details.
  `Canonical` is removed because no serving location is verified. `Expires` is
  kept as it was. `tests/release/test_doc_consistency.py` previously required
  the string `openbook.browser` to remain in the file — in effect, required the
  placeholder mailbox to stay — and now requires the opposite: while the
  `TODO-maintainer` marker is present, no mailbox and no `Canonical` may be
  published. `docs/SECURITY.md` also now says which of its release-blocking
  requirements concern capabilities that are UNAVAILABLE in the preview, and
  that the installed-browser proofs of fail-closed routing and the AI boundary
  are BLOCKED promotion gates rather than passed.
- **Owner action required:** enable GitHub private vulnerability reporting
  (repository Settings → Advanced Security → Private vulnerability reporting)
  and/or name a monitored mailbox, then replace the `Contact` and
  re-set `Expires`. Not addressed here: `build/scripts/package.sh` still writes
  the same placeholder address into the `.deb` `Maintainer:` field.

## ADR-0042 — A `.deb` is judged from its recorded `data.tar` metadata, under the same policy as a tarball (2026-12-10)

- **Date:** 2026-12-10
- **Context:** `candidate-acceptance.sh` hands the candidate to
  `verify-release-permissions.sh --archive`, and accepts a `.deb` candidate. The
  verifier opened every archive with `tarfile`, and a `.deb` is an `ar`
  container, so a valid package failed with "cannot read archive … invalid
  header" (exit 3) before a single permission was looked at. The
  `release-permissions-invariant` gate could therefore never pass for the
  package format the apt channel publishes.
- **Decision:** the verifier recognises a Debian package by its `ar` magic and
  reads the `data.tar[.xz|.gz|.bz2|.zst]` member with a standard-library `ar`
  reader. Each tar member's RECORDED owner, mode, type and link target feeds the
  existing inventory model; nothing is extracted, because an unprivileged
  extraction owns every file as the extracting user and proves nothing about
  what dpkg installs as root. The install tree at `usr/lib/openbook` (where
  `package.sh` puts it) is re-rooted and validated by the unchanged tarball
  policy. Because dpkg also installs everything else in the package as root, the
  rest of it (the directories leading to the install tree, the `/usr/bin`
  launcher, the desktop entry, icons) must be root-owned, not
  group/other-writable, without setuid/setgid, and free of special files.
  xz/gzip/bzip2 are decompressed in-process; zstd (the dpkg default on current
  Ubuntu, absent from the standard library before Python 3.14) goes through
  `zstd -dc` or `dpkg-deb --fsys-tarfile`, and a missing tool, a non-zero exit or
  a timeout is reported as "cannot read archive" — never as an empty, passing
  inventory. A malformed container (truncated, wrong first member, zero or two
  `data.tar` members, corrupt stream, data after the first xz stream) exits 3
  with the reason.
- **Not covered:** maintainer scripts and `control.tar` contents are not
  inspected by this gate; `conffiles` handling and `postinst` behaviour belong
  to the install/upgrade tests. Only the `usr/lib/openbook` layout is accepted.

## ADR-0043 — `candidate-acceptance.sh` exits 0 only for a complete pass; BLOCKED has its own status (2026-12-10)

- **Date:** 2026-12-10
- **Context:** the command returned 0 whenever no gate had FAILED. A run in which
  every runtime gate was BLOCKED (no browser binary, no harness, no predecessor)
  therefore exited 0, the same as an accepted candidate. Promotion was not
  fooled — `promote.sh` reads the per-gate records — but any caller looking only
  at the status was. Callers were inspected: no script and no CI workflow invokes
  the command and branches on its status (CI has no browser); the documents and
  one end-to-end test are the only consumers.
- **Decision:** the outcome is decided in one place, `build/scripts/acceptance_report.py`,
  which writes the report first and then returns `0` COMPLETE (every gate PASS),
  `1` FAILED, `4` INCOMPLETE (blocked only), `5` FAILED+INCOMPLETE, `6` report
  not written. The codes are a bit set (1 = failed, 4 = incomplete), so failure
  dominates in the sense that matters to a caller: bit 0 is set whenever a gate
  failed, whatever else is true, and the mixed case stays distinguishable. A
  record with an unknown status counts as failed; an empty record set is
  incomplete. `2` (usage) and `3` (unusable input) are unchanged and produce no
  report, because no gate was evaluated. The report gains `outcome` and
  `exit_code` and is now written by atomic rename (`schema_version` 2).
- **Consequence:** with today's gate list every real run exits 4 or 5 until the
  signed-update and the two extension gates have evidence. That is the intended
  reading.

## ADR-0044 — Acceptance keeps each run's captures and verdicts next to the report, and never deletes an earlier run's (2026-12-10)

- **Date:** 2026-12-10
- **Context:** the egress observer writes its packet captures, verdicts and the
  deliberate-leak collector control under the acceptance work directory.
  `candidate-acceptance.sh` copied only its `logs/` directory and then removed
  the work directory, so an `independent-egress-capture` PASS survived as a log
  line with nothing behind it. The copy began with `rmtree` of the previous
  run's logs, so a failed rerun destroyed the evidence of the run before it, and
  a copy failure was swallowed (`except OSError: pass`), leaving the report
  pointing into a directory that had been deleted, with exit status 0.
- **Decision:** `acceptance_report.py` copies logs and the whole observer output
  to `<archive>.acceptance-evidence/<sha256>/<run id>/`, staged under a
  temporary name and renamed. A run never writes into, or removes, another
  run's directory. The report carries report-relative paths with a SHA-256 per
  file; the run directory carries a `MANIFEST.json` bound to the candidate hash
  and a copy of the report. A failed copy is `evidence.status: NOT-RETAINED`; an
  egress PASS with no verdict, capture or control file kept is `INCOMPLETE`.
  Both set the failed bit of the exit status and are refused by
  `promote_candidate.py` by name. After a FAIL whatever the observer left is
  kept as it is.
- **Not done:** no pruning of old run directories (a captured pcap can be
  large); that is an operator decision. `promote.sh` checks the report's
  statement that evidence was retained; it does not re-hash the files.

## ADR-0045 — `signed-update-n-to-n1` has one producer and one record; a rehearsal can never pass it (2026-12-10)

- **Date:** 2026-12-10
- **Context:** `candidate-acceptance.sh` wrote `signed-update-n-to-n1 = BLOCKED`
  unconditionally. Promotion refuses contradictory records for a gate
  (ADR-0039), so a genuine PASS filed in a second evidence document could never
  be accepted next to the acceptance report: the gate was unpassable by
  construction, and the documented way to record it was to edit
  `release/evidence-manifest.json` by hand. There was also no tool that
  performed the upgrade test, and the documented order (publish N+1 to the
  consumer suite, then test) was circular, because the publisher requires the
  approval the test is a precondition for.
- **Decision:** `build/scripts/signed_update_evidence.py run` performs the test
  with the real apt and dpkg in an isolated root and writes the evidence;
  `validate` (called by `candidate-acceptance.sh --signed-update-evidence`)
  turns it into the gate's single record. Validation checks the manifest kind,
  gate id, evidence kind, producer, candidate SHA-256, age against the existing
  30-day rule, each required case exactly once and PASS, and that the
  predecessor carries a verified signed approval naming its SHA-256. The record
  takes the evidence's observation time, so promotion's freshness rule applies
  to the upgrade test itself. Absent evidence is BLOCKED; a rehearsal or an
  unpublished predecessor is BLOCKED whatever its status field says; rejected
  evidence or a failed case is FAIL. The contradiction rule is unchanged. N+1 is
  tested from a `--dev-channel` staging repository before it is approved.
- **Trust boundary, stated plainly:** the evidence document is not signed. Like
  the acceptance report it is trusted because it is produced on the build host
  by a named tool; the validator makes accidents and stale or misfiled evidence
  fail, it does not make forgery by the operator impossible. The tool verifies
  the predecessor's approval signature; acceptance does not re-verify it.
- **Open, owner decision:** there is no published predecessor (no tags, no
  releases), so the first release cannot pass this gate. The options and their
  consequences are in `docs/UPDATE-CHANNEL.md`; none is chosen here.

## ADR-0046 — The two installed-extension gates have harnesses; a sub-check that could not run blocks its gate (2026-12-11)

- **Context:** ADR-0039 made `proxy-live-leak-capture` and
  `ai-provider-integration` mandatory and had `candidate-acceptance.sh` record
  both `BLOCKED` on every run, because nothing drove the installed extensions.
- **Decision:** two harnesses under `tests/acceptance/`, run by
  `candidate-acceptance.sh` for the gate of the same name:
  `proxy_leak_gate.py` and `ai_provider_gate.py` (shared: `observed_browser.py`,
  `local_fixtures.py`, `gate_common.py`). Each launches the INSTALLED candidate
  (install root mounted read-only, throwaway profile, unprivileged uid, no
  capabilities) in a container whose network namespace is captured by the
  existing `tests/leak/capture` tcpdump sidecar, and drives the extension's own
  pages (`popup.html`, `welcome.html`, `settings.html`, `sidebar.html`) over
  Marionette. The verdict is taken from the packet capture and from the
  fixtures' own logs, not from what the browser reports about itself; where a
  sub-check does rest on a pref or an API read, its text says so.
- **Fixtures only:** a SOCKS5 proxy that dials nothing but the other fixtures and
  can be killed (listener closed, tunnels reset) and restarted; HTTPS origins
  under the reserved `.test` suffix; a UDP STUN sink; an Ollama-shaped mock
  provider on loopback. No real provider, credential or external host. The
  proxy gate's network is a Docker `--internal` bridge; a default route is added
  inside the subject namespace so that off-link packets are emitted and
  captured while the host still drops them. The AI gate's namespace has
  loopback only.
- **HTTPS fixtures:** OpenBook locks HTTPS-Only mode and the extension accepts
  only an `https:` health-check URL, so the origins are HTTPS under a per-run
  throwaway CA that the harness imports into the THROWAWAY profile. The private
  keys stay in a temporary directory and are deleted; only the CA certificate is
  kept as evidence. No shipped pref, policy or extension file is changed.
- **Only the local provider can be mocked:** the assistant's CSP and
  `optional_permissions` admit loopback plus ten real HTTPS hosts. A BYOK
  (OpenAI-compatible) mock would need one of those names, so the BYOK transport
  is NOT covered by this gate; that an unlisted host is refused without a prompt
  is.
- **Positive controls:** every run first proves the observer on raw traffic
  (on-link TCP, off-link TCP, UDP, a resolver query), then launches the same
  browser with protection absent ("Normal browsing") and requires its direct
  connection, its resolver query and a page's STUN binding request to be
  CAPTURED. A control that captured nothing fails; it cannot pass a gate. The AI
  gate's control is a deliberate connection to the mock provider's port.
- **Verdict rule:** FAIL beats BLOCKED beats PASS; no sub-check is BLOCKED.
  A sub-check that could not be exercised is BLOCKED with its prerequisite and
  blocks the gate. Exit 0/1/77. `candidate-acceptance.sh` records PASS only when
  the harness exits 0 AND its `verdict.json` says PASS for this gate and this
  candidate SHA-256; `acceptance_report.py` retains `logs/<gate id>/` and treats
  a PASS with no verdict or no capture retained as incomplete evidence.
  Promotion policy, evidence kinds and the egress gate are unchanged.
- **Prerequisites (otherwise BLOCKED, by name):** Docker with the two
  `openbook-egress-*` images, root, `nsenter`, `ip`, `openssl`. The IPv6 wire
  check additionally needs a host kernel with IPv6 and an IPv6-capable Docker
  network.
- **Not verified:** the IPv6 path of the proxy harness has never executed (the
  only host available has no kernel IPv6), so `ipv6-no-bypass-on-the-wire` is
  BLOCKED there and the code behind it is untested. The assistant panel is
  driven as a tab at its `moz-extension://` URL, not docked in the sidebar. The
  browser's permission doorhanger buttons are clicked from chrome context. A dev
  variant of the candidate with two extension lines patched was used ONLY to
  exercise the harness's passing paths (proxy healthy/loss/recovery; provider
  round trip and confirmation); those runs are not evidence for any candidate.
- **Result on the 162.0 test-key candidate** (SHA-256
  `4723e9f2785c2b13949744e73635419cf4c5c5127ecaeb4a784ae861c5ceb4c3`, built from
  981225d): both gates **FAIL**. Product code was not changed. Observed:
  1. *First-launch start-up window.* A fresh profile started with URLs on the
     command line opened a direct TCP connection to the origin about 2 s after
     launch and sent an OS-resolver query for the page's name; the extension's
     block was in place about 1 s later. Not seen on a restart of the same
     profile.
  2. *DoH bootstrap.* Direct TCP SYNs to `9.9.9.9:443` for several seconds after
     every launch, including a restart whose state was fail-closed.
  3. *The proxy never becomes healthy.* On 162.0
     `privacy.network.peerConnectionEnabled.onChange` fires continuously, the
     extension re-asserts the setting on every event, and
     "WebRTC peer connection control could not be confirmed" never clears: health
     probes reached the SOCKS fixture but the popup stayed Blocked. It fails
     closed, but proxying is unusable, so the loss/recovery sub-checks are
     BLOCKED on this candidate. The enforcement source is unchanged on this
     branch.
  4. *Assistant request fails.* The installed `ai-sidebar` calls `fetch`
     un-bound ("'fetch' called on an object that does not implement interface
     Window"); the mock provider received nothing, so the untrusted-content and
     confirmation-boundary sub-checks are BLOCKED on this candidate. The current
     source calls it detached; a rebuilt candidate is needed to observe it.
  Held on the candidate: off by default with no host permission; no provider
  contact while off or before Allow; an unlisted host refused with no prompt;
  the browser's own prompt on enable, Deny leaving nothing granted, Allow
  granting exactly one loopback origin; revocation on turning off; no WebRTC
  (`RTCPeerConnection` undefined, no UDP) in every protected state.
- **Tests:** `tests/release/test_extension_gate_verdicts.py` (verdict logic and
  fixtures, no browser) and the stub-harness cases in
  `tests/release/test_candidate_acceptance.py`; both run under
  `build/scripts/release-gate.sh`.

## ADR-0047 — Proxy manager: a matching `peerConnectionEnabled` change no longer re-asserts (2026-12-11)

- **Context:** On the built Firefox 162.0 candidate the proxy manager never left
  "Blocked — WebRTC peer connection control could not be confirmed", even with a
  healthy SOCKS fixture. `BrowserSetting.set()` on 162 fires `onChange` when the
  effective value does not change; `WebRtcEnforcement.onDrift` answered a
  matching value with a new `request()`, whose `set()` produced another echo.
  Each request superseded the previous one, so no result was ever recorded.
  It failed closed, but proxying was unusable. Number 0047 follows the numbers
  reserved by the open release-enforcement branch (0038–0046).
- **Decision:** `onDrift` returns without re-asserting when the observed value
  already equals the required one. A diverging value still blocks first and
  re-asserts. The periodic probe-driven re-verification is unchanged.
- **Evidence:** `extensions/proxy-manager/nodetests/enforcement.nodetest.ts`
  models the 162 echo; 2 of its tests fail on the previous code and all 124
  node tests pass with the change. Installed-candidate evidence is recorded in
  the pull request, not here.

## ADR-0048 — Block until chosen, and DNS-over-HTTPS only (2026-12-11)

- **Context:** The `proxy-live-leak-capture` gate, run against a locally built
  162.0 test candidate, failed four sub-checks on two defects.
  1. *Start-up window.* A fresh profile started with URLs on the command line
     made a direct TCP connection to the site and an operating-system resolver
     query about two seconds after launch, before the proxy extension's blocking
     listener existed. Everything the extension enforces starts when the
     extension does.
  2. *DoH around the block.* Firefox's DNS-over-HTTPS channel connected
     directly to `9.9.9.9:443` after every launch, including with the configured
     proxy down and the popup showing "Blocked": the extension is not asked
     about that channel. Separately, `DNSOverHTTPS.Fallback` was `true`
     (`network.trr.mode` 2), so an unreachable resolver meant plaintext DNS to
     whatever resolver the OS had; `release/egress-policy.json` described a
     Quad9 port-53 fallback the browser never implemented.
- **Decision (owner):**
  - **A. Block until chosen.** The browser itself starts every launch offline.
    `openbook.cfg` makes a SOCKS5 endpoint on `127.0.0.1:9` (the discard port;
    nothing listens; names resolved "at the proxy") the default proxy and
    `clearPref`s every proxy preference on every start. Only proxy-manager
    changes it (`src/baseroute.ts`, `browser.proxy.settings`), to
    `proxyType: "none"`, and only for a stored, explicit normal-browsing choice
    — after the choice is durable on first run, after it has been read on later
    starts. In every other state (nothing chosen, proxy mode, kill switch,
    damaged state) it verifies or re-asserts the block. Routing is denied while
    the route read back from the browser is not the one the state calls for.
    The welcome page is shown on any start with no choice made.
  - **B. Strict DoH, proxy DNS.** `DNSOverHTTPS.Fallback: false` and
    `network.trr.mode` 3: no plaintext DNS, ever. With a proxy expected the
    browser-level route stays on the dead end, so the DoH channel has nowhere
    to connect; names are resolved by the proxy (`proxyDNS` / SOCKS remote DNS,
    unchanged). In normal browsing DoH to the pinned resolver is unchanged.
- **Why this mechanism (what was read in the 162.0 source and then observed):**
  - `proxy.onRequest` cannot lift a preference-level proxy:
    `ProxyChannelFilter.createProxyInfoFromData` returns the *default* proxy
    when an extension answers `direct`. Observed: with the block in place and
    the extension answering `direct`, pages failed with `proxyConnectFailure`.
  - Therefore the block must not be `lockPref`: `proxy.settings` writes user
    values, which a lock makes ineffective, and normal browsing could never be
    chosen. It is a default, re-applied each start. AutoConfig runs from
    `Preferences::FinishInitializingUserPrefs`, after `prefs.js` is read, so
    the `clearPref` wins over the value the extension left behind. Observed:
    after a session that ended on `proxyType: "none"`, the next launch read
    `network.proxy.type` 1 before any extension call and sent nothing.
  - `proxy.settings.set()` requires the private-windows permission
    (`ext-proxy.js`); `policies.json` grants it
    (`ExtensionSettings[…].private_browsing: true`). `levelOfControl` reads
    `not_controllable` for the whole setting because `socks_remote_dns` is
    locked, yet `set()` works; the code ignores `levelOfControl` and compares
    the value it reads back.
  - The DoH channel does honour the preference-level proxy. Observed: with the
    block in place no packet went to `9.9.9.9` at start-up, in proxy mode, with
    the proxy down, or after a restart, and the SOCKS fixture logged no CONNECT
    for the resolver. No preference the extension cannot reach was needed.
  - Rejected: switching `network.trr.mode` per mode (no extension API sets it);
    routing DoH through the user's proxy via `proxy.settings` (traffic the
    extension never sees would then follow an unverified proxy); a locked
    block plus `proxy.onRequest` (cannot express `direct`, above).
- **Consequences (user-visible):**
  - A new profile loads nothing and sends nothing — including Remote Settings
    and revocation fetches — until a mode is chosen.
  - If the DoH resolver is unreachable (captive portal, filtered network),
    pages fail with a DNS error. There is no automatic fallback; the user can
    change or disable DoH in Settings, knowingly.
  - Disabling or removing proxy-manager leaves the browser offline.
  - Proxy settings typed into Firefox's *Network Settings* are reset at the
    next start. The proxy is configured in OpenBook Proxy.
  - In proxy mode a proxy given by **hostname** cannot be resolved (no direct
    DoH, no plaintext DNS). Use an IP address. This follows from the decision;
    the options page does not yet say so or reject a hostname.
  - A normal-mode profile's pages requested in the first moments of a start
    hit the block; once the route is open the extension loads them again (the
    top-level URLs it refused itself, and web tabs showing the proxy error).
    The same is done after the first choice on a new profile.
- **Limits:**
  - The block is a default the extension may change, so anything with the same
    privileges (another extension granted `proxy` and private-window access,
    local software editing the profile mid-session) can change it too. It
    closes the start-up window and the extension-absent case; it is not a
    boundary against code already running in the profile. The extension
    re-verifies the route on its 15-second timer, not continuously.
  - Loopback destinations are not sent through the block
    (`network.proxy.allow_hijacking_localhost` is left at its default), by
    design: nothing leaves the machine, and the local AI provider and
    automation need loopback.
  - The launch-only scenarios of the independent egress capture now observe a
    browser that sends nothing (classified as mode `unconfigured`: any packet
    fails). They no longer exercise normal-mode background egress; that needs
    the browser driven through the welcome page and is listed as not run
    (`tests/leak/capture/scenarios.py`).
- **Evidence:** unit level — `nodetests/baseroute*.nodetest.ts` (lift only
  after a durable choice, kept in every protected state, re-blocked before a
  protecting change, unverifiable lift reported and denied, restart),
  `tests/privacy-regression/test_autoconfig_hardening.py` and
  `test_policy_cfg_agreement.py` (block is default, cleared each start, not
  locked; mode 3 on both layers; the private-windows grant),
  `tests/leak/test_egress_classifier.py` (no fallback resolver; nothing
  allowed before a choice; direct DoH in a proxy mode prohibited).
  Installed-candidate evidence is recorded in the pull request, not here.

## ADR-0049 — First 162.0 build: two harness defects fixed, candidate recorded, not promotable (2026-12-11)

- **Context:** ADR-0031a re-pinned to 162.0 without a build. The tree was then
  built and packaged on a 4-core container host (no KVM, no IPv6 in the kernel)
  with `build/scripts/build.sh --target linux-x64` and
  `build/scripts/package.sh --format tar.xz`, the attestation signed with a
  DISPOSABLE test key. This record was first numbered 0038 on the
  release-enforcement branch; `main` assigned ADR-0038 to another decision before
  the branch merged, so it is ADR-0049 here. Its content is unchanged.
- **Decision 1:** `tests/acceptance/marionette_probe.py` passes the chrome-context
  opt-in as `MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1`. On the built 162.0 the
  `-remote-allow-system-access` flag is not honoured and the probe failed with
  "System access is required". Probe-launch only; no shipped file changes.
- **Decision 2:** `build/scripts/sign.sh` writes no `.sha256` sidecar when the
  artifact is `openbook-build-provenance.json`. The sidecar landed inside the
  sealed tree and `build_provenance.py --verify` (correctly) refused it as an
  uncovered member, so the documented build → sign → package sequence could not
  complete. The seal and its exclusion list are unchanged.
- **Evidence (this candidate only):** `openbook-162.0.en-US.linux-x86_64.tar.xz`,
  86,824,024 bytes, SHA-256
  `4723e9f2785c2b13949744e73635419cf4c5c5127ecaeb4a784ae861c5ceb4c3`, BuildID
  20261210211330. With this branch's release-enforcement changes merged locally,
  `candidate-acceptance.sh` exited 5: permissions, identity/seal, launch, runtime
  hardening (37/37) and extension activation PASS; independent-egress-capture
  FAIL (the observer's control could not demonstrate IPv6 capture on a kernel
  without IPv6, so no browser verdict was issued); signed-update,
  ai-provider-integration and proxy-live-leak-capture BLOCKED.
- **Status:** test-key candidate, NOT promotable. A release build needs the
  maintainer key and a host with IPv6 and a disposable VM.

## ADR-0050 — Reconciling release enforcement (ADR-0039 to 0046) with the package seal and strict promotion (ADR-0035) (2026-12-11)

- **Context:** ADR-0035 on `main` and ADR-0039/0042/0043 on the
  release-enforcement branch changed the same files for overlapping reasons.
  Both sets of refusals are kept; where both fixed one defect there is now one
  mechanism, not two.
- **Promotion evaluator.** `promote_candidate.py` keeps the per-record design of
  ADR-0039 (every record judged on its own, contradictory records refuse) and
  gains ADR-0035's source-revision rule as a per-document refusal: an evidence
  document whose `source_revision` is absent, not a string, or not the
  descriptor's refuses, for every `--evidence` document. ADR-0035's `NON_PASS`
  removal is kept (the test is `status != "PASS"`). ADR-0035's two in-evaluator
  checks for an empty policy and an empty `allowed_kinds` are not repeated:
  `promotion_policy.required_gates()` already refuses both for every consumer,
  and the ADR-0035 test cases for them were ported and pass against it.
  `promote.sh` passes `--version` once.
- **Acceptance report.** `acceptance_report.py` (ADR-0043) replaced the inline
  report writer that ADR-0035 edited, so it now takes `--descriptor` and writes
  `source_revision`. A run with no descriptor records an empty revision and is
  therefore not promotable.
- **Package identity gate.** ADR-0035's seal and signature re-verification is
  unchanged. As implemented it records `FAIL`, not `BLOCKED`, when a descriptor
  is given without `--package-seal`/`--build-provenance`; `BLOCKED` is the
  no-descriptor case. `docs/RELEASE-CHECKLIST.md` now says so.
  `tests/release/test_candidate_acceptance.py` seals its synthetic archive and
  signs with a disposable key, and asserts each way of lacking a valid seal.
- **Correction after the first real candidate (supersedes one sentence of
  ADR-0035).** ADR-0035 had the acceptance gate pass the attestation to
  `verify_payload.py`. With `--build-provenance` that script runs
  `build_provenance.verify_tree()` on the unpacked candidate, i.e. compares the
  PACKAGED tree with the attestation's seal of the build-output tree. `mach
  package` strips the launcher and `libxul.so` and does not ship the build
  by-products, so on the real 162.0 archive (SHA-256 `a425de6a…4697`) the gate
  recorded FAIL with about 9,000 "sealed member MISSING" and "sha256 … !=
  attested" lines although the archive matched its signed package seal exactly.
  The fixtures passed only because their packaged tree equalled their sealed
  tree. The gate no longer passes the attestation to `verify_payload.py`. No
  working binding is lost: the archive is bound to the attestation by the
  signed package seal (pinned to the attestation's sha256), which the gate
  still verifies member for member, with both signatures and the revision. The
  one check that comparison also made and that can hold for a package, that the
  attestation is of this OpenBook version and upstream, moved into the seal
  check. **Not added:** the GNU build-id cross-check of the two stripped
  binaries, which `package_manifest.py --release` performs at packaging time,
  is still not repeated by the acceptance gate (it was not before ADR-0035
  either). `tests/release/test_candidate_acceptance.py` now builds attestations
  with the real `seal_tree()` over a build-output tree that differs from the
  package as a real one does, and its `verify_payload.py` stand-in runs the real
  `verify_tree()` when handed an attestation, so this regression fails the test.
- **Debs.** ADR-0035 and ADR-0042 both touch `.deb` permissions and both are
  kept, because neither covers the other. `verify_deb_listing.py` (ADR-0035) is
  run by `package.sh` on the package it just built and is the only check that a
  normal user can read and traverse it (the 0700 `/usr/bin` defect).
  `verify-release-permissions.sh --archive` on `data.tar` metadata (ADR-0042) is
  what lets the acceptance gate judge a `.deb` candidate at all, under the full
  install-tree policy. ADR-0035's hardlink rule (targets resolve from the
  archive root and must name a regular file that is shipped) lives in the shared
  inventory validator. ADR-0042 re-roots a `.deb`'s install tree before applying
  that validator, so hardlink targets inside the tree are now re-rooted with it,
  and a hardlink elsewhere in the package must name a regular file the package
  ships. Without this the merged rule rejected every hardlink in a `.deb`
  install tree, and one outside it was still resolved from its own directory.
- **Evidence manifest.** `release/evidence-manifest.json` keeps `main`'s
  `currency: STALE` marker and this branch's two BLOCKED extension rows. No
  status was changed to PASS.

## ADR-0051 — A manual hosted-runner build-and-accept workflow, for evidence only; narrow amendment of ADR-0020 (2026-12-11)

- **Context:** ADR-0020 (2026-06-09) treats GitHub-hosted runners as suitable
  for static checks only and requires a self-hosted pool (≥16 GB RAM, ≥50 GB
  free disk) for full builds. No such pool exists, and the repository owner has
  no larger hosted runners. The one host that has built 162.0 (ADR-0049) is a
  4-core, 15 GB container whose kernel has no IPv6, so on every candidate
  `independent-egress-capture` FAILs (the observer's negative control cannot
  show an IPv6 packet) and `proxy-live-leak-capture` is BLOCKED (sub-check
  `ipv6-no-bypass-on-the-wire`). Those two gates have never had a host on which
  they could produce evidence.
- **Observation (2026-12-11):** on that 4-core / 15 GB host the full 162.0
  build completed with `OPENBOOK_BUILD_JOBS=4` and `--disable-debug-symbols`
  (already in `build/mozconfig/mozconfig.linux-x64`): about 47 minutes of
  compile, 9.9 GB for source plus objdir after the build, 2.9 GB of bootstrapped
  toolchains, 0.8 GB for the source tarball. ADR-0020's "proven impossible —
  insufficient resources" was written before that configuration existed; the
  resource figures it requires are more than this build used.
- **Decision:** add `.github/workflows/hosted-candidate-acceptance.yml`, a
  `workflow_dispatch`-only job on a standard hosted runner
  (`ubuntu-24.04`) that frees disk, runs `ci/ipv6-preflight.sh`, verifies the
  upstream source, applies the patches, builds, signs with a key from
  `ci/disposable-signing-key.sh`, packages, and runs
  `build/scripts/candidate-acceptance.sh`, using the repository's scripts
  unchanged. ADR-0020 is amended only to this extent: a hosted runner may be
  *tried* for a full build whose purpose is acceptance evidence. ADR-0020 stays
  in force for everything else — hosted runners are not a release build host,
  `ci.yml` and `release.yml` still build no browser, and the self-hosted
  requirement for a release build is unchanged.
- **This is an unverified attempt.** The workflow has never run. It cannot be
  run from the environment that wrote it. What is not known, and what the job
  does about each:
  - *Runner disk.* Free space after removing unused preinstalled toolchains is
    measured and printed; the job stops before any download below 25 GB (about
    14 GB observed, plus headroom).
  - *IPv6 in the runner's kernel and in Docker.* The preflight checks the
    kernel, a container on the default bridge, and an IPv6 packet between two
    containers on an `--internal --ipv6` network, configuring the daemon if
    needed. If IPv6 is not available the job stops before the build with a
    non-zero result, unless the `build_without_ipv6` input is set.
  - *Wall time.* The reference compile time is from a different machine. The
    job has a 300-minute limit (hosted maximum: 360) and records build start
    and end.
  - *Everything else runner-specific:* the package names, the preinstalled
    `rustup`, Mozilla's toolchain downloads, the Docker daemon restart, running
    acceptance under `sudo`.
- **Not a release path.** The job uses no repository credential and no real
  key: `permissions: contents: read`, `persist-credentials: false`, and a
  one-day key generated inside the job as the "approved" test key. The summary
  and `hosted-run.json` in the artifact say the candidate is signed with a
  disposable key and is NOT promotable. The candidate archive is not uploaded;
  the only output is one workflow artifact (acceptance report, its evidence
  directory, the candidate's SHA-256, the build log tail) kept 7 days. No
  release, tag or push. Promotion still needs the maintainer's signing key on
  maintainer hardware and the open signed-update decision
  (`docs/UPDATE-CHANNEL.md`); `signed-update-n-to-n1` stays BLOCKED here, so
  the best outcome this job can report today is exit 4 (INCOMPLETE), which
  fails the job.
- **Job status.** The job's result is `candidate-acceptance.sh`'s exit status
  (ADR-0043): 0 passes, anything else fails. The summary lists every mandatory
  gate; a gate with no record — including every gate when the run stops before
  acceptance — is listed BLOCKED with the reason (ADR-0037: no silent skips).
- **Choices:**
  - *Toolchain on the runner, not `build/docker/build.linux.Dockerfile`.*
    `build.sh` runs `mach` where it is invoked and does not use the image. The
    reference build used `--enable-bootstrap` plus a `rustup` Rust (1.97.0);
    the Dockerfile records that it has not been rebuilt for the 162.0 Rust
    minimum, so it is the less-tested path, and acceptance needs the host's
    Docker daemon and root regardless. Outside Mozilla automation `mach` does
    not bootstrap Rust (`build/moz.configure/toolchain.configure`,
    `rust_search_path`), so the job pins the `rustup` toolchain to 1.97.0.
  - *Mozilla keyring without a repository credential.* The job downloads
    Mozilla's `KEY` file from the release directory and exports it as a
    keyring. Trust does not rest on that download:
    `fetch-verify-upstream.sh` accepts only the fingerprint it pins.
  - *No new action.* Only `actions/checkout`, `actions/setup-node` and
    `actions/upload-artifact`, at the SHAs the other workflows pin.
  - *Trigger.* Manual only. A scheduled or push-triggered full build was
    rejected: each run is hours long and is only useful when someone will read
    the result.
- **Outbound connections made by the job** (build-time, not the browser's):
  the Ubuntu package mirrors, `ftp.mozilla.org` (source, checksums, key),
  Mozilla's toolchain artifact host, `static.rust-lang.org`, the npm registry,
  and the container registry for the pinned Ubuntu base image. During
  acceptance the egress control deliberately sends probe packets to public
  resolvers, as it does on any acceptance host.
- **Tests:** `tests/release/test_ci_workflows.py` (`HOSTED`): dispatch-only
  trigger, `contents: read` only, no credential referenced, every action pinned
  to a SHA the other workflows already use, job timeout, checkout without
  persisted credentials, no release/tag/push, one short-retention upload under
  `if: always()`, preflight before the build, repository scripts in order, job
  status from the acceptance exit status. `ci/ipv6-preflight.sh` was run on the
  container host and reports "no IPv6" with exit 1 there.
- **Status:** written, not run. Every runner-specific step is unverified until
  the maintainer starts the workflow after merge.
