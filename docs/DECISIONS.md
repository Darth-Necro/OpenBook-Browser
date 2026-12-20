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

## ADR-0039 — Remediation Phase A: a skipped or empty check is never a pass (2026-12-11)

- **Context:** Five independent review passes of `c3631cd` (proxy state, AI
  sidebar, supply chain, test validity, documentation vs reality) found that
  several gates print PASS or exit 0 when they executed nothing, and that the
  evidence manifest still carried 156-era PASS rows for a 162.0 pin.
- **Decision:** Exit `77` (the project's SKIP/BLOCKED convention, which
  `release-gate.sh` already treats as a non-pass) is now returned by every suite
  that skipped required controls: `test_apt_repo.py` (no `dpkg-deb`, or no
  `gpg`/`gpgv` so signing controls did not run), `test_package_identity.py`
  (e2e skipped without `gpg`), `test_deb_build.py` (previously `OK … 0 checks
  passed`), and `leak_assertions.py` (any skipped control). `leak_assertions.py`
  now judges the pref **value**, not its name (`media.peerconnection.enabled=true`,
  `network.dns.disableIPv6=false`, `socks_remote_dns=false` fail). `repro_diff.py`
  refuses empty trees and compares file modes and empty directories.
  `release-gate.sh` runs `test_capture_parser.py`,
  `test_expectations_are_real_prefs.py` and the new value regression, and a
  reused stale gate parser now sets the blocked flag.
- **Evidence manifest:** offline rows were re-run against the current tree.
  Rows with no producer, native rows not run here, and every installed-candidate
  row from the 156.0 build are `NOT_RUN`; the 156.0 candidate hash is marked
  `stale_for_current_pin`. `source_revision` now names a commit that exists in
  this repository.
- **Docs:** stale pins, the `signed-update-n-to-n1` gate id, the XPI install
  path, the "pinned DoH" wording (default, user-changeable, plaintext fallback),
  the Phase 2 threat-model rows (marked UNAVAILABLE), the repro README (marked
  not yet runnable end to end) and the false "egress test runs in CI" claim were
  corrected. `test_doc_consistency.py` now covers four more docs and verifies
  `path::function` references.
- **Consequence:** in an environment lacking `gpg`, `fakeroot` or `dpkg-deb`
  these suites now report a non-pass. That is intended: the release gate must not
  read "not run" as "passed".
- **Not changed (later phases):** package-member binding, promotion policy,
  egress-harness collection failures, and the extension state/credential defects.

## ADR-0040 — Track C: extension state is round-trippable and credentials are bound to their endpoint (2026-12-11)

`962aa06` (ai-sidebar).

### Context

Review passes 1, 2 and 5 found that `proxy-manager` could persist states its own
loader rejects or silently weakens, and that `ai-sidebar` let a credential, an
acknowledgement and an endpoint drift apart. All of them fail in the direction of
either destroying the user's saved choice or sending data somewhere the user had
not agreed to.

### Decision: proxy-manager

1. **The loader never weakens a saved choice.** A kill switch saved under an
   explicit `normal` choice is kept on reload (it is an explicit blocked state).
   A `normal` record with no `killSwitch` key keeps its legacy meaning (direct).
2. **The loader gains one state: a paused proxy** (`connectionChoice: "proxy"`,
   `proxyEnabled: false`, config present). It keeps the config and ALWAYS blocks;
   the loader forces the kill switch on whatever was stored. `normal` may carry a
   saved-but-disabled proxy config; an enabled one is still rejected.
3. **Every write path is validated with the loader's own rules.**
   `unloadableReason(next)` (statestore.ts) runs inside `commit` and
   `persistDerived` before any live-state change or storage write; a state the
   loader would reject or alter in choice, kill switch, enabled flag or proxy is
   refused (`invalid-state`). A runtime state therefore cannot differ from what a
   restart would load.
4. **"Disable proxy" means pause, never direct.** `setProxy(P, enabled=false)`
   from a proxy profile pauses (blocked, config kept); from `normal` it saves the
   config and stays normal; `setProxy(null, *)` removes the config and returns a
   proxy profile to blocked `unset`; `setProxy(null, true)` is refused
   (`proxy-required`).
5. **The way out is explicit.** `chooseNormal` is the single proxy-to-normal path
   (it keeps the saved proxy config) and is exposed as a button in the popup (en
   and es) and the options page, so no profile is permanently blocked.
6. **UI status comes from the routing decision.** `getState` and every reply carry
   `status` and `mode` derived from `routingDecision()`, the same value both
   request callbacks use. A new `blocked` and `proxy-paused` mode are added.
7. **WebRTC and probes across a rollback.** The enforced policy is the stricter of
   the live and the acknowledged state; enforcement is re-requested on every
   commit rollback; a failed `setProxy` bumps `configEpoch` and re-proves the
   restored config so a probe aimed at the pending proxy cannot certify the old
   one; a probe-health write that fails is rolled back in memory instead of being
   displayed.
8. **Messages.** Mutations before the initial load are refused (`not-ready`), and
   a lone kill-switch toggle is refused after a failed load (`storage-unreadable`),
   so neither can overwrite the stored config with defaults. Payload types are
   validated and the proxy object is rebuilt from known fields.
9. **Private windows.** `manifest.json` declares `incognito: "spanning"` and
   `config/policies/policies.json` sets `ExtensionSettings` →
   `proxy-manager@openbook.browser` → `private_browsing: true` (and not for the AI
   sidebar or the `*` default), because the manifest key alone does not grant
   private-window access in Firefox. This rests on the documented behaviour of
   `private_browsing`. **Verified only statically** (`privatewindow.nodetest.ts`).
   Step 6 of `tests/acceptance/installed-extension-boundary.md` still has to be run
   on an installed build; nothing here claims it passed.

### Decision: ai-sidebar

1. **The session key is stored as `{ key, origin }`** and handed to a provider only
   when the stored configuration's endpoint origin matches; otherwise the load
   reports `mismatch` and the provider has no key. The existing order (key, then
   record, with rollback) is kept; the binding is what makes the window between
   the two writes safe. A bare-string value from an older build is not trusted.
2. **The egress acknowledgement records the origin it was given for**
   (`acknowledgedOrigin`, optional, enforced when present). Changing the host or
   provider in the settings page clears the key field and the acknowledgement; a
   key or acknowledgement carried over without being re-entered is refused at save.
3. **Allowlist at runtime.** `getActiveProvider` requires the endpoint origin to be
   in `REMOTE_PROVIDER_ORIGINS` (BYOK) or the loopback pair (Ollama). The constant
   is pinned equal to `manifest.json` `optional_permissions` by a test.
4. **Ollama is a service on this computer, not "local only".** A model whose name
   has a `cloud` segment is `sendsDataOffDevice: true` and needs the egress
   acknowledgement; copy in en and es no longer says nothing leaves the device or
   goes to a third party. A name without it is **not proven local** (a local alias
   of a cloud model is indistinguishable by name); `/api/show` probing was not done.
5. **Streaming.** SSE is assembled per WHATWG before JSON decode (multi-line `data`,
   CR/CRLF/LF, comments, BOM, `event`/`id`/`retry` ignored); NDJSON keeps its own
   line framer. Two documented tolerances: an event whose data is already complete
   JSON (or `[DONE]`) is dispatched without waiting for the blank line (bounded
   probing), and an undispatched event at end of input is dispatched. A malformed
   delimited frame is `StreamError("protocol")`; an unterminated final frame that
   does not parse remains `interrupted`. Both framers are linear time, total bytes
   read are capped (default 4x the output cap), `"error": null` / `""` is no error,
   and provider error text shown in the UI is control-stripped and capped.
6. **Sidebar load generation.** Only the newest settings read is applied.

### Test expectations deliberately changed

- `proxy-manager/nodetests/txnstaleread.nodetest.ts`: a mutation during the pending
  initial read is now refused (`not-ready`) instead of racing the load.
- `ai-sidebar/nodetests/streaming.nodetest.ts`: "malformed and null frames are
  skipped" now asserts a protocol error with the earlier text kept.
- `ai-sidebar/nodetests/session-key.nodetest.ts` (two assertions): the session value
  is `{ key, origin }`.
- `ai-sidebar/nodetests/l10n.nodetest.ts` OB-L10N-8: the Spanish `status_on_local`
  string.
- BYOK fixtures that used `api.example.com` now use an allowlisted host
  (`registry.nodetest.ts`, jest `registry.test.ts`) so the egress-acknowledgement
  rule, not the new allowlist, decides the outcome.

### Not changed / limits

- `permissions.contains` is not consulted at provider construction (it is async).
- The Ollama model name heuristic is conservative, not a proof.
- Extension disabled, removed or failing to load still leaves no protection
  (pass 1 F8), and the probe still treats any 2xx as healthy (F10).
- A redirecting check URL is still never certified; the health-check URL is not
  normalised to its final location.
- `tests/acceptance/ai-session-key-firefox.py` and the installed-extension
  acceptance steps were not run; the session key shape change should be checked
  there.
- Evidence is `node:test` and Jest at component level. Nothing was run in an
  installed OpenBook/Firefox build.

## ADR-0041 — Track B: release gates bind package bytes, derive the full gate set and refuse vacuous evidence (2026-12-11)

### Release gates - package binding, promotion, source integrity, egress harness, workflow freshness (Track B)

Status: accepted. Supersedes the parts of earlier release-gate ADRs that treated a
build-ID match, self-asserted evidence booleans, a skipped lookup or a quiet
capture as sufficient.

### Context

The supply-chain and test-validity reviews (pass3 F1-F9, pass4 H1-H5/M1-M8,
pass5 findings 3,4,5,9-13) showed that several release gates could pass without
establishing what their names claim: an archive could carry members the signed
build never produced, a promotion could be approved on an empty or partial
policy, an egress observation could pass on zero packets, and the freshness of
the upstream pin could be "checked" by a skipped lookup.

### Decisions

1. Package binding (signed post-packaging inventory).
   `mach package` strips ELF and packs omni.ja, so the archive cannot be compared
   member-for-member with the build-time seal. The packaging host now emits an
   `openbook-package-inventory` (hash, mode, type, owner of EVERY archive member,
   computed on the final archive), signs it with the same approved key as the
   build attestation, and binds it to the attestation sha256 and the archive
   sha256. Verification (`build_provenance.verify_package_inventory`, reused by
   package_manifest.py, promotion and candidate-acceptance) is an exact two-way
   diff via the shared `compare_inventories` (extra OR missing member fails) plus
   `seal_consistency` against the signed seal: a member that has a sealed
   counterpart must match it; the only members allowed without one are the
   packager-generated `omni.ja`, `browser/omni.ja`, `precomplete`,
   `removed-files`. omni.ja must be a valid zip and any entry with a sealed loose
   counterpart must match its bytes. The GNU build-id is now a diagnostic, never
   an authentication factor. Release packaging requires the inventory
   (package.sh dies without `OPENBOOK_GPG_KEY_ID`).
   Residual limit: non-pref chrome content inside omni.ja with no loose sealed
   counterpart is bound only by the signed inventory, i.e. the trust root is the
   packaging step and its key, not an independent re-derivation. `.deb`
   candidates are bound through the staged-tree payload verification, not by an
   inventory.

2. Release-grade attestation is unconditional for packages.
   `verify_tree` and build.sh apply `release_grade_errors` (clean source tree,
   upstream source sha256, patch receipt, builder, build flags, build id)
   regardless of `OPENBOOK_BUILD_MODE`. Non-release mode no longer weakens what a
   package may be built from.

3. Promotion derives and records the full gate set.
   Required gates = `release/mandatory-gates.json` gates UNION the
   `acceptance_gates` of every component INCLUDED in `release/scope-manifest.json`
   (`proxy-live-leak-capture`, `ai-provider-integration`, both added to
   mandatory-gates.json with `allowed_kinds: ["installed-candidate"]`, with
   NOT_RUN evidence rows). promote_candidate.py refuses an empty policy, a missing
   `gates` key, a rule without `allowed_kinds`, and a scope gate without a rule.
   The approval records `policy_sha256`, `scope_manifest_sha256`,
   `required_gate_ids`, `evidence_sha256`, `attestation_sha256`,
   `package_inventory_sha256`. Promotion RE-VERIFIES the attestation signature,
   identity and (for archives) the signed inventory instead of trusting
   self-asserted booleans in the descriptor. make-apt-repo.sh recomputes the
   required set from the checkout and rejects an approval whose set, policy hash
   or scope hash differs. promote.sh re-hashes the candidate and sign.sh takes
   `--expect-sha256` (checked before and after signing; a changed file discards
   the signature), so only the approved bytes are signed.

4. Gate producers.
   release-gate.sh emits a machine-readable `component-gates` row
   (`--evidence-out`, kind fixture-integration; PASS/FAIL/BLOCKED/NOT_RUN; per
   check log hashes; candidate sha256 or null; source revision; tree dirty).
   candidate-acceptance.sh emits the update gate under the single id
   `signed-update-n-to-n1`; it is BLOCKED unless `--update-rehearsal` names a
   record bound to THIS candidate (from-build differing, unsigned package refused,
   downgrade refused, upgrade over the signed channel, log hash matching). The
   record is validated but self-attested: it is evidence a human/CI rehearsal ran,
   not proof by itself. Package identity in acceptance is re-verified
   (signature + signed inventory) or BLOCKED, never copied from the descriptor.
   verify_release_permissions.py reads `.deb` archives (ar + xz/gz/bz2/zstd data
   member), maps `usr/lib/openbook` onto the install root, and rejects non-root
   owner NAMES as well as ids; only an unreadable archive fails as unreadable.

5. Source integrity.
   fetch-verify-upstream.sh extracts into a scratch directory and moves a single
   verified top directory into place; an existing target is refused unless
   `--reuse-existing`, and then it must be byte-identical (`diff -r`) to the
   verified extraction. `OPENBOOK_EXPECTED_KEY_FPRS` is refused unless
   `--allow-key-pin-override` is given, prints a loud banner and writes
   `.openbook-key-pin-override` into the tree.

6. Egress harness.
   An observation is valid only if the capture is sound: >=1 packet, known link
   type, no truncation, no bytes left unparsed, no undecoded ethertype/IP protocol
   (ARP excepted), a collector that proved readiness (pcap header on disk,
   container running), stayed alive, exited 0, dropped nothing and printed
   capture statistics, and the scenario's own canary (unique TEST-NET-1
   address+port+token, sent before and after the workload through the same
   collector) was seen at both ends. Non-TCP/UDP protocols and non-first
   fragments are flows and are judged; every SNI/DNS name on an endpoint is
   judged per connection (no last-writer-wins); only datagrams from port 53 can
   teach a name. Set-aside traffic is exact (loopback, link-scope multicast,
   inbound replies to the subject's own address, the bridge gateway reported by
   docker); `HARNESS_NETWORKS` is empty and 169.254/16 and wider-scope multicast
   are judged. Negative-control probes are matched by exact destination and
   set-aside traffic cannot satisfy them (IPv6 may be satisfied by link-scope v6
   decoding only when the control reports no v6 default route, and that is
   recorded as a warning). Scenarios: returning-profile uses one profile
   directory, requires a clean (exit 0) shutdown and asserts a pref the browser
   itself persisted, then relaunches the same directory; ai-disabled-default
   plants a hostile user.js against the install's AI locks and asserts they hold;
   each scenario must print its own `SCENARIO-OK <id> launches=<n>` line.
   candidate-acceptance.sh keeps the egress evidence next to the evidence file
   (tree hash and file count on the row) and records the scenarios that were NOT
   run. A bare .deb is BLOCKED (OPENBOOK_BIN must name an extracted root).
   test_capture_parser.py and test_egress_observer_logic.py are in release-gate.sh
   and CI.

7. Workflows and freshness.
   `ci/mfsa-track.sh --release` (or `OPENBOOK_MFSA_RELEASE=1`) never skips: curl
   6/7/28 and a missing curl exit 5. `--result-out` records pin/latest/status/time/
   index hash; `--verify-result` checks offline that it is a PASS for this
   checkout's pin and recent. ci.yml's pin-currency runs daily (scheduled run in
   release mode). release.yml has a pin-currency job (fresh, bound to the pin)
   that gates `assemble`; `assemble` is read-only and runs `npm ci
   --ignore-scripts`; the draft release is created by a separate job that holds
   `contents: write` and runs no package manager, after re-verifying SHA256SUMS.
   No checkout persists credentials. The .deb job installs fakeroot.

### Consequences / known limits

- The real `mach package` archive layout was not available; the
  `PACKAGER_GENERATED` allowlist and the omni.ja inner-entry rule may need
  adjusting against a real package.
- The signed inventory and the attestation are signed by the same packaging
  host/key: a compromised packaging host is not detected by this layer.
- build.sh still receives the upstream digest from the environment
  (`OPENBOOK_UPSTREAM_SHA256`); linking it to fetch-verify-upstream's verified
  digest is not done.
- Docker/network namespaces and a real browser were not available, so the
  harness logic is tested against a scripted fake docker and a fake browser; the
  assumption that Gecko exits 0 on SIGTERM and persists a user.js pref into
  prefs.js at shutdown is unverified (a wrong assumption fails the scenario
  closed).
- Names in captured traffic are still partly claimed by the traffic itself
  (SNI of an allowed host sent to an arbitrary address is judged allowed unless
  the policy pins addresses); all names are now judged, but destination-address
  binding for non-DoH hosts is not added.
- The evidence-manifest rows for `proxy-live-leak-capture` and
  `ai-provider-integration` are NOT_RUN: promotion is correctly refused until
  real installed-candidate evidence exists.

## ADR-0042 — Proxy state contract: route authorization, identity-keyed certification, truthful status (2026-12-11)

Stream A2. Routing authority comes from the COMMITTED state: a held or rejected normal-mode write can no longer
authorize direct routing while the previous proxy is in force. Certification is keyed to the route (type, host, port,
proxyDNS, username, probe URL) and to the effective WebRTC policy, replacing the request-time epoch; a probe of A can never
certify a queued B, and the identity is rechecked when applied and again inside the persist reducer. A corrupt stored
record is never rewritten by derived writes. `getState` reports distinct statuses (pending, unavailable, corrupt, paused,
unverified, blocked, protected, proxied-dns-local, direct) in English and Spanish. Not verified in an installed browser:
browser.privacy readback/onChange ordering and private-window behaviour are modelled by mocks. Interpretation recorded: the
strict WebRTC policy stays until the normal write is acknowledged and is relaxed afterwards; a relax-readback is not a
precondition for direct routing. Full record: `docs/adr-pending/A2.md`.

## ADR-0043 — AI sidebar: one cross-context owner, immutable credential records, ordered privacy intent (2026-12-11)

Stream B2. The extension background page owns Save, Disable, Forget and permission reconciliation strictly one at a time;
pages never write configuration, credentials or grants. Credentials are immutable `assistantCred.<rev>` records bound to
[provider, scheme, host, effective port, path]; the config record (schema v3) holds only references. A failed rollback
quarantines provider use. Saves carry their base revision and a stale one is refused; pending permission acquisitions are
cancelled by Forget and Disable. Every provider needs an acknowledgement bound to destination and locality (locality is
cloud or unknown, never verified local); BYOK accepts only the default HTTPS port; both providers refuse redirects. Not
verified in an installed Firefox 162.0. Full record: `docs/adr-pending/B2.md`.

## ADR-0044 — Release tooling: source chain, package binding, promotion trust, staged update rehearsal, repro entry point (2026-12-11)

Stream C2. The verified upstream archive digest, signer, extraction tree hash and the patches actually applied are recorded
and embedded in the build attestation; build.sh refuses a disagreeing environment digest. Packager-generated files are exact
paths, each required to be a plain non-executable file; setuid, exec and write-bit gains are refused. promote.sh decides,
approves, signs and publishes a private frozen copy. Promotion pins the digests of the gates policy and the scope manifest
(`release/policy-pins.json`), requires signed evidence and freshness, and a signed pin-currency PASS bound to the candidate's
upstream version. `build/scripts/rehearse-update.py` rehearses N to N+1 in a staging repository before consumer publication.
`build/scripts/repro-build.sh` is the single independent-rebuild entry point. No bootstrap waiver is implemented: the first
release stays BLOCKED on the update gate. Not run: a real browser N to N+1 upgrade and a real two-build comparison. Full
record: `docs/adr-pending/C2.md`.

## ADR-0045 — Capture validity: per-connection attribution, BLOCKED for incomplete captures, one result contract (2026-12-11)

Stream D2. Connections are named only by their own ClientHello or a matching DNS answer; exemptions pin exact
address/direction/protocol/port; kernel drops, truncation, partial records, unsupported links and missing completeness
information are BLOCKED (a leak still dominates). `tests/lib/result_contract.py` fixes PASS/FAIL/BLOCKED/SKIP semantics and
exit order. Detector mutation checks (34 of 34 killed) guard the detectors. Private-window acceptance is specified but NOT
RUN. Full record: `docs/adr-pending/D2.md`.

## ADR-0046 — Claims are bounded by the implementation; gaps are tracked, not reworded (2026-12-11)

Stream E. Public wording follows `release/egress-policy.json`, not network silence; claims that exceed implemented coverage
are listed as release-blocking in `docs/remediation/open-claims.md` instead of being softened; the historical zero-flow
observation is corrected (invalid first run, later security-service connections, raw captures not retained). Intake
expectations in `docs/SECURITY.md` are OWNER-ACCEPTANCE-PENDING. Full record: `docs/adr-pending/E.md`.

## ADR-0047 — A partial egress observation is BLOCKED, not PASS (2026-12-11)

Lead decision. `candidate-acceptance.sh` records `independent-egress-capture` as PASS only when the observer exits 0 AND
reports no scenario left unrun; otherwise the row is BLOCKED with the count. A positive control (all scenarios run) keeps the
PASS path exercised. Rationale: the shipping scope requires the proxy and AI scenarios, and a partial run proves less than
the gate's name claims.

## ADR-0048 — Real `mach package` archives: declared transformations, sealed symlinks, deb staged from the certified archive (2026-12-11)

Stream G1. Four defects only a real 162.0 archive could show. (F1) `mach package` flattens manifests into `omni.ja`; the root `chrome.manifest` is now verified byte-for-byte against the transformation derived from the seal (and, with `--build-root`, each merged manifest against the sealed loose manifests as a multiset of registration lines); there is no broad exemption. (F2) Sealed symlinks record `target_class` plus the resolved hash and build-id. (F3) Exactly one tree-hash exclusion, `browser/.purgecaches`. (F4) The `.deb` payload is staged from the certified archive (`--stage-archive`), and `source_revision` comes from the attestation. Verified on the real archive (sha256 `8159ef07…`) with a SYNTHETIC source chain and a DISPOSABLE-TEST-KEY: tar.xz and `.deb` both pass every validator. This is not a release. Full record: `docs/adr-pending/G1.md`.

## ADR-0049 — Preference, policy and egress truth after probing the real 162.0 browser (2026-12-11)

Stream G2a. Marionette on 162 rewrites default-branch preferences unless `remote.prefs.recommended=false`, so earlier probe values (including "Firefox disables Safe Browsing itself") were automation artifacts; the probe now launches with that pref off and `MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1` (49 assertions). Newly locked off: activity-stream telemetry feed, SERP categorization telemetry, Lockwise and Monitor reports, `extensions.update.enabled` (and policy `ExtensionUpdate:false`), all Safe Browsing prefs. `services.settings.server` is pinned; the shipped channel is "release", so a Remote Settings URL override is ignored there. DoH is DoH-only (`network.trr.mode` 3, `Fallback:false`), user-editable. Remote Settings and the blocklist stay ON as named services in the egress policy. OWNER CONFIRMATION PENDING: DoH-only; `extensions.update.enabled` off versus approving `versioncheck-bg.addons.mozilla.org`. A one-hunk patch dropping `pingsender` from the package is described but NOT applied. Full record: `docs/adr-pending/G2a.md`.

## ADR-0050 — Real-browser proxy defects: stale compiled output (F7) and a WebRTC enforcement livelock (F9) (2026-12-11)

Stream G2b. (F7) The candidate XPI shipped a stale, gitignored `dist/` containing the pre-fix compiled `statestore.js`; unit tests ran against `src/` and could not see it. `npm run build` now deletes `dist/` first and `npm run verify-dist` fails when `dist/` differs from a fresh compile. (F9) Firefox 162 fires the privacy `onChange` after the extension's own `set()`; the drift handler answered each event with a new request that superseded the one in flight, so no apply verified (19,033 applies, 0 verified) and all proxied traffic was blocked. A matching event no longer starts a new apply when a verified result holds or one is pending; real drift still blocks and re-asserts. Observed in a real browser, as an unprivileged user in a loopback-only netns: before, `setKillSwitch(true)` returned `ok:true, mode:"config-error"` and restart read `killSwitch:false`; after, `mode:"blocked"` and `killSwitch:true` after restart. Full record: `docs/adr-pending/G2b.md`.

## ADR-0051 — Proxy: drift re-assertion independent of storage, probe sequencing, corrupt-record refusal (2026-12-11)

Stream A3. The WebRTC re-assertion no longer waits on a durable write (the latch closes in the same turn and the mirror write is not on the apply chain). Probes are numbered and an older probe cannot reopen a route after a newer one started; a negative result still revokes immediately. `setKillSwitch` is refused on a corrupt record (record left byte-identical) and `setProxy` now clears both `stateCorrupt` and `loadFailed`. A legacy v1 saved-but-disabled proxy migrates to the explicit paused state (routing blocked, configuration kept). `policyForCurrentState` is pure. Popup and options replies are sequenced; popup WebRTC and DNS lines state only what is verified (en and es). Verified: 206 node tests; mutation kills with three equivalent or redundant survivors reported; a healthy-proxy, kill-switch-persistence and proxy-killed run in a real browser. Not run in a real browser: drift while storage is held, probe sequencing, corrupt-record refusal, legacy migration, popup rendering. Limit kept: the A to B to A probe identity case. Full record: `docs/adr-pending/A3.md`.

## ADR-0052 — AI sidebar: fail closed on unreadable storage, no legacy consent carry-over, a closed Forget window (2026-12-11)

Stream B3. An unreadable store is the off baseline (no request, composer hidden, in-flight request cancelled). A record with `v < 3` or no `v` loses its egress acknowledgement and the assistant stays off until the user confirms again. Forget bumps the counter, removes the record, then bumps again, and a record behind the counter is treated as superseded; with an unreadable store Forget refuses. Owner outcomes `restarted` and `expired` are distinct from `cancelled`; the pending TTL is enforced at commit. Copy that implied local inference was corrected in en and es. Verified: 320 node tests, mutation 49 of 50 killed (survivor equivalent), unit level only, not in a real Firefox. OWNER DECISION PENDING: `data_collection_permissions` in the manifest is unchanged (`required: ["none"]`). Full record: `docs/adr-pending/B3.md`.

## ADR-0053 — Supply chain: deb bound at promotion and acceptance, policy only from the checkout, frozen inputs, honest rehearsal (2026-12-11)

Stream C3 (R3-01..R3-12). The `.deb` is read by a strict ar reader cross-checked against `dpkg-deb`, bound to a signed deb inventory and to the signed archive inventory it was staged from, with a narrow member allowlist. Production approval takes policy, scope and pins only from the checkout (`--dev-override-inputs` forces a dry run and a non-promotable approval). Every promotion input is copied into a private directory and hashed from those bytes, evidence merging is order independent, and the APT publisher enforces approval and pin freshness, evidence signers and inventory hashes. `--clean` records the revision and dirtiness measured before export. The update rehearsal is labelled `staging-rehearsal-NOT-ISOLATED` (the isolation claim was dropped, not implemented) and acceptance requires a signed rehearsal record. Inventories record uid, gid, uname and gname; sealed ELFs may not change type. A release build re-hashes the source tree after `mach build`. A release build rebuilds every shipping extension and verifies `dist/` freshness. Limits: same-build-id different-bytes ELF replacement is bound only by the signed inventory; a compromised packaging host holding the signing key can sign a hostile deb; the 48-hour pin-currency freshness job has not run on GitHub. Full record: `docs/adr-pending/C3.md`.

## ADR-0054 — Verification validity: direction, name AND address, loopback, loss, gate parity (2026-12-11)

Stream D3. The observer decides flow direction from SYN or subject-address ownership, not first-seen packet; an allowed flow must satisfy both its name and its address rule where the policy can bind them; loopback flows are recorded as local-excluded; `received > captured` is loss; TCP segments with invalid data offset or options are undecoded. `candidate-acceptance.sh` exits 0 only when every gate is PASS, 1 on FAIL, 77 when the only non-PASS results are BLOCKED. `tests/gate-manifest.json` is the one authoritative list of offline gate scripts and is checked against `ci.yml`, `release.yml` and `release-gate.sh`; a behavioural test pins the gate's exit mapping; a guard recomputes evidence-manifest counts from real runs. Verified: 100-mutation reconstruction 99 killed (one equivalent survivor); probe mutations 8 of 8 killed. Documented limits: host-only allow rules cannot bind address to name (DoH hides resolution, TLS 1.3 certificates are encrypted); QUIC Initial is checked for shape only; a packet dropped in the middle is undetectable when kernel counters are honest. `result_contract.py` is emitted only by the egress observer. Two CI-parity survivors remain open: first-run scaffold accepting any exit code, and the evidence-gate dirty flag. Full record: `docs/adr-pending/D3.md`.


## ADR-0055 — Integrating main's PR #80 (ADR-0034..0038) with the remediation branch (ADR-0039..0054): one trust chain, stricter design kept (2026-12-11)

- **Why this exists.** The owner merged PR #80 while this branch was in review. PR #80
  fixed many of the same defects with different designs. Main's ADR-0034..0038 keep their
  numbers; this branch's former ADR-0034..0049 are renumbered to ADR-0039..0054 in the
  same relative order (every cross-reference in docs, adr-pending notes, `ledger.json`,
  README, CHANGELOG and tests moved with them). Where both sides fixed a defect, the
  stricter design that covers more cases was kept, every test from both sides still runs,
  and the one-line decisions below record each contract that had to be chosen.
- **One package trust chain (the main item).** Main's *package seal* (ADR-0035) and this
  branch's *signed package inventory* (ADR-0041, ADR-0044, ADR-0053) are the same idea: a
  signed inventory of every member of the FINAL archive. They are now ONE document and ONE
  chain: `build_provenance.py --seal-package ARCHIVE` is an alias of
  `--emit-package-inventory`; `bp.build_package_seal` / `verify_package_seal` are aliases of
  the inventory functions; `package_manifest.py --package-seal` is an alias of
  `--package-inventory`; the file is `<archive>.packageseal.json`. The document is this
  branch's richer schema (archive sha256, owner, ELF build-id, omni.ja derivation, exact
  two-way member diff with exact modes, hard links refused, pinned to the attestation's
  sha256) and is verified by main's route: `package_manifest.py` authenticates the
  attestation signature AND the seal signature in-process with the isolated-keyring
  `gpgv` + `pin-signer.sh` path, derives the revision from the attestation and refuses a
  contradicting `--source-revision`. `--provenance-verified` is gone (an unknown argument).
  The signed deb inventory (ADR-0053) binds a `.deb` to that same seal, so there is one
  chain: attestation -> signed seal -> signed deb inventory -> promotion -> apt.
- **Signing flow.** `package.sh` signs the seal in the same run when `OPENBOOK_GPG_KEY_ID`
  names the approved key (needed for the `.deb` path, which binds to the signed seal);
  without it, it stops with exit 7 and prints the sign and `package_manifest.py --release`
  commands (main's two-step flow). The archive must not be rebuilt between the steps. A
  stale `.asc` is removed when the seal is rewritten.
- **GNU build-id.** Main kept it as a cross-check; this branch had demoted it to a
  diagnostic. Decision: missing on either side is a diagnostic; a build-id that
  CONTRADICTS the attestation is refused (`mach package` preserves the note, so two signed
  documents cannot honestly differ).
- **Acceptance gate.** `candidate-acceptance.sh` keeps this branch's re-verification
  (`build_provenance.py --verify-package` for an archive, `deb_binding.py --verify` for a
  `.deb`, BLOCKED without the seal/attestation/key) and accepts main's option names
  (`--package-seal`, `--build-provenance`). The evidence document carries the descriptor's
  `source_revision`.
- **Promotion.** This branch's evaluator (frozen inputs, pinned policy, merge of evidence
  documents order-independently, deb binding) already covered main's refusals (empty
  `gates`/`allowed_kinds`, exact `PASS`, required `--version`). Added from main: every
  evidence document must name a `source_revision` equal to the descriptor's.
- **Fetch / source chain.** Same defect, two designs. Kept: this branch's refusal to
  extract over an existing tree (identical under `--reuse-existing` only) rather than
  main's replacement of it, because a refusal cannot destroy a patched tree and also keeps a
  planted file out of the "verified" tree; the contract difference is recorded in
  `tests/release/test_fetch_verify_record.py`. Adopted from main: the flag name
  `--allow-key-rotation` (alias of `--allow-key-pin-override`), and the record file name
  `.openbook-verified.json`, now the ONLY upstream record (this branch's
  `.openbook-upstream-record.json` was renamed; its structured fields carry the tree hash
  and signer status, plus main's flat fields `tarball_sha256`, `signer_fingerprint`,
  `key_rotation`, `extracted_dir`, `pinned_fingerprints`, `firefox_version`,
  `source_name`, which `source_chain.upstream_record_errors` requires to agree with the
  structured ones). A previous run's record is removed at the start of every run.
  `OPENBOOK_UPSTREAM_SHA256` is never the digest source in `build.sh`; it survives only as a
  cross-check that must agree with the verified record.
- **Proxy manager.** Kept this branch's refusal of mutations (`not-ready`) until the saved
  state has loaded, because it never defers a user choice by an unbounded wait; main's
  `await initialLoad` in `commit()`/`persistDerived()` is kept as defense in depth for
  internal callers (drift handler). Kept both probe guards (identity-keyed and main's
  pending-proxy-change counter) and re-run the probe after a failed `setProxy` rollback so
  the counter cannot leave the restored proxy unprobed. A saved kill switch under "normal"
  reports `blocked` (this branch's truthful status) where main's test said `config-error`;
  both agree it is not direct.
- **CI.** One job `publish` (main's name, `environment: release`) with this branch's
  SHA256SUMS job-output transport check and ASSET-MANIFEST coverage check. The branch's
  `pin-currency` gate and main's `--check-pin` on the tag both run.
- **Leak scenarios.** This branch's clean-shutdown, marker-persistence and AI-lock
  scenario wrapper kept; main's `newtab-and-preferences` scenario and the `about:addons`
  page for the AI scenario added via a `urls` parameter.
- **Documentation.** README keeps this branch's evidence-provenance wording plus main's
  statement that five security-service connections are not zero connections. UPDATE-CHANNEL
  keeps this branch's staged-rehearsal section and takes main's correction that `--rollback`
  downgrades nobody. THREAT-MODEL Phase 2 carries main's unbuilt-design notice.
  `release/evidence-manifest.json` takes main's STALE `currency` note; no status changed.
- **Not done here.** Nothing from this merge was run against a real `mach package` output or
  a real Mozilla fetch; the merged `release.yml` has not executed on a runner.

## ADR-0057 — Installed-candidate harnesses for the two extension gates, per-run acceptance evidence, packaged-tree payload check (2026-12-12)

- **Why this exists.** `proxy-live-leak-capture` and `ai-provider-integration` have been required by promotion
  since ADR-0041, and nothing in the tree could produce them: `candidate-acceptance.sh` did not emit the two
  rows at all. The harnesses were written against an older `main`; this ports them onto the current capture
  stack and result contract instead of bringing their own.
- **Harnesses.** `tests/acceptance/proxy_leak_gate.py` and `ai_provider_gate.py` drive the INSTALLED extensions
  through their own pages inside a watched network namespace (`observed_browser.py`), against local synthetic
  fixtures (`local_fixtures.py`: SOCKS proxy, HTTPS origin with a per-run throwaway CA, STUN sink, mock
  Ollama endpoint; no credential, no real provider). The proxy gate runs a control namespace (raw traffic, then
  the browser with protection absent: direct connection, `direct-mode-strict-doh`, DoH turned off in the
  control profile only for `positive-control-dns`, WebRTC) and a protected namespace (start-up, proxied use,
  proxy loss, re-check, recovery, restart with the proxy down) in which every packet not addressed to the
  proxy is a leak. The AI gate runs in a loopback-only namespace. The pinned DoH addresses are read from
  `release/egress-policy.json`.
- **One capture stack (ADR-0045, ADR-0047, ADR-0054).** The harnesses use `tests/leak/capture/harness.py` for the
  collector (readiness proven by the pcap header, a per-run canary at both ends of the window, exit status and
  kernel counters) and `judge_capture()` plus `tests/leak/capture/pcap.py` for decoding. Sub-check
  `capture-validity`: an unsound capture is FAIL, a possibly incomplete or missing one is BLOCKED; a leak still
  dominates. In a loopback-only namespace the canary is sent to loopback, because a TEST-NET-1 datagram is not
  emitted without a route. Gap kept visible: the parser attributes DNS only on port 53, and a container
  runtime's embedded resolver is reached on loopback on another port, so the gates additionally count
  datagrams the parser's own decoder reads as exactly one question with a printable name.
- **One result contract.** Each harness writes `result-contract.json` (`tests/lib/result_contract.py`) beside
  `verdict.json`: one control per sub-check, kind `installed-candidate`, bound to the candidate hash and hashed
  logs. Each gate declares its required sub-checks; one that never reports is BLOCKED. `--candidate-sha256` is
  required. Exit 0 PASS, 1 FAIL, 77 BLOCKED.
- **Shipped configuration (ADR-0049).** The observed browser is launched with `remote.prefs.recommended=false`,
  as `marionette_probe.py` does. Sub-check `shipped-configuration` is BLOCKED when Marionette's recommended
  preferences were applied or could not be read.
- **AI flow follows ADR-0043.** Every provider needs the acknowledgement, so the harness ticks it by a real
  click after typing the destination, and a new sub-check `acknowledgement-required-before-prompt` asserts that
  enabling without it raises no permission prompt. Completion is read from `data-state`, not localized text.
- **Wiring.** `candidate-acceptance.sh` section 8 derives the gate ids from `release/scope-manifest.json`
  (the derivation promotion uses) and always records a row for each: BLOCKED when there is no harness, no
  browser binary, or the harness exits 77 (the prerequisite is on the row); FAIL on exit 1 or a crash; PASS only
  when the harness exits 0 AND its verdict and result contract are for this gate and candidate, agree with the
  exit status and hold nothing blocked or unreported, AND its evidence was retained.
- **Evidence retention.** Each acceptance run keeps logs, captures and verdicts in
  `<archive>.acceptance-logs/<UTC>-<sha12>/` beside the report and never deletes an earlier run's (the previous
  code removed the directory before copying). Rows name their log relative to the report;
  `evidence_retention` is in the report. If the copy fails, no row stays PASS (BLOCKED, as ADR-0047 treats an
  unretained capture) and the exit status is not 0. Main's exit contract (0/1/77) is unchanged.
- **Packaged tree.** Acceptance no longer passes the build attestation to `verify_payload.py`. With it,
  `verify_payload.py` compares the tree against the BUILD-OUTPUT seal, which a `mach package` archive never
  matches (stripped launcher and libxul, `defaults/pref/autoconfig.js` packed into `omni.ja`, build-only
  members): observed on a real 162.0 archive, exit 6 with the attestation and exit 0 without. `package.sh`
  already validates its staged tree without it. The attestation's identity (`assert_identity`) and
  `release_grade_errors` are now checked explicitly before the seal verification, so nothing was dropped.
- **Dropped from the old branch because main has it.** Promotion enforcement of the two gates (ADR-0041 item 3;
  regression cases per gate id added to `test_promotion.py`); `.deb` permissions from `data.tar`; the
  acceptance exit contract (ADR-0054); a second signed-update evidence producer (main's
  `rehearse-update.py` record plus evidence signature is the one path, ADR-0044/0053).
- **Not done / not verified.** Neither harness has been run against a candidate built from this `main`: the
  ported flows were adapted by reading the current extension sources, and the first real run may show
  harness defects as well as product defects. `release/evidence-manifest.json` rows for both gates stay
  NOT_RUN. IPv6 on the wire is BLOCKED on a host whose Docker cannot create an IPv6 internal network, which
  blocks the proxy gate there. The harnesses need Docker, root and `nsenter`. `release-gate.sh --clean` still
  fails on `main` for reasons `tests/README.md` records as owner decisions; that is unchanged here.

## ADR-0058 — Block until chosen: every launch starts offline at the preference level; DoH-only confirmed (2026-12-12)

- **Context.** Observed on a built Firefox 162.0 candidate (gate `proxy-live-leak-capture`, before
  this change): (1) a fresh profile launched with a URL made one direct connection to the site and
  one operating-system resolver query before the proxy extension's blocking listener existed;
  (2) the DNS-over-HTTPS bootstrap connected straight to `9.9.9.9:443` on every launch, also while
  the popup showed "Blocked" and with the configured proxy down, because the extension is never
  asked about that channel. `docs/PROTECTED-MODE.md` already recorded the first as an open gap
  ("Pre-extension startup window: nothing"); ADR-0034, ADR-0042, ADR-0050 and ADR-0051 harden the
  extension's own state machine and do not reach either case.
- **Decision (owner, 2026-12-12).**
  - **A. Block until chosen.** Ship a locked-down default so all traffic is blocked at the
    preference level until the user picks a mode on the welcome page; the extension then lifts it;
    it must hold if the extension fails to load.
  - **B. Strict DoH, proxy DNS.** No plaintext DNS fallback, ever; with a proxy active, names
    resolve through the proxy and there is no direct DoH connection. This confirms the DoH-only
    default that ADR-0049 shipped as "owner confirmation pending" (`network.trr.mode` 3,
    `DNSOverHTTPS.Fallback: false`); those two settings were already on main and are unchanged
    here. The "confirmation pending" wording in README, CHANGELOG, `open-claims.md` C2 and
    `owner-actions.md` B1 (and the doc-consistency check that requires it) is left for the owner to
    retire.
- **Mechanism.**
  - `config/autoconfig/openbook.cfg`: `defaultPref` manual SOCKS5 `127.0.0.1:9` (discard port,
    nothing listens), `network.proxy.socks5_remote_dns` true, empty `no_proxies_on`; then
    `clearPref` of every `network.proxy.*` pref a proxy configuration is made of, on every start,
    so a value left in `prefs.js` (the extension's own "no proxy" from the last session included)
    cannot open the route before the extension has read its state.
  - `extensions/proxy-manager/src/baseroute.ts`: moves `browser.proxy.settings` between that block
    and `proxyType: "none"`, serialized, and counts only the value it reads back.
  - `background.ts`: there is ONE authority for "direct is authorized". The existing routing
    decision of the state contract (ADR-0042: live state AND acknowledged state AND the safety
    latch; route taken from the acknowledged state) is now `stateRoutingDecision()`;
    `wantedBaseRoute()` is "direct" only when that decision allows traffic with no proxy engaged
    and the saved state was actually read and is not corrupt or unreadable. `routingDecision()`,
    which both registered callbacks are answered from, additionally denies while the route read
    back is not the wanted one. The block is put back before a proxy or kill-switch-on intention
    is written and lifted only after a normal choice is acknowledged as durable; a pending or
    failed normal write never asks the browser for the direct route. In proxy mode the block
    stays as the base and `proxy.onRequest` routes to the user's proxy on top of it. The route is
    re-read on the 15-second timer.
  - A lift that cannot be made or read back returns `direct-route-unavailable` (the welcome page
    stays open with the error); status stays "blocked" with its own popup text. A profile with no
    choice reads "Blocked until you choose". `getState` carries `baseRoute {wanted, verified,
    inPlace}`.
  - `release/egress-policy.json` (schema 3) `blocked_until_chosen`: no flow is allowed in the
    `unconfigured` and `config-error` modes; the classifier applies it before every allow rule and
    the launch-only capture scenarios declare mode `unconfigured`.
- **Why this mechanism** (reasons read in the 162.0 source and observed on the earlier candidate by
  the branch this was ported from; not re-observed here):
  - `proxy.onRequest` alone cannot lift a preference-level proxy: Firefox returns the default
    proxy for an extension's `{type: "direct"}` answer. Hence `proxy.settings`.
  - The block therefore cannot be `lockPref`: `proxy.settings` writes user values, which a lock
    makes ineffective, and normal browsing could never be chosen. It is a default, re-applied each
    start. AutoConfig runs after `prefs.js` is read, so the `clearPref` wins.
  - `proxy.settings.set()` requires private-window access; `policies.json` already grants it
    (`private_browsing: true`, ADR-0034). `levelOfControl` read `not_controllable` for the whole
    setting because `socks_remote_dns` is locked, yet `set()` worked; the code ignores
    `levelOfControl` and compares the value read back.
  - The DoH channel honours the preference-level proxy, so with the block as base it has nowhere
    to connect; no preference the extension cannot reach is needed.
- **Consequences accepted with the decision.**
  - The browser is offline until a mode is chosen: a new profile loads nothing and sends nothing,
    Remote Settings and revocation fetches included. The welcome page is shown on every start with
    no choice made.
  - Pages requested at start-up (a link handed over, restored tabs) show a proxy error and are
    loaded again once the block is lifted.
  - Proxy settings typed into Firefox's Network Settings are reset at the next start.
  - With proxy-manager disabled or removed the browser stays offline from the next start, with no
    explanation shown.
  - In proxy mode a proxy given by host name cannot be looked up and stays blocked; use an IP
    address. The options page says so; it does not reject a host name.
  - If the DoH resolver is unreachable in normal mode, names do not resolve (ADR-0049).
- **Limits.**
  - A default, not a lock: `about:config`, or another extension granted the proxy permission and
    private-window access, can change it within a session; it is reset at the next start and
    re-read by the extension every 15 seconds, not continuously.
  - Loopback destinations are not sent to the block
    (`network.proxy.allow_hijacking_localhost` keeps its default).
  - The launch-only egress scenarios now expect an empty capture and no longer exercise
    normal-mode background egress; that and a normal-profile launch with a URL are listed as not
    run (`tests/leak/capture/scenarios.py`).
- **Evidence.** Component level only: `nodetests/baseroute*.nodetest.ts` (12 of 14 fail on the
  previous `background.ts`), `tests/privacy-regression/test_autoconfig_hardening.py` and
  `test_policy_cfg_agreement.py` (fail on the previous `openbook.cfg`),
  `tests/leak/test_egress_classifier.py`, `tests/leak/test_egress_observer_logic.py`.
  **Not observed in a built browser from this tree.** A candidate must show: on a fresh profile
  launched with a URL, no packet off the machine and no OS-resolver query before or after the
  extension loads, the welcome page open, and the URL's tab on a proxy error; after *Start
  Browsing*, `network.proxy.type` 0, the tab reloaded, DoH to the pinned resolver only; after a
  restart of that profile, `network.proxy.type` 1 until the extension has read its state, then 0,
  with nothing sent in between; in proxy mode, with the proxy up and with it down, no packet to
  `9.9.9.9` or `149.112.112.112` and no CONNECT for the resolver at the proxy; with the XPI
  removed, an offline browser.

## ADR-0059 — A manual hosted-runner build-and-accept workflow, for evidence only; narrow amendment of ADR-0020 (2026-12-12)

- **Context.** ADR-0020 treats GitHub-hosted runners as suitable for static checks only
  and requires a self-hosted pool (16 GB RAM, 50 GB free disk) for full builds. No such
  pool exists and the owner has no larger hosted runners. The one host that has built
  162.0 is a 4-core, 15 GB container whose kernel has no IPv6. There the egress
  observer's negative control cannot show an IPv6 packet, so the collector is declared
  blind and `independent-egress-capture` FAILs on every candidate before the browser is
  looked at.
- **Observation (reference host, 2026-12-11).** The full 162.0 build completed with
  `OPENBOOK_BUILD_JOBS=4` and `--disable-debug-symbols` (already in
  `build/mozconfig/mozconfig.linux-x64`): 47 to 60 minutes of compile, about 14 GB for
  source, objdir and bootstrapped toolchains, Rust 1.97.0 from `rustup` (outside Mozilla
  automation `mach` does not bootstrap Rust). ADR-0020's "proven impossible" was written
  before that configuration existed; the figures it requires are more than this build used.
- **Decision.** Add `.github/workflows/hosted-candidate-acceptance.yml`: one
  `workflow_dispatch`-only job on `ubuntu-24.04` that frees disk, runs
  `ci/ipv6-preflight.sh` and the observer's own negative control
  (`netns_egress_observer.py --negative-control-only`) BEFORE the build, then drives the
  repository's scripts unchanged: `fetch-verify-upstream.sh`, `apply-patches.sh` and
  `build.sh` in release mode with both source-chain records (the arguments
  `repro-build.sh` uses), `sign.sh` on the attestation, `package.sh` (which signs the
  package seal and writes the manifest when a key handle is exported, ADR-0035), and
  `candidate-acceptance.sh`. ADR-0020 is amended only to this extent: a hosted runner may
  be tried for a full build whose purpose is acceptance evidence. It stays in force for
  everything else: hosted runners are not a release build host and `ci.yml` and
  `release.yml` still build no browser.
- **Why not an existing entry point.** `repro-build.sh` stops at an unsigned
  `mach package` archive and produces no attestation signature, seal or manifest, so
  acceptance could not bind the artifact; calling it and then `package.sh` would package
  twice. `experimental.yml` is for the excluded components. `ci.yml`'s patch-apply smoke
  stops after patching. Nothing on `main` builds and accepts a candidate in CI.
- **This is an unverified attempt.** The workflow has never run and cannot be run from
  the environment that wrote it. Not known, and what the job does about each:
  - *Runner disk.* Measured after removing unused preinstalled toolchains; the job stops
    before any download below 25 GB.
  - *IPv6 in the runner's kernel and Docker.* The preflight checks the kernel, a
    container on the default bridge (global address and default route) and a packet
    between two containers on an `--internal --ipv6` network, configuring the daemon if
    needed. The capture self-test then runs the real negative control. If either does
    not pass, the job stops before the build unless `build_without_ipv6` is set (default
    false).
  - *Wall time.* 300-minute job limit (hosted maximum 360); build start and end recorded.
  - *The release-mode chain on a real build.* `main`'s chain was exercised on a real
    archive with a synthetic source chain (ADR-0048). The real fetch, the patch record,
    the post-build tree re-hash and the attestation's completeness check have not run
    together on a real build. The job checks the one cheap precondition it can (a clean
    checkout) before compiling; any other refusal appears after the compile.
  - *Everything else runner-specific:* package names, the preinstalled `rustup`,
    Mozilla's toolchain downloads, the Docker daemon restart, running the browser and
    the capture containers as the runner user.
- **Not a release path.** `permissions: contents: read`, `persist-credentials: false`,
  no token. The signing key is generated in the job by `ci/disposable-signing-key.sh`
  (one day, user ID says DISPOSABLE). The candidate archive is not uploaded; the only
  output is one workflow artifact kept 7 days. No release, tag, push or promotion.
  Honest limit: the seal carries no marker that its signer is disposable. What keeps
  the candidate out of the channel is that the private key and the archive are gone
  when the runner is, that promotion needs the maintainer's key, and that the gates are
  not all PASS.
- **Mozilla keyring.** `main`'s CI mechanism is the `OPENBOOK_UPSTREAM_GPG_KEYRING_B64`
  secret (ADR-0037), which the owner may not have set. The job uses the secret when it
  is set and otherwise downloads Mozilla's `KEY` file for the pinned release. This does
  not move the trust anchor: `fetch-verify-upstream.sh` accepts a signature only from
  the fingerprint it pins and no option that relaxes the pin is passed (ADR-0036). The
  secret is a public keyring and is the only secret the workflow may reference (tested).
- **Job status and summary.** The job's result is `candidate-acceptance.sh`'s exit
  status: 0, 1 or 77 (ADR-0054). `ci/acceptance-summary.py` lists every gate promotion
  requires, taken from `promote_candidate.required_gate_ids` (ADR-0041), not from a
  list of its own. A required gate with no row in the report is shown BLOCKED with the
  reason, including every gate when the run stops before acceptance. On this revision
  `candidate-acceptance.sh` records seven gates and has no row for
  `proxy-live-leak-capture` or `ai-provider-integration`; both are therefore shown
  BLOCKED. If the command ever exits 0 while a required gate has no PASS row, the job
  ends 77.
- **Expected result today: red.** `signed-update-n-to-n1` needs a previously published
  signed build, and `independent-egress-capture` cannot reach PASS from a partial
  observation (ADR-0047). The useful outcome is the egress gate moving from FAIL
  (collector blind to IPv6) to BLOCKED (control passed), with the capture kept.
- **Choices.**
  - *Toolchain on the runner, not `build/docker/build.linux.Dockerfile`.* `build.sh`
    runs `mach` where it is invoked. The reference build used `--enable-bootstrap` plus
    a `rustup` Rust; the Dockerfile records that it has not been rebuilt for the 162.0
    Rust minimum, and acceptance needs the host's Docker daemon regardless.
  - *Acceptance as the runner user, not root.* The launch gate is "starts as an ordinary
    user" and the observer gets its namespace from Docker.
  - *No new action.* `actions/checkout`, `actions/setup-node`, `actions/upload-artifact`
    at the SHAs `ci.yml` pins.
  - *Manual trigger only.* Each run is hours of runner time and is useful only when
    someone will read the result.
  - *Preflight exit codes* follow the repository convention: 0, 1, 77 (BLOCKED), 2.
- **Outbound connections made by the job** (build-time, not the browser's): the Ubuntu
  package mirrors, `ftp.mozilla.org`, Mozilla's toolchain artifact host,
  `static.rust-lang.org`, the npm registry and the container registry for the pinned
  Ubuntu base image. The negative control deliberately sends probe packets to public
  resolvers, as on any acceptance host.
- **Tests.** `tests/release/test_hosted_acceptance.py`: each workflow rule is checked on
  the real file and on a mutated copy that breaks it (trigger, token, secret, pins,
  timeout, runner label, no publish, one short-retention upload, script order with the
  preflight and self-test before the build, release-mode chain with both records, no
  override switches, acceptance arguments, key source, job status). It runs the summary
  on reports in `candidate-acceptance.sh`'s format, generates a disposable key and
  verifies a signature with `build_provenance.verify_signature`, and runs the preflight
  without Docker (never exit 0). `tests/release/test_ci_workflows.py` puts the file
  under the workflow-wide pin rules. `ci/ipv6-preflight.sh` reports "no IPv6", exit 1,
  on the container host; its Docker checks and `--configure` were not exercised there.
- **Status.** Written, not run. Every runner-specific step is unverified until the
  owner starts the workflow after merge.

## ADR-0060 — Combining the port PRs for the first Linux x64 developer-preview candidate; two defects found in doing so (2026-12-12)

- **Context.** Three pre-existing PRs were replaced by port PRs opened from `main` (15af35f) in
  parallel and meant to merge in ADR order: #88 (ADR-0057, replaces #75), #87 (ADR-0058,
  replaces #81) and #86 (ADR-0059, replaces #83, which was stacked on both). Nothing had
  exercised them together, and a release candidate is one tree.
- **Decision: integrate without rewriting.** This branch merges the three port branches in
  ADR order as real merges, so every port commit is kept as its author wrote it and each PR's
  review stays valid. The only textual conflicts were the append-only logs
  (`docs/DECISIONS.md`, `docs/ACCEPTANCE.md`); both sides were kept in ADR order. Merging this
  branch is the integrated, built and exercised combination of those PRs, not a competing
  implementation of them. Nothing from #75, #81 or #83, or from an earlier hand merge of
  them, is carried.
- **Defect 1: `sign.sh` wrote a `.sha256` sidecar into the sealed tree.** `sign.sh --artifact
  <objdir>/dist/bin/openbook-build-provenance.json` signed the attestation and also wrote
  `openbook-build-provenance.json.sha256` beside it. The attestation lives in the tree the
  package seal covers, and the seal's exclusions exempt only the attestation and its
  `.asc`/`.sig`. `build_provenance.py --verify --root` then reported "UNEXPECTED member not
  covered by the attestation: openbook-build-provenance.json.sha256" (exit 6) and
  `package.sh` would refuse the tree, so no candidate could be packaged from the documented
  chain (reproduced on a synthetic sealed tree). Nothing reads that sidecar. `sign.sh` now
  writes only the detached signature for the attestation and keeps the relative-name sidecar
  for archives. Rejected: widening the seal's exclusions (it would weaken what the seal
  covers), moving the sidecar out of the tree, and having `package.sh` delete members.
  `tests/release/test_sign_attestation_sidecar.py` fails when the guard line is removed.
- **Defect 2: ADR-0057 and ADR-0059 compose to a hosted run that cannot pass two gates.**
  ADR-0059 pins the hosted workflow to the ordinary runner user (the launch gate is "starts
  as an ordinary user", and `test_hosted_acceptance.py` rejects `sudo` there). ADR-0057's
  harnesses need root for `nsenter`, so on that workflow `proxy-live-leak-capture` and
  `ai-provider-integration` are BLOCKED for the missing root on every run. Each ADR is right
  alone. The workflow is unchanged; `candidate-acceptance.sh` now serves both whoever starts
  it (see `docs/ACCEPTANCE.md`, "Who runs what"): as an ordinary user it runs each harness
  through `sudo -n` when `OPENBOOK_ACCEPTANCE_SUDO=1` is set, passwordless sudo works, and
  hands the evidence back; as root it runs the harnesses as root and drops the browser gates
  to an unprivileged uid with `setpriv`, BLOCKED rather than a root launch when it cannot.
  Each browser row records the uid it started as. `tests/release/test_acceptance_privilege.py`
  observes the command line of every gate in each mode and kills five mutations of the wiring.
  It is fixture evidence about the wiring; the uid a real candidate started as is in that
  run's report.
- **Escalation is opt-in, not automatic (found by the first CI run of the integration).** The
  first version of this wiring escalated whenever `sudo -n true` succeeded. The CI python-gates
  job runs as a user with passwordless sudo, so the stub-driven tests of the extension
  harnesses (`test_acceptance_extension_gates.py`) ran their stubs through `sudo`, whose
  environment reset dropped the test's control variable; 17 of 50 checks failed because the
  stubs defaulted to PASS. That is also the wrong default for a release script: a host that
  merely has a warm sudo timestamp or a passwordless rule would be taken to root unasked.
  Rejected: making only the tests hermetic (the script would still escalate silently),
  forwarding the whole environment through `sudo` (widens what root inherits), and testing
  for a harness-specific flag name. Escalation now happens only when the caller sets
  `OPENBOOK_ACCEPTANCE_SUDO=1`; the hosted workflow sets it (and `test_hosted_acceptance.py`
  fails when it does not), and `test_acceptance_privilege.py` covers the CI case (sudo
  available, not asked for: no `sudo` call at all) and a mutation that removes the opt-in.
- **Not changed.** The mandatory gates, their pass rules, the privacy defaults, the promotion
  requirements and the scope manifest. The structural blockers recorded in ADR-0047 (the
  egress observer's unautomated scenarios) and `tests/README.md` (`component-gates` under one
  uid, the signed-update predecessor) remain owner decisions and are not worked around.

## ADR-0061 — Linux `.deb` desktop integration: derived `Depends`, a `postrm`, fail-closed icons, one named desktop (2026-12-12)

Audit of the install / app-menu / default-browser path against the Linux x64 preview acceptance
requirement. Static and headless only: no graphical session, no real OpenBook build and no
Debian mirror were reachable, so nothing below claims a graphical result.

- **`Depends` is derived, not written (`build/scripts/deb_depends.py`).** The hand-written list
  (`libgtk-3-0, libdbus-glib-1-2, libx11-6, libxcb1, libxext6, fontconfig`) pulled in 153 packages
  on a clean noble but not `libasound2t64` or `libx11-xcb1`, both in the `NEEDED` list of Mozilla's
  162.0 `libxul.so`, and named two packages (`libdbus-glib-1-2`, `fontconfig`) that nothing in that
  payload needs. The packager now reads the staged payload's ELF files (parsing
  only, nothing is executed), maps every `DT_NEEDED` to a reviewed package, writes `libc6` and
  `libstdc++6` floors from the symbol versions actually used, and **fails the build** on a library
  nobody reviewed, a symbol-version node it cannot place, a corrupt ELF or a payload with no ELF
  (exit 6). Names with a `t64` rename are written `libasound2t64 | libasound2` because on noble the
  old name is only a virtual package with two providers, which GDebi cannot resolve. Run over the
  payload of Mozilla's own Firefox 162.0 `.deb` it reproduces Mozilla's `Depends` (27 packages,
  `libc6 >= 2.18`, `libstdc++6 >= 4.8`) plus the alternatives. The real OpenBook build's list is
  unknown until it is built; the derivation will produce it.
- **A `postrm`, and exactly one allowlist widening.** dpkg's `desktop-file-utils` trigger refreshes
  `mimeinfo.cache` on removal, but no trigger exists for the hicolor icon cache on noble, so
  `postinst` and a new `postrm` refresh both caches, only for `configure` and
  `remove|purge|disappear`, never failing dpkg. `build/scripts/deb_binding.py` `ALLOWED_CONTROL`
  gains `postrm` and nothing else (`preinst`, `conffiles`, `triggers`, `shlibs`, `md5sums`,
  `config`, `templates` and `etc/cron.d/*` stay refused); `verify_release_permissions.py` inherits
  it through `policy_problems`. Tests: `tests/release/test_deb_control_scripts.py`.
- **No default browser is ever set, and no `x-www-browser` alternative is registered.** Mozilla's
  own `.deb` registers `x-www-browser` and `gnome-www-browser` at priority 100, which in automatic
  mode makes it the system default for `sensible-browser` and for `xdg-open` outside a full
  desktop. OpenBook's scripts call no `update-alternatives`, `xdg-settings`, `xdg-mime` or
  `gsettings`, touch no home directory and never start the browser. The desktop entry's
  `x-scheme-handler/http(s)` and `text/html` declarations put OpenBook in the desktop's browser
  chooser; choosing is the user's act.
- **Icons fail closed.** A release `.deb` build now requires a rasterizer and the full hicolor set
  (16, 22, 24, 32, 48, 64, 128, 256, 512 plus scalable), verified by `build/scripts/verify_icons.py`;
  before, a missing rasterizer was a warning and the package shipped whatever had been generated
  (the SVG alone, or a partial PNG set), so an incomplete icon set could be released unnoticed.
  `--dev` may still ship the SVG alone and says so.
- **The launcher exports `MOZ_APP_LAUNCHER=/usr/bin/openbook`.** Gecko's default-browser code
  compares the executable it finds in `openbook.desktop` with its own path
  (`/usr/lib/openbook/openbook`); without the variable they never match, Settings never reports
  OpenBook as default and "Make default" writes a hidden per-user desktop file. The variable lets a
  caller override it. Not observed in a built browser.
- **The desktop entry did not change.** `desktop-file-validate` is clean; `StartupWMClass=openbook`
  equals the X11 `WM_CLASS` class and the Wayland `app_id` Firefox 162 sets from the remoting name
  (`nsAppRunner.cpp` `g_set_prgname`, `nsAppShell.cpp` `gdk_set_program_class`, `nsWindow.cpp`
  WM_CLASS), and exactly one `.desktop` ships. `Exec=/usr/bin/openbook %u` is correct for a URL, a
  path and no argument.
- **Support statement.** One named target, unverified: Ubuntu 24.04 LTS (noble), amd64, stock GNOME.
  Debian 12/13 are not claimed: the dependency names are written for them but the Debian mirrors
  were not reachable, so it was never tried. Other desktops, Windows and macOS are outside the claim.
  None of the graphical installers (App Center, GNOME Software, GDebi, KDE Discover) was run.
- **Open risks, not decided here.** Ubuntu 24.04 restricts unprivileged user namespaces by
  AppArmor and its stock Firefox profile attaches to `/usr/lib/firefox*`, not `/usr/lib/openbook`;
  the content sandbox may degrade or fail until a profile for OpenBook exists (needs a real 24.04
  session; a shipped `/etc/apparmor.d` file would need its own allowlist decision). Whether the
  proxy manager's toolbar button is visible by default on a first run, and the exact first-run copy
  (the block-until-chosen work changes it), are first-run questions for a built browser.
- **An installed-package verifier, run by hand against the release `.deb`
  (`tests/desktop-integration/verify_installed_deb.py`).** It installs the exact file with
  `apt-get install ./openbook.deb` in two containers made from the digest-pinned Ubuntu 24.04
  image (the pin in `tests/leak/capture/harness.py`; Docker, not a debootstrap chroot, because the
  integration host has Docker and a container is disposable), records every package apt pulled in
  and from which archive component, checks the payload's `DT_NEEDED` closure against what is then
  installed, validates the desktop entry and hicolor sizes, launches `/usr/bin/openbook` as an
  unprivileged user under Xvfb with a bare window manager, compares the real window's `WM_CLASS`
  with `StartupWMClass`, hands `http` links to the running instance with `xdg-open` and
  `gtk-launch`, relaunches, removes the package and checks that the entry, icons, `mimeinfo.cache`
  lines and cache entries are gone while the profile stays. The report records the `.deb` SHA-256,
  the OS release, the display server and window manager, and PASS, FAIL or NOT_RUN per step.
  The graphical installer, application-menu search, dock pinning, the desktop's browser chooser
  and a mouse-driven first-run choice are always NOT_RUN. It is not named `test_*.py` (it needs
  Docker and the Ubuntu archive, and `test_gate_manifest.py` would require a gate row), so no CI
  job runs it; `release/evidence-manifest.json` has no row for it either, which is for that
  file's owner to decide. Run on a stand-in package built with the repository's own packager it
  gave 19 PASS, 0 FAIL, 5 NOT_RUN, which proves the mechanics and nothing about a release.
- **What "leaves the default browser alone" can and cannot mean.** The verifier found that a user
  who has never chosen a browser sees `xdg-mime`, `xdg-settings` and `gio` answer `openbook.desktop`
  after the install: with no explicit entry the XDG lookup returns the first handler registered in
  `mimeinfo.cache`, alphabetically, and registering `x-scheme-handler/http(s)` is what puts OpenBook
  in the chooser. That is true of every browser package, the package writes nothing to cause it, and
  an explicit choice (`~/.config/mimeapps.list`, `xdg-settings`, `gio mime`) is untouched, so it is
  not treated as a defect and the verifier reports it as a warning, not a failure. Ubuntu 24.04's
  own list (`gnome-session-common` 46.0-1ubuntu4, `gnome-mimeapps.list`) ranks `firefox_firefox`,
  `firefox-esr`, `firefox` and `org.gnome.Epiphany` for `http`, `https`, `text/html` and
  `application/xhtml+xml`; with a fixture browser of that name and `XDG_CURRENT_DESKTOP=ubuntu:GNOME`
  the default stays with it after the install, and without the list the fallback would have been
  OpenBook. That is an emulation of the list file in a container, not a GNOME session.

## ADR-0062 — The component gate runs its root-only Python gate through sudo, as CI does (2026-12-12)

- **Context.** `build/scripts/release-gate.sh` is the only producer of the `component-gates`
  evidence row, and that row is one of the ten mandatory promotion gates (it also requires the
  row's `source_revision` to equal the candidate's and the tree to be clean). The first
  end-to-end run of it as an ordinary user with passwordless sudo, on the PR #89 integration
  (61183a4), wrote `component-gates=FAIL` with exactly one failing row:
  `tests/install-upgrade/test_rehearse_update.py (exit 77 SKIP is not a pass)`, whose log is
  `SKIP: needs root for namespaces`. CI never saw it because `ci.yml` and `release.yml` run
  that suite through `sudo -E env "PATH=$PATH"` and `test_deb_build.py` as the runner user, in
  separate steps. The gate loop ran every gate under the invoking uid, so an ordinary user could
  never get a PASS row, whoever ran it, and `tests/README.md` already documents the other uid
  as failing too (root: `test_deb_build.py` exits 77, `test_evidence_manifest_guard.py` counts
  different checks).
- **Decision: the script gives that one gate the privilege CI gives it.** A new `gate_prefix`
  returns the command prefix for a gate. For `test_rehearse_update.py`, when the invoking user is
  not root and `sudo -n true` succeeds, it is `sudo -n -E env "PATH=$PATH"
  PYTHONDONTWRITEBYTECODE=1`: the CI step's form, non-interactive, plus no root-owned bytecode left
  in the checkout. Every other gate, and root, run unchanged. When passwordless sudo is not
  available the prefix is empty and the gate exits 77 exactly as before, which the unchanged
  rule still counts as a FAIL: nothing is skipped, excused, downgraded to BLOCKED or weakened,
  and the gates themselves are untouched. The supported context is therefore the one CI and
  `tests/README.md` already name: an ordinary user with passwordless sudo.
- **Alternatives rejected.** (1) Make `test_rehearse_update.py` escalate itself: it moves
  privilege handling into a gate's assertions, changes what the gate asserts, and leaves the
  script and CI running it in different contexts. (2) Document "run it twice, once per uid, and
  merge the rows": the row is one document from one run, and stitching two runs by hand is the
  failure a machine-produced row exists to prevent. (3) Treat exit 77 as BLOCKED when the
  privilege is missing: a gate that did not run is not a pass, and BLOCKED would let a candidate
  be reasoned about as if the gate were merely pending. (4) Also support root, by dropping
  `test_deb_build.py` to uid 65534 with `setpriv`: it fixes one of root's two failures but not
  `test_evidence_manifest_guard.py`, whose committed row records the ordinary-user check count
  (a protected evidence record, which `tests/README.md` leaves to the owner), so a root run
  would still not pass and the support claim would be false.
- **Test.** `tests/release/test_release_gate_privilege.py` (22 checks, no root or sudo needed)
  drives the script's internal `--privilege-plan GATE` entry point with `id` and `sudo` shadowed
  on a private PATH: a user with passwordless sudo escalates only that gate and probes sudo
  once; no sudo and a password-wanting sudo leave the prefix empty; root never touches sudo;
  the loop applies the prefix; exit 77 is still a FAIL; the form matches the CI step. Five
  mutations of the prefix logic and two of the loop are each caught (an equivalent mutant,
  removing the `command -v sudo` guard in front of `sudo -n true`, was dropped: a missing sudo
  fails the probe anyway). It is fixture evidence about the wiring only.
- **Scope.** Release tooling, its test and two documentation paragraphs: no file that is packaged
  changed, so no artifact built before this commit is affected. The evidence row of a candidate
  must still be produced from a commit that contains this change, because the row binds to the
  commit the script ran on.
## ADR-0063 — The assistant panel is declared closed at install (2026-12-12)

- **Context.** The first real execution of the `ai-provider-integration` gate against an installed
  candidate (commit 61183a4, `openbook-162.0.en-US.linux-x86_64.tar.xz`, SHA-256 `9a0daca2...`)
  failed its `starts-off` sub-check: "fresh profile: panel page shows the off notice=True ... assistant
  sidebar open at start-up=True". The installed-package verifier saw the same thing on the real
  `.deb`: a screenshot of the first-run window with the "OpenBook Assistant" panel open beside the
  Welcome tab. Cause: `extensions/ai-sidebar/manifest.json` declared `sidebar_action` without
  `open_at_install`, which Firefox defaults to true, and the add-on is installed into every new
  profile, so the panel opens on a user's first start although the assistant is off. Security
  invariant 5 is "AI is off by default"; an assistant panel on screen at first start is not what
  that sentence means to the person looking at it, and the gate (correctly) fails it.
- **Decision.** `sidebar_action.open_at_install` is `false`. Nothing else about the panel changes:
  it stays in the sidebar launcher (`sidebar.main.tools` of a fresh profile still lists
  `ai-sidebar@openbook.browser`) and behind the toolbar's sidebar button, and it still renders the
  off notice until the person opts in.
- **Evidence.** On a copy of the extracted candidate in which only that key was added to the shipped
  XPI, the gate's own harness reported `starts-off` PASS ("assistant sidebar open at start-up=False")
  where the unmodified candidate reported FAIL, and a fresh-profile screenshot of that copy shows no
  panel. That copy is a diagnostic, not release evidence: the release evidence is the acceptance
  run of the rebuilt candidate.
- **Alternatives rejected.** (1) Relax the gate so it ignores sidebar state: it weakens a mandatory
  gate to hide a real first-run behaviour. (2) Close the panel from the background script after
  install: the panel would flash open on every first start and the fix would depend on timing, where
  the manifest key is declarative. (3) Drop `sidebar_action`: it removes the feature.
- **Test.** `extensions/ai-sidebar/nodetests/honesty.nodetest.ts` asserts the key is the boolean
  `false` and the panel is still `sidebar.html`; removing the key, setting it true and writing it as
  the string "false" are each caught.
- **Scope.** A shipped file changed, so every artifact built before this commit is superseded and
  needs its acceptance evidence collected again on the new hash.

## ADR-0064 — The proxy button is placed on the toolbar, not in the Extensions panel (2026-12-12)

- **Context.** The release requirement for the desktop path says a first-time user "can tell from the
  UI whether browsing is blocked or ready". That state is shown by the popup behind the "OpenBook
  Proxy" button (for example "Blocked until you choose", "Direct (no proxy)", "Protected (SOCKS - DNS
  proxied)"). With no `default_area`, Firefox 162 puts a new `browser_action` in the Extensions
  panel: in the real-`.deb` run the saved `browser.uiCustomization.state` held
  `proxy-manager_openbook_browser-browser-action` in `unified-extensions-area`, and no first-run
  screenshot shows the button, only the generic puzzle icon. The one control that says whether
  browsing is blocked was therefore hidden from exactly the person who needs it.
- **Decision.** `browser_action.default_area` is `"navbar"`. On a copy of the extracted candidate
  with only that key added and a fresh profile, the saved state has the widget in `nav-bar` and an
  empty `unified-extensions-area`, and the screenshot shows the button next to the Extensions icon.
- **What this does not do.** The state is read by opening the popup; no badge or tooltip changes
  with it, because nothing in the extension sets one (`browserAction.setBadgeText` and `setTitle` are
  not used anywhere in `extensions/proxy-manager/src`). The extension declares no icon, so the
  button shows Firefox's generic extension icon with the tooltip "OpenBook Proxy". Both are
  follow-ups, not part of this change: a badge needs background-script code with its own tests, and no test or gate in the repository reads the button's placement or icon (searched `tests/` and `build/scripts/` for `default_area`, `browser_action`, `browser-action`, `unified-extensions` and `CustomizableUI`).
- **Alternatives rejected.** (1) A badge driven by the background state: the better indicator, more
  than a manifest key, and a behaviour change in the extension that holds the fail-closed logic;
  left for its own change. (2) Turn the unified-extensions UI off by preference: it changes every
  extension's placement and the browser's UI for one button. (3) Leave it in the panel and say so
  in the install notes: the requirement is about what a first-time user can see.
- **Test.** `extensions/proxy-manager/nodetests/home.nodetest.ts` asserts `default_area` is
  `"navbar"` and the button still opens `popup.html`; removing the key, `"menupanel"` and a changed
  popup are each caught.
- **Scope.** A shipped file changed: same consequence as ADR-0063.

## ADR-0065 — Capture completeness accounts for the loopback frames libpcap discards (2026-12-12)

- **Context.** In the first installed-candidate run, `capture-validity` was BLOCKED for both browser
  gates that capture traffic (`ai-provider-integration`: "the collector received 1852 packet(s) but
  captured only 926: matched packets were lost before they were written"; `proxy-live-leak-capture`:
  476 against 292 and 1317 against 830). That is the V4 rule (`received > captured + dropped` is loss; `docs/adr-pending/D3.md` item 4), and it fired on every capture a real browser produced, because the rule was only ever tested with synthetic counters (the remediation ledger records V4's verified boundary as "synthetic tcpdump counters"). The cause is not loss.
  The collector is `tcpdump -i any` (tcpdump 4.99.4, libpcap 1.10.4, the digest-pinned Ubuntu 24.04
  image). Linux delivers two copies of every loopback frame to a packet socket and counts both in
  "packets received by filter"; libpcap then discards the outgoing copy in user space so that a
  frame is not shown twice (`pcap-linux.c`, `linux_check_direction()`: "If this is from the loopback
  device, reject it; we'll see the packet as an incoming packet as well, and we don't want to see it
  twice", libpcap tag `libpcap-1.10.4`, file SHA-256 `70b602ec...`). Every browser scenario has
  loopback traffic (Marionette, the fixture servers), and the egress negative control emits a
  loopback probe on purpose (V3), so the rule flagged every one of them.
- **Measurement.** received - captured - dropped, against the number of incoming loopback records
  (device type 772) read back from the same capture file, in all five captures kept from the two runs (four from the first acceptance run, one from the diagnostic re-run of the AI gate):

  | capture | captured | received | dropped | loopback frames in the file |
  | --- | --- | --- | --- | --- |
  | ai-provider-integration | 926 | 1852 | 0 | 926 |
  | egress negative control | 23 | 25 | 0 | 2 |
  | proxy-live-leak-capture, control | 292 | 476 | 0 | 184 |
  | proxy-live-leak-capture, protected | 830 | 1317 | 0 | 487 |
  | ai-provider-integration (a second run) | 930 | 1860 | 0 | 930 |

  A controlled run reproduced it: 50 UDP datagrams to a closed loopback port (100 frames with the
  ICMP replies) gave 100 captured and 200 received; adding 20 datagrams out of `eth0` gave 130
  captured and 230 received, a difference of exactly the 100 loopback frames.
- **Decision.** `collector_completeness` takes the loopback frame count of the capture file as a
  fourth argument and judges `received > captured + dropped + loopback`. The count comes from
  `pcap.count_loopback_records` (incoming frames of device type loopback in a Linux cooked
  capture, SLL or SLL2) through `harness.loopback_allowance`, and both production callers, the
  harness's `capture()` and the browser gates' `ObservedBrowser.stop_capture`, pass it. Any capture
  that cannot be read, any other link type and any unusable value excuse nothing, so the rule is
  exactly as strict as before there. One packet that the collector matched and did not write is still
  a soft `received-exceeds-captured`; kernel drops, missing statistics and an unclean collector exit
  are judged as before.
- **Alternatives rejected.** (1) Drop the rule: it is the only check that a "complete" capture was
  complete. (2) Compare against `captured` only for scenarios with no loopback traffic: the browser
  scenarios all have it, so the rule would never run on them. (3) Capture each interface separately
  or with `-Q in`: libpcap still counts the discarded copy, and per-interface collectors are a larger
  change to the evidence format. (4) Replace the counter comparison by a canary-only check: the
  canaries prove the window was observed at both ends, not that nothing in it was lost.
- **Test.** `tests/leak/test_capture_hardening.py` (`test_loopback_accounting`, 56 checks) builds
  SLL and SLL2 captures byte by byte, asserts the counter on outgoing, ethernet and truncated
  records, and runs the rule on the five real counter sets above: each is flagged without the
  allowance, clean with it, flagged again with one unexplained packet, with an allowance one short,
  and with one packet unwritten. Thirteen mutations were run: twelve are caught, and the thirteenth
  (`return n` for `return 0` in the handler of a parse error) is equivalent, because the reader
  reports an unreadable tail as a record, not an exception, so that handler is reached only before
  any frame has been counted.
- **Scope.** Test tooling and its documentation only (`tests/leak/README.md`); no packaged file
  changed. It removes a false BLOCKED from `capture-validity`; it does not make any gate pass
  that has another reason to be blocked (the missing IPv6 route, the eight scenarios the egress
  observer does not automate, the update predecessor).

## ADR-0066 — Launch scenarios stop the browser through Marionette; the AI scenario judges the effective lock, not the persisted file (2026-12-12)

- **Context.** Two assumptions in `tests/leak/capture/scenarios.py` had never met a real browser. ADR-0041
  recorded both as unverified for want of a build ("the assumption that Gecko exits 0 on SIGTERM and
  persists a user.js pref into prefs.js at shutdown is unverified (a wrong assumption fails the scenario
  closed)"). The first release-mode OpenBook 162.0 build tested them, and both are wrong.
  1. **SIGTERM does not end Gecko cleanly.** The scenarios ended the browser with `kill -TERM` and required
     exit 0. On the real build SIGTERM ends it in 0.1 s *by the signal* (status 143, "terminated by signal
     15"); the `lock` symlink is present before and absent after, and nothing else of a shutdown runs. The
     cause is upstream: `toolkit/profile/nsProfileLock.cpp` (Firefox 162.0, SHA-256 `6a02cedf...`) installs
     `FatalSignalHandler` for SIGHUP, SIGINT, SIGQUIT, SIGILL, SIGABRT, SIGSEGV and SIGTERM; it removes the
     profile's lock files, restores the earlier disposition (default, for SIGTERM) and `raise(signo)`s, with
     the comment "We need it to get Mozilla to dump core". No Gecko build can satisfy "SIGTERM, then exit 0".
     Run through the repository's own harness, judge and policy (without the negative control), all four
     launch scenarios failed closed for that reason alone: `SCENARIO FAILED: unclean shutdown, exit 143
     (launch 1)`, with 0 non-local flows and 2 local ones. `independent-egress-capture` could therefore not have passed on any build, whatever the runner.
  2. **A locked preference is still written to `prefs.js`.** With shutdown fixed, `ai-disabled-default`
     failed with exit 24 (`ai-profile-override`), because it read `prefs.js` after the run and treated the
     hostile values a hostile `user.js` had asked for as proof the install had let a profile switch an AI
     feature on. In the running browser, queried from chrome context over Marionette, all three preferences
     are locked and effective as the install sets them (`browser.ml.enable` false, `browser.ai.control.default`
     "blocked", `browser.ai.control.sidebarChatbot` "blocked", each `locked: true`, `hasUserValue: true`), and
     the same clean shutdown writes `user_pref("browser.ml.enable", true)` and the two "available" values
     into `prefs.js`. Gecko persists the user value of a locked preference; the lock masks it when read. The
     check measured what was written, not what was in force, so it failed every correct install, and a
     profile with no lock fails it in the same way: it could not tell the two apart.
- **Decision.**
  - The launch scenarios start the browser with `-marionette` and `remote.prefs.recommended` false (ADR-0049:
    the browser keeps the preferences it ships with) and end it with `Marionette:Quit` (`eForceQuit`), sent
    over loopback inside the namespace being observed, by a bash client (the pinned subject image has bash
    with `/dev/tcp` and perl, and no python, nc, curl or socat). That is the shutdown a user's quit takes.
    `kill -TERM` is not used. The wait that follows is unchanged: exit 0 within 30 s, otherwise a hard kill
    and a failure (exit 22). A browser that cannot be asked to quit is also a failure (exit 22).
  - `ai-disabled-default` reads the three preferences from the running browser (chrome context, with
    `MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1` for this scenario only) before the quit, and requires
    `false:true`, `blocked:true`, `blocked:true` (effective value, locked). A different value, an unlocked
    preference or an answer that cannot be read is exit 24. The old `prefs.js` grep is removed. The
    `persisted` check (the harness marker reaches `prefs.js`, proving a clean shutdown wrote the profile) is
    unchanged.
- **Alternatives rejected.** (1) Accept death by SIGTERM as a clean exit: a crash and a kill are then
  indistinguishable from a shutdown, and the only shutdown work done is removing the lock. (2) Quit through a
  headed window (Xvfb, a window manager, a key press): the pinned subject image has none of that, and it would
  change the scenario's launch from `-headless`. (3) Patch Gecko to exit 0 on SIGTERM: a product change to a
  crash-reporting path, made for a test. (4) Keep the `prefs.js` grep and expect the values to be absent:
  false for every build, shown above.
- **Fidelity.** `-marionette` adds one loopback listener; it changes nothing the browser sends off the host.
  Real-browser runs of the four scenarios with the quit through Marionette: 4 of 4 `launch=completed`, 0
  non-local flows, 3 local flows (2 in the SIGTERM runs; the added one is the control connection).
  `ai-disabled-default` printed `ai-effective launch 1: browser.ml.enable=false:true;
  browser.ai.control.default=blocked:true;browser.ai.control.sidebarChatbot=blocked:true`. The runs were taken on the files of the
  first release-mode build (commit 61183a4, since superseded); the shutdown path they exercise is Gecko's own, which
  the later extension changes do not touch. Those runs are diagnostics: they use the repository's harness, judge and policy without the negative
  control, so the gate's verdict is only the one `candidate-acceptance.sh` records. Evidence:
  `release/evidence/2026-12-12-linux-x64-local-candidate/` (`egress-diag-*`).
- **Test.** `tests/leak/test_egress_observer_logic.py` fakes a Gecko as measured: it dies by signal on SIGTERM,
  listens on Marionette only when started with `-marionette`, requires the `eForceQuit` flag, answers the
  chrome-context read, and writes every `user.js` line into `prefs.js` at shutdown, and keeps its log in the run's own
  directory. 67 checks, including a
  browser that never listens (exit 22), one that acknowledges the quit and keeps running (exit 22, "did not
  shut down within 30s"), a profile whose AI preference is not locked (exit 24), an unreadable answer (exit
  24), and a pin that each scenario launches with `-marionette`, never sends SIGTERM, and sets the system-access
  variable only for the AI scenario. Seventeen mutations of the scenario program were run, each applied alone to `scenarios.py` with the
  test run and the file restored (the quit without `-marionette`; the wrong quit flag; Marionette's recommended
  preferences left on; SIGTERM sent again; any exit status accepted; a hard kill accepted as a shutdown; the
  lock state, the AI check, its mismatch branch or its read-failure branch dropped; the system-access variable
  granted to every scenario; a quit that cannot be sent not ending the scenario; the browser left running after a
  failure; a refused read passing). All seventeen are caught. Two survived the first version of the test (a
  quit that cannot be sent still carrying on, and an unreadable read ignored), and one was skipped by the runner
  for a quoting error and caught when rerun (the wrong quit flag); the checks that the browser is not left
  running, that a failure is reported once and for its own cause, and that a refused or lost read is reported as
  unreadable rather than as a product verdict were added for them.
- **Scope.** Test tooling and its README only; no packaged file changed. It removes a failure that no build could
  have avoided; it does not make `independent-egress-capture` pass. That gate's negative control needs an IPv6
  route (the acceptance host's kernel has none), and eight scenarios (proxy failure and reconfiguration, WebRTC,
  normal-mode background egress, start-up window with a URL, resolver fallback, extension restart or crash, a
  consented provider request) are still listed NOT_RUN; the observer reports a partial run as BLOCKED
  (ADR-0047, ADR-0059).

## ADR-0067 — The component-gates evidence document states its source revision at its top level, where promotion reads it (2026-12-12)

- **Context.** The first real document written by `release-gate.sh` to go through `promote.sh --dry-run`
  (component gates PASS on commit b73937c, clean tree, bound to the tar.xz candidate's SHA-256) was refused
  with "evidence document component-gates.json names source revision <none>, the descriptor names
  b73937cb46c3: evidence must be produced from the candidate's source". `promote_candidate.py` requires every
  evidence document to carry `source_revision` at its own top level, equal to the descriptor's (main ADR-0035,
  review finding 4: "hand-written or stale PASS records bound only to a hash anyone can copy are not evidence").
  `candidate-acceptance.sh` writes the field there. `release-gate.sh` wrote it only inside its `component-gates`
  row, which promote reads for a different rule (`requires_source_identity`, per row). Both halves were tested,
  never against each other: every promotion test builds its evidence documents by hand with the revision in both
  places (`tests/release/test_promotion.py`), and `tests/release/test_release_gate_evidence.py` looked only at the
  row. As written, no document that the repository's own gate script produces could be promoted, whatever its
  gates said, and the refusal would have appeared only after every other prerequisite (release key, IPv6 host,
  a published predecessor) had been met.
- **Decision.** `release-gate.sh` writes the row's `source_revision` at the document's top level as well: one
  measurement, stated twice, and null where it could not be made (which promote refuses). The refusal that read
  it is now the function `promote_candidate.evidence_source_problem(doc, name, want_rev)`, with the same logic and
  the same message, so that a test can apply promote's own check to the document the real emitter writes. Nothing
  is relaxed: a document without the field, or naming another revision, is refused as before, and a row's
  revision still does not stand in for the document's.
- **Alternatives rejected.** (1) Let promote take the revision from the rows: it moves a check about the document
  into the part of the file the producer fills row by row, and bends the verifier to fit one producer. (2) Add the
  field by hand to the evidence before signing it: hand-edited evidence is what the check exists to refuse. (3)
  Document a manual step for the maintainer: an undocumented edit on the release path, in a place where a
  mistake looks like a pass.
- **Test.** `tests/release/test_release_gate_evidence.py` (25 checks) applies `evidence_source_problem` to
  documents written by the real emitter: a clean checkout's passes, any other revision and an empty one are
  refused, the old shape (revision in the row only) is refused with "<none>", a dirty tree's document still names
  its revision (the dirtiness stays the row's, which promote refuses), and a tree with no git gives a null that is
  refused. Five mutations were run, each alone: no field written; a wrong field written; promote reading the row
  instead of the document; promote never refusing; promote no longer calling the check. All five are caught, the
  last by `tests/release/test_promotion.py`, which already covered the refusal. `test_promotion.py`,
  `test_promote_handoff.py`, `test_hosted_acceptance.py` and `tests/install-upgrade/test_apt_repo.py`, which use
  `promote_candidate`, pass unchanged.
- **Scope and limits.** One script, one verifier function (behaviour unchanged) and `docs/PROMOTION.md`; no packaged
  file changed. A document made before this change, including the component-gates evidence of the local candidate
  in ADR-0068, lacks the field and is refused. The revision must equal the one the artifact was built from, so the
  build that is to be promoted has to be made at a commit that includes this change; evidence from a later commit
  cannot be attached to an earlier build.

## ADR-0068 — Local Linux x64 candidate: what was built, what the gates said, and what stays open (2026-12-12)

- **Context.** The task was the first Linux x64 developer-preview candidate that passes the repository's mandatory
  gates, with evidence tied to the exact artifact, or an exact statement of what prevents it. One local candidate
  was built from commit b73937c with the repository's own chain (fetch and verify, apply patches, `build.sh` in
  release mode, `sign.sh`, `package.sh`), signed with a disposable key, and taken through component gates,
  installed-browser acceptance for both artifacts, a scripted install of the `.deb` in a clean Ubuntu 24.04
  container, and the promotion dry run. A first build (commit 61183a4) was discarded: it shipped the AI sidebar
  open at first start (ADR-0063).
- **Decision.** Record the run, with logs and hashes and without binaries, packet captures, profiles or keys, in
  `release/evidence/2026-12-12-linux-x64-local-candidate/`. Its README is the index. The result is **BLOCKED**:
  the promotion dry run REFUSED both artifacts, the build used a disposable key and can never be promoted, and no
  mandatory gate was weakened, skipped or overridden to change that. Candidate: tar.xz SHA-256 `4969416f8d2f...`,
  `.deb` SHA-256 `8bad2fb15115...` (full values in the README). Per artifact, nine acceptance gates: six PASS
  (release-permissions-invariant, package-identity-and-seal, installed-candidate-launch, runtime-hardening-effective,
  installed-extension-activation, ai-provider-integration), `independent-egress-capture` FAIL, `signed-update-n-to-n1`
  and `proxy-live-leak-capture` BLOCKED; the tenth, `component-gates`, PASS for both hashes. The scripted `.deb`
  walkthrough: 23 PASS, 0 FAIL, 5 NOT_RUN (graphical installer, application-menu search, dock pinning, browser
  chooser GUI, first-run choice by mouse), so the desktop requirement stays open and the one claimed desktop stays
  "target, not yet verified".
- **Causes, from the logs.** (1) `independent-egress-capture`: the observer's negative control reports "collector is
  blind to: IPv6" because the build host's kernel has no IPv6 (`ipv6.disable=1`, no `/proc/sys/net/ipv6`); no launch
  scenario is reached. Separately, eight scenarios are NOT_RUN by design and a partial run is BLOCKED (ADR-0047,
  ADR-0059), so the gate cannot reach PASS on any host until they are automated; the normal-mode ones depend on
  settings whose confirmation is still pending with the owner (DoH-only mode, add-on update checks).
  (2) `proxy-live-leak-capture`: eighteen sub-checks PASS; the one BLOCKED sub-check is
  `ipv6-no-bypass-on-the-wire`, for the same kernel reason. (3) `signed-update-n-to-n1`: needs a previously
  published signed build and the release key. (4) The promotion dry run's fourth refusal, a missing top-level
  `source_revision` in the component-gates document, was a defect and is fixed (ADR-0067); it cannot be fixed in
  these artifacts.
- **Findings this run, each a separate ADR or fix.** Gate privilege (ADR-0060, ADR-0062); AI sidebar open at start
  (ADR-0063); proxy button not on the toolbar (ADR-0064); capture completeness and loopback frames (ADR-0065); launch
  scenarios that could not pass, from the SIGTERM stop and the `prefs.js` judgement (ADR-0066); the evidence document
  that promotion could not accept (ADR-0067); and the packaging order below.
- **Packaging order.** Every `package.sh` run re-runs `mach package`, removes the previous archive and its package
  seal, and re-seals the new archive (`certify_archive`, `package.sh`). The `--format deb` run certifies the archive
  it stages from, writes the tar.xz-format descriptor to a temporary path and deletes it. `mach package` does not
  reproduce its output: on the first build the archive's SHA-256 was `cd53b629...` after the `--format tar.xz` run
  (the descriptor recorded exactly that) and `9a0daca2...` after the following `--format deb` run, with the
  descriptor untouched. Promotion compares the descriptor's `content_sha256` with the candidate
  (`promote_candidate.py`), so the order in `docs/RELEASE-CHECKLIST.md` (tar.xz, then deb) produced a pair that
  promotion would refuse. This candidate was built deb first and its tar.xz descriptor written afterwards with the
  arguments `certify_archive` uses. `docs/RELEASE-CHECKLIST.md` now says so, with the command.
- **Alternatives rejected.** (1) Rebuild at the tip so that the evidence carries the ADR-0067 field: it changes no
  gate result, costs a 53-minute compile and a new evidence cycle, and the artifact would still be a disposable-key
  build that cannot be promoted; the build that will be promoted is made by a maintainer or by the hosted workflow at a
  commit that already contains the fix. (2) Edit the evidence by hand until the dry run is clean: hand-edited evidence
  is what the source-revision rule exists to refuse; the labelled `preflight-*-whatif` directories show the
  effect of the field without claiming it as evidence. (3) Fix the wordmark, the blank link tab or the loopback comment
  now: each lives in a shipped file, would need a rebuild to be observed, and a change that is not observed is not a
  fix. They are recorded as known issues. (4) Make `package.sh --format deb` keep the tar.xz descriptor it already
  computes: the right repair, but the tar.xz branch also runs the archive-level permissions check before it writes
  one, so the deb branch would have to repeat it, and that touches the release packager and its tests; recorded as a
  follow-up instead of being slipped into this change.
- **Known issues in the candidate (not fixed here).** The wordmark on the New Tab page is white on near-white
  (`branding/openbook/content/about-wordmark.svg` and `firefox-wordmark.svg` hard-code `fill="#ffffff"`; upstream uses
  `context-fill`; a one-attribute change per file, to be observed on the next build). A link opened from another
  application before the first-run choice shows a blank tab without an explanation. The toolbar button has no state
  badge. `pingsender`, `libonnxruntime.so` and `libmozinference.so` still ship. The comment at
  `config/autoconfig/openbook.cfg:314-316` and ADR-0058 say loopback is not blocked before the choice; that holds for
  the preference layer alone, while the proxy manager's blocking listener (`background.ts`, `onBeforeRequest`,
  `<all_urls>`) cancels loopback too, which the scripted walkthrough observed. `README.md`, `CHANGELOG.md` and
  `docs/INSTALL.md` state what was seen and what was not.
- **Test.** No new executable check in this change. The README's claims are checked by `CHECKSUMS.sha256` over the
  record and by the documents' own guards: `tests/release/test_doc_consistency.py` (every path a document names exists),
  `test_install_claims.py` (the install claims stay "not yet verified" while no graphical PASS exists),
  `test_evidence_manifest_guard.py` and `test_gate_manifest.py`. The shipped inputs between the build commit and the
  branch tip are unchanged: the paths that differ are under `tests/`, `docs/`, `release/evidence/`, `README.md`, `CHANGELOG.md` and
  `release/README.md`, and `build/scripts/release-gate.sh` and `promote_candidate.py`, none of which is in either package.
- **Scope and limits.** The artifacts exist only on the build host and are not committed; they are identified by
  hash. The dry run signed nothing and no release key was used. The five NOT_RUN walkthrough steps need a real
  GNOME session. The record shows a failing release, which is its purpose.

## ADR-0069 — The eight egress scenarios reported as not run are driven by the repository: one watched namespace each, every flow judged in the mode of the phase it started in (2026-12-12)

- **Context.** ADR-0047 makes `independent-egress-capture` BLOCKED while any scenario is not run, and the observer
  listed eight as automation-gated: `proxy-failure-failclosed`, `proxy-reconfiguration`, `webrtc-leak`,
  `normal-mode-background-egress`, `startup-window-with-url`, `resolver-fallback`, `extension-restart-crash` and
  `consented-provider-request`. The gate therefore could not reach PASS on any host, IPv6 or not; ADR-0068 recorded
  that as an obstacle separate from the build host's IPv6-blind negative control. All eight need the browser
  operated, not only launched: a proxy configured through the
  extension's popup and then killed, a route switched, Start Browsing clicked, a relaunch with URLs on the command
  line, the extension disabled and its process killed, an AI consent prompt answered. The proxy leak gate and the AI
  provider gate already do that inside a watched namespace (`tests/acceptance/observed_browser.py`,
  `local_fixtures.py`), but they answer their own questions (what a fixture saw); the proxy gate reads
  `release/egress-policy.json` only for the DoH addresses, and neither classifies every captured flow.
- **Decision.** Automate all eight, and keep one rule for what counts as a leak. `tests/leak/driven_scenarios.py` drives
  and records, `tests/leak/capture/driven.py` judges (pure logic, no Docker), and
  `netns_egress_observer.judge_driven_scenario()` composes them with the repository's one classifier (`classify_flow`).
  Each scenario gets its own `ObservedNamespace` (internal network, IPv6 requested), its own throwaway profile and its
  own capture, so a captured flow belongs to exactly one scenario. The driver writes a run record: phases with
  wall-clock spans, per-step observations, and the fixtures' own event log. The judge classifies every captured flow
  in the **mode of the phase it started in**: `unconfigured` (nothing may leave), `proxy-active` (only flows to the
  proxy endpoint, stamped as proxied and user-initiated; everything else, DoH included, is prohibited), `normal` (the
  policy's allowed services, DoH, and flows to the origins the harness navigated to), `transition` (allowed if allowed
  under either neighbour), `control` (the harness's own datagram at a fixture: seen by the capture and by the fixture
  or the scenario FAILS), and `block-then-normal` (a relaunch, split at the last pure SYN to the start-up block at
  127.0.0.1:9 into an `unconfigured` part and a `normal` part; with no attempt captured the scenario is BLOCKED, never
  PASS). A flow outside every phase, or without a timestamp, is judged `unconfigured`. A scenario is FAIL on any flow
  that is not allowed, on a capture problem, or on a FAIL check; BLOCKED on an inconclusive capture or a BLOCKED check;
  PASS otherwise. Generic checks apply to all eight (run completed, phases valid, every flow inside a phase, no direct
  connection to an origin while a proxy was in force or a switch was in progress, no plaintext DNS, every control
  seen); each scenario adds its own.
- **Mechanism per scenario.** (1) `proxy-failure-failclosed`: navigate before any choice (the start-up block: no origin
  connection, popup says blocked), configure the SOCKS fixture through the popup, confirm a proxied session, stop the
  proxy, navigate at once and again after the popup reports blocked (zero origin connections and zero loaded pages in
  each), restart the proxy and require recovery through it.
  (2) `proxy-reconfiguration`: normal, proxied, normal, proxied again; each page must take the route the popup says
  and the popup status must follow the choices. (3) `webrtc-leak`: a page asks for an `RTCPeerConnection` with the
  STUN fixture named, at start-up, proxied, and with the proxy dead; the fixture must receive nothing from the
  browser, no ICE candidate may be offered, no UDP may leave the namespace; after the browser quits the harness sends
  one control datagram that the capture and the fixture must both see. (4) `normal-mode-background-egress`: Start
  Browsing, 120 s idle (at least 100 s required), then a navigation that must load and reach the origin directly, so
  the silence before it was an open route and not a closed one; the effective `network.trr.mode` must be 3.
  (5) `startup-window-with-url`: choose normal browsing, quit, relaunch the same profile with two URLs on the command
  line; the capture must show attempts at the start-up block, nothing leaving before the block was lifted, and the
  pages loading afterwards. (6) `resolver-fallback`: DoH-only to the pinned resolver, which is unreachable; names must
  not load by any other path, no plaintext DNS may appear, and an attempt at the resolver must be captured.
  (7) `extension-restart-crash`: with a proxied session established, disable the extension (no page, no direct
  connection), re-enable it, kill its process (`remoteType` extension, respawned by the browser in about three
  seconds), navigate at once; every sample of the proxy preference (20 per run) must be non-direct, and recovery must
  go through the proxy. (8) `consented-provider-request`: the provider fixture must see no contact before the browser's
  own permission prompt is answered Allow, exactly one `POST /api/chat` between Allow and switching the feature off, no
  contact after, and nothing at the exfiltration fixture.
- **Wiring.** `observe()` runs the driven scenarios after the launch scenarios. `ob.prerequisites()` (root, Docker with
  the egress images, `nsenter`, `ip`) not met: the scenario list is returned required-and-not-run with the reasons, and
  the run is BLOCKED (exit 77), never SKIP. `AUTOMATION_GATED` is now an explicit empty list so a future gated scenario
  stays visible. Evidence per scenario (`run.json`, `checks.json`, fixture events, the throwaway CA, the browser log)
  is written next to the capture and sha256-bound from the verdict. `candidate-acceptance.sh` runs the observer through
  `AS_ROOT` and hands the evidence directory back to the invoking user; the hosted workflow's acceptance step timeout
  goes from 60 to 90 minutes (the driven phase spans measured in the diagnostic runs sum to about 11 minutes, and every
  scenario adds a browser start, a namespace and a capture shutdown on top).
- **What real runs showed.** All eight drivers were run as root on the extracted `.tar.xz` of the disposable-key
  candidate (built from b73937c) and all eight reached PASS. The first runs found defects in the harness and the judge,
  each fixed before the final run, none by loosening a check: a popup tab opened before Start Browsing showed a stale
  "blocked" status (`proxy-reconfiguration` FAIL; the driver now opens a fresh popup tab after the choice), the
  control datagram's own flow was counted as a leak (`webrtc-leak` FAIL), and a phase-name lookup in the judge
  made `startup-window-with-url` BLOCKED. Measured in the final runs: `proxy-failure-failclosed` flows only to the SOCKS
  fixture, zero origin connections and zero pages while the proxy was dead; `webrtc-leak` `typeof RTCPeerConnection`
  is `undefined` in all three states, zero STUN datagrams from the browser; `normal-mode-background-egress` 120 s idle,
  only DoH attempts to 9.9.9.9:443 before the final navigation; `startup-window-with-url` 8 attempts at the block within
  about 6 ms in the first run and 22 within 28 ms in the repeat; `resolver-fallback` `network.trr.mode` 3, the pinned
  resolver tried at 9.9.9.9:443, zero plaintext DNS, zero pages; `extension-restart-crash` zero pages and zero direct
  connections while disabled, process killed, 20 preference samples none direct, recovery through the proxy;
  `consented-provider-request` Allow at 27.5 s, one provider connection and one `POST /api/chat` at 29.7 s, nothing
  before consent or after switching off. A rehearsal of `observe()` itself on the same tree, with only the negative
  control stubbed, ran the four launch scenarios and the eight driven ones in 894 s (619 s of it the driven ones):
  exit 0, observer verdict PASS, `not_run` empty, thirteen rows PASS, 107 hash-bound evidence references re-verified,
  `result-contract.json` valid (13 controls, 13 executed, 13 passed, none blocked or skipped). That exercised the
  evidence writer, the contract and the exit code, which the unit tests stub. **These runs are diagnostics, not gate
  evidence.** The host kernel has no IPv6, so the real negative control cannot pass here; the committed candidate
  evidence predates this code and still records `independent-egress-capture` FAIL.
- **Alternatives rejected.** (1) Extend the Docker launch harness to click and kill: it starts a browser and watches,
  and giving it hands would duplicate the namespace, fixture and Marionette code that the proxy and AI gates already
  maintain. (2) One shared namespace and capture for all eight: a stray flow could not be attributed, and a scenario
  that wedges the browser would contaminate the next. (3) Judge a whole capture in one mode: `normal` lets proxy-mode
  DoH and direct flows pass, `unconfigured` fails the user's own navigations. (4) Ignore flows outside the recorded
  phases: they would pass silently, so they are judged `unconfigured`. (5) A lenient start-up window (accept pages that
  loaded with no attempt at the block captured): it would pass a browser whose block was already lifted; the scenario is
  BLOCKED instead.
- **Test.** `tests/leak/test_driven_scenarios_logic.py` (127 checks, in CI, `release.yml`, `release-gate.sh` and
  `tests/gate-manifest.json`): classification in every mode with the real classifier and the real policy, the
  block-then-normal split, the generic checks, a good record and many mutants per scenario, dispatch (an unknown id and
  a crashing judge FAIL), and the composition with `judge_capture`. A mutation sweep applied 59 single-edit mutants
  to the judges, the classification and the observer's composition in scratch copies; four survived the first pass
  (recovery through a direct connection, no preference samples, samples taken only while the process was dead, no name
  navigated) and four cases were added; all 59 are now killed. Also updated and re-run: `test_capture_validity.py`
  (142 checks: missing prerequisites exit 77 with all eight required and not run, a driven FAIL exits 1, a driven BLOCKED
  exits 77, a harness error is FAIL, a blocked harness is BLOCKED), `test_acceptance_privilege.py` (42),
  `test_hosted_acceptance.py` (100), `test_egress_observer_logic.py` (70), `test_gate_manifest.py` (59).
  `test_detector_mutations.py` failed its control after this change, because its scratch tree lacked the acceptance
  modules the observer now imports; it stages them, runs the new suite, repairs its "exit 77" mutation (the return it
  targeted moved) and carries eleven driven-layer mutants (45 mutations, all killed). The driver CLI maps a blocked
  harness to exit 77 and a harness error to 1 instead of a traceback.
- **Scope and limits.** Needs root, Docker with the egress images, an installed browser tree, and an IPv6-capable host
  for the negative control; without root the observer escalates through `AS_ROOT` only when
  `OPENBOOK_ACCEPTANCE_SUDO=1`. IPv6-specific flows (neighbour discovery, MLD, treated as local scope like IGMP
  224.0.0.22) have not been seen by these scenarios because the build host cannot produce them. The start-up block
  window is milliseconds long: a run that captures no attempt is BLOCKED, so the failure mode is a rerun, not a false
  PASS. `normal-mode-background-egress` and `resolver-fallback` judge the settings as shipped (DoH-only mode, add-on
  update checks), which are still pending the owner's confirmation; if the owner changes either, the matching check and
  this ADR change with it. No gate was weakened, no scenario skipped, and the built candidate's results are unchanged:
  it needs a rebuild at a commit containing this code and ADR-0067, run on an IPv6-capable host, before the gate can
  read PASS for an artifact.

## ADR-0056 — Linux build: remap build paths, drop local symbols at link, pin the state path; full-browser reproducibility measured, not achieved (2026-12-11)

- **Origin.** A reproducibility measurement on 2026-12-11: two clean builds of the
  verified Firefox 162.0 source with the same patches and
  `SOURCE_DATE_EPOCH=1796937210` in two directories of equal length (`work2`,
  `work3`). 8,142 of 8,163 `dist/bin` files were identical and 21 differed.
- **Cause, per file.** Inspection of the surviving tree showed the absolute build
  directory in every one of the 16 differing ELF files and in three text files:
  - `libxul.so` (1,071 path strings): 860 Rust panic locations in vendored crates
    under `third_party/rust` (in-tree crates already compile with relative paths),
    the rest C/C++ `__FILE__` strings (dav1d, libwebrtc, libjpeg, cairo, Skia,
    `storage/mozStorageConnection.cpp`, exported headers under the objdir).
  - `libfreeblpriv3.so`, `libgkcodecs.so`, `libmozavcodec.so`, `libmozavutil.so`,
    `libmozinference.so`, `libmozsandbox.so`, `libnss3.so`, `libplc4.so`,
    `libsoftokn3.so`, `libssl3.so`, `openbook`, `openbook-bin`, `pingsender`,
    `plugin-container`, `xpcshell`: `__FILE__` strings (1 to 141 per file).
  - `modules/RFPTargetConstants.sys.mjs`: `extract_rfp_targets.py` prints its three
    absolute input paths into a header comment.
  - `.lldbinit`: generated from `build/.lldbinit.in`, contains `@topsrcdir@` by design.
  - `chrome/toolkit/content/global/buildconfig.html`: prints `MOZ_CONFIGURE_OPTIONS`,
    which includes `MOZBUILD_STATE_PATH=...` only when the variable was set in the
    environment; one build had it set and the other relied on the default.
  - `openbook-build-provenance.json`: derived; it hashes the files above and records
    absolute `dist/bin` symlink targets. Its `.asc` existed in one tree only, presumably
    because only that tree had been signed (not checked; the second tree is gone).
- **Decision.**
  1. `mozconfig.linux-x64`: `ac_add_options --enable-path-remapping`. The option is
     defined by the pinned source (`build/moz.configure/toolchain.configure`); it adds
     `-fdebug-prefix-map=` and `-fmacro-prefix-map=` to C/C++ and
     `--remap-path-prefix=` to Rust for the sysroot, the objdir and the source
     directory (`/sysroot/`, `/topobjdir/`, `/topsrcdir/`). Hand-written prefix maps in
     `CFLAGS`/`RUSTFLAGS` were rejected: they would put a builder's directory into the
     attested mozconfig, and upstream already orders the three maps correctly for an
     objdir inside the source directory.
  2. `mozconfig.linux-x64`: `export LDFLAGS="-Wl,--discard-all"`. Found in the first
     rebuilt pair: NASM (3.02, no prefix-map option) writes the absolute `.asm` path as
     a local `STT_FILE` symbol, which reached `.strtab` of `libxul.so`,
     `libgkcodecs.so`, `libmozavcodec.so` and `libmozavutil.so`, and through
     `--build-id=sha1` changed the 20-byte GNU build ID, which survives stripping at
     package time. The flag makes the linker drop input-local symbols. Loaded sections
     and global symbols are unchanged. `--enable-strip` was rejected because it strips
     after the link, when the build ID has already been computed.
  3. `build.sh`: always `export MOZBUILD_STATE_PATH="${MOZBUILD_STATE_PATH:-$HOME/.mozbuild}"`
     so "set" versus "defaulted" is no longer a hidden input to `buildconfig.html`. The
     value itself stays a declared input: the compiler path under it is printed on the
     same page.
  4. `tests/repro/test_path_remapping_config.py` asserts 1 to 3 are present and active.
- **Measurement.** Host: 4 cores, 15 GB, Ubuntu 24.04.5, clang 22.1.8 and NASM 3.02 from
  `--enable-bootstrap`, rustc/cargo 1.97.0, `OPENBOOK_BUILD_JOBS=4`,
  `MOZBUILD_STATE_PATH=/root/.mozbuild`, `SOURCE_DATE_EPOCH=1796937210`. Tree A in
  `<scratch>/repro/a/firefox-162.0`, tree B in
  `<scratch>/repro/second-tree-with-a-longer-path/firefox-162.0` (different length on
  purpose; the original pair had equal-length paths). Compared with
  `tests/repro/repro_diff.py` over dereferenced copies of `dist/bin`.
  - *Round 1, decision 1 and 3 only, freshly extracted and patched trees:* 8,155 of
    8,162 identical, 7 differ (`libxul.so`, `libgkcodecs.so`, `libmozavcodec.so`,
    `libmozavutil.so`, `RFPTargetConstants.sys.mjs`, `.lldbinit`, provenance).
    `libxul.so` A `6d57c609...404ef0`, B `ca1adf32...a0aa4b`; `.text`, `.rodata`,
    `.data`, `.data.rel.ro`, `.dynsym`, `.dynstr` and `.eh_frame` identical in all four
    libraries; stripped copies differed in exactly 20 bytes (the build ID). Packaged
    tree: 39 of 44 identical. Wall time A 62 min; B 54 min, then interrupted by the
    driver shell's time limit and resumed in the same tree for 10 min.
  - *Round 2, all decisions, both trees reconfigured and rebuilt in place* (C/C++
    recompiled and every target relinked; in tree A no Rust library was recompiled,
    tree B was not checked for that; 49 and 50 min): **8,159 of 8,162 identical, 3 differ**. `libxul.so` identical:
    `98d03cfc611f74f2c06308901fd084c3c662e8d4f86880737141d1087e2a148b`. Packaged tree
    **43 of 44 identical**; packaged `libxul.so`
    `1f16f0210fd99f2e1ecd15b13ec2ca71a7cc959ad82fe010c01e25be2fc77b63`; `omni.ja`
    differs (A `a1aa006c...4c8795`, B `5c598863...cdb142`) and unpacking both shows
    `modules/RFPTargetConstants.sys.mjs` as its only differing member.
- **Still different, and why it was left.**
  - `RFPTargetConstants.sys.mjs` (shipped inside `omni.ja`): needs a source patch to
    `toolkit/components/resistfingerprinting/extract_rfp_targets.py` so it prints
    file names instead of absolute paths. That changes the patch series and
    `patch_set_sha256` of every recorded candidate, so it is an owner decision and is
    not made here.
  - `.lldbinit`: upstream developer helper, contains the source directory by design,
    not in the package manifest.
  - `openbook-build-provenance.json`: `build_provenance.py` seals absolute symlink
    targets of `dist/bin` (7,831 entries) and `.lldbinit`. Every other field matched.
    Out of scope for a mozconfig change.
- **Not verified.** A second host, a different user or `MOZBUILD_STATE_PATH`, the
  container images, a round-2 pair built from freshly extracted trees, Windows and
  macOS mozconfigs (unchanged), `.deb` output, and whether the built browser launches
  (no acceptance run; the build and `mach package` succeeded, and
  `package.sh` then stopped as designed because the attestation was unsigned).
  The full-browser status is therefore **MISMATCH**, reported as such in
  `docs/SECURITY.md`.


### ADR-0056, extended 2026-12-20 — the generated comment is patched and the shipped archive is normalised; one-host, two-directory archive MATCH measured

- **Origin.** The decisions above were measured again on 2026-12-20 on the 162.0.1
  point release (this branch merged locally onto the re-pin of ADR-0070; not pushed):
  two builds in two directories, 43 of 44 shipped files identical. Two causes were left.
  (a) `omni.ja`: its member `modules/RFPTargetConstants.sys.mjs` carried three absolute
  input paths in a generated comment, the item this ADR had left as an owner decision.
  (b) The archive itself: `mach package` stamps every tar member with the wall-clock
  time of the packaging run and writes members in directory-listing order, and
  `package.sh` shipped that archive unchanged, so even two packaging runs over one
  build gave two hashes (ADR-0068, "Packaging order").
- **Decision.**
  5. `patches/features/0003-rfp-target-constants-path-independent-comment.patch`:
     `toolkit/components/resistfingerprinting/extract_rfp_targets.py` names its three
     inputs by file name. Comment only; the exported constants are computed as before.
     The patched upstream file is byte-identical in the verified 162.0 and 162.0.1
     source tarballs, and the patch applies to both without fuzz or offset. This is the
     owner decision named above. The owner has not yet decided it: the patch is
     proposed here and is accepted only by the owner merging this change. The series
     has five patches and
     `patch_set_sha256` changes, so a build from here does not share a patch-set
     identity with any earlier candidate.
  6. `build/scripts/normalize_archive.py`, run by `package.sh` on the fresh archive in
     both the `tar.xz` and the `deb` path, before the §11 permissions check, the package
     seal and the descriptor read it: member mtime = `SOURCE_DATE_EPOCH`, members in
     byte order of their names, GNU tar container without pax headers, and one fixed
     compressor invocation (`xz --format=xz --check=crc64 -6 --threads=1`, with
     `XZ_OPT` and `XZ_DEFAULTS` removed). Names, types, link targets, modes, numeric
     owners, `uname`/`gname` and file bytes are copied verbatim and compared with the
     original before it is replaced. Nothing is repaired: a setuid, group-writable,
     non-root or duplicate member still reaches the check that refuses it. A file that
     is not an xz stream, or a member with an extended attribute, stops the run.
     `repro-build.sh` applies the same rewrite to the archive it compares.
  7. Which timestamp: the one the bytes were built under. The attestation's
     `source_date_epoch` wins; a `SOURCE_DATE_EPOCH` in the packaging environment that
     contradicts it is refused in release mode (exit 6; a warning under `--dev`), as an
     explicit source revision already is. An attestation without the field leaves the
     environment's value. A release with neither stops; only `--dev` falls back to the
     HEAD commit time, the fallback `build.sh` uses.
  8. Tests: `tests/repro/test_rfp_targets_patch.py` (the patch applied to the unmodified
     upstream file with the runner's flags; the generator run before and after in two
     directories) and `tests/release/test_archive_normalization.py` (the tool on
     synthetic archives, and the real `package.sh` with a fake `mach`: two release runs
     in two directories ship identical archives; the descriptor and the signed seal bind
     the normalised file; the epoch rules of 7).
- **Alternatives rejected.** (1) Re-create the archive with `tar --sort=name --mtime`
  from an extracted tree: extraction as root or not changes owners and modes, and the
  result would depend on the GNU tar version as well as on xz. Rewriting the tar stream
  member by member never touches a filesystem. (2) Patch upstream's packaging makefiles
  to pass the timestamp: a larger patch in a file that moves between releases, and it
  would still leave member order and the compressor to the host. (3) Take the timestamp
  from the packaging environment only: `package.sh` runs in its own process, after
  `build.sh`, where the variable is normally unset; the attested value is the one the
  shipped `application.ini` BuildID was derived from. (4) Force owners to 0/0 while
  rewriting: it would turn a §11 failure into a pass. (5) Exclude the generated comment
  from the comparison instead of patching it: the comparison excludes nothing, and that
  stays so.
- **Measurement (2026-12-20).** Host: 4 cores, 15 GB, kernel 6.18.44, root,
  `OPENBOOK_BUILD_JOBS=4`, `MOZBUILD_STATE_PATH=/root/.mozbuild` (the default), xz 5.4.5,
  toolchain from `--enable-bootstrap` as above. Source: the verified 162.0.1 tarball
  (SHA-256 `7fd0dd43…c76f`), local merge of this branch at 324f12c onto the ADR-0070
  re-pin (f3cb04d), five patches, `patch_set_sha256` `346babf6…b831`,
  `SOURCE_DATE_EPOCH` 1797801193 (unset in the environment, so the HEAD commit time,
  the same commit for both). Each build ran the whole chain from a freshly extracted
  tree: fetch-verify, `apply-patches.sh`, `build.sh` and `package.sh` in release mode,
  signed with a disposable key. Tree C in `<scratch>/rC`, tree D in
  `<scratch>/rD-second-tree-longer-path`, one after the other; 51 and 50 minutes of
  `build.sh`.
  - **Archive: MATCH.** Both `openbook-162.0.1.en-US.linux-x86_64.tar.xz` files are
    86,749,100 bytes with SHA-256
    `63dc9f08d9f1e200ad6854af9b2615c34071ced23698ad3270855a403e338d9c` (`cmp` equal;
    `ci/repro-diff.sh` MATCH on the archives and on the extracted trees).
    44 of 44 shipped files identical, modes and listings identical, every member
    owned 0/0 with mtime 1797801193. `omni.ja`
    `e0e6b1c1091c72cb607de7f45d35c62a66ff877cf645da55521553479e441bd1`, `libxul.so`
    `ed05ba7231b4f4603057a35f727b278f6ff9cd832dd84739085996b9096a8dda` (packaged).
  - **Paths.** Neither build directory, nor `/tmp/claude-0`, occurs in either shipped
    tree or in either unpacked `omni.ja`. The header of `RFPTargetConstants.sys.mjs`
    names three file names.
  - **Re-pack.** In tree D, a second `package.sh --format tar.xz` run and then a
    `--format deb` run each re-ran `mach package` and each left an archive with the
    same SHA-256 `63dc9f08…8d9c`. The `.deb` built (`dd1c27c8…0a4e`); it was built once,
    so nothing is known about the reproducibility of the `.deb` file itself.
- **Declared inputs that are in the shipped bytes.** `MOZBUILD_STATE_PATH`: the string
  `/root/.mozbuild` is in `chrome/toolkit/content/global/buildconfig.html` inside
  `omni.ja` (decision 3: identical in both builds because both used the same value; a
  builder with another state path gets another `omni.ja`). `SOURCE_DATE_EPOCH` (BuildID
  and member mtimes). The xz program (5.4.5 here): another version may compress to
  other bytes; the uncompressed tar (`9e197ad3…329b` here) does not depend on it. The
  remapped prefixes `/topsrcdir/`, `/topobjdir/` are constants.
- **Still different, and left.** `openbook-build-provenance.json` (not shipped in the
  archive) differs between the two builds, as recorded above: it seals absolute
  `dist/bin` symlink targets. So the package seal, which names the attestation's hash,
  and both signatures differ too. `.lldbinit` is not packaged.
- **Not verified.** A second host, another user or `MOZBUILD_STATE_PATH`, another xz
  version, the container images, `repro-build.sh` end to end, an independent party,
  Windows and macOS, whether the built browser launches (no acceptance run on these
  two builds), and a build of this branch on the 162.0 pin (the patch was applied to
  the 162.0 tarball's file; no 162.0 build was made with it). `ci/repro-diff.sh` in
  archive mode still reports only whole-archive hashes. The status is therefore:
  **one-host, two-directory repeatability of the shipped `tar.xz`: MATCH; independent
  reproducibility: not demonstrated.**
