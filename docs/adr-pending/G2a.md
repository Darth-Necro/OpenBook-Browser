# Pending ADRs from stream G2a (preferences, probe, egress policy; evidence from the real 162.0 browser)

For the lead to renumber and merge into docs/DECISIONS.md. Nothing here edits it. Evidence was read from a
real Firefox 162.0 linux-x64 build (compiled from repo 704446c; packaged archive sha256 8159ef07...), extracted
under /tmp/obrun-g2a and run as uid nobody, headless, throwaway profiles, with the Marionette probe
(`remote.prefs.recommended=false`) and, for packets, a no-route network namespace pair with tcpdump on the collector side.
The extension XPIs in that build are stale relative to this tree; nothing here depends on their contents.

## G2a-1 Measure the product, not the automation (probe launch contract)
Context: Marionette applies `remote/shared/RecommendedPreferences.sys.mjs` to the default branch unless
`remote.prefs.recommended` is false. That list sets `browser.safebrowsing.{malware,phishing,downloads,blockedURIs}.enabled=false`,
`extensions.update.enabled=false`, `extensions.update.url`, `services.settings.server=data:,#remote-settings-dummy/v1` and more.
Every earlier probe value was therefore the automation's. Two repository claims were consequences: "Firefox disables Safe Browsing
itself" (the shipped browser reports those prefs TRUE and unlocked) and the Stream F "observed" `extensions.update.enabled=false`
(shipped value TRUE). Separately, Firefox 162 rejects the `-remote-allow-system-access` flag and needs
`MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1`.
Decision: `marionette_probe.launch()` sets the environment variable, drops the flag, always writes `marionette.port` and
`remote.prefs.recommended=false` into the profile's `user.js`; `evaluate()` fails every expectation if
`remote.prefs.recommended.applied` reads true. Dead probe prefs (`extensions.install.requireBuiltInCerts`,
`extensions.manifestV2.enabled`, `extensions.manifestV3.enabled`) were removed from `probe_prefs`; meaningful ones that exist in 162
were added. `installed-extension-boundary.md` now says the XPIs are at `<root>/browser/extensions/`.
Limits: Marionette still has to be enabled to read anything, so the browser is not in its byte-for-byte shipped runtime state;
`remote.prefs.recommended.applied` guards the one mechanism found. Probe output is configuration state, not packet evidence.

## G2a-2 Prefs found ON and unlocked in the real browser are locked off
Evidence for each is from the 162.0 source (read-only) and the real browser.
- `browser.newtabpage.activity-stream.feeds.telemetry` (TRUE): a real pref, generated at runtime from the newtab feed table
  (`browser/extensions/newtab/lib/ActivityStream.sys.mjs`, `feeds.${config.name}`); the 156 sweep wrongly called it dead because no
  literal declaration exists. It gates `TelemetryFeed` (Glean newtab pings). Locked false; removed from the DEAD list in the tests and added to the allowlist.
  about:newtab still loads with it off (observed: readyState complete, root element present).
- `browser.search.serpEventTelemetryCategorization.enabled` (TRUE): exists only to record Glean SERP telemetry, and downloads the
  `search-categorization` Remote Settings collection and attachments to do so. Not a security purpose. Locked false.
- `browser.contentblocking.report.lockwise.enabled` (TRUE) and `.monitor.enabled`: about:protections cards. Monitor requests need a signed-in
  Firefox Account (`identity.fxaccounts.enabled` is locked off) and an opened about:protections page, so they cannot send today; locked off as
  defence in depth because the cards advertise Mozilla services.
- `extensions.update.enabled` (TRUE, shipped default): `AddonManager.backgroundUpdateCheck()` asks `versioncheck-bg.addons.mozilla.org` daily for
  every add-on that is not a system or builtin one (`XPIDatabase.sys.mjs` PERM_CAN_UPGRADE), including OpenBook's own application-scope XPIs,
  sending IDs, versions, app version, OS and locale. That host is in no egress rule. Locked false in `openbook.cfg` and by policy `ExtensionUpdate: false`.
  Cost: a user's own add-ons no longer update in the background (manual "Check for updates" still works); first-party add-ons ship with the browser.
  NOT observed on the wire (the 45 s capture window ends before the daily timer); the finding is from source plus the observed pref value.
  Owner decision B1a: confirm, or approve the host as a documented service.
- `services.settings.server`: absent as a pref in the shipped browser (the default comes from `AppConstants.REMOTE_SETTINGS_SERVER_URLS`);
  Marionette's dummy value was ignored because the channel is `release` (`Utils.sys.mjs` allowServerURL). Now locked to the production URL so the
  pref and the behaviour agree. NOT turned off: Remote Settings is an approved security service.
- `extensions.blocklist.enabled` (TRUE): kept ON by decision (approved security service). In 162 the blocklist is delivered through Remote Settings
  (`Blocklist.sys.mjs`, collections `addons`, `addons-bloomfilters`, `gfx`), i.e. the same approved hosts, not a separate endpoint; `addonItemURL`
  (addons.mozilla.org) is only used when a user opens details of a blocked add-on. `release/egress-policy.json` states this.
- Safe Browsing: see G2a-4.
Policy duplicates: `ExtensionUpdate: false`, `DNSOverHTTPS.Fallback: false`. No first-class policy exists for the others (the repo's rule: set the policy
when Mozilla exposes one, otherwise the pref is the only mechanism). `tests/privacy-regression/test_policy_cfg_agreement.py` pins agreement.

## G2a-3 Remote Settings DNS query: attribution, and strict DoH (PRODUCT DECISION, owner confirmation pending)
Attribution: the first-run plaintext DNS query for `firefox.settings.services.mozilla.com` (Stream F F8) comes from the Remote Settings client:
`Utils.fetchChangesetsBundle()` (startup bundle) and the newtab `WallpaperFeed`, both through `Utils.baseAttachmentsURL()` (server-root capabilities
lookup); the browser log prints "startup changesets bundle could not be extracted" and "Error fetching the wallpaper attachments URL". A 45 s no-route
capture of the unmodified build with `MOZ_REMOTE_SETTINGS_DISABLED=1` has no DNS packet at all; without it, 4 plaintext queries (2 resolvers alternating).
Stream F saw the dummy `data:` pref and concluded the server was unreachable; wrong, see G2a-1 (release channel ignores the dummy).
It cannot be stopped without disabling an approved service; it is now attributed in `release/egress-policy.json` (hosts, entry points, consumers).
Decision (recommended choice, implemented): `network.trr.mode` 3 (DoH only) as a `defaultPref`, with policy `DNSOverHTTPS {Enabled: true, Fallback: false}`
(the handler maps that to mode 3). The harness is NOT weakened: it never declares a DoH-down event, so any plaintext DNS in a capture to any resolver for
any name is prohibited; the `fallback_resolver` block stays only for the opt-out variant and the classifier's boundary unit tests.
Trade-off: when the DoH resolver is unreachable (captive portal, DoH-blocked network, offline resolver) names do not resolve until the user changes the
resolver or mode in Settings. `.local` and `localhost` still resolve natively (`network.trr.builtin-excluded-domains`, `ComputeEffectiveTRRMode`); with a SOCKS
proxy the proxy resolves names. OS parental-control detection also bypasses TRR upstream. In exchange there is no plaintext downgrade by an on-path party and the
first-run capture shows 0 DNS packets (before: 4).
Alternative (previous behaviour): mode 2 plus `Fallback: true`; change BOTH `network.trr.mode` in `openbook.cfg` and `DNSOverHTTPS.Fallback` in
`policies.json` (the agreement test fails otherwise). Not yet done: locking the mode or the resolver (user agency vs enforcement is the owner's call).
Limits: with no route, DoH never connected, so TLS/SNI and successful-resolution behaviour of mode 3 were NOT observed; availability of resolution through a
reachable Quad9 was not tested here.

## G2a-4 Safe Browsing is UNAVAILABLE and now locked off
Observed in the real browser: `AppConstants.MOZ_GOOGLE_SAFEBROWSING_API_KEY` is `no-google-safebrowsing-api-key`; `SafeBrowsing.providers` shows `updateURL` and
`gethashURL` empty for `google`, `google4` and `google5` (the pref text still contains the literal `%GOOGLE_SAFEBROWSING_API_KEY%`, which is unformatted pref text,
not a usable URL). So no Google request can be made. But the features themselves were TRUE and unlocked (the "browser disables them" claim was the Marionette artifact),
so Settings showed protection that did not exist. Locked OFF: malware, phishing, blockedURIs, downloads, downloads.remote (+ url blank), realTime, globalCache.
Not touched: the `moz-sbrs` Mozilla tracking-protection provider on the same pref branch; its gethash host `shavar.services.mozilla.com` is in no egress rule, so a connection
would be judged unattributed (not observed; the source expectation is that the `-digest256` tracking tables need no gethash, not verified at packet level).
`release/scope-manifest.json` (digest-pinned, not edited here) and `release/tester6-ledger.json` still carry the old "Firefox disables it itself" wording: lead to correct.
A keyed maintainer build must flip the locks in `openbook.cfg` and `expect-preview.json` in the same commit.

## G2a-5 pingsender (F10): reachability and removal recipe (NOT applied)
`pingsender` (668 KB) is in the package via `browser/installer/package-manifest.in` line `@BINPATH@/pingsender@BIN_SUFFIX@` and the unconditional
`toolkit/components/telemetry/moz.build` DIRS entry. It is launched only from `TelemetrySend.runPingSender()` with a URL and ping path supplied by the
caller, so the binary alone is inert. In this configuration it is unreachable by two independent gates: (1) `sendingEnabled()` returns false first when
`Services.telemetry.isOfficialTelemetry` is false (MOZ_TELEMETRY_REPORTING is compiled out: AppConstants `MOZ_TELEMETRY_REPORTING=false`), which also covers the
"deletion-request ping even when upload is off" branch; (2) `datareporting.healthreport.uploadEnabled` is locked false. The Nimbus-selected background-task variant of the sender
(`NimbusFeatures.pingsender`) was not examined; Nimbus rollouts are locked off.
Recommendation: still remove it (a shipped, network-capable telemetry helper contradicts the "zero telemetry" invariant and costs a code-signing/permission entry).
Smallest change: a new privacy patch (series entry after the existing package-manifest patch) deleting the packaging line. This hunk applies cleanly with `patch -p1` to the pinned
162.0 file (dry-run checked), but it was NOT built or packaged, and the sealed build attestation, the signed inventory and `package_manifest.py` expectations were not
re-run with the binary absent:

    --- a/browser/installer/package-manifest.in
    +++ b/browser/installer/package-manifest.in
    @@ -429,7 +429,6 @@
     
     ; [ Ping Sender ]
     ;
    -@BINPATH@/pingsender@BIN_SUFFIX@
     
     ; [ Native Messaging Host Proxy ]
     ;

The binary is still compiled into `dist/bin` (harmless there); the deb path copies `dist/bin` raw (Stream F F4) and would need its own filter. macOS lists `/pingsender`
in `browser/app/macbuild/Contents/MacOS-files.in` and Windows needs the matching `package-manifest.in` entries; those were not examined for a Windows or macOS build.
Do not remove it by deleting the file after `mach package`: that would break the signed inventory and the tar/deb identity checks. Verification after a rebuild:
`tar -tf <archive> | grep -c pingsender` is 0 and `build_provenance.py --verify-package` plus `package_manifest.py` still pass.

## G2a-6 Residuals recorded, not changed
- The new-tab wallpaper feed fetches Remote Settings records at launch: not a security purpose, rides the approved host. Disabling is an owner choice.
- `media.gmp-provider.enabled` and `media.gmp-gmpopenh264.enabled` are TRUE (OpenH264 downloads on demand from aus5.mozilla.org, documented as user-initiated).
- `extensions/proxy-manager/README.md` still says DoH has a plaintext fallback (`DNSOverHTTPS.Fallback: true`); `README.md`, `docs/SECURITY.md`,
  `docs/THREAT-MODEL.md` and `release/scope-manifest.json` do too. Outside this stream's ownership; the lead should align them with G2a-3.
- Packet-level evidence is exploratory (no route, 45 s windows, one run per condition): it is not the harness gate and not PASS-INSTALLED for a release.
