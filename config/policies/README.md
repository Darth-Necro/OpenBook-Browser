<!-- SPDX-License-Identifier: MPL-2.0 -->

# OpenBook enterprise policies (`policies.json`)

This is the Mozilla **enterprise policy engine** layer. It is **defense in
depth**, deliberately duplicating several of the locks already set in
`config/autoconfig/openbook.cfg`. If a future Firefox release changes a pref
name, or an AutoConfig edge case fails to apply, the policy still enforces the
invariant (and vice-versa). Belt and suspenders is intentional here because
"zero telemetry" is a hard security invariant, not a preference.

## Where it ships

`policies.json` is installed at:

- Linux: `<install>/distribution/policies.json`
- Windows: `<install>\distribution\policies.json`
- macOS: `<App>.app/Contents/Resources/distribution/policies.json`

(See the packaging scripts.) On enterprise-managed
systems the OS policy store can also supply it; OpenBook ships its own so the
defaults hold on every install.

## Policy vs. AutoConfig — division of labor

| Use **policy** for | Use **AutoConfig** for |
|---|---|
| Things the policy engine models as first-class controls: default search engine, extension install allow/blocklists, disabling whole features (Pocket, studies, telemetry), user-messaging/recommendation surfaces, DoH provider, permission defaults. | The long tail of `about:config` prefs with no policy equivalent, and any value that must be **locked** at the pref layer (speculative connections, HTTPS-only, beacon, prefetch, referrer policy, fingerprinting nuance). |

Rule of thumb: if Mozilla exposes a policy for it, set the policy **and** the
pref. Otherwise the pref (`.cfg`) is the only mechanism.

## What this file enforces (highlights)

- `DisableTelemetry: true`, `DisableFirefoxStudies: true` — telemetry/Shield off
  at the policy layer (mirrors the locked `.cfg` telemetry block).
- Pocket: **nothing to disable.** Pocket was retired upstream and Firefox 156
  ships neither the `DisablePocket` policy handler nor any `extensions.pocket.*`
  pref. Both layers previously carried a Pocket control; both were dead keys that
  read as protection. Removed.
- `DisableDefaultBrowserAgent: true`, `DontCheckDefaultBrowser: true` — no
  default-browser nag/agent.
- `OverrideFirstRunPage: ""`, `OverridePostUpdatePage: ""`, `NoDefaultBookmarks:
  true` — no first-run marketing, no post-update tour, no bundled bookmarks.
- `Cookies.Behavior: "reject-tracker-and-partition-foreign"` (Locked: false) and
  `EnableTrackingProtection {Value: true, Cryptomining, Fingerprinting}`
  (Locked: false) — strong tracking defaults the user can still relax.
- `FirefoxHome` — sponsored top sites, sponsored stories, stories, highlights
  and the **weather widget** all off. (`Snippets` was removed: it is present in
  the 156 policy *schema* but has no handler in `Policies.sys.mjs`, so it is a
  dead key.) Weather matters because the widget calls the Merino weather
  endpoints, which implies handing over a coarse location.
- `UserMessaging` (Locked: true) — extension/feature recommendations, urlbar
  interventions, "More from Mozilla" and What's New all off; onboarding skipped.
- `FirefoxSuggest` (**`Locked: true`**) / `SearchSuggestEnabled: false` — no
  sponsored or remote suggestions; no per-keystroke suggestion egress. The lock
  is load-bearing, not cosmetic — see "Locked is not optional" below. The 156
  key is `OnlineEnabled`; `ImproveSuggest` is the deprecated spelling.
- `AIControls` (`Default: {Value: "blocked", Locked: true}`) — the upstream
  control for every built-in AI feature: sidebar chatbot, translations, PDF alt
  text, smart tab groups, link-preview key points and Smart Window. `Default`
  applies to any feature without its own key, so an AI feature added by a future
  upstream release is blocked on the next re-pin instead of shipping enabled.
  That is exactly what happened at the 162 re-pin: Firefox 162 added the
  `SpeechRecognition` and `CustomWidgets` keys (`browser.ai.control.speechRecognition`
  / `.generatedWidgets`), and the 162 handler resolves a feature with no key of
  its own to `Default` (`param[key] ?? defaultItem` in `Policies.sys.mjs`), so
  both were already blocked and locked without a policy change.
  Mirrors the locked `browser.ai.control.*` block in the `.cfg`.
- `DisableRemoteImprovements: true` + `UserMessaging.FirefoxLabs: false` — these
  disallow the `NimbusRollouts` and `FirefoxLabs` features. Nimbus is what lets
  Mozilla flip prefs in a shipped browser remotely, and in 156 it is also the
  only gate left on DAP telemetry. `ExperimentAPI.enabled` is
  `labsEnabled || rolloutsEnabled || studiesEnabled`, so `DisableFirefoxStudies`
  alone left it **on**; all three terms are now false.
- `SearchEngines.Default: "DuckDuckGo"` — a privacy-respecting default. **Users
  can change it** (`PreventInstalls: false`); this is a default, not a lock.
  **Channel caveat (ADR-0019):** the entire `SearchEngines` policy group is
  honored **only on Firefox ESR / enterprise** builds, not on the rapid-release
  (stable) channel that OpenBook pins (ADR-0001). On the shipped stable build
  this policy **silently no-ops** and the built-in default engine applies. The
  effective default engine on stable is therefore delivered by a build-host
  search-configuration override (LibreWolf-style), tracked as a **release
  blocker** in `docs/RELEASE-CHECKLIST.md`; a real-build acceptance check must
  confirm the effective default is DuckDuckGo. The policy is kept for ESR-rebuild
  parity. The static JSON test asserts the policy DECLARES DuckDuckGo — it cannot
  detect the ESR-only runtime gate.
- `DNSOverHTTPS` — DoH on with a neutral provider; **`Fallback: false`** (the
  handler maps `Enabled: true` + `Fallback: false` to `network.trr.mode` 3, DoH
  only, in `Policies.sys.mjs`), so a failed DoH lookup is never retried in
  plaintext through the OS resolver. The user can still change the resolver and
  the mode in Settings (`Locked: false`). This replaced mode 2 + `Fallback: true`
  after the real 162.0 candidate browser was seen sending plaintext UDP/53 queries to the OS
  resolvers when the resolver was unreachable. Trade-off: no name resolution while
  the DoH resolver is unreachable (captive portals, DoH-blocking networks); `.local`
  and `localhost` still use the native resolver. Product decision awaiting owner
  confirmation: `docs/adr-pending/G2a.md`, `docs/remediation/owner-actions.md` B1.
  To revert, set `Fallback: true` here AND `network.trr.mode` to 2 in `openbook.cfg`.
- `ExtensionUpdate: false` — no background add-on update check (the handler locks
  `extensions.update.enabled` false; same lock in `openbook.cfg`). Upstream default
  is on and asks `versioncheck-bg.addons.mozilla.org` daily about every non-system
  add-on, including OpenBook's own application-scope XPIs. Manual, user-initiated
  "Check for updates" still works.
- `ExtensionSettings` — the **two** first-party OpenBook extensions that this
  preview actually ships (`proxy-manager@openbook.browser`,
  `ai-sidebar@openbook.browser`) are explicitly `allowed`; the `*` default is
  also `allowed` so users keep add-on freedom, with a trust-reminder install
  message. `vault-ui@openbook.browser` is **excluded** from the preview
  (`release/scope-manifest.json`) because profile encryption is unimplemented,
  and it must NOT have a policy entry — a permission for a feature that does not
  ship is a dead grant that reads as support for it.
  `tests/privacy-regression/test_policies_json.py::test_bundled_extensions_match_scope`
  derives both lists from the scope manifest and fails if they drift.
- `Permissions` — Location requests blocked by default (matches `geo.enabled`
  off in the `.cfg`); Camera/Microphone/Notifications left to per-site prompts;
  Autoplay `block-audio-video`.
- `DisableAppUpdate: true` — the in-app updater is **OFF** (ADR-0018): OpenBook
  runs no update server, so leaving it on would poll Mozilla's endpoint
  (unsolicited egress) and could serve stock Firefox MARs. Security updates flow
  via the signed package channels (deb/rpm/Flatpak/winget/Homebrew), MFSA-tracked
  on a 1–2 day SLA. Mirrors `app.update.auto` locked off in `openbook.cfg` §11.

## Locked is not optional — a policy can UNLOCK an AutoConfig lock

This is the least obvious thing about this layer, and it bit us.

AutoConfig (`openbook.cfg`) runs **before** the enterprise policy engine. When a
policy sets a pref it goes through `PoliciesUtils.setDefaultPref`
(`toolkit/components/enterprisepolicies/PoliciesHelpers.sys.mjs`), which
unconditionally unlocks the pref first and only re-locks it when:

```js
if (locked || (prefWasLocked && locked !== false)) {
  Services.prefs.lockPref(prefName);
}
```

So an **explicit `"Locked": false`** on a policy group does not merely decline to
lock — it **strips a lock `openbook.cfg` already applied** and overwrites the
default. Because the policy runs second, the policy wins.

`FirefoxSuggest` was shipping with `"Locked": false` while the `.cfg` locked
`browser.urlbar.suggest.quicksuggest.sponsored`, so the policy layer was quietly
undoing the pref layer — the exact inverse of the defense-in-depth this file is
supposed to provide.

**Rule:** if a policy group drives a pref the `.cfg` locks, it must be
`"Locked": true` (or omit `Locked` entirely, which leaves an existing lock
alone). Never `false`.

`tests/privacy-regression/test_policy_cfg_agreement.py::test_no_policy_unlocks_a_cfg_lock`
enforces this structurally; extend `POLICY_PREFS_THAT_CFG_LOCKS` there when you
add a policy group that drives a locked pref.

`"Locked": false` remains correct for groups that drive prefs the `.cfg` sets
with `defaultPref` (`Cookies`, `EnableTrackingProtection`, `DNSOverHTTPS`,
`FirefoxHome`) — there is no lock to strip, and the user keeps control.

## Validation

`policies.json` is **strictly valid JSON** — JSON has no comments, so this file
contains none. Every key/sub-key/enum used here was checked against the Mozilla
policy schema (`policies-schema.json`) and the
[mozilla/policy-templates](https://github.com/mozilla/policy-templates)
documentation. Notably, only real policies are used (e.g. there is no
`DisableTelemetryCoordinator` — that is not a policy).

> **Schema-valid ≠ runtime-effective.** The policy schema does not encode which
> policies are gated to the ESR/enterprise channel. `SearchEngines` in
> particular is **ESR-only** and no-ops on the pinned rapid-release build
> (ADR-0019); schema validation and the static JSON test both pass while it has
> zero runtime effect. Anything channel-gated must be confirmed by a real-build
> acceptance check, not by the static gates alone.

Validate locally:

```sh
python3 -c "import json; json.load(open('config/policies/policies.json'))"
```

The authoritative, dependency-free check is
`tests/privacy-regression/test_policies_json.py` (`python3` to run).

The file should also be validated against the upstream `policies-schema.json`
of the pinned Firefox 162.0.1 on a real checkout, since the schema can shift
between Firefox versions. **No CI step performs this validation today**; it is a
manual maintainer step until one is added. Last done by hand on 2026-12-20 for the
re-pin (ADR-0070): every top-level policy key in `policies.json` is a property of the
schema in the verified 162.0.1 source, and that schema file is byte-identical to the
previous pin's. Key names only; the values were not validated against the schema.
