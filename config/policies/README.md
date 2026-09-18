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
- Pocket: disabled through the locked pref `extensions.pocket.enabled` only. Firefox 156
  dropped the `DisablePocket` policy, so carrying it would be a dead key that reads as
  protection (verified against the built candidate's active-policy list).
- `DisableDefaultBrowserAgent: true`, `DontCheckDefaultBrowser: true` — no
  default-browser nag/agent.
- `OverrideFirstRunPage: ""`, `OverridePostUpdatePage: ""`, `NoDefaultBookmarks:
  true` — no first-run marketing, no post-update tour, no bundled bookmarks.
- `Cookies.Behavior: "reject-tracker-and-partition-foreign"` (Locked: false) and
  `EnableTrackingProtection {Value: true, Cryptomining, Fingerprinting}`
  (Locked: false) — strong tracking defaults the user can still relax.
- `FirefoxHome` — sponsored top sites, Pocket, sponsored Pocket, snippets and
  highlights all off.
- `UserMessaging` (Locked: true) — extension/feature recommendations, urlbar
  interventions, "More from Mozilla" and What's New all off; onboarding skipped.
- `FirefoxSuggest` / `SearchSuggestEnabled: false` — no sponsored or remote
  suggestions; no per-keystroke suggestion egress by default.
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
- `DNSOverHTTPS` — DoH on with a neutral provider and fallback; not locked.
- `ExtensionSettings` — the three first-party OpenBook extensions
  (`vault-ui@openbook.browser`, `proxy-manager@openbook.browser`,
  `ai-sidebar@openbook.browser`) are explicitly `allowed`; the `*` default is
  also `allowed` so users keep add-on freedom, with a trust-reminder install
  message.
- `Permissions` — Location requests blocked by default (matches `geo.enabled`
  off in the `.cfg`); Camera/Microphone/Notifications left to per-site prompts;
  Autoplay `block-audio-video`.
- `DisableAppUpdate: true` — the in-app updater is **OFF** (ADR-0018): OpenBook
  runs no update server, so leaving it on would poll Mozilla's endpoint
  (unsolicited egress) and could serve stock Firefox MARs. Security updates flow
  via the signed package channels (deb/rpm/Flatpak/winget/Homebrew), MFSA-tracked
  on a 1–2 day SLA. Mirrors `app.update.auto` locked off in `openbook.cfg` §11.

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

CI additionally validates the file against the upstream
`policies-schema.json` of the pinned Firefox 145.0.2 on a real checkout, since
the schema can shift between Firefox versions.
