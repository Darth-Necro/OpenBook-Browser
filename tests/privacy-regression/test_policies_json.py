#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Privacy-regression: validate config/policies/policies.json.

Asserts the file is strictly valid JSON, the top-level key is "policies", and
the privacy-critical policies are present with the expected values (defense in
depth duplicating the AutoConfig locks). Pure stdlib; runnable with python3 and
pytest-discoverable.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
POLICIES = ROOT / "config" / "policies" / "policies.json"
# The distribution copy is what some packaging/CI paths validate; it MUST stay in
# lockstep with the canonical config/policies copy (see test_distribution_copy_in_sync).


def load() -> dict:
    return json.loads(POLICIES.read_text(encoding="utf-8"))


DATA = load()
P = DATA.get("policies", {})


def test_is_valid_json_with_policies_root() -> None:
    # load() above already proves it parses; assert structure here.
    assert isinstance(DATA, dict)
    assert "policies" in DATA, 'top-level key must be "policies"'
    assert isinstance(P, dict)


def test_telemetry_and_studies_disabled() -> None:
    assert P.get("DisableTelemetry") is True
    assert P.get("DisableFirefoxStudies") is True


def test_pocket_policy_not_reintroduced() -> None:
    # Firefox 156 retired the DisablePocket policy; the built candidate's active
    # policy list does not contain it. Keeping the key would read as protection
    # while doing nothing. Pocket is disabled by the locked pref instead
    # (asserted in test_policy_cfg_agreement.py and on the running browser by
    # tests/acceptance/marionette_probe.py).
    assert "DisablePocket" not in P, (
        "DisablePocket is not implemented by the pinned Firefox and must not be listed")


def test_default_browser_agent_off() -> None:
    assert P.get("DisableDefaultBrowserAgent") is True
    assert P.get("DontCheckDefaultBrowser") is True


def test_first_run_and_bookmarks_neutral() -> None:
    assert P.get("OverrideFirstRunPage") == ""
    assert P.get("OverridePostUpdatePage") == ""
    assert P.get("NoDefaultBookmarks") is True


def test_in_app_updater_disabled() -> None:
    # ADR-0018: no OpenBook update server exists; the in-app updater would poll
    # Mozilla's endpoint (unsolicited egress) and could serve stock Firefox.
    # Updates flow via signed package channels (ADR-0013).
    assert P.get("DisableAppUpdate") is True


def test_tracking_protection_policy() -> None:
    etp = P.get("EnableTrackingProtection")
    assert isinstance(etp, dict)
    assert etp.get("Value") is True


def test_firefox_suggest_is_locked() -> None:
    """Finding P-g. PoliciesUtils.setDefaultPref UNLOCKS a pref when the policy
    passes Locked:false:

        if (locked || (prefWasLocked && locked !== false)) lockPref(prefName)

    AutoConfig runs BEFORE enterprise policies, so a `Locked: false` policy on a
    pref openbook.cfg locked does not merely "not lock" it — it strips the
    existing lock and overwrites the default. FirefoxSuggest drives
    browser.urlbar.suggest.quicksuggest.{all,sponsored} and
    browser.urlbar.quicksuggest.online.enabled, all of which the cfg locks, so
    it MUST be Locked: true or the policy layer silently undoes the cfg."""
    fs = P.get("FirefoxSuggest")
    assert isinstance(fs, dict)
    assert fs.get("Locked") is True, (
        "FirefoxSuggest must be Locked:true — Locked:false UNLOCKS the "
        "openbook.cfg quicksuggest locks (PoliciesUtils.setDefaultPref)")
    assert fs.get("SponsoredSuggestions") is False
    assert fs.get("WebSuggestions") is False
    # `ImproveSuggest` is deprecated in 156 and replaced by `OnlineEnabled`.
    assert "ImproveSuggest" not in fs, (
        "ImproveSuggest is the deprecated 156 spelling; use OnlineEnabled")
    assert fs.get("OnlineEnabled") is False


def test_user_messaging_recommendations_off() -> None:
    um = P.get("UserMessaging")
    assert isinstance(um, dict)
    assert um.get("ExtensionRecommendations") is False
    assert um.get("FeatureRecommendations") is False
    assert um.get("WhatsNew") is False


def test_firefox_home_no_sponsored_or_pocket() -> None:
    fh = P.get("FirefoxHome")
    assert isinstance(fh, dict)
    assert fh.get("SponsoredTopSites") is False
    assert fh.get("Pocket") is False
    assert fh.get("SponsoredPocket") is False
    # Firefox 156 renamed the story surface and added a weather widget that
    # calls the Merino weather endpoints. Both must be off here too, or the
    # policy layer re-enables what openbook.cfg turned off.
    assert fh.get("Stories") is False, "FirefoxHome.Stories must be false in 156"
    assert fh.get("SponsoredStories") is False
    assert fh.get("Weather") is False


def test_firefox_home_carries_no_dead_keys() -> None:
    """`FirefoxHome.Snippets` is in the 156 policy SCHEMA but has no
    implementation in Policies.sys.mjs — nothing reads it. Same class of defect
    as DisablePocket: a key that reads as protection and does nothing. The
    snippets surface is disabled by pref instead."""
    fh = P.get("FirefoxHome", {})
    assert "Snippets" not in fh, (
        "FirefoxHome.Snippets is schema-only in Firefox 156 (no handler in "
        "Policies.sys.mjs); remove the dead key")


def test_homepage_policy_absent() -> None:
    """Finding P-c. The Homepage policy pointed startup and the Home button at
    about:home — Firefox's activity stream — while new-tab was the OpenBook
    page, so the browser had two different, inconsistent home surfaces. The
    homepage is owned by the first-party extension
    (chrome_settings_overrides.homepage); branding prefs keep about:home as the
    fallback. A policy Homepage would OVERRIDE the extension, so it must not
    exist here."""
    assert "Homepage" not in P, (
        "the Homepage policy overrides the extension's chrome_settings_overrides"
        ".homepage; the extension owns the home surface")


def test_ai_controls_blocked_and_locked() -> None:
    """Finding P-a, policy half. AIControls is the 156 enterprise control for
    every built-in AI feature; `Default` applies to all of them unless a
    per-feature key overrides it, so a future upstream AI feature is blocked
    too."""
    ai = P.get("AIControls")
    assert isinstance(ai, dict), "AIControls policy missing (Firefox 156 AI control)"
    default = ai.get("Default")
    assert isinstance(default, dict)
    assert default.get("Value") == "blocked", (
        f'AIControls.Default.Value must be "blocked", got {default.get("Value")!r}')
    assert default.get("Locked") is True, (
        "AIControls.Default must be Locked; an unlocked policy value UNLOCKS the "
        "matching openbook.cfg lockPref (PoliciesUtils.setDefaultPref)")
    # No per-feature key may re-open a feature.
    for key, item in ai.items():
        if key == "Default":
            continue
        assert item.get("Value") == "blocked", (
            f"AIControls.{key} re-enables an AI feature: {item!r}")


def test_remote_experiments_disabled() -> None:
    """Nimbus rollouts are remote pref flips. `DisableRemoteImprovements`
    disallows the NimbusRollouts feature (Policies.sys.mjs:1288) and
    `UserMessaging.FirefoxLabs: false` disallows FirefoxLabs — the other two
    terms of ExperimentAPI.enabled besides studies."""
    assert P.get("DisableRemoteImprovements") is True, (
        "DisableRemoteImprovements must be true; without it NimbusRollouts stays "
        "allowed and remote experiment recipes are still applied")
    um = P.get("UserMessaging", {})
    assert um.get("FirefoxLabs") is False, (
        "UserMessaging.FirefoxLabs must be false; ExperimentAPI.enabled is true "
        "whenever FirefoxLabs is allowed, regardless of the studies setting")


def test_search_engine_privacy_default_declared() -> None:
    # NOTE (ADR-0019): the SearchEngines policy is honored ONLY on Firefox ESR /
    # enterprise builds, NOT on the rapid-release channel OpenBook pins — so on
    # the shipped stable build this DECLARATION silently no-ops and does not set
    # the runtime default engine. This static check asserts the policy declares
    # DuckDuckGo (kept for ESR parity + intent); it CANNOT verify the effective
    # runtime default. The stable-channel default-engine mechanism (a build-host
    # search-config override) and a real-build acceptance check are tracked as a
    # release blocker in docs/RELEASE-CHECKLIST.md.
    se = P.get("SearchEngines")
    assert isinstance(se, dict)
    assert se.get("Default") == "DuckDuckGo"
    # Users may still install/change engines — not a lock.
    assert se.get("PreventInstalls") in (False, None)


def _scope_extension_ids() -> tuple[set[str], set[str]]:
    """(included_addon_ids, excluded_addon_ids) from the scope manifest."""
    scope = json.loads((ROOT / "release" / "scope-manifest.json").read_text(encoding="utf-8"))
    comps = scope["preview"]["components"]
    inc = {c["addon_id"] for c in comps["included"] if c.get("kind") == "extension"}
    exc = {c["addon_id"] for c in comps["excluded"] if c.get("kind") == "extension"}
    return inc, exc


def test_bundled_extensions_match_scope() -> None:
    # The shipped policy MUST allow exactly the extensions the scope manifest
    # includes, and MUST NOT carry a dead ExtensionSettings entry for an excluded
    # feature (Gate A: no dead permission for excluded features). Derived from the
    # scope manifest so a scope change reconciles automatically.
    ext = P.get("ExtensionSettings")
    assert isinstance(ext, dict)
    included, excluded = _scope_extension_ids()
    assert included, "scope manifest lists no included extensions"
    for ext_id in included:
        assert ext_id in ext, f"included extension missing ExtensionSettings entry: {ext_id}"
        assert ext[ext_id].get("installation_mode") == "allowed"
    for ext_id in excluded:
        assert ext_id not in ext, (
            f"EXCLUDED feature {ext_id} still has a policy entry — remove the dead permission (Gate A)"
        )
    # Sane default for everything else.
    assert "*" in ext
    assert ext["*"].get("installation_mode") in ("allowed", "blocked")
    # The blocked-install message must not advertise excluded features.
    msg = ext["*"].get("blocked_install_message", "")
    assert "vault" not in msg.lower(), "blocked_install_message advertises the excluded vault feature"


# The pinned privacy resolver. The default DNS provider is a privacy-relevant
# choice, so it is asserted explicitly (not merely "enabled").
EXPECTED_DOH_PROVIDER = "https://dns.quad9.net/dns-query"


def test_dns_over_https_present() -> None:
    doh = P.get("DNSOverHTTPS")
    assert isinstance(doh, dict)
    assert doh.get("Enabled") is True
    # Assert the RESOLVER, not just that DoH is on: a swap to an attacker- or
    # logging-resolver would otherwise ship green (the old test only checked
    # Enabled). ProviderURL must be the pinned privacy resolver.
    assert doh.get("ProviderURL") == EXPECTED_DOH_PROVIDER, (
        f"DoH ProviderURL must be {EXPECTED_DOH_PROVIDER}, got {doh.get('ProviderURL')!r}"
    )


def _cfg_trr_uri() -> str:
    """Extract network.trr.uri from the AutoConfig cfg (comments stripped)."""
    from cfgparse import strip_js_comments

    cfg = ROOT / "config" / "autoconfig" / "openbook.cfg"
    body = strip_js_comments(cfg.read_text(encoding="utf-8"))
    m = re.search(
        r"""(?:lockPref|defaultPref|pref)\s*\(\s*["']network\.trr\.uri["']\s*,\s*"""
        r"""["']([^"']+)["']\s*\)""",
        body,
    )
    assert m, "network.trr.uri not found in openbook.cfg"
    return m.group(1)


def test_doh_provider_agrees_with_cfg() -> None:
    """The enterprise policy and the AutoConfig cfg independently set the DoH
    resolver; they MUST name the same host. A disagreement (one swapped, one not)
    is a whole class of misconfig the per-file checks miss on their own."""
    doh = P.get("DNSOverHTTPS", {})
    assert doh.get("ProviderURL") == _cfg_trr_uri(), (
        "policy DNSOverHTTPS.ProviderURL must equal cfg network.trr.uri "
        f"({doh.get('ProviderURL')!r} != {_cfg_trr_uri()!r})"
    )


def main() -> None:
    fns = [v for k, v in sorted(globals().items())
           if k.startswith("test_") and callable(v)]
    for fn in fns:
        fn()
    print(f"OK: policies.json valid; {len(P)} policies; {len(fns)} checks.")


if __name__ == "__main__":
    main()
