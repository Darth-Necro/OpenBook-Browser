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
DISTRIBUTION_POLICIES = ROOT / "config" / "distribution" / "policies.json"


def load() -> dict:
    return json.loads(POLICIES.read_text(encoding="utf-8"))


DATA = load()
P = DATA.get("policies", {})


def test_is_valid_json_with_policies_root() -> None:
    # load() above already proves it parses; assert structure here.
    assert isinstance(DATA, dict)
    assert "policies" in DATA, 'top-level key must be "policies"'
    assert isinstance(P, dict)


def test_distribution_copy_in_sync() -> None:
    # Two committed copies exist: config/policies/policies.json (canonical, shipped
    # by install-config.sh + validated by this suite) and config/distribution/
    # policies.json (validated by phase1). Nothing else keeps them equal, so a
    # hardening change to one could silently not ship / not be tested. Assert they
    # are byte-for-byte identical (parsed-equal is enough; we check both).
    assert DISTRIBUTION_POLICIES.is_file(), "config/distribution/policies.json is missing"
    canon = POLICIES.read_text(encoding="utf-8")
    dist = DISTRIBUTION_POLICIES.read_text(encoding="utf-8")
    assert json.loads(canon) == json.loads(dist), (
        "config/policies/policies.json and config/distribution/policies.json have DIVERGED — "
        "keep them identical (a policy hardened in one must be hardened in the other)"
    )
    assert canon == dist, (
        "policies.json copies differ byte-for-byte (whitespace/ordering) — regenerate one from the other"
    )


def test_telemetry_and_studies_disabled() -> None:
    assert P.get("DisableTelemetry") is True
    assert P.get("DisableFirefoxStudies") is True


def test_pocket_disabled() -> None:
    assert P.get("DisablePocket") is True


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
