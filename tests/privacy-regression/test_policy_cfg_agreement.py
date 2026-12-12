#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""openbook.cfg (AutoConfig) and policies.json (enterprise policy) are
defense-in-depth duplicates and must agree on the core privacy locks: if one
disables telemetry/studies, so must the other.

Where Firefox has RETIRED a policy (Pocket in 156), the pref side becomes the
single enforcement point and the dead policy key must not be reintroduced."""
import json
import re
from pathlib import Path

from cfgparse import strip_js_comments

ROOT = Path(__file__).resolve().parents[2]
# Strip comments so a commented-out lock (e.g. `// lockPref("...telemetry...")`)
# does NOT satisfy the agreement check — previously the raw-text regex matched it.
CFG = strip_js_comments((ROOT / "config/autoconfig/openbook.cfg").read_text(encoding="utf-8"))
POL = json.loads((ROOT / "config/policies/policies.json").read_text(encoding="utf-8"))
POLICIES = POL.get("policies", POL)


def cfg_sets(pref: str, value: str) -> bool:
    pat = re.compile(
        r'(?:lockPref|defaultPref|pref)\(\s*"' + re.escape(pref) + r'"\s*,\s*' + re.escape(value) + r'\s*\)'
    )
    return bool(pat.search(CFG))


def test_telemetry_agree() -> None:
    assert cfg_sets("toolkit.telemetry.enabled", "false"), "cfg does not disable telemetry"
    assert POLICIES.get("DisableTelemetry") is True, "policies.json does not DisableTelemetry"


def test_studies_agree() -> None:
    assert cfg_sets("app.shield.optoutstudies.enabled", "false"), "cfg does not disable studies"
    assert POLICIES.get("DisableFirefoxStudies") is True, "policies.json does not DisableFirefoxStudies"


def test_pocket_agree() -> None:
    """Pocket is RETIRED upstream: Firefox 156 ships neither the DisablePocket
    policy handler nor any extensions.pocket.* pref.

    This test previously asserted that openbook.cfg LOCKED
    `extensions.pocket.enabled` false, and called that "what actually disables
    Pocket now that the policy is gone". That was wrong in the same way the
    DisablePocket key was wrong: the pref does not exist in 156 either, so the
    lock was a silent no-op. Both layers are now asserted ABSENT, which is the
    only honest statement about a feature upstream removed."""
    assert "DisablePocket" not in POLICIES, (
        "policies.json must not carry DisablePocket: Firefox 156 does not implement it "
        "(it never appears in getActivePolicies), so it is a dead key that reads as protection")
    assert not re.search(r'"extensions\.pocket\.[a-z]+"', CFG), (
        "openbook.cfg must not set extensions.pocket.* — Firefox 156 has no such "
        "pref (Pocket was retired upstream), so the call is a silent no-op")


def test_proxy_manager_may_lift_the_startup_block() -> None:
    """ADR-0058. browser.proxy.settings.set() refuses an extension that is not
    allowed in private windows (ext-proxy.js). Without this grant proxy-manager
    could never lift the cfg's start-up block and normal browsing would be
    impossible. The block itself must be shipped and must not be locked (a lock
    makes proxy.settings ineffective)."""
    ext = POLICIES.get("ExtensionSettings", {}).get("proxy-manager@openbook.browser", {})
    assert ext.get("private_browsing") is True, (
        "policies.json must grant proxy-manager private_browsing: true")
    assert cfg_sets("network.proxy.type", "1"), "cfg must ship the start-up block (network.proxy.type 1)"
    assert cfg_sets("network.proxy.socks_port", "9"), "the start-up block must point at the discard port"
    assert not re.search(r'lockPref\(\s*"network\.proxy\.(type|socks|socks_port)"', CFG), (
        "the start-up block must not be locked")
    # Strict DoH (owner decision, same ADR): no plaintext fallback on either layer.
    assert POLICIES.get("DNSOverHTTPS", {}).get("Fallback") is False
    assert cfg_sets("network.trr.mode", "3") and not cfg_sets("network.trr.mode", "2")


def test_firefox_accounts_agree() -> None:
    """The FxA kill switch must be real on BOTH layers. openbook.cfg locked
    `identity.fxa.enabled`, which is not a Firefox pref name — so only the
    policy was doing anything."""
    assert POLICIES.get("DisableFirefoxAccounts") is True
    assert cfg_sets("identity.fxaccounts.enabled", "false"), (
        "cfg must disable the REAL FxA pref identity.fxaccounts.enabled")
    assert '"identity.fxa.enabled"' not in CFG, (
        "identity.fxa.enabled is not a Firefox pref; the lock was a no-op")


def test_ai_controls_agree() -> None:
    """openbook.cfg locks browser.ai.control.* to "blocked" and policies.json
    declares AIControls.Default blocked+locked. They must not disagree: the
    policy runs after AutoConfig and would win."""
    ai = POLICIES.get("AIControls", {})
    assert ai.get("Default", {}).get("Value") == "blocked", "policy does not block AI"
    for name in ("browser.ai.control.default", "browser.ai.control.sidebarChatbot",
                 "browser.ai.control.smartWindow", "browser.ai.control.translations"):
        assert re.search(r'lockPref\(\s*"' + re.escape(name) + r'"\s*,\s*"blocked"\s*\)', CFG), (
            f"cfg does not lock {name} to \"blocked\"")


# Policy groups whose handler calls PoliciesUtils.setDefaultPref(pref, value,
# param.Locked) on a pref openbook.cfg LOCKS. Verified against Firefox 156
# browser/components/enterprisepolicies/Policies.sys.mjs.
POLICY_PREFS_THAT_CFG_LOCKS = {
    "FirefoxSuggest": (
        "browser.urlbar.suggest.quicksuggest.all",
        "browser.urlbar.suggest.quicksuggest.sponsored",
        "browser.urlbar.quicksuggest.online.enabled",
    ),
    "AIControls": (
        "browser.ml.chat.enabled",
        "browser.ml.chat.page",
        "browser.translations.enable",
        "browser.ml.linkPreview.enabled",
        "browser.tabs.groups.smart.userEnabled",
    ),
}


def _cfg_locks(pref: str) -> bool:
    return bool(re.search(r'lockPref\(\s*"' + re.escape(pref) + r'"', CFG))


def test_no_policy_unlocks_a_cfg_lock() -> None:
    """STRUCTURAL guard for finding P-g.

    PoliciesUtils.setDefaultPref (toolkit/components/enterprisepolicies/
    PoliciesHelpers.sys.mjs:62) re-locks a pref only when

        locked || (prefWasLocked && locked !== false)

    so an explicit `Locked: false` UNLOCKS a pref AutoConfig had locked, and
    overwrites its default. AutoConfig runs first, so the policy layer wins.
    Any policy group that drives a pref openbook.cfg locks must therefore
    declare Locked: true (or omit Locked, which leaves an existing lock alone).
    """
    offenders = []
    for group, prefs in POLICY_PREFS_THAT_CFG_LOCKS.items():
        param = POLICIES.get(group)
        if not isinstance(param, dict):
            continue
        locked = param.get("Locked", param.get("Default", {}).get("Locked")
                           if isinstance(param.get("Default"), dict) else None)
        if locked is False:
            clobbered = [p for p in prefs if _cfg_locks(p)]
            if clobbered:
                offenders.append(f"{group} (Locked:false) unlocks {', '.join(clobbered)}")
    assert not offenders, (
        "an enterprise policy with Locked:false STRIPS the openbook.cfg lock on "
        "prefs it drives (it runs after AutoConfig): " + "; ".join(offenders))


def test_policy_pref_map_is_still_accurate() -> None:
    """Keeps POLICY_PREFS_THAT_CFG_LOCKS from rotting.

    The map is hand-maintained from Firefox's Policies.sys.mjs (not available to
    CI), and the guard above only fires for prefs the cfg actually locks — so if
    a pref quietly stops being locked, the guard would pass for the wrong reason
    and the entry would become dead weight. Assert every listed pref IS locked,
    so dropping a lock forces a deliberate edit here."""
    missing = [f"{g}:{p}" for g, prefs in POLICY_PREFS_THAT_CFG_LOCKS.items()
               for p in prefs if not _cfg_locks(p)]
    assert not missing, (
        "POLICY_PREFS_THAT_CFG_LOCKS lists prefs openbook.cfg no longer locks. "
        "Either restore the lock or remove the entry (and re-check whether that "
        "policy group still needs Locked:true): " + ", ".join(missing))


def test_nimbus_agree() -> None:
    assert cfg_sets("nimbus.rollouts.enabled", "false"), "cfg does not disable Nimbus rollouts"
    assert POLICIES.get("DisableRemoteImprovements") is True, (
        "policies.json does not disallow NimbusRollouts")


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items())
           if k.startswith("test_") and callable(v)]
    for fn in fns:
        fn()
    print(f"OK policy/cfg agreement ({len(fns)} checks)")


def test_doh_and_extension_update_agree() -> None:
    """policies.json and openbook.cfg must describe the same DoH mode.

    The enterprise handler maps DNSOverHTTPS {Enabled:true, Fallback:false} to
    network.trr.mode 3 and Fallback:true (or absent) to mode 2
    (browser/components/enterprisepolicies/Policies.sys.mjs). A cfg default of 3
    next to a policy Fallback:true would be silently overwritten to 2 (the policy
    runs after AutoConfig), so the plaintext-fallback downgrade would come back."""
    doh = POLICIES["DNSOverHTTPS"]
    assert doh.get("Enabled") is True
    mode = 3 if doh.get("Fallback") is False else 2
    assert cfg_sets("network.trr.mode", str(mode)), (
        f"policies.json DNSOverHTTPS implies network.trr.mode {mode} but openbook.cfg disagrees")
    assert mode == 3, "DoH must be DoH-only (Fallback:false) unless the owner reverts B1 in both layers"
    assert POLICIES.get("ExtensionUpdate") is False, "policies.json must carry ExtensionUpdate:false"
    assert cfg_sets("extensions.update.enabled", "false"), "cfg must lock extensions.update.enabled false"
