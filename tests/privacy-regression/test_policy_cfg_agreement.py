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
    assert cfg_sets("extensions.pocket.enabled", "false"), "cfg does not disable Pocket"
    # Firefox 156 no longer implements the DisablePocket policy (Pocket was
    # retired upstream): the built candidate's getActivePolicies() does not list
    # it, so asserting it only tested a dead key that read as protection. Pocket
    # is now disabled by the LOCKED pref, verified on the running browser by
    # tests/acceptance/marionette_probe.py.
    assert "DisablePocket" not in POLICIES, (
        "policies.json must not carry DisablePocket: Firefox 156 does not implement it "
        "(it never appears in getActivePolicies), so it is a dead key that reads as protection")
    assert re.search(r'lockPref\(\s*"extensions\.pocket\.enabled"\s*,\s*false\s*\)', CFG), (
        "extensions.pocket.enabled must be LOCKED (not merely defaulted) false in openbook.cfg — "
        "that is what actually disables Pocket now that the policy is gone")


if __name__ == "__main__":
    test_telemetry_agree()
    test_studies_agree()
    test_pocket_agree()
    print("OK policy/cfg agreement")
