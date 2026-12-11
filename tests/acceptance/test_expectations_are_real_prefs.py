#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Runtime expectations may only name preferences the pinned Firefox implements.

A `lockPref()` on a preference the browser does not implement CREATES that
preference with our value. The runtime probe then reports it present, locked and
holding the expected value — so the assertion passes while protecting nothing.
The 156 re-pin found `identity.fxa.enabled` in exactly that state: the Firefox
Accounts kill switch, asserted and "verified", under a name Firefox 156 does not
have. The real one is `identity.fxaccounts.enabled`.

The runtime probe cannot catch this on its own: at runtime a preference we
invented is indistinguishable from one Firefox ships. So the two techniques are
paired — the source-side allowlist says the name is REAL, the probe says the
value is IN FORCE — and this gate is the join between them.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "privacy-regression"))
from cfgparse import strip_js_comments  # noqa: E402

ALLOWLIST = ROOT / "tests" / "privacy-regression" / "known_prefs_162.txt"
EXPECT = ROOT / "tests" / "acceptance" / "expect-preview.json"
CFG = ROOT / "config" / "autoconfig" / "openbook.cfg"

# Names the probe reads only to REPORT them (diagnostics), never to assert a
# protection. Several are expected NOT to exist — that is the finding.
DIAGNOSTIC_ONLY = {
    "general.config.filename", "browser.contentblocking.category",
    "xpinstall.signatures.required", "extensions.langpacks.signatures.required",
    "browser.safebrowsing.provider.google4.updateURL",
    "browser.startup.homepage", "network.trr.uri", "network.trr.bootstrapAddr",
    "extensions.autoDisableScopes", "extensions.enabledScopes",
    # Added by Stream G2a (real 162.0 browser): read for the record, never asserted.
    "extensions.blocklist.enabled", "extensions.experiments.enabled",
    "xpinstall.whitelist.required", "extensions.quarantinedDomains.enabled",
    "security.remote_settings.crlite_filters.enabled",
    "security.remote_settings.intermediates.enabled", "remote.prefs.recommended.applied",
    "browser.safebrowsing.provider.google5.updateURL",
    "browser.safebrowsing.provider.mozilla.updateURL",
    "extensions.update.url", "extensions.update.background.url",
}


def cfg_pref_names(cfg_text: str) -> set:
    """Names openbook.cfg REALLY sets. A commented-out `// lockPref("x", false)` or a
    name inside a block comment is not a setting: counting it let an expectation
    pass the join for a pref the cfg no longer set."""
    return set(re.findall(r'(?:lockPref|defaultPref)\(\s*"([^"]+)"', strip_js_comments(cfg_text)))


def main() -> int:
    if not ALLOWLIST.is_file():
        print(f"FAIL: the pref allowlist is missing: {ALLOWLIST}", file=sys.stderr)
        return 2
    allow = set()
    for line in ALLOWLIST.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            allow.add(line)
    exp = json.loads(EXPECT.read_text(encoding="utf-8"))
    cfg = CFG.read_text(encoding="utf-8")
    cfg_names = cfg_pref_names(cfg)

    problems: list[str] = []
    asserted: set[str] = set()
    for key in ("locked_bools", "locked_ints", "locked_strings", "default_bools", "default_ints"):
        asserted |= set(exp.get(key) or {})

    for name in sorted(asserted):
        if name not in allow:
            problems.append(
                f"{name}: asserted at runtime but not in the {ALLOWLIST.name} allowlist — if the "
                f"browser does not implement it, locking it creates it and the assertion proves nothing")
        if name not in cfg_names:
            problems.append(
                f"{name}: asserted at runtime but openbook.cfg does not set it — the expectation "
                f"would pass on Firefox's own default and tell us nothing about our hardening")

    for name in sorted(set(exp.get("probe_prefs") or [])):
        if name not in allow and name not in DIAGNOSTIC_ONLY:
            problems.append(
                f"{name}: probed but neither in the allowlist nor declared diagnostic-only — "
                f"add it to DIAGNOSTIC_ONLY if it is deliberately expected to be absent")

    if not asserted:
        problems.append("expect-preview.json asserts no pref at all: the join would pass over nothing")
    if not cfg_names:
        problems.append("openbook.cfg sets no pref the parser can see: the join would pass over nothing")
    for p in problems:
        print(f"  FAIL: {p}")
    print(f"\n{len(asserted)} asserted prefs checked against {len(allow)} real Firefox 162 names, "
          f"{len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
