#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Private-window coverage gate (review finding #2, invariant 2).

Firefox runs an extension in private windows only if the extension declares
`incognito` as something other than "not_allowed" AND the user or enterprise
policy grants private-browsing access. The fail-closed proxy manager protects
nothing in a private window unless BOTH are true, so a package missing either
leaves private traffic ungated while normal windows are blocked.

This is a static gate. It does not prove behaviour in a live private window;
tests/acceptance/installed-extension-boundary.md Step 6 is the live check.

Run: python3 -I tests/release/test_private_window_coverage.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXT_ID = "proxy-manager@openbook.browser"
FAILURES: list[str] = []
CHECKS = 0


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append(msg)


def main() -> int:
    manifest = json.loads((ROOT / "extensions/proxy-manager/manifest.json").read_text(encoding="utf-8"))
    policies = json.loads((ROOT / "config/policies/policies.json").read_text(encoding="utf-8"))["policies"]

    check(manifest.get("browser_specific_settings", {}).get("gecko", {}).get("id") == EXT_ID,
          f"manifest gecko id must be {EXT_ID}")
    check(manifest.get("incognito") == "spanning",
          'proxy-manager manifest must set "incognito": "spanning" so its listeners run in private '
          "windows (otherwise private traffic bypasses the fail-closed gate)")

    entry = policies.get("ExtensionSettings", {}).get(EXT_ID, {})
    check(entry.get("private_browsing") is True,
          "policies.json ExtensionSettings must set private_browsing: true for the proxy manager "
          "(without it Firefox withholds private-window access until the user grants it)")

    if FAILURES:
        for f in FAILURES:
            print(f"FAIL: {f}", file=sys.stderr)
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} private-window coverage checks", file=sys.stderr)
        return 1
    print(f"OK: proxy manager covers private windows (manifest + policy) ({CHECKS} checks)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
