#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""T3-15: unit tests for the egress flow classifier (separate from the BLOCKED
packet-capture pipeline). Proves the policy verdict logic distinguishes allowed
security services, prohibited telemetry/DNS/UDP/IPv6/proxy-bypass, a documented
DoH-fallback event, and unattributed traffic (a FAIL)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "leak"))
import netns_egress_observer as obs  # noqa: E402

POLICY = json.loads((ROOT / "release" / "egress-policy.json").read_text())
FAILURES: list[str] = []
CHECKS = 0


def check(cond, msg):
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append(msg)
        print(f"  FAIL: {msg}", file=sys.stderr)


def verdict(**flow):
    return obs.classify_flow(flow, POLICY)


def main() -> int:
    # Prohibited: telemetry host.
    check(verdict(proto="https", host="incoming.telemetry.mozilla.org", mode="normal") == "prohibited",
          "telemetry host must be prohibited")
    check(verdict(proto="https", host="telemetry.mozilla.org", mode="normal") == "prohibited",
          "*.telemetry.mozilla.org must be prohibited")
    # Prohibited: direct DNS to a non-configured resolver.
    check(verdict(proto="dns", host="8.8.8.8", mode="normal") == "prohibited",
          "direct DNS to a non-configured resolver must be prohibited")
    # Prohibited: proxy bypass (proxy mode, not via proxy).
    check(verdict(proto="tcp", host="example.com", mode="proxy-active", via_proxy=False) == "prohibited",
          "non-proxied flow in proxy mode must be prohibited (bypass)")
    # Prohibited: IPv6 bypassing the route.
    check(verdict(proto="tcp", host="example.com", mode="proxy-active", via_proxy=True,
                  ipv6=True, bypasses_route=True) == "prohibited",
          "IPv6 bypassing the configured route must be prohibited")
    # Allowed: the configured DoH resolver.
    check(verdict(proto="dns", host="dns.quad9.net", mode="normal") == "allowed",
          "DNS to the configured Quad9 resolver must be allowed")
    # Allowed: documented DoH-down fallback event.
    check(verdict(proto="dns", host="192.0.2.1", mode="normal", doh_down=True) == "allowed",
          "a documented DoH-down fallback must be attributable/allowed")
    # Allowed: a documented background security service.
    check(verdict(proto="https", host="firefox.settings.services.mozilla.com", mode="normal") == "allowed",
          "Remote Settings (revocations) must be allowed")
    # Allowed: explicit user navigation in normal mode.
    check(verdict(proto="https", host="news.example", mode="normal", user_initiated=True) == "allowed",
          "user-initiated navigation is attributable")
    # FAIL: unattributed background traffic to an unknown host.
    check(verdict(proto="https", host="mystery.example", mode="normal") == "unattributed",
          "unattributed background traffic must NOT be allowed")

    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks", file=sys.stderr)
        return 1
    print(f"OK: egress classifier — {CHECKS} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
