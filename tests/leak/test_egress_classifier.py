#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""T3-15 / OBT4-11: unit tests for the egress flow classifier (separate from the
BLOCKED packet-capture pipeline, OBT4-12). Proves the TYPED policy verdict logic
enforces protocol + port + exact host/address + category + trigger — a hostname
match alone never grants a flow. Covers allowed security services, prohibited
telemetry/DNS/UDP/IPv6/proxy-bypass, DoH up vs down to the EXACT fallback
resolver, the user-initiated GMP exception vs background GMP, and unattributed/
malformed traffic (a FAIL). Each OBT4-11 defect has a regression check; every
rule type has both an allowed and a denied boundary case."""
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


# A policy that DOES declare a plaintext fallback resolver — what release/
# egress-policy.json said before ADR-0048. The shipped policy declares none; this
# keeps the classifier's exact-identity matching for a declared fallback tested.
FALLBACK_POLICY = json.loads(json.dumps(POLICY))
FALLBACK_POLICY["resolver_fallback"] = {"fallback_resolver": {
    "addresses": ["9.9.9.9", "149.112.112.112"], "hosts": ["dns.quad9.net"],
    "protocols": ["dns"], "ports": [53]}}


def fb_verdict(**flow):
    return obs.classify_flow(flow, FALLBACK_POLICY)


def main() -> int:
    # === OBT4-11 regressions: each of these was WRONGLY granted (or wrongly
    # rejected) by the old host-only classifier and MUST now be correct. ===

    # (D1) UDP to an HTTPS-only allowed host: a hostname match must NOT erase
    #      the protocol restriction. Was wrongly Allowed.
    check(verdict(proto="udp", host="firefox.settings.services.mozilla.com", port=443,
                  mode="normal") == "unattributed",
          "OBT4-11 D1: UDP to an HTTPS-only allowed host must NOT be allowed (protocol mismatch)")
    # (D1 allowed boundary) same host over its declared HTTPS/443 is allowed.
    check(verdict(proto="https", host="firefox.settings.services.mozilla.com", port=443,
                  mode="normal") == "allowed",
          "OBT4-11 D1: HTTPS/443 to the same allowed host is allowed (boundary)")

    # (D2) Plaintext DNS to the DoH hostname with NO DoH outage: the DoH channel
    #      is HTTPS, so raw DNS to that host is not the DoH channel. Was wrongly Allowed.
    check(verdict(proto="dns", host="dns.quad9.net", port=53, mode="normal") == "prohibited",
          "OBT4-11 D2: plaintext DNS to the DoH hostname with no outage must be prohibited")

    # (D3) doh_down=true but DNS to an ARBITRARY unapproved resolver: the
    #      fallback must be the EXACT configured resolver, not merely 'a fallback
    #      object exists'. Was wrongly Allowed.
    check(verdict(proto="dns", host="8.8.8.8", addr="8.8.8.8", port=53,
                  mode="normal", doh_down=True) == "prohibited",
          "OBT4-11 D3: DoH-down fallback to an arbitrary resolver must be prohibited")
    # (D3 boundary, classifier) a policy that DECLARES a fallback resolver allows
    # exactly that identity under an outage...
    check(fb_verdict(proto="dns", host="", addr="9.9.9.9", port=53,
                     mode="normal", doh_down=True) == "allowed",
          "OBT4-11 D3: with a DECLARED fallback, DoH-down DNS to that exact resolver (9.9.9.9) is allowed")
    check(fb_verdict(proto="dns", host="8.8.8.8", addr="8.8.8.8", port=53,
                     mode="normal", doh_down=True) == "prohibited",
          "OBT4-11 D3: with a DECLARED fallback, an arbitrary resolver is still prohibited")
    # ...and the SHIPPED policy declares none (ADR-0048): plaintext DNS to Quad9
    # during a DoH outage is prohibited like any other plaintext DNS.
    check(verdict(proto="dns", host="", addr="9.9.9.9", port=53,
                  mode="normal", doh_down=True) == "prohibited",
          "ADR-0048: the shipped policy has NO plaintext fallback — DoH-down DNS to 9.9.9.9:53 is prohibited")
    check(POLICY["resolver_fallback"].get("fallback_resolver") is None
          and POLICY["resolver_fallback"].get("plaintext_fallback") is False,
          "ADR-0048: release/egress-policy.json declares no fallback resolver")
    pol = json.loads((ROOT / "config" / "policies" / "policies.json").read_text())["policies"]
    check(pol["DNSOverHTTPS"].get("Fallback") is False,
          "ADR-0048: policies.json DNSOverHTTPS.Fallback is false, as the egress policy states")

    # (D4) A flow tagged category 'telemetry' on an ALLOWED host. Was wrongly Allowed.
    check(verdict(proto="https", host="firefox.settings.services.mozilla.com", port=443,
                  mode="normal", category="telemetry") == "prohibited",
          "OBT4-11 D4: a telemetry-category flow is prohibited even to an allowed host")

    # (D5) Explicit user-triggered GMP exception (aus5.mozilla.org). Was wrongly Rejected.
    check(verdict(proto="https", host="aus5.mozilla.org", port=443, mode="normal",
                  category="gmp-user-initiated", user_initiated=True) == "allowed",
          "OBT4-11 D5: a user-initiated GMP fetch to aus5.mozilla.org is allowed (exception)")
    # (D5 denied boundary) a BACKGROUND (non-user-initiated) GMP fetch to the same
    # host must NOT be allowed — the exception is user-triggered only.
    check(verdict(proto="https", host="aus5.mozilla.org", port=443, mode="normal",
                  category="gmp-user-initiated") == "unattributed",
          "OBT4-11 D5: a background GMP fetch (no user trigger) to aus5 must NOT be allowed")

    # === Boundary matrix: allowed + denied for every rule type. ===

    # Telemetry host (prohibited example_hosts) — allowed counterpart is any
    # non-listed host handled elsewhere.
    check(verdict(proto="https", host="incoming.telemetry.mozilla.org", mode="normal") == "prohibited",
          "telemetry host must be prohibited")
    check(verdict(proto="https", host="telemetry.mozilla.org", mode="normal") == "prohibited",
          "*.telemetry.mozilla.org must be prohibited")

    # Proxy-bypass: denied when not via proxy, allowed when via proxy (user nav).
    check(verdict(proto="tcp", host="example.com", mode="proxy-active", via_proxy=False) == "prohibited",
          "non-proxied flow in proxy mode must be prohibited (bypass)")
    check(verdict(proto="https", host="example.com", mode="proxy-active", via_proxy=True,
                  user_initiated=True) == "allowed",
          "proxied user navigation in proxy mode is allowed (bypass boundary)")

    # IPv6 route bypass: denied when bypassing, allowed when routed correctly.
    check(verdict(proto="tcp", host="example.com", mode="proxy-active", via_proxy=True,
                  ipv6=True, bypasses_route=True) == "prohibited",
          "IPv6 bypassing the configured route must be prohibited")
    check(verdict(proto="https", host="example.com", mode="proxy-active", via_proxy=True,
                  ipv6=True, bypasses_route=False, user_initiated=True) == "allowed",
          "IPv6 that stays on the configured route is allowed (route boundary)")

    # DNS resolver identity: DoH over HTTPS allowed; DNS to wrong resolver denied.
    check(verdict(proto="https", host="dns.quad9.net", port=443, mode="normal") == "allowed",
          "DoH (HTTPS/443) to the configured Quad9 resolver must be allowed")
    check(verdict(proto="dns", host="1.1.1.1", addr="1.1.1.1", port=53, mode="normal") == "prohibited",
          "direct DNS to a non-configured resolver must be prohibited")

    # DoH up vs down for a DECLARED fallback resolver: allowed only when doh_down.
    check(fb_verdict(proto="dns", host="", addr="149.112.112.112", port=53,
                     mode="normal", doh_down=True) == "allowed",
          "declared fallback: DoH-down DNS to the 2nd declared resolver address is allowed")
    check(fb_verdict(proto="dns", host="", addr="9.9.9.9", port=53,
                     mode="normal", doh_down=False) == "prohibited",
          "declared fallback: the address is NOT allowed when DoH is up (doh_down boundary)")
    # Fallback wrong port: even the right resolver on a non-declared port denied.
    check(fb_verdict(proto="dns", host="", addr="9.9.9.9", port=5353,
                     mode="normal", doh_down=True) == "prohibited",
          "declared fallback: a non-declared port must be prohibited (port boundary)")
    # Shipped policy: none of these is ever allowed.
    for addr in ("9.9.9.9", "149.112.112.112"):
        for down in (True, False):
            check(verdict(proto="dns", host="", addr=addr, port=53, mode="normal", doh_down=down) == "prohibited",
                  f"ADR-0048: plaintext DNS to {addr} is prohibited (doh_down={down})")

    # ADR-0048 strict DoH + proxy DNS: DoH direct to the resolver is a normal-mode
    # flow only. With a proxy expected it is a bypass; via the proxy it is not DoH
    # the observer can see at all (it is inside the tunnel).
    check(verdict(proto="https", host="dns.quad9.net", addr="9.9.9.9", port=443,
                  mode="proxy-active", via_proxy=False) == "prohibited",
          "ADR-0048: a direct DoH connection to Quad9 while a proxy is active is prohibited")
    check(verdict(proto="https", host="", addr="9.9.9.9", port=443,
                  mode="proxy-blocked", via_proxy=False) == "prohibited",
          "ADR-0048: a direct DoH connection to Quad9 while the proxy is down/blocked is prohibited")

    # ADR-0048 block until chosen: before a mode is chosen NOTHING is allowed —
    # not DoH, not a security service, not a user navigation.
    for mode in ("unconfigured", "config-error"):
        check(verdict(proto="https", host="dns.quad9.net", addr="9.9.9.9", port=443, mode=mode) == "prohibited",
              f"ADR-0048: DoH before a mode is chosen is prohibited (mode={mode})")
        check(verdict(proto="https", host="firefox.settings.services.mozilla.com", port=443,
                      mode=mode) == "prohibited",
              f"ADR-0048: Remote Settings before a mode is chosen is prohibited (mode={mode})")
        check(verdict(proto="https", host="example.com", port=443, mode=mode,
                      user_initiated=True) == "prohibited",
              f"ADR-0048: a page load before a mode is chosen is prohibited (mode={mode})")
    check(verdict(proto="https", host="firefox.settings.services.mozilla.com", port=443,
                  mode="normal") == "allowed",
          "the same security service is allowed once normal browsing is chosen (boundary)")

    # Background security service: allowed on declared proto/port; denied on wrong port.
    check(verdict(proto="https", host="safebrowsing.googleapis.com", port=443, mode="normal") == "allowed",
          "Safe Browsing updates over HTTPS/443 must be allowed")
    check(verdict(proto="https", host="safebrowsing.googleapis.com", port=8443, mode="normal") == "unattributed",
          "Safe Browsing on a non-declared port must NOT be allowed (port boundary)")

    # User navigation: allowed over a web protocol, denied for a raw non-web proto.
    check(verdict(proto="https", host="news.example", mode="normal", user_initiated=True) == "allowed",
          "user-initiated web navigation is attributable")
    check(verdict(proto="udp", host="news.example", port=12345, mode="normal",
                  user_initiated=True) == "unattributed",
          "raw UDP tagged user-initiated is NOT attributable web navigation")

    # Unknown / malformed flows default to unattributed (never allowed).
    check(verdict(proto="https", host="mystery.example", mode="normal") == "unattributed",
          "unattributed background traffic must NOT be allowed")
    check(verdict() == "unattributed",
          "an empty/malformed flow must default to unattributed, never allowed")

    # === T5-12: strict schema — malformed records must never coerce to allowed ===
    # A string "false" is not the boolean true.
    check(verdict(proto="https", host="aus5.mozilla.org", port=443, user_initiated="false") == "unattributed",
          "T5-12: string user_initiated='false' must NOT be treated as truthy permission")
    check(verdict(proto="https", host="p.example", port=443, mode="proxy-active", via_proxy="false") == "unattributed",
          "T5-12: string via_proxy='false' must NOT satisfy proxy routing")
    # Non-integer / out-of-range ports must not coerce.
    check(verdict(proto="https", host="news.example", port=443.9, user_initiated=True) == "unattributed",
          "T5-12: a float port (443.9) must be rejected, not coerced to 443")
    check(verdict(proto="https", host="news.example", port="not-a-port", user_initiated=True) == "unattributed",
          "T5-12: a non-numeric port must be rejected, not crash")
    check(verdict(proto="https", host="news.example", port=70000, user_initiated=True) == "unattributed",
          "T5-12: an out-of-range port must be rejected")
    # A user-initiated flow with NO destination cannot substantiate an allow.
    check(verdict(proto="tcp", user_initiated=True) == "unattributed",
          "T5-12: user-initiated TCP with no destination must NOT be allowed")
    # A real boolean + real destination still works (positive control).
    check(verdict(proto="https", host="news.example", port=443, mode="normal", user_initiated=True) == "allowed",
          "T5-12: a well-formed user navigation to a destination is still allowed")

    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks", file=sys.stderr)
        return 1
    print(f"OK: egress classifier — {CHECKS} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
