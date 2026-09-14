#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Independent egress observer (T2-15) — design + fail-closed harness.

The loopback HTTP sink (test_first_run_egress.py) cannot see DNS/direct-TCP/UDP/
IPv6/proxy-bypass traffic. This observer runs the REAL built browser inside a
dedicated network namespace with a default-deny egress filter and packet
capture, so it observes traffic REGARDLESS of the browser's proxy settings, and
evaluates it against release/egress-policy.json.

Requirements to actually run (all BLOCKED in a plain dev checkout):
  * root (to create the netns + nftables/iptables rules + tcpdump), and
  * a real built OpenBook binary (OPENBOOK_BIN), and
  * an OS with `ip netns`, a packet filter, and a capture tool.

Without those this script prints a precise NOT RUN / BLOCKED report (exit 77,
TAP SKIP) — it never fakes an observation or reports a leak that did not happen.
It is a scaffold + evaluator, not a passed acceptance gate.

Procedure (documented for the maintainer / build host):
  1. `ip netns add openbook-obs`; veth pair to a controlled router namespace.
  2. Default-deny egress; log+capture all packets (tcpdump -w capture.pcap).
  3. Launch OPENBOOK_BIN in the namespace with a clean profile; assert readiness
     (a real first paint / remote-debugging probe) and continuous liveness.
  4. Drive: idle first-run; then deliberate direct DNS / TCP / UDP / IPv6 /
     proxy-bypass attempts (these MUST be blocked+observed).
  5. Classify every observed flow against release/egress-policy.json
     (verdict_rule): prohibited categories/hosts FAIL; allowed background
     services are attributed and pass; a fallback DNS event is distinguished per
     resolver_fallback. A crashed/non-browser process FAILS.
  6. Store capture.pcap + the exact browser artifact hash + policy hash + test OS.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

SKIP_EXIT = 77
ROOT = Path(__file__).resolve().parents[2]
POLICY = ROOT / "release" / "egress-policy.json"


def _host_matches(host: str, pattern: str) -> bool:
    """Match a captured host against a policy host pattern (supports a leading
    '*.' wildcard and a bare '*' segment)."""
    host = (host or "").lower()
    pat = (pattern or "").lower().split(" ")[0]  # policy hosts may carry a note
    if not pat:
        return False
    if pat.startswith("*."):
        return host == pat[2:] or host.endswith("." + pat[2:])
    if "*" in pat:
        return host.endswith(pat.replace("*", "").lstrip("."))
    return host == pat


def _addr_matches(addr: str, allowed: list) -> bool:
    """Exact IP-address match (no wildcards for addresses)."""
    addr = (addr or "").lower()
    return bool(addr) and addr in {(a or "").lower() for a in (allowed or [])}


def _host_in(host: str, patterns: list) -> bool:
    return any(_host_matches(host, p) for p in (patterns or []))


def _proto_ok(flow: dict, rule: dict) -> bool:
    """A flow's protocol must be listed by the rule (empty list = any)."""
    protos = [str(p).lower() for p in rule.get("protocols", [])]
    if not protos:
        return True
    return flow.get("proto", "").lower() in protos


def _port_ok(flow: dict, rule: dict) -> bool:
    """A flow's port must be listed by the rule (empty/missing list = any)."""
    ports = rule.get("ports", [])
    if not ports:
        return True
    port = flow.get("port")
    if port is None:
        # Rule pins specific ports but the flow has no port — cannot confirm.
        return False
    return int(port) in [int(p) for p in ports]


def _trigger_ok(flow: dict, rule: dict) -> bool:
    """A user-initiated rule requires the flow to be user-initiated; a
    background rule requires it NOT be a user navigation masquerade — but a
    background service flow is fine with or without the tag, so we only enforce
    the strict direction (user-initiated rules demand the trigger)."""
    trig = rule.get("trigger")
    if trig == "user-initiated":
        return bool(flow.get("user_initiated"))
    return True


def _rule_allows(flow: dict, rule: dict) -> bool:
    """A flow matches an allow rule ONLY if host/address AND protocol AND port
    AND trigger all match. A hostname match alone is never sufficient."""
    host = flow.get("host", "")
    host_hit = _host_in(host, rule.get("hosts", [])) or _addr_matches(
        flow.get("addr", flow.get("host", "")), rule.get("addresses", []))
    if not host_hit:
        return False
    return _proto_ok(flow, rule) and _port_ok(flow, rule) and _trigger_ok(flow, rule)


_BOOL_FIELDS = ("ipv6", "bypasses_route", "via_proxy", "user_initiated", "doh_down", "is_dns")


class FlowSchemaError(ValueError):
    """A flow record does not conform to the strict observation schema."""


def validate_flow(flow: dict) -> None:
    """Enforce a STRICT flow-record schema (T5-12). The classifier must never
    coerce a malformed observation into permission: a string "false" is NOT the
    boolean true, a port must be a bounded integer (not 443.9, not "not-a-port"),
    and a user-navigation allow needs an actual destination. Raises on any
    violation so classify_flow can fail closed (deny) with a clear reason instead
    of silently allowing or crashing on coercion."""
    if not isinstance(flow, dict):
        raise FlowSchemaError("flow record is not an object")
    for k in _BOOL_FIELDS:
        if k in flow and not isinstance(flow[k], bool):
            raise FlowSchemaError(f"{k!r} must be a real boolean, got {type(flow[k]).__name__} {flow[k]!r}")
    port = flow.get("port")
    if port is not None:
        # bool is an int subclass — reject it explicitly; require a bounded int.
        if isinstance(port, bool) or not isinstance(port, int):
            raise FlowSchemaError(f"port must be an integer, got {type(port).__name__} {port!r}")
        if not (1 <= port <= 65535):
            raise FlowSchemaError(f"port out of range 1..65535: {port}")
    proto = flow.get("proto")
    if proto is not None and not isinstance(proto, str):
        raise FlowSchemaError(f"proto must be a string, got {type(proto).__name__}")
    for k in ("host", "addr", "category", "mode"):
        if k in flow and flow[k] is not None and not isinstance(flow[k], str):
            raise FlowSchemaError(f"{k!r} must be a string")


def classify_flow(flow: dict, policy: dict) -> str:
    """Classify ONE observed network flow against the TYPED egress policy. PURE.

    POLICY EVALUATION ONLY. This is the acceptance verdict logic; the packet
    CAPTURE that feeds it is a SEPARATE, BLOCKED gate (OBT4-12 — requires
    root/netns/a real build; see main()). It operates on SUPPLIED flow records,
    never on captured traffic, and it must never invent an observation.

    Returns "prohibited", "allowed", or "unattributed". "unattributed" is a
    FAIL: traffic we cannot attribute to a permitted rule is NOT allowed
    (default deny). Unknown / malformed / untagged flows fall through to
    "unattributed", never to "allowed".

    Enforcement contract (OBT4-11): a matching hostname does NOT erase the
    protocol/port/category restrictions. Every allow rule is matched on ALL
    typed fields (protocol + port + exact host/address + trigger). DNS is
    permitted only to the pinned resolver over the pinned DoH protocol, or —
    strictly under a declared DoH-down outage — to the EXACT configured
    fallback resolver identity. "telemetry"-category flows are prohibited even
    to an allowed host.

    flow keys: proto ('dns'|'tcp'|'udp'|'https'|'http'|'quic'|...), host, addr
    (dest IP, optional), port (int, optional), ipv6 (bool),
    bypasses_route (bool), via_proxy (bool), mode ('normal'|'proxy-active'|...),
    category (str, optional — an explicit flow tag such as 'telemetry'),
    user_initiated (bool), doh_down (bool, a documented resolver-fallback event).
    """
    # -1. Strict schema (T5-12): a malformed record cannot be coerced into
    #     permission. Fail closed — a record we cannot trust is unattributed.
    try:
        validate_flow(flow)
    except FlowSchemaError:
        return "unattributed"

    proto = (flow.get("proto", "") or "").lower()
    host = flow.get("host", "")
    prohib = policy.get("prohibited", {})

    # 0. Explicit prohibited-category tag on the flow (e.g. "telemetry") is
    #    denied even when the destination host is otherwise allowed.
    prohibited_cats = {str(c).lower() for c in prohib.get("categories", [])}
    flow_cat = (flow.get("category", "") or "").lower()
    if flow_cat and flow_cat in prohibited_cats:
        return "prohibited"

    # 1. Any prohibited example host is prohibited outright.
    if _host_in(host, prohib.get("example_hosts", [])):
        return "prohibited"

    # 2. In a proxy mode, anything NOT via the proxy is a bypass.
    if flow.get("mode", "").startswith("proxy") and not flow.get("via_proxy", False):
        return "prohibited"

    # 3. IPv6 that bypasses the configured route.
    if flow.get("ipv6") and flow.get("bypasses_route", False):
        return "prohibited"

    # 4. DNS is governed by dns_policy + resolver_fallback ONLY. The pinned
    #    resolver's DoH channel is HTTPS (handled as a normal allow rule via
    #    dns_policy.doh_resolver); a raw DNS/UDP:53 flow is NOT that channel.
    dns_policy = policy.get("dns_policy", {})
    doh = dns_policy.get("doh_resolver", {})
    if proto == "dns" or flow.get("is_dns"):
        # Only permitted as a declared DoH-down fallback to the EXACT
        # configured fallback resolver identity (host or address + proto + port).
        fb = policy.get("resolver_fallback", {}).get("fallback_resolver", {})
        if flow.get("doh_down") and fb:
            addr_hit = _addr_matches(flow.get("addr", flow.get("host", "")),
                                     fb.get("addresses", []))
            host_hit = _host_in(host, fb.get("hosts", []))
            if (addr_hit or host_hit) and _proto_ok(flow, fb) and _port_ok(flow, fb):
                return "allowed"  # documented fallback event (see resolver_fallback)
        return "prohibited"  # any other DNS, and any DNS to a wrong resolver

    # 5. The DoH resolver over its pinned HTTPS channel (protocol/port enforced).
    if doh and _rule_allows(flow, doh):
        return "allowed"

    # 6. Allowed background / on-demand services — matched on ALL typed fields
    #    (protocol + port + exact host/address + trigger), never host alone.
    for bucket in ("allowed_background_services", "on_demand_user_triggered"):
        for rule in policy.get(bucket, []):
            if _rule_allows(flow, rule):
                return "allowed"

    # 7. Normal user browsing to arbitrary sites is attributable to the user's
    #    navigation (not background egress) — but only over a web protocol, and
    #    never for a prohibited-category flow (handled at step 0).
    if (flow.get("user_initiated") and proto in ("https", "http", "quic", "tcp")
            and (flow.get("host") or flow.get("addr"))):
        return "allowed"

    # 8. Anything else — unknown, malformed, or unattributed — is a FAIL.
    return "unattributed"


def _missing_prereqs() -> list[str]:
    missing = []
    if os.geteuid() != 0:
        missing.append("root (netns + packet filter + capture)")
    if not os.environ.get("OPENBOOK_BIN"):
        missing.append("OPENBOOK_BIN (a real built browser)")
    for tool in ("ip", "tcpdump"):
        if shutil.which(tool) is None:
            missing.append(f"tool: {tool}")
    if shutil.which("nft") is None and shutil.which("iptables") is None:
        missing.append("tool: nft or iptables")
    return missing


def main() -> int:
    if not POLICY.is_file():
        print(f"egress observer: missing policy {POLICY}", file=sys.stderr)
        return 2
    # The policy must be loadable + evaluable regardless of run capability.
    policy = json.loads(POLICY.read_text(encoding="utf-8"))
    assert policy.get("verdict_rule"), "egress policy must define a verdict_rule"
    assert policy.get("acceptance_status") == "BLOCKED", "policy must mark live acceptance BLOCKED until run"

    missing = _missing_prereqs()
    if missing:
        print("egress observer: NOT RUN / BLOCKED — independent observation requires:")
        for m in missing:
            print(f"  - {m}")
        print("This is a BLOCKED acceptance gate, not a pass. See the docstring for the")
        print("exact netns/capture procedure; store the pcap + artifact/policy/OS hashes.")
        return SKIP_EXIT

    # Prereqs present (a real build host): the full netns+capture+classify run
    # would execute here. It is intentionally not implemented as a silent stub —
    # a maintainer wires the documented steps and this evaluator classifies the
    # capture against `policy`. Until that is implemented on the build host, do
    # not report a pass.
    print("egress observer: prerequisites present but the netns capture pipeline "
          "is not implemented in this checkout — wire it on the build host (BLOCKED).")
    return SKIP_EXIT


if __name__ == "__main__":
    sys.exit(main())
