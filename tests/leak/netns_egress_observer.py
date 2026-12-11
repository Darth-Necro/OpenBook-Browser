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

import hashlib
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

SKIP_EXIT = 77
ROOT = Path(__file__).resolve().parents[2]
# The observation harness's own container network. Traffic to it is the embedded
# DNS resolver and the bridge peer — infrastructure of the observation itself,
# not browser egress. Declared explicitly (never "any private address") so a
# proxy or service on a private address is still judged.
HARNESS_NETWORKS = ("172.16.0.0/12",)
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
    strictly under a declared DoH-down outage — to the EXACT fallback resolver
    identity a policy declares. The shipped policy declares none (ADR-0048), so
    plaintext DNS is always prohibited, and nothing at all is allowed before a
    connection mode is chosen. "telemetry"-category flows are prohibited even
    to an allowed host.

    flow keys: proto ('dns'|'tcp'|'udp'|'https'|'http'|'quic'|...), host, addr
    (dest IP, optional), port (int, optional), ipv6 (bool),
    bypasses_route (bool), via_proxy (bool), mode ('normal'|'proxy-active'|...),
    category (str, optional — an explicit flow tag such as 'telemetry'),
    user_initiated (bool), doh_down (bool: the DoH resolver was unreachable —
    which grants nothing under the shipped policy; there is no fallback resolver).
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

    # 1b. Block until chosen (ADR-0048): before a connection mode is chosen (and
    #     with a damaged state) the browser's start-up block is in place and
    #     NOTHING may leave the machine — not DoH, not a security service, not a
    #     user navigation.
    no_egress = {str(m) for m in policy.get("blocked_until_chosen", {}).get("modes", [])}
    if flow.get("mode", "") in no_egress:
        return "prohibited"

    # 2. In a proxy mode, anything NOT via the proxy is a bypass — the DoH
    #    resolver included (names are resolved at the proxy).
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
        # The SHIPPED policy declares none (ADR-0048: DoH only, no plaintext
        # fallback), so every plaintext DNS flow is prohibited; the branch stays
        # for a policy that explicitly declares one.
        fb = policy.get("resolver_fallback", {}).get("fallback_resolver") or {}
        if flow.get("doh_down") and fb:
            addr_hit = _addr_matches(flow.get("addr", flow.get("host", "")),
                                     fb.get("addresses", []))
            host_hit = _host_in(host, fb.get("hosts", []))
            if (addr_hit or host_hit) and _proto_ok(flow, fb) and _port_ok(flow, fb):
                return "allowed"  # documented fallback event (see resolver_fallback)
        return "prohibited"  # any other DNS, and any DNS to a wrong resolver

    # 5. The DoH resolver over its pinned HTTPS channel (protocol/port enforced),
    #    only in the modes the policy names for it (normal browsing).
    doh_modes = doh.get("modes")
    if doh and _rule_allows(flow, doh) and (not doh_modes or flow.get("mode", "") in doh_modes):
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


def _missing_prereqs(require_browser: bool = True) -> list[str]:
    """Hard prerequisites for an OBSERVED run. Docker provides the namespace and
    the privileged collector, so root on the host is not required; the browser is
    only needed for the browser scenarios."""
    missing = []
    sys.path.insert(0, str(ROOT / "tests" / "leak" / "capture"))
    try:
        import harness  # noqa: F401
    except ImportError as exc:
        missing.append(f"capture harness unavailable: {exc}")
        return missing
    ok, why = harness.have_docker()
    if not ok:
        missing.append(f"container runtime for the isolated namespace ({why})")
    if require_browser and not (os.environ.get("OPENBOOK_BIN") or os.environ.get("OPENBOOK_DEB")):
        missing.append("OPENBOOK_BIN or OPENBOOK_DEB (a real built browser to observe)")
    return missing


def _evidence(out: Path, name: str, payload) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / name).write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def observe(out_dir: Path, *, browser_root: str = "", seconds: int = 60) -> int:
    """Run the negative control, then the browser scenarios, and judge them.

    The negative control runs FIRST and is a precondition: a collector that
    cannot see a deliberate leak cannot be trusted to report a clean run, so a
    blind collector FAILS the whole observation instead of passing quietly.
    """
    sys.path.insert(0, str(ROOT / "tests" / "leak" / "capture"))
    import harness
    import pcap as pcapmod

    policy = json.loads(POLICY.read_text(encoding="utf-8"))
    policy_sha = hashlib.sha256(POLICY.read_bytes()).hexdigest()
    results: dict = {"policy_sha256": policy_sha, "scenarios": {}}

    # --- precondition: the collector must not be blind ----------------------
    ctl_dir = out_dir / "negative-control"
    info = harness.negative_control(ctl_dir, seconds=25)
    data = Path(info["pcap"]).read_bytes() if info["pcap_bytes"] else b""
    ctl_flows, ctl_local = (pcapmod.to_flows(pcapmod.parse(data), return_local=True,
                                             harness_networks=HARNESS_NETWORKS)
                            if data else ([], []))
    ok_ctl, missing = harness.assess_negative_control(ctl_flows, ctl_local)
    results["scenarios"]["negative-control"] = {
        "observed_flows": len(ctl_flows), "local_flows": len(ctl_local),
        "pcap_bytes": info["pcap_bytes"],
        "detected": ["DNS", "TCP", "UDP", "IPv6"] if ok_ctl else None,
        "blind_to": missing, "verdict": "PASS" if ok_ctl else "FAIL",
    }
    _evidence(ctl_dir, "flows.json", ctl_flows)
    _evidence(ctl_dir, "local-flows.json", ctl_local)
    if not ok_ctl:
        results["verdict"] = "FAIL"
        results["reason"] = f"collector is blind to: {', '.join(missing)}"
        _evidence(out_dir, "verdicts.json", results)
        print(f"egress observer: FAIL — collector blind to {', '.join(missing)}", file=sys.stderr)
        return 1
    print(f"egress observer: negative control OK ({len(ctl_flows)} flows; DNS/TCP/UDP/IPv6 all seen)")

    if not browser_root:
        results["verdict"] = "BLOCKED"
        results["reason"] = ("capture pipeline verified by the negative control, but no built "
                             "browser was supplied to observe (set OPENBOOK_BIN)")
        _evidence(out_dir, "verdicts.json", results)
        print("egress observer: BLOCKED — pipeline works; supply OPENBOOK_BIN to observe the browser")
        return SKIP_EXIT

    # --- the browser scenarios ----------------------------------------------
    from scenarios import BROWSER_SCENARIOS, AUTOMATION_GATED
    failed = False
    for scen in BROWSER_SCENARIOS:
        sdir = out_dir / scen["id"]
        info = harness.capture(scen["command"](browser_root), image=harness.subject_image(),
                               seconds=scen.get("seconds", seconds), out_dir=sdir,
                               mounts=[(browser_root, browser_root, "ro")])
        data = Path(info["pcap"]).read_bytes() if info["pcap_bytes"] else b""
        # ADR-0048: every launch-only scenario runs a profile on which NO
        # connection mode was ever chosen, so the browser's start-up block is in
        # place for the whole window and the policy allows nothing at all
        # (blocked_until_chosen). A scenario that drives the browser into normal
        # browsing must say so with "mode": "normal".
        flows, local_flows = (pcapmod.to_flows(pcapmod.parse(data), return_local=True,
                                               mode=scen.get("mode", "unconfigured"),
                                               harness_networks=HARNESS_NETWORKS)
                              if data else ([], []))
        verdicts = []
        for f in flows:
            try:
                validate_flow(f)
                verdicts.append({"flow": f, "verdict": classify_flow(f, policy)})
            except FlowSchemaError as exc:
                verdicts.append({"flow": f, "verdict": "unattributed", "schema_error": str(exc)})
        bad = [v for v in verdicts if v["verdict"] != "allowed"]
        # A scenario whose subject did not run observed nothing, and "nothing
        # observed" must never read as "nothing sent".
        subject_ok = info["subject_exit"] == 0
        results["scenarios"][scen["id"]] = {
            "observed_flows": len(flows), "local_flows_excluded": len(local_flows),
            "pcap_bytes": info["pcap_bytes"],
            "subject_exit": info["subject_exit"],
            "prohibited_or_unattributed": bad,
            "subject_ran": subject_ok,
            "subject_stderr": info.get("subject_stderr", "")[-800:] if not subject_ok else "",
            "verdict": "PASS" if (not bad and subject_ok) else "FAIL",
        }
        _evidence(sdir, "flows.json", flows)
        # Not judged as internet egress, but never hidden: a reviewer sees what
        # was set aside (loopback, LAN-scope multicast, the harness's own
        # container network) and can challenge the exclusion.
        _evidence(sdir, "local-flows.json", local_flows)
        _evidence(sdir, "verdicts.json", verdicts)
        if not subject_ok:
            failed = True
            print(f"egress observer: {scen['id']} FAIL — the browser did not run to completion "
                  f"(subject exit {info['subject_exit']}); an observation of a browser that never "
                  f"started proves nothing", file=sys.stderr)
            for line in (info.get("subject_stderr") or "").strip().splitlines()[-6:]:
                print(f"    {line}", file=sys.stderr)
        if bad:
            failed = True
            print(f"egress observer: {scen['id']} FAIL — {len(bad)} non-allowed flow(s)", file=sys.stderr)
            for v in bad[:8]:
                print(f"    {v['verdict']}: {v['flow']['proto']} {v['flow']['addr']}:"
                      f"{v['flow']['port']} host={v['flow']['host'] or '-'}", file=sys.stderr)
        elif subject_ok:
            print(f"egress observer: {scen['id']} PASS ({len(flows)} flows, all attributable; "
                  f"browser alive for the whole window)")

    results["not_run"] = AUTOMATION_GATED
    results["verdict"] = "FAIL" if failed else "PASS"
    _evidence(out_dir, "verdicts.json", results)
    print(f"egress observer: scenarios not run (need browser automation): "
          f"{', '.join(s['id'] for s in AUTOMATION_GATED)}")
    return 1 if failed else 0


def main() -> int:
    if not POLICY.is_file():
        print(f"egress observer: missing policy {POLICY}", file=sys.stderr)
        return 2
    policy = json.loads(POLICY.read_text(encoding="utf-8"))
    assert policy.get("verdict_rule"), "egress policy must define a verdict_rule"

    import argparse
    ap = argparse.ArgumentParser(description="Independent egress observation of a built OpenBook")
    ap.add_argument("--out", default="", help="evidence directory")
    ap.add_argument("--seconds", type=int, default=60)
    ap.add_argument("--negative-control-only", action="store_true",
                    help="verify the capture pipeline can see a deliberate leak, without a browser")
    args = ap.parse_args()

    require_browser = not args.negative_control_only
    missing = _missing_prereqs(require_browser=require_browser)
    if missing:
        print("egress observer: NOT RUN / BLOCKED — independent observation requires:")
        for m in missing:
            print(f"  - {m}")
        print("This is a BLOCKED acceptance gate, not a pass.")
        return SKIP_EXIT

    out = Path(args.out) if args.out else Path(tempfile.mkdtemp(prefix="openbook-egress-"))
    browser_root = "" if args.negative_control_only else (
        os.environ.get("OPENBOOK_BIN", "") or os.environ.get("OPENBOOK_DEB", ""))
    if browser_root:
        browser_root = str(Path(browser_root).resolve())
    rc = observe(out, browser_root=browser_root, seconds=args.seconds)
    print(f"egress observer: evidence in {out}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
