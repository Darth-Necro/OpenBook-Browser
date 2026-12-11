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
# No static range is exempt. This used to be 172.16.0.0/12, which hid every
# browser flow to any 172.x address (a proxy, a resolver, the host) as "harness
# infrastructure". The harness now asks docker for the subject's own addresses and
# its bridge gateway on each run (capture() -> harness_addresses/subject_addresses)
# and only those exact addresses are set aside; every exclusion is written to
# local-flows.json.
HARNESS_NETWORKS: tuple = ()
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
    if require_browser and not os.environ.get("OPENBOOK_BIN"):
        missing.append("OPENBOOK_BIN (an extracted real browser root to observe; a bare .deb is not enough)")
    return missing


def _evidence(out: Path, name: str, payload) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / name).write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def judge_scenario(info: dict, scen: dict, policy: dict) -> dict:
    """Judge ONE captured scenario. Pure: it takes the harness's evidence bundle
    and returns the verdict, so every failure mode can be tested without Docker.

    PASS requires ALL of: a sound capture (>=1 packet, a known link type, nothing
    truncated or undecoded or left unparsed, a collector that stayed alive, exited
    cleanly and dropped nothing, and this scenario's canary seen at BOTH ends of
    the window), a subject that ran to completion and printed the scenario's own
    completion line, and no non-allowed flow. Silence is never a pass: with none
    of those a dead collector and a quiet browser are indistinguishable."""
    sys.path.insert(0, str(ROOT / "tests" / "leak" / "capture"))
    import harness

    j = harness.judge_capture(info)
    verdicts = []
    for f in j["flows"]:
        try:
            validate_flow(f)
            verdicts.append({"flow": f, "verdict": classify_flow(f, policy)})
        except FlowSchemaError as exc:
            verdicts.append({"flow": f, "verdict": "unattributed", "schema_error": str(exc)})
    bad = [v for v in verdicts if v["verdict"] != "allowed"]
    subject_ok = info.get("subject_exit") == 0
    want = f"SCENARIO-OK {scen['id']} launches={scen.get('launches', 1)}"
    completed = subject_ok and any(line.startswith(want) for line in (info.get("subject_stdout") or "").splitlines())
    problems = list(j["problems"])
    if subject_ok and not completed:
        problems.append(f"the subject exited 0 but never reported {want!r}: it did not do what the scenario says")
    ok = (not bad) and subject_ok and completed and not j["problems"]
    return {
        "verdict": "PASS" if ok else "FAIL",
        "observed_flows": len(j["flows"]),
        "local_flows_excluded": len(j["local"]),
        "pcap_bytes": info.get("pcap_bytes", 0),
        "subject_exit": info.get("subject_exit"),
        "subject_ran": subject_ok,
        "subject_completed": completed,
        "subject_stderr": (info.get("subject_stderr") or "")[-800:] if not subject_ok else "",
        "capture_problems": problems,
        "prohibited_or_unattributed": bad,
        "collector_alive_at_end": info.get("collector_alive_at_end"),
        "collector_exit_code": info.get("collector_exit_code"),
        "collector_stats": info.get("collector_stats"),
        "canary": info.get("canary"),
        "_flows": j["flows"], "_local": j["local"], "_verdicts": verdicts,
    }


def _write_scenario(sdir: Path, res: dict, info: dict) -> dict:
    flows, local, verdicts = res.pop("_flows"), res.pop("_local"), res.pop("_verdicts")
    _evidence(sdir, "flows.json", flows)
    # Not judged as internet egress, but never hidden: a reviewer sees what was set
    # aside (loopback, LAN-scope multicast, inbound replies, the bridge gateway).
    _evidence(sdir, "local-flows.json", local)
    _evidence(sdir, "verdicts.json", verdicts)
    _evidence(sdir, "harness.json", {k: v for k, v in info.items()
                                     if k not in ("subject_stdout", "subject_stderr")})
    return res


def observe(out_dir: Path, *, browser_root: str = "", seconds: int = 60) -> int:
    """Run the negative control, then the browser scenarios, and judge them.

    The negative control runs FIRST and is a precondition: a collector that
    cannot see a deliberate leak at its exact destination cannot be trusted to
    report a clean run, so a blind collector FAILS the whole observation. It does
    not stand in for the scenarios: every scenario carries its own canary through
    its own collector.
    """
    sys.path.insert(0, str(ROOT / "tests" / "leak" / "capture"))
    import harness

    policy = json.loads(POLICY.read_text(encoding="utf-8"))
    policy_sha = hashlib.sha256(POLICY.read_bytes()).hexdigest()
    results: dict = {"policy_sha256": policy_sha, "scenarios": {}}

    # --- precondition: the collector must not be blind ----------------------
    ctl_dir = out_dir / "negative-control"
    try:
        info = harness.negative_control(ctl_dir, seconds=25)
        ctl = harness.evaluate_control(info)
    except harness.HarnessError as exc:
        results["scenarios"]["negative-control"] = {"verdict": "FAIL", "capture_problems": [str(exc)]}
        results["verdict"] = "FAIL"
        results["reason"] = f"negative control could not run: {exc}"
        _evidence(out_dir, "verdicts.json", results)
        print(f"egress observer: FAIL - negative control could not run: {exc}", file=sys.stderr)
        return 1
    results["scenarios"]["negative-control"] = {
        "observed_flows": len(ctl["flows"]), "local_flows": len(ctl["local"]),
        "pcap_bytes": info["pcap_bytes"], "blind_to": ctl["missing"],
        "capture_problems": ctl["problems"], "warnings": ctl["warnings"],
        "verdict": "PASS" if ctl["ok"] else "FAIL",
    }
    _evidence(ctl_dir, "flows.json", ctl["flows"])
    _evidence(ctl_dir, "local-flows.json", ctl["local"])
    _evidence(ctl_dir, "harness.json", {k: v for k, v in info.items() if k != "subject_stdout"})
    if not ctl["ok"]:
        results["verdict"] = "FAIL"
        results["reason"] = ("negative control failed: " + "; ".join(ctl["problems"])
                             if ctl["problems"] else f"collector is blind to: {', '.join(ctl['missing'])}")
        _evidence(out_dir, "verdicts.json", results)
        print(f"egress observer: FAIL - {results['reason']}", file=sys.stderr)
        return 1
    print(f"egress observer: negative control OK ({len(ctl['flows'])} flows; every probe seen at its exact destination)")
    for w in ctl["warnings"]:
        print(f"egress observer: warning - {w}", file=sys.stderr)

    from scenarios import BROWSER_SCENARIOS, AUTOMATION_GATED
    if not browser_root:
        results["verdict"] = "BLOCKED"
        results["reason"] = ("capture pipeline verified by the negative control, but no built "
                             "browser was supplied to observe (set OPENBOOK_BIN)")
        results["not_run"] = [{"id": s["id"], "why": s["why"], "needs": "OPENBOOK_BIN"} for s in BROWSER_SCENARIOS] + AUTOMATION_GATED
        _evidence(out_dir, "verdicts.json", results)
        print("egress observer: BLOCKED - pipeline works; supply OPENBOOK_BIN to observe the browser")
        return SKIP_EXIT

    # --- the browser scenarios ----------------------------------------------
    failed = False
    for scen in BROWSER_SCENARIOS:
        sdir = out_dir / scen["id"]
        try:
            info = harness.capture(scen["command"](browser_root), image=harness.subject_image(),
                                   seconds=scen.get("seconds", seconds), out_dir=sdir,
                                   mounts=[(browser_root, browser_root, "ro")], label=scen["id"])
        except harness.HarnessError as exc:
            failed = True
            results["scenarios"][scen["id"]] = {"verdict": "FAIL", "capture_problems": [str(exc)]}
            print(f"egress observer: {scen['id']} FAIL - the harness could not observe it: {exc}", file=sys.stderr)
            continue
        res = _write_scenario(sdir, judge_scenario(info, scen, policy), info)
        results["scenarios"][scen["id"]] = res
        if res["verdict"] != "PASS":
            failed = True
            print(f"egress observer: {scen['id']} FAIL", file=sys.stderr)
            if not res["subject_ran"]:
                print(f"    the browser did not run to completion (subject exit {res['subject_exit']}); "
                      f"an observation of a browser that never started proves nothing", file=sys.stderr)
                for line in (res["subject_stderr"] or "").strip().splitlines()[-6:]:
                    print(f"    {line}", file=sys.stderr)
            for pr in res["capture_problems"]:
                print(f"    capture: {pr}", file=sys.stderr)
            for v in res["prohibited_or_unattributed"][:8]:
                f = v["flow"]
                print(f"    {v['verdict']}: {f['proto']} {f['addr']}:{f['port']} host={f['host'] or '-'}", file=sys.stderr)
        else:
            print(f"egress observer: {scen['id']} PASS ({res['observed_flows']} flows, all attributable; "
                  f"canary seen at both ends; browser completed)")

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
    browser_root = "" if args.negative_control_only else os.environ.get("OPENBOOK_BIN", "")
    if not args.negative_control_only and not browser_root:
        # A .deb is a package, not a browser root: nothing here launches
        # "<deb>/openbook". Extract or install it and pass the directory.
        print("egress observer: BLOCKED - OPENBOOK_BIN must name an extracted browser root "
              "(a directory holding the 'openbook' executable); a .deb in OPENBOOK_DEB "
              "cannot be observed directly. This is a BLOCKED gate, not a pass.")
        return SKIP_EXIT
    if browser_root:
        browser_root = str(Path(browser_root).resolve())
        if not (Path(browser_root) / "openbook").is_file():
            print(f"egress observer: BLOCKED - {browser_root}/openbook does not exist; "
                  f"nothing to observe. This is a BLOCKED gate, not a pass.")
            return SKIP_EXIT
    rc = observe(out, browser_root=browser_root, seconds=args.seconds)
    print(f"egress observer: evidence in {out}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
