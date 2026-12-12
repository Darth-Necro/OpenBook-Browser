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
# infrastructure"; its replacement (the bridge gateway, every port) hid the same
# flows one address at a time. Nothing is exempt by default. An exemption is an
# explicit rule pinning address + direction + protocol + port (pcap.validate_exemption)
# passed to harness.capture(exemptions=...), and every set-aside flow is written to
# local-flows.json with its rule.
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


# payload classes (pcap._payload_class) a flow may carry and still be allowed
# by a rule: nothing sent, a ClientHello that names a host, or a QUIC Initial shape.
_ALLOWED_PAYLOAD = ("none", "tls-named", "quic-initial")


def _rule_allows(flow: dict, rule: dict) -> bool:
    """A flow matches an allow rule ONLY if the name AND the address AND protocol
    AND port AND trigger all hold. The old host-OR-address test let any payload ride
    an allowed address (a hello that named nothing, junk, a split hello) and let
    any address ride an allowed name.

    Name and address:
      * a flow that carries a NAME (SNI, or a DNS answer for this connection) must
        match one of the rule's hosts - and, when the rule ALSO pins addresses, the
        address must match too (both, not either);
      * a flow with NO observable name is allowed only by a rule that pins
        addresses, and only when its payload is one a pinned address may carry.
    Payload: a flow whose initiator bytes are opaque (non-TLS, split hello with a
    gap, UDP junk) or a ClientHello naming nothing is never allowed, whatever the
    address (`payload_class` from the capture; records without one, as in the
    hand-built classifier fixtures, are judged on name/address alone).
    KNOWN LIMIT (documented in release/egress-policy.json and docs/ACCEPTANCE.md):
    for a rule that pins hosts only, the destination address is NOT checked against
    the name - DoH hides the resolution, and a TLS 1.3 certificate is encrypted - so
    an allowed SNI sent to an unrelated address is not distinguishable here."""
    pc = flow.get("payload_class")
    if pc is not None and pc not in _ALLOWED_PAYLOAD:
        return False
    host = flow.get("host", "") or ""
    addr = flow.get("addr", flow.get("host", ""))
    rhosts, raddrs = rule.get("hosts", []), rule.get("addresses", [])
    if host:
        if not _host_in(host, rhosts):
            return False
        # A record with no "addr" key (a hand-built policy fixture; every captured
        # flow carries one) asserts no address, so only the name is checked.
        if raddrs and "addr" in flow and not _addr_matches(addr, raddrs):
            return False
    elif not (raddrs and _addr_matches(addr, raddrs)):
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
    pcl = flow.get("payload_class")
    if pcl is not None and not isinstance(pcl, str):
        raise FlowSchemaError("'payload_class' must be a string")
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

    # 1b. Block until chosen (ADR-0058): before a connection mode is chosen (and
    #     with a damaged state) the browser's start-up block is in place and
    #     NOTHING may leave the machine - not DoH, not a security service, not a
    #     user navigation.
    no_egress = {str(m) for m in policy.get("blocked_until_chosen", {}).get("modes", [])}
    if flow.get("mode", "") in no_egress:
        return "prohibited"

    # 2. In a proxy mode, anything NOT via the proxy is a bypass - the DoH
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


# Exit codes of the in-subject scenario program (scenarios.py) and what they mean.
_SUBJECT_EXIT = {
    20: "exited-early",            # the browser was gone before the window ended (or never started)
    21: "profile-not-persisted",   # it never really ran on the profile
    22: "unclean-shutdown",
    23: "ai-locks-missing",
    24: "ai-profile-override",
}


def launch_record(info: dict, scen: dict) -> dict:
    """What happened to the BROWSER in this scenario, as evidence: whether it
    launched, which profile it ran on, how it exited, and over what interval it
    was observed. A scenario whose browser did not run to completion is not a
    clean result however quiet the capture is."""
    import re as _re
    out = info.get("subject_stdout") or ""
    err = info.get("subject_stderr") or ""
    m = _re.search(r"^profile-dir=(\S+)", out, _re.M)
    done = _re.search(rf"^SCENARIO-OK {_re.escape(scen['id'])} launches=(\d+) profile=(\S+)", out, _re.M)
    exit_code = info.get("subject_exit")
    if exit_code == 0 and done and int(done.group(1)) == scen.get("launches", 1):
        status = "completed"
    elif exit_code == 0:
        status = "no-completion-report"
    else:
        status = _SUBJECT_EXIT.get(exit_code, "failed")
    early = _re.search(r"the browser exited after (\d+)s \(launch (\d+)\)", err)
    return {
        "status": status,
        "exit_code": exit_code,
        "launches_expected": scen.get("launches", 1),
        "launches_reported": int(done.group(1)) if done else None,
        "profile_dir": (done.group(2) if done else (m.group(1) if m else None)),
        "exited_after_seconds": int(early.group(1)) if early else None,
        "window_seconds": info.get("seconds"),
        "window_started": info.get("window_started"),
        "window_ended": info.get("window_ended"),
    }


def judge_scenario(info: dict, scen: dict, policy: dict) -> dict:
    """Judge ONE captured scenario. Pure: it takes the harness's evidence bundle
    and returns the verdict, so every failure mode can be tested without Docker.

    PASS requires ALL of: a sound capture (>=1 packet, a known link type, nothing
    undecoded, a collector that stayed alive and exited cleanly, and this
    scenario's canary seen at BOTH ends of the window), a COMPLETE capture (no
    kernel drops, no truncation, no partial record, statistics present), a subject
    that ran to completion and printed the scenario's own completion line, and no
    non-allowed flow. Silence is never a pass: with none of those a dead collector
    and a quiet browser are indistinguishable.

    Three outcomes, kept apart so nobody reads one as another:
      FAIL     a prohibited or unattributed flow, an invalid capture, or a browser
               that did not do what the scenario says;
      BLOCKED  nothing provably wrong, but the capture may be incomplete (drops,
               truncation, missing statistics): no verdict can be given (exit 77);
      PASS     none of the above.
    A prohibited flow is a FAIL even when the capture is also incomplete."""
    sys.path.insert(0, str(ROOT / "tests" / "leak" / "capture"))
    import harness

    j = harness.judge_capture(info)
    # ADR-0058: a scenario states the connection mode its profile is in. The
    # launch-only browser scenarios run a profile on which nothing was chosen
    # ("unconfigured"), where the policy allows no flow at all. A scenario that
    # declares no mode is judged as before (the capture's default, "normal").
    if scen.get("mode"):
        for f in j["flows"]:
            f["mode"] = scen["mode"]
    verdicts = []
    for f in j["flows"]:
        try:
            validate_flow(f)
            verdicts.append({"flow": f, "verdict": classify_flow(f, policy)})
        except FlowSchemaError as exc:
            verdicts.append({"flow": f, "verdict": "unattributed", "schema_error": str(exc)})
    bad = [v for v in verdicts if v["verdict"] != "allowed"]
    launch = launch_record(info, scen)
    subject_ok = info.get("subject_exit") == 0
    completed = launch["status"] == "completed"
    problems = list(j["problems"])
    if subject_ok and not completed:
        want = f"SCENARIO-OK {scen['id']} launches={scen.get('launches', 1)}"
        problems.append(f"the subject exited 0 but never reported {want!r}: it did not do what the scenario says")
    inconclusive = list(j["inconclusive"])
    if bad or problems or not subject_ok or not completed:
        verdict = "FAIL"
    elif inconclusive:
        verdict = "BLOCKED"
    else:
        verdict = "PASS"
    return {
        "verdict": verdict,
        "observed_flows": len(j["flows"]),
        "local_flows_excluded": len(j["local"]),
        "pcap_bytes": info.get("pcap_bytes", 0),
        "subject_exit": info.get("subject_exit"),
        "subject_ran": subject_ok,
        "subject_completed": completed,
        "subject_stderr": (info.get("subject_stderr") or "")[-800:] if not subject_ok else "",
        "launch": launch,
        "observation_interval": j["interval"],
        "capture_problems": problems,
        "capture_inconclusive": inconclusive,
        "capture_codes": sorted(set(j["codes"])),
        "capture_summary": j["summary"],
        "parser_error": j["parser_error"],
        "prohibited_or_unattributed": bad,
        "collector_alive_at_end": info.get("collector_alive_at_end"),
        "collector_exit_code": info.get("collector_exit_code"),
        "collector_stats": info.get("collector_stats"),
        "canary": info.get("canary"),
        "_flows": j["flows"], "_local": j["local"], "_verdicts": verdicts,
    }


def judge_driven_scenario(info: dict, scen: dict, run: dict, policy: dict) -> dict:
    """Judge ONE driven scenario (ADR-0069). Pure: the capture bundle, the driver's run record and the policy
    in, the verdict out, so every way the observation can be vacuous or wrong is testable without Docker.

    Every captured flow is judged by the phase it started in (tests/leak/capture/driven.py), with the one
    classifier above, and the scenario's own questions are answered from the run record and the fixtures'
    log. PASS requires ALL of: a sound and complete capture (as for the launch-only scenarios), no flow the
    classifier does not allow in the mode the browser was in when it was sent, and every check PASS.
      FAIL     a prohibited or unattributed flow, an unsound capture, a driver that did not reach its end, or
               a check that found a leak;
      BLOCKED  nothing provably wrong, but a precondition of the scenario was not reached (a check says which)
               or the capture may be incomplete;
      PASS     none of the above."""
    sys.path.insert(0, str(ROOT / "tests" / "leak" / "capture"))
    import driven
    import harness

    j = harness.judge_capture(info)
    obs = j.get("obs")
    rr = driven.resolve(run, list(getattr(obs, "packets", None) or []))
    verdicts = []
    for f in j["flows"]:
        try:
            validate_flow(f)
            verdicts.append(driven.classify_in_run(f, policy, rr, classify_flow))
        except FlowSchemaError as exc:
            verdicts.append({"flow": f, "verdict": "unattributed", "schema_error": str(exc), "phase": None})
    bad = [v for v in verdicts if v["verdict"] not in ("allowed", "control")]
    kw = {}
    if scen["id"] == "resolver-fallback":
        doh = policy.get("dns_policy", {}).get("doh_resolver", {})
        kw = {"doh_addrs": tuple(doh.get("addresses", [])), "doh_port": int((doh.get("ports") or [443])[0])}
    checks = driven.judge(scen["id"], rr, j["flows"], j["local"], obs, **kw)
    summary = driven.summarize(checks)
    problems = list(j["problems"])
    inconclusive = list(j["inconclusive"])
    if bad or problems or summary == driven.FAIL:
        verdict = "FAIL"
    elif inconclusive or summary == driven.BLOCKED:
        verdict = "BLOCKED"
    else:
        verdict = "PASS"
    return {
        "verdict": verdict,
        "driven": True,
        "checks": checks,
        "observed_flows": len(j["flows"]),
        "local_flows_excluded": len(j["local"]),
        "pcap_bytes": info.get("pcap_bytes", 0),
        "subject_ran": bool(run.get("completed")),
        "subject_completed": bool(run.get("completed")),
        "subject_exit": 0 if run.get("completed") else None,
        "subject_stderr": str(run.get("error") or ""),
        "launch": {"status": "completed" if run.get("completed") else "failed", "launches_reported": run.get("launches"),
                   "launches_expected": run.get("launches"), "error": run.get("error")},
        "phases": rr.get("phases"),
        "resolved": rr.get("resolved"),
        "observation_interval": j["interval"],
        "capture_problems": problems,
        "capture_inconclusive": inconclusive,
        "capture_codes": sorted(set(j["codes"])),
        "capture_summary": j["summary"],
        "parser_error": j["parser_error"],
        "prohibited_or_unattributed": bad,
        "collector_alive_at_end": info.get("collector_alive_at_end"),
        "collector_exit_code": info.get("collector_exit_code"),
        "collector_stats": info.get("collector_stats"),
        "canary": info.get("canary"),
        "_flows": j["flows"], "_local": j["local"], "_verdicts": verdicts,
    }


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_scenario(sdir: Path, res: dict, info: dict) -> dict:
    flows, local, verdicts = res.pop("_flows"), res.pop("_local"), res.pop("_verdicts")
    _evidence(sdir, "flows.json", flows)
    # Not judged as internet egress, but never hidden: a reviewer sees what was set
    # aside (loopback, LAN-scope multicast, inbound replies, the bridge gateway).
    _evidence(sdir, "local-flows.json", local)
    _evidence(sdir, "verdicts.json", verdicts)
    if res.get("parser_error"):
        (sdir / "parser.log").write_text(res["parser_error"], encoding="utf-8")
    _evidence(sdir, "capture-analysis.json", {
        "codes": res["capture_codes"], "problems": res["capture_problems"],
        "inconclusive": res["capture_inconclusive"], "summary": res["capture_summary"],
        "launch": res["launch"], "observation_interval": res["observation_interval"]})
    # References are RELATIVE to the evidence directory and hash-bound, so the
    # record stays valid when the directory is copied or its temporary parent is
    # cleaned up; an absolute path into a deleted tmpdir proves nothing.
    refs = {}
    for name in ("capture.pcap", "collector.log", "subject.stdout.log", "subject.stderr.log",
                 "parser.log", "capture-analysis.json", "flows.json", "local-flows.json"):
        f = sdir / name
        if f.is_file():
            refs[name] = {"path": f"{sdir.name}/{name}", "sha256": _sha256_file(f), "bytes": f.stat().st_size}
    res["evidence"] = refs
    _evidence(sdir, "harness.json", {k: (v if k != "pcap" else "capture.pcap") for k, v in info.items()
                                     if k not in ("subject_stdout", "subject_stderr")})
    return res


def _write_driven(sdir: Path, res: dict, info: dict, run: dict) -> dict:
    """Evidence for a driven scenario: everything a launch-only scenario writes, plus the driver's run record
    (phases, per-step observations, the fixtures' log) and the checks, all hash-bound like the capture."""
    checks, phases = res["checks"], res.get("phases")
    res = _write_scenario(sdir, res, info)
    _evidence(sdir, "run.json", run)
    _evidence(sdir, "checks.json", {"checks": checks, "phases": phases, "resolved": res.get("resolved")})
    for name in ("run.json", "checks.json", "fixture-events.jsonl", "throwaway-ca.crt", "browser.log"):
        f = sdir / name
        if f.is_file():
            res["evidence"][name] = {"path": f"{sdir.name}/{name}", "sha256": _sha256_file(f), "bytes": f.stat().st_size}
    return res


def _contract(results: dict, out_dir: Path, *, browser_root: str) -> dict:
    """The machine-readable result contract for this observation (see
    tests/lib/result_contract.py): one control per scenario, a NOT RUN scenario is
    BLOCKED (required) or SKIP (gated on automation), never absent."""
    sys.path.insert(0, str(ROOT / "tests" / "lib"))
    import result_contract as rc
    rs = rc.ResultSet(identity={"policy_sha256": results.get("policy_sha256"),
                                "browser_root": browser_root or None})
    cmd = "python3 tests/leak/netns_egress_observer.py"
    for sid, r in sorted(results["scenarios"].items()):
        status = {"PASS": rc.PASS, "FAIL": rc.FAIL, "BLOCKED": rc.BLOCKED}.get(r.get("verdict"), rc.FAIL)
        reason = "; ".join((r.get("capture_problems") or []) + (r.get("capture_inconclusive") or []))
        refs = [e for e in (r.get("evidence") or {}).values()]
        n_bad = len(r.get("prohibited_or_unattributed") or [])
        rs.add(id=sid, status=status, required=True, evidence_kind="observed-capture", command=cmd,
               executed=1, passed=1 if status == rc.PASS else 0, failed=1 if status == rc.FAIL else 0,
               reason=(reason or ("prohibited or unattributed flow" if n_bad else "")),
               missing=["a complete capture"] if status == rc.BLOCKED else [],
               log_refs=refs, identity={"launch": r.get("launch"), "interval": r.get("observation_interval")})
    for nr in results.get("not_run", []):
        gated = nr.get("needs", "")
        req = bool(nr.get("required")) or ("why" in nr and nr.get("needs") == "OPENBOOK_BIN")
        rs.add(id=nr["id"], status=rc.BLOCKED if req else rc.SKIP, required=req,
               evidence_kind="observed-capture", command=cmd, missing=[gated] if gated else [],
               reason=f"not run: needs {gated}")
    doc = rs.to_dict()
    _evidence(out_dir, "result-contract.json", doc)
    return doc


def observe(out_dir: Path, *, browser_root: str = "", seconds: int = 60) -> int:
    """Run the negative control, then the browser scenarios, and judge them.

    The negative control runs FIRST and is a precondition: a collector that
    cannot see a deliberate leak at its exact destination cannot be trusted to
    report a clean run, so a blind collector FAILS the whole observation. It does
    not stand in for the scenarios: every scenario carries its own canary through
    its own collector.

    Exit: 1 if anything FAILED, 77 if nothing failed but something could not be
    decided (BLOCKED), else 0. Evidence is written under out_dir with references
    relative to it, so the directory can be copied or its parent cleaned.
    """
    sys.path.insert(0, str(ROOT / "tests" / "leak" / "capture"))
    import harness

    policy = json.loads(POLICY.read_text(encoding="utf-8"))
    policy_sha = hashlib.sha256(POLICY.read_bytes()).hexdigest()
    results: dict = {"policy_sha256": policy_sha, "scenarios": {}}

    def finish(verdict: str, rc: int, reason: str = "") -> int:
        results["verdict"] = verdict
        if reason:
            results["reason"] = reason
        _evidence(out_dir, "verdicts.json", results)
        _contract(results, out_dir, browser_root=browser_root)
        return rc

    # --- precondition: the collector must not be blind ----------------------
    ctl_dir = out_dir / "negative-control"
    try:
        info = harness.negative_control(ctl_dir, seconds=25)
        ctl = harness.evaluate_control(info)
    except harness.HarnessError as exc:
        results["scenarios"]["negative-control"] = {"verdict": "FAIL", "capture_problems": [str(exc)]}
        print(f"egress observer: FAIL - negative control could not run: {exc}", file=sys.stderr)
        return finish("FAIL", 1, f"negative control could not run: {exc}")
    ctl_verdict = ("FAIL" if (ctl["problems"] or ctl["missing"]) else
                   "BLOCKED" if (ctl["inconclusive"] or not ctl["ok"]) else "PASS")
    results["scenarios"]["negative-control"] = {
        "observed_flows": len(ctl["flows"]), "local_flows": len(ctl["local"]),
        "pcap_bytes": info["pcap_bytes"], "blind_to": ctl["missing"],
        "capture_problems": ctl["problems"], "capture_inconclusive": ctl["inconclusive"],
        "capture_codes": sorted(set(ctl["codes"])), "warnings": ctl["warnings"],
        "verdict": ctl_verdict,
        "evidence": {n: {"path": f"negative-control/{n}", "sha256": _sha256_file(ctl_dir / n)}
                     for n in ("capture.pcap", "collector.log") if (ctl_dir / n).is_file()},
    }
    _evidence(ctl_dir, "flows.json", ctl["flows"])
    _evidence(ctl_dir, "local-flows.json", ctl["local"])
    _evidence(ctl_dir, "harness.json", {k: (v if k != "pcap" else "capture.pcap") for k, v in info.items()
                                        if k != "subject_stdout"})
    if ctl_verdict != "PASS":
        reason = ("negative control failed: " + "; ".join(ctl["problems"]) if ctl["problems"] else
                  f"collector is blind to: {', '.join(ctl['missing'])}" if ctl["missing"] else
                  "negative control is inconclusive: " + "; ".join(ctl["inconclusive"]))
        print(f"egress observer: {ctl_verdict} - {reason}", file=sys.stderr)
        return finish(ctl_verdict, 1 if ctl_verdict == "FAIL" else SKIP_EXIT, reason)
    print(f"egress observer: negative control OK ({len(ctl['flows'])} flows; every probe seen at its exact destination)")
    for w in ctl["warnings"]:
        print(f"egress observer: warning - {w}", file=sys.stderr)

    from scenarios import BROWSER_SCENARIOS, DRIVEN_SCENARIOS, AUTOMATION_GATED
    if not browser_root:
        results["not_run"] = ([{"id": s["id"], "why": s["why"], "needs": "OPENBOOK_BIN"}
                               for s in BROWSER_SCENARIOS + DRIVEN_SCENARIOS] + AUTOMATION_GATED)
        print("egress observer: BLOCKED - pipeline works; supply OPENBOOK_BIN to observe the browser")
        return finish("BLOCKED", SKIP_EXIT, "capture pipeline verified by the negative control, but no built "
                      "browser was supplied to observe (set OPENBOOK_BIN)")

    # --- the browser scenarios ----------------------------------------------
    failed = blocked = False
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
        if res["verdict"] == "BLOCKED":
            blocked = True
            print(f"egress observer: {scen['id']} BLOCKED - nothing prohibited was seen, but the capture "
                  f"may be incomplete, so no verdict is possible:", file=sys.stderr)
            for pr in res["capture_inconclusive"]:
                print(f"    capture: {pr}", file=sys.stderr)
        elif res["verdict"] != "PASS":
            failed = True
            print(f"egress observer: {scen['id']} FAIL", file=sys.stderr)
            if not res["subject_ran"]:
                print(f"    the browser did not run to completion ({res['launch']['status']}, subject exit "
                      f"{res['subject_exit']}); an observation of a browser that never started proves nothing",
                      file=sys.stderr)
                for line in (res["subject_stderr"] or "").strip().splitlines()[-6:]:
                    print(f"    {line}", file=sys.stderr)
            for pr in res["capture_problems"] + res["capture_inconclusive"]:
                print(f"    capture: {pr}", file=sys.stderr)
            for v in res["prohibited_or_unattributed"][:8]:
                f = v["flow"]
                print(f"    {v['verdict']}: {f['proto']} {f['addr']}:{f['port']} host={f['host'] or '-'}", file=sys.stderr)
        else:
            print(f"egress observer: {scen['id']} PASS ({res['observed_flows']} flows, all attributable; "
                  f"canary seen at both ends; browser completed)")

    # --- the driven scenarios (ADR-0069): the browser is OPERATED, one watched namespace each --------------
    results["not_run"] = list(AUTOMATION_GATED)
    sys.path.insert(0, str(ROOT / "tests" / "leak"))
    sys.path.insert(0, str(ROOT / "tests" / "acceptance"))
    import observed_browser as ob
    missing = ob.prerequisites()
    if missing:
        # Not a pass and not silent: each driven scenario is listed as REQUIRED and not run, which blocks the gate.
        blocked = True
        for scen in DRIVEN_SCENARIOS:
            results["not_run"].append({"id": scen["id"], "why": scen["why"], "needs": "; ".join(missing), "required": True})
        print("egress observer: BLOCKED - the driven scenarios cannot run on this host: " + "; ".join(missing), file=sys.stderr)
    else:
        import driven_scenarios
        for scen in DRIVEN_SCENARIOS:
            sdir = out_dir / scen["id"]
            try:
                run, info = driven_scenarios.run_scenario(scen["id"], browser_root, sdir)
                res = _write_driven(sdir, judge_driven_scenario(info, scen, run, policy), info, run)
            except ob.HarnessBlocked as exc:
                blocked = True
                results["scenarios"][scen["id"]] = {"verdict": "BLOCKED", "capture_problems": [], "capture_inconclusive": [str(exc)]}
                print(f"egress observer: {scen['id']} BLOCKED - {exc}", file=sys.stderr)
                continue
            except Exception as exc:  # noqa: BLE001 - a scenario that cannot be observed is a FAIL, never a skip
                failed = True
                results["scenarios"][scen["id"]] = {"verdict": "FAIL", "capture_problems": [f"{type(exc).__name__}: {exc}"[:600]]}
                print(f"egress observer: {scen['id']} FAIL - the harness could not observe it: {exc}", file=sys.stderr)
                continue
            results["scenarios"][scen["id"]] = res
            if res["verdict"] == "PASS":
                print(f"egress observer: {scen['id']} PASS ({res['observed_flows']} flows, every flow allowed in the mode it was "
                      f"sent in; {len(res['checks'])} checks; canary seen at both ends)")
                continue
            blocked, failed = blocked or res["verdict"] == "BLOCKED", failed or res["verdict"] == "FAIL"
            print(f"egress observer: {scen['id']} {res['verdict']}", file=sys.stderr)
            for c in res["checks"]:
                if c["status"] != "PASS":
                    print(f"    [{c['status']}] {c['id']}: {c['detail'][:300]}", file=sys.stderr)
            for pr in res["capture_problems"] + res["capture_inconclusive"]:
                print(f"    capture: {pr}", file=sys.stderr)
            for v in res["prohibited_or_unattributed"][:8]:
                f = v["flow"]
                print(f"    {v['verdict']} (phase {v.get('phase')}): {f['proto']} {f['addr']}:{f['port']} host={f['host'] or '-'}",
                      file=sys.stderr)
    if results["not_run"]:
        print(f"egress observer: scenarios not run: {', '.join(s['id'] for s in results['not_run'])}")
    if failed:
        return finish("FAIL", 1)
    if blocked:
        return finish("BLOCKED", SKIP_EXIT,
                      ("scenarios that cannot run on this host: " + ", ".join(s["id"] for s in results["not_run"])
                       if results["not_run"] else "a scenario was BLOCKED (an incomplete capture, or a precondition it is about "
                       "was not reached): no verdict"))
    # PASS covers the scenarios that were EXECUTED. Any that was not is in not_run and
    # in result-contract.json (BLOCKED when required): a reader must not take a PASS
    # for coverage of a scenario that is listed there.
    return finish("PASS", 0)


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

    if args.out:
        out = Path(args.out).resolve()
    else:
        out = Path(tempfile.mkdtemp(prefix="openbook-egress-"))
        print(f"egress observer: no --out given; evidence is under {out} (a temporary location: copy it "
              f"before any cleanup, and prefer --out)")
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
