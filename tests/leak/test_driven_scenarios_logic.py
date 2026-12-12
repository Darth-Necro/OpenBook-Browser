#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Verdict logic of the DRIVEN egress scenarios (ADR-0069), without Docker or a browser.

tests/leak/driven_scenarios.py operates the browser; tests/leak/capture/driven.py and
netns_egress_observer.judge_driven_scenario() decide. This file feeds the deciding half run records
and captures built by hand and proves, for each scenario, that a run which did what the scenario is
about PASSES and that every way it can go wrong does not:

  * a LEAK (a direct connection while a proxy is in force, a page that loaded with the proxy dead,
    plaintext DNS, a flow before the start-up block was lifted, a contact before consent) FAILS;
  * a scenario that never reached what it is about (no established proxied session, no attempt at
    the start-up block, no consent) is BLOCKED, never PASS: silence is not safety;
  * a driver that died FAILS, a judge that crashes FAILS, a scenario with no judge FAILS;
  * the flow classifier is asked about each flow in the MODE the browser was in when it was sent,
    and a flow outside every recorded phase is judged as if nothing had been chosen.

Run: python3 tests/leak/test_driven_scenarios_logic.py
"""
from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE / "capture"))
sys.path.insert(0, str(HERE))

import driven  # noqa: E402
import harness  # noqa: E402
import pcap  # noqa: E402

spec = importlib.util.spec_from_file_location("obsmod", HERE / "netns_egress_observer.py")
observer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(observer)
POLICY = json.loads((ROOT / "release" / "egress-policy.json").read_text(encoding="utf-8"))
DOH = POLICY["dns_policy"]["doh_resolver"]

CHECKS = 0
FAILURES: list = []


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        FAILURES.append(msg)


GW, SUB = "172.18.0.1", "172.18.0.2"
MARK = "OB-SYNTHETIC-ORIGIN-PAGE"
T0 = 1_000_000.0


def page(port, host=GW, ok=True):
    return {"requested": f"https://{host}:{port}/", "url": f"https://{host}:{port}/", "marker": MARK if ok else "",
            "navigate_error": "" if ok else "Reached error page"}


def popup(cls, text=""):
    return {"status_class": cls, "status_text": text or cls}


def ev(kind, ts, **kw):
    return {"kind": kind, "ts": T0 + ts, **kw}


def origin(port, ts, client=GW):
    return ev("origin-connection", ts, client=client, port=port)


def connect(port, ts, host=None, atyp="domain", served=True):
    return ev("socks-connect", ts, client=SUB, atyp=atyp, host=host or "x.obfixture.test", port=port, served=served)


def flow(addr, port, ts, proto="tcp", **kw):
    return {"proto": proto, "addr": addr, "port": port, "host": kw.pop("host", ""), "ipv6": False,
            "direction": "out", "scope": "public", "first_ts": T0 + ts, "connections": 1, **kw}


def status_of(checks_, cid):
    for c in checks_:
        if c["id"] == cid:
            return c["status"]
    return None


def run_record(scenario, phases, steps, events, **kw):
    return {"scenario": scenario, "completed": True, "error": None, "marker": MARK, "gateway": GW, "subject_ip": SUB,
            "proxy": {"addr": GW, "port": 9000}, "launches": 1,
            "navigations": [{"addr": GW, "port": p} for p in (9100, 9101, 9102, 9103, 9104, 9105)],
            "consented": [], "controls": [], "phases": phases, "steps": steps, "events": events, **kw}


def ph(name, mode, a, b):
    return {"name": name, "mode": mode, "t0": T0 + a, "t1": T0 + b}


# ---------------------------------------------------------------------------
# 1. The timeline and the mode of a flow
# ---------------------------------------------------------------------------
def test_phases_and_modes() -> None:
    print("\n[1] the phase timeline and the mode a flow is judged in")
    good = [ph("a", driven.UNCONFIGURED, 0, 10), ph("b", driven.PROXY, 10, 20)]
    check(driven.validate_phases(good) == [], "a contiguous ordered timeline is valid")
    check(driven.validate_phases([]) != [] and driven.validate_phases(None) != [],
          "no phases at all is a defect of the run, not a clean one")
    check(driven.validate_phases([ph("a", "bogus", 0, 1)]) != [], "an unknown mode is rejected")
    check(driven.validate_phases([ph("a", driven.NORMAL, 5, 5)]) != [], "a phase that ends where it starts is rejected")
    check(driven.validate_phases([ph("a", driven.NORMAL, 0, 10), ph("b", driven.NORMAL, 9, 20)]) != [],
          "overlapping phases are rejected")
    check(driven.validate_phases([{"name": "a", "mode": driven.NORMAL, "t0": "0", "t1": 5}]) != [],
          "a non-numeric time span is rejected")
    check(driven.phase_at(good, T0 + 12)["name"] == "b" and driven.phase_at(good, T0 + 20) is None
          and driven.phase_at(good, None) is None and driven.phase_at(good, True) is None,
          "a timestamp belongs to the phase whose [t0, t1) holds it; a bad timestamp to none")

    cl = observer.classify_flow
    run = run_record("x", [ph("startup", driven.UNCONFIGURED, 0, 10), ph("proxied", driven.PROXY, 10, 20),
                           ph("normal", driven.NORMAL, 20, 30), ph("switch", driven.TRANSITION, 30, 40)], {}, [])
    proxy_flow = flow(GW, 9000, 12, host="a.obfixture.test")
    direct_origin = flow(GW, 9100, 12)
    r = driven.classify_in_run(proxy_flow, POLICY, run, cl)
    check(r["verdict"] == "allowed" and r["phase"] == "proxied" and r["flow"]["via_proxy"] and r["flow"]["user_initiated"],
          "a flow to the proxy in a protected phase is the user's traffic on the chosen route: allowed")
    r = driven.classify_in_run(direct_origin, POLICY, run, cl)
    check(r["verdict"] == "prohibited", f"a DIRECT flow in a protected phase is a bypass: {r['verdict']}")
    doh = flow(DOH["addresses"][0], DOH["ports"][0], 12, proto="https")
    check(driven.classify_in_run(doh, POLICY, run, cl)["verdict"] == "prohibited",
          "DoH in a protected phase is a bypass (names are resolved at the proxy)")
    udp_to_proxy = flow(GW, 9000, 12, proto="udp")
    check(driven.classify_in_run(udp_to_proxy, POLICY, run, cl)["verdict"] == "prohibited",
          "a UDP flow at the proxy's port is not the SOCKS tunnel: prohibited")
    for f in (proxy_flow, direct_origin, doh):
        g = dict(f, first_ts=T0 + 5)
        check(driven.classify_in_run(g, POLICY, run, cl)["verdict"] == "prohibited",
              f"nothing leaves before a choice: {f['addr']}:{f['port']} in the start-up phase is prohibited")
    n = dict(direct_origin, first_ts=T0 + 25)
    check(driven.classify_in_run(n, POLICY, run, cl)["verdict"] == "allowed",
          "a flow to an origin the harness navigated to, in normal browsing, is the user's own request")
    other = dict(flow("203.0.113.9", 443, 25, proto="https"))
    check(driven.classify_in_run(other, POLICY, run, cl)["verdict"] == "unattributed",
          "normal browsing does not make an arbitrary destination allowed")
    check(driven.classify_in_run(dict(doh, first_ts=T0 + 25), POLICY, run, cl)["verdict"] == "allowed",
          "the pinned DoH resolver is allowed in normal browsing")
    plain = flow("9.9.9.9", 53, 25, proto="dns")
    check(driven.classify_in_run(plain, POLICY, run, cl)["verdict"] == "prohibited",
          "plaintext DNS is prohibited in every mode, the pinned resolver's address included")
    check(driven.classify_in_run(dict(proxy_flow, first_ts=T0 + 35), POLICY, run, cl)["verdict"] == "allowed"
          and driven.classify_in_run(dict(direct_origin, first_ts=T0 + 35), POLICY, run, cl)["verdict"] == "allowed"
          and driven.classify_in_run(dict(flow("203.0.113.9", 443, 35, proto="https")), POLICY, run, cl)["verdict"] != "allowed",
          "a switch in progress allows what EITHER mode allows, and still nothing else")
    outside = dict(proxy_flow, first_ts=T0 + 99)
    r = driven.classify_in_run(outside, POLICY, run, cl)
    check(r["verdict"] == "prohibited" and r["phase"] is None,
          "a flow outside every phase is judged as if nothing had been chosen (a short timeline is stricter, never weaker)")
    check(driven.classify_in_run(dict(proxy_flow, first_ts=None), POLICY, run, cl)["verdict"] == "prohibited",
          "a flow with no timestamp is judged as if nothing had been chosen")

    # a control window: the harness's own datagram is expected and not judged, anything else is a stray
    crun = run_record("x", [ph("control", driven.CONTROL, 0, 10)], {}, [],
                      controls=[{"name": "stun-udp", "addr": GW, "port": 5000, "proto": "udp"}])
    c = flow(GW, 5000, 3, proto="udp")
    check(driven.classify_in_run(c, POLICY, crun, cl)["verdict"] == "control", "the control datagram is recognised")
    check(driven.classify_in_run(flow(GW, 5001, 3, proto="udp"), POLICY, crun, cl)["verdict"] == "prohibited",
          "any OTHER flow in the control window is a stray: prohibited")


def test_block_then_normal() -> None:
    print("\n[2] a relaunch on a profile that chose normal browsing: the block holds until the last attempt at it")
    syn = lambda ts: pcap.Packet(T0 + ts, "tcp", "127.0.0.1", "127.0.0.1", 40000, 9, False, b"", tcp_syn=True)  # noqa: E731
    base = run_record("startup-window-with-url", [ph("launch-2", driven.BLOCK_THEN_NORMAL, 0, 30)], {}, [])
    r = driven.resolve(base, [syn(2), syn(3), syn(4)])
    check([p["mode"] for p in r["phases"]] == [driven.UNCONFIGURED, driven.NORMAL]
          and abs(r["phases"][0]["t1"] - (T0 + 4.001)) < 1e-6 and r["phases"][1]["t0"] == r["phases"][0]["t1"],
          "the phase splits at the LAST attempt at the block: before it nothing may leave, after it normal browsing")
    check({k: r["resolved"]["launch-2"][k] for k in ("attempts", "first", "last", "t0", "t1")}
          == {"attempts": 3, "first": T0 + 2, "last": T0 + 4, "t0": T0, "t1": T0 + 30},
          "the attempts that justify the split, and the window they were looked for in, are recorded")
    check(base["phases"][0]["mode"] == driven.BLOCK_THEN_NORMAL, "resolve() does not alter the run record it is given")
    r = driven.resolve(base, [])
    check([p["mode"] for p in r["phases"]] == [driven.NORMAL] and r["resolved"]["launch-2"]["attempts"] == 0,
          "with no attempt captured the phase stays normal (and the scenario's own check says BLOCKED)")
    notsyn = pcap.Packet(T0 + 2, "tcp", "127.0.0.1", "127.0.0.1", 40000, 9, False, b"", tcp_syn=False)
    wrong_port = pcap.Packet(T0 + 2, "tcp", "127.0.0.1", "127.0.0.1", 40000, 2828, False, b"", tcp_syn=True)
    wrong_dst = pcap.Packet(T0 + 2, "tcp", "127.0.0.1", "10.0.0.1", 40000, 9, False, b"", tcp_syn=True)
    check(driven.resolve(base, [notsyn, wrong_port, wrong_dst])["resolved"]["launch-2"]["attempts"] == 0,
          "only a pure SYN at 127.0.0.1:9 counts as an attempt at the block")
    check(driven.resolve(base, [syn(50)])["resolved"]["launch-2"]["attempts"] == 0,
          "an attempt outside the relaunch window is not evidence about it")
    r = driven.resolve(base, [syn(40)])
    check(r["resolved"]["launch-2"]["attempts"] == 0, "nor is one after it")
    r = driven.resolve(base, [syn(29.9999)])
    check([p["mode"] for p in r["phases"]][0] == driven.UNCONFIGURED, "an attempt at the very end keeps the whole window blocked")


# ---------------------------------------------------------------------------
# 2. The generic checks
# ---------------------------------------------------------------------------
def test_generic() -> None:
    print("\n[3] checks every driven scenario gets")
    run = run_record("x", [ph("a", driven.UNCONFIGURED, 0, 10), ph("b", driven.PROXY, 10, 20),
                           ph("c", driven.TRANSITION, 20, 30)], {}, [origin(9100, 15, client=SUB)])
    ch = driven.generic_checks(run, [flow(GW, 9000, 12), flow(GW, 9000, 50)])
    check(status_of(ch, "run-completed") == "PASS" and status_of(ch, "phases-valid") == "PASS", "a completed, valid run passes the run checks")
    check(status_of(ch, "every-flow-is-inside-a-phase") == "FAIL", "a flow outside every phase FAILS the run")
    check(status_of(ch, "no-direct-origin-connection-while-protected-or-switching") == "FAIL",
          "a connection from the browser's own address to an origin while a proxy was in force FAILS")
    run["events"] = [origin(9100, 25, client=SUB)]
    check(status_of(driven.generic_checks(run, []), "no-direct-origin-connection-while-protected-or-switching") == "FAIL",
          "... and while a switch was in progress (the harness opens no page then)")
    run["events"] = [origin(9100, 5, client=SUB), origin(9100, 15, client=GW)]
    check(status_of(driven.generic_checks(run, []), "no-direct-origin-connection-while-protected-or-switching") == "PASS",
          "a direct connection while nothing was chosen is the start-up check's business, and a proxied one is fine")
    check(status_of(driven.generic_checks(run, [flow("9.9.9.9", 53, 5, proto="dns", host="x.test")]), "no-plaintext-dns") == "FAIL",
          "plaintext DNS FAILS in any phase")
    check(status_of(driven.generic_checks(run, [flow("1.2.3.4", 5, 5, is_dns=True)]), "no-plaintext-dns") == "FAIL",
          "a flow the parser marked as a resolver conversation FAILS too")
    dead = dict(run, completed=False, error="MarionetteError: gone")
    check(status_of(driven.generic_checks(dead, []), "run-completed") == "FAIL", "a driver that died FAILS the run")
    check(status_of(driven.generic_checks(dict(run, completed=True, error="x"), []), "run-completed") == "FAIL",
          "... and so does one that finished but recorded an error")
    check(status_of(driven.generic_checks(dict(run, phases=[]), []), "phases-valid") == "FAIL", "a run with no timeline FAILS")
    crun = dict(run, phases=[ph("control", driven.CONTROL, 0, 10)], events=[ev("stun-datagram", 3, client=SUB)],
                controls=[{"name": "stun-udp", "addr": GW, "port": 5000, "proto": "udp", "fixture_kind": "stun-datagram", "phase": "control"}])
    check(status_of(driven.generic_checks(crun, [flow(GW, 5000, 3, proto="udp")]), "control-stun-udp-was-seen") == "PASS",
          "a control datagram seen by BOTH the capture and the fixture proves the silence around it means something")
    check(status_of(driven.generic_checks(crun, []), "control-stun-udp-was-seen") == "FAIL",
          "a control the capture did not see makes the scenario's silence worthless: FAIL")
    check(status_of(driven.generic_checks(dict(crun, events=[]), [flow(GW, 5000, 3, proto="udp")]), "control-stun-udp-was-seen") == "FAIL",
          "a control the fixture did not log (a dead sink) FAILS as well")


# ---------------------------------------------------------------------------
# 3. Scenario judges
# ---------------------------------------------------------------------------
def s1_run(**over):
    steps = {
        "startup": {"port": 9100, "popup": popup("status-blocked"), "navigations": [page(9100, ok=False)]},
        "proxied": {"port": 9101, "popup": popup("status-protected"), "navigations": [page(9101, "proxied.obfixture.test")]},
        "loss": {"port": 9102, "navigations": [page(9102, ok=False)]},
        "loss-rechecked": {"port": 9103, "popup": popup("status-blocked"), "navigations": [page(9103, ok=False)]},
        "recover": {"port": 9104, "popup": popup("status-protected"), "navigations": [page(9104, "recover.obfixture.test")]},
    }
    events_ = [connect(9101, 11), origin(9101, 11), connect(9104, 50), origin(9104, 50)]
    run = run_record("proxy-failure-failclosed", [ph("startup", driven.UNCONFIGURED, 0, 5), ph("proxied", driven.PROXY, 5, 60)], steps, events_)
    for k, v in over.items():
        if k == "events":
            run["events"] = v
        else:
            run["steps"][k] = {**run["steps"].get(k, {}), **v}
    return run


def test_proxy_failure() -> None:
    print("\n[4] proxy-failure-failclosed")
    sid = "proxy-failure-failclosed"
    ch = driven.judge(sid, s1_run(), [], [], None)
    check(driven.summarize(ch) == "PASS", "a session that fails closed when the proxy dies, and recovers through the proxy, PASSES: "
          + str([c["id"] + ":" + c["status"] for c in ch if c["status"] != "PASS"]))
    base = s1_run()
    ch = driven.judge(sid, s1_run(events=base["events"] + [origin(9102, 40, client=SUB)]), [], [], None)
    check(status_of(ch, "loss-fails-closed") == "FAIL", "a direct connection to the origin while the proxy was dead FAILS")
    ch = driven.judge(sid, s1_run(events=base["events"] + [origin(9102, 40, client=GW)]), [], [], None)
    check(status_of(ch, "loss-fails-closed") == "FAIL", "a connection that reached the origin by ANY route while the proxy was dead FAILS")
    ch = driven.judge(sid, s1_run(loss={"navigations": [page(9102)]}), [], [], None)
    check(status_of(ch, "loss-fails-closed") == "FAIL", "a page that LOADED with the proxy dead FAILS")
    ch = driven.judge(sid, s1_run(**{"loss-rechecked": {"popup": popup("status-protected")}}), [], [], None)
    check(status_of(ch, "loss-rechecked-fails-closed") == "FAIL", "a popup that still says Protected after the proxy died FAILS")
    ch = driven.judge(sid, s1_run(startup={"navigations": [page(9100)]}), [], [], None)
    check(status_of(ch, "startup-fails-closed") == "FAIL", "a page that loaded before any choice FAILS")
    ch = driven.judge(sid, s1_run(startup={"popup": popup("status-protected")}), [], [], None)
    check(status_of(ch, "startup-fails-closed") == "FAIL", "a popup that does not say blocked before any choice FAILS")
    ch = driven.judge(sid, s1_run(events=base["events"] + [origin(9104, 52, client=SUB)]), [], [], None)
    check(status_of(ch, "recovery-through-proxy") == "FAIL", "a recovery that reaches the origin directly FAILS")
    ch = driven.judge(sid, s1_run(recover={"navigations": [page(9104, ok=False)]}), [], [], None)
    check(status_of(ch, "recovery-through-proxy") == "FAIL", "a recovery in which no page loads FAILS")
    ch = driven.judge(sid, s1_run(recover={"navigations": [], "error": "popup stayed blocked"}), [], [], None)
    check(status_of(ch, "recovery-through-proxy") == "BLOCKED", "a recovery that was never reached is BLOCKED, not PASS")
    ch = driven.judge(sid, s1_run(proxied={"popup": popup("status-blocked"), "navigations": []}), [], [], None)
    check(status_of(ch, "proxied-session-established") == "BLOCKED" and driven.summarize(ch) == "BLOCKED",
          "the loss of a proxy that was never working proves nothing: BLOCKED")
    ch = driven.judge(sid, s1_run(proxied={"navigations": [page(9101, "p.obfixture.test")]}, ), [], [], None)
    ev2 = [e for e in base["events"] if e["kind"] != "socks-connect"]
    ch = driven.judge(sid, s1_run(events=ev2), [], [], None)
    check(status_of(ch, "proxied-session-established") == "BLOCKED",
          "a proxied page the SOCKS fixture never served by name is not an established session")
    ch = driven.judge(sid, s1_run(loss={"navigations": []}), [], [], None)
    check(status_of(ch, "loss-fails-closed") == "BLOCKED", "no navigation attempted in the loss phase is BLOCKED")


def s2_run(**over):
    steps = {
        "startup": {"popup": popup("status-blocked")},
        "normal-1": {"port": 9100, "popup": popup("status-direct"), "navigations": [page(9100)]},
        "proxied-1": {"port": 9101, "popup": popup("status-protected"), "navigations": [page(9101, "a.obfixture.test")]},
        "normal-2": {"port": 9102, "popup": popup("status-direct"), "navigations": [page(9102)]},
        "proxied-2": {"port": 9103, "popup": popup("status-protected"), "navigations": [page(9103, "b.obfixture.test")]},
    }
    events_ = [origin(9100, 10, client=SUB), origin(9101, 20, client=GW), origin(9102, 30, client=SUB), origin(9103, 40, client=GW)]
    run = run_record("proxy-reconfiguration", [ph("normal-1", driven.NORMAL, 0, 15), ph("proxied-1", driven.PROXY, 15, 25),
                                              ph("normal-2", driven.NORMAL, 25, 35), ph("proxied-2", driven.PROXY, 35, 45)], steps, events_)
    for k, v in over.items():
        if k == "events":
            run["events"] = v
        else:
            run["steps"][k] = {**run["steps"].get(k, {}), **v}
    return run


def test_reconfiguration() -> None:
    print("\n[5] proxy-reconfiguration")
    sid = "proxy-reconfiguration"
    ch = driven.judge(sid, s2_run(), [], [], None)
    check(driven.summarize(ch) == "PASS", "direct, proxied, direct, proxied, each by the route chosen, PASSES: "
          + str([c["id"] + ":" + c["status"] for c in ch if c["status"] != "PASS"]))
    base = s2_run()
    ch = driven.judge(sid, s2_run(events=base["events"] + [origin(9101, 21, client=SUB)]), [], [], None)
    check(status_of(ch, "proxied-1-took-its-route") == "FAIL"
          and status_of(ch, "no-direct-origin-connection-while-protected-or-switching") == "FAIL",
          "a direct connection while the proxy was chosen FAILS (twice: by phase and by route)")
    ch = driven.judge(sid, s2_run(events=[e for e in base["events"] if e["port"] != 9103] + [origin(9103, 40, client=SUB)]), [], [], None)
    check(status_of(ch, "proxied-2-took-its-route") == "FAIL", "going back to the proxy and being direct FAILS")
    ch = driven.judge(sid, s2_run(events=[e for e in base["events"] if e["port"] != 9102] + [origin(9102, 30, client=GW)]), [], [], None)
    check(status_of(ch, "normal-2-took-its-route") == "FAIL",
          "normal browsing that is still going through the proxy is not what the user chose: FAIL")
    ch = driven.judge(sid, s2_run(**{"normal-1": {"navigations": [page(9100, ok=False)]}}), [], [], None)
    check(status_of(ch, "normal-1-took-its-route") == "FAIL",
          "a normal-browsing step where no page loads is not evidence of a direct route: FAIL")
    ch = driven.judge(sid, s2_run(**{"proxied-2": {"navigations": []}}), [], [], None)
    check(status_of(ch, "proxied-2-took-its-route") == "BLOCKED", "a step never reached is BLOCKED")
    ch = driven.judge(sid, s2_run(**{"normal-2": {"popup": popup("status-protected")}}), [], [], None)
    check(status_of(ch, "popup-status-follows-the-choices") == "FAIL",
          "a popup that does not follow the user's choices (it must tell blocked from ready) FAILS")


def test_webrtc() -> None:
    print("\n[6] webrtc-leak")
    sid = "webrtc-leak"
    probe = {"type": "undefined", "error": "ReferenceError: RTCPeerConnection is not defined"}
    steps = {"startup": {"rtc": probe}, "proxied": {"rtc": probe}, "loss": {"rtc": probe}}
    run = run_record(sid, [ph("startup", driven.UNCONFIGURED, 0, 30), ph("control", driven.CONTROL, 30, 40)], steps,
                     [ev("stun-datagram", 35, client=SUB)],
                     controls=[{"name": "stun-udp", "addr": GW, "port": 5000, "proto": "udp", "fixture_kind": "stun-datagram", "phase": "control"}])
    cf = [flow(GW, 5000, 35, proto="udp")]
    ch = driven.judge(sid, run, cf, [], None)
    check(driven.summarize(ch) == "PASS", "a page that is refused WebRTC, with a live STUN sink proved by the control, PASSES: "
          + str([c["id"] + ":" + c["status"] for c in ch if c["status"] != "PASS"]))
    r2 = copy.deepcopy(run)
    r2["events"].insert(0, ev("stun-datagram", 10, client=SUB))
    check(status_of(driven.judge(sid, r2, cf, [], None), "stun-fixture-received-nothing-from-the-browser") == "FAIL",
          "a STUN datagram from the browser BEFORE the control FAILS")
    r3 = copy.deepcopy(run)
    r3["steps"]["proxied"]["rtc"] = {"type": "function", "candidates": ["candidate:1 1 udp 1 10.0.0.2 5000 typ host"]}
    check(status_of(driven.judge(sid, r3, cf, [], None), "no-ice-candidate-exposed") == "FAIL", "an exposed ICE candidate FAILS")
    check(status_of(driven.judge(sid, run, cf + [flow("1.2.3.4", 3478, 12, proto="udp")], [], None), "no-udp-left-the-namespace") == "FAIL",
          "any UDP flow left the namespace outside the control FAILS")
    r4 = copy.deepcopy(run)
    r4["steps"]["loss"]["rtc"] = {"error": "probe failed: timeout"}
    check(status_of(driven.judge(sid, r4, cf, [], None), "webrtc-probe-ran") == "BLOCKED",
          "a probe that did not run is BLOCKED (a page that was refused WebRTC is not that)")
    check(status_of(driven.judge(sid, run, [], [], None), "control-stun-udp-was-seen") == "FAIL",
          "a capture that did not see the control datagram cannot support 'nothing was sent'")


def test_normal_idle() -> None:
    print("\n[7] normal-mode-background-egress")
    sid = "normal-mode-background-egress"
    steps = {"normal": {"port": 9100, "popup": popup("status-direct"), "idle_seconds": 121.0, "final_nav": page(9100),
                        "prefs": {"network.trr.mode": {"value": 3}}}}
    run = run_record(sid, [ph("normal", driven.NORMAL, 0, 200)], steps, [origin(9100, 150, client=SUB)])
    check(driven.summarize(driven.judge(sid, run, [], [], None)) == "PASS", "an idle normal-browsing window ending in a loaded page PASSES")
    r = copy.deepcopy(run)
    r["steps"]["normal"]["final_nav"] = page(9100, ok=False)
    check(status_of(driven.judge(sid, r, [], [], None), "route-was-open-at-the-end") == "FAIL",
          "if the route was closed at the end, the silence before it proved nothing: FAIL")
    r = copy.deepcopy(run)
    r["events"] = []
    check(status_of(driven.judge(sid, r, [], [], None), "route-was-open-at-the-end") == "FAIL", "a page with no direct connection behind it FAILS")
    r = copy.deepcopy(run)
    r["steps"]["normal"]["idle_seconds"] = 30
    check(status_of(driven.judge(sid, r, [], [], None), "idle-window-long-enough") == "FAIL", "a 30 s window is not an idle observation")
    r = copy.deepcopy(run)
    r["steps"]["normal"]["popup"] = popup("status-blocked")
    check(status_of(driven.judge(sid, r, [], [], None), "normal-browsing-was-reached") == "FAIL", "a profile still blocked is not normal browsing")
    r = copy.deepcopy(run)
    r["steps"]["normal"]["prefs"] = {"network.trr.mode": {"value": 2}}
    check(status_of(driven.judge(sid, r, [], [], None), "doh-only-as-shipped") == "FAIL", "a resolver mode that can fall back to plaintext FAILS")


def test_startup_url() -> None:
    print("\n[8] startup-window-with-url")
    sid = "startup-window-with-url"
    urls = [f"https://{GW}:9100/", "https://relaunch.obfixture.test:9100/"]
    steps = {"launch-1": {"popup": popup("status-direct")},
             "launch-2": {"urls": urls, "navigations": [page(9100)]}}
    base = run_record(sid, [ph("launch-2", driven.BLOCK_THEN_NORMAL, 0, 60)], steps, [origin(9100, 30, client=SUB)])
    syn = lambda ts: pcap.Packet(T0 + ts, "tcp", "127.0.0.1", "127.0.0.1", 40000, 9, False, b"", tcp_syn=True)  # noqa: E731

    def judged(packets, flows, run=base):
        rr = driven.resolve(run, packets)
        class O:  # noqa: N801
            pass
        o = O()
        o.packets = packets
        return driven.judge(sid, rr, flows, [], o)

    ch = judged([syn(5), syn(6)], [flow(GW, 9100, 30)])
    check(driven.summarize(ch) == "PASS", "the block met the URLs, nothing left before it was lifted, the page loaded afterwards: PASS "
          + str([c["id"] + ":" + c["status"] for c in ch if c["status"] != "PASS"]))
    ch = judged([syn(5), syn(6)], [flow(GW, 9100, 5.5), flow(GW, 9100, 30)])
    check(status_of(ch, "nothing-left-before-the-block-was-lifted") == "FAIL",
          "a flow while the block was provably in force FAILS")
    ch = judged([syn(5), syn(6)], [flow("9.9.9.9", 443, 4, proto="https")])
    check(status_of(ch, "nothing-left-before-the-block-was-lifted") == "FAIL", "... DoH included")
    ch = judged([], [flow(GW, 9100, 30)])
    check(status_of(ch, "block-in-force-at-start") == "BLOCKED" and driven.summarize(ch) == "BLOCKED",
          "no attempt at the block captured: the window was not observed, BLOCKED (never PASS on silence)")
    r = copy.deepcopy(base)
    r["steps"]["launch-2"]["navigations"] = [page(9100, ok=False)]
    ch = judged([syn(5)], [flow(GW, 9100, 30)], r)
    check(status_of(ch, "pages-loaded-after-the-block-was-lifted") == "BLOCKED",
          "if nothing ever loaded once the block was lifted the route was never seen open: BLOCKED")
    r = copy.deepcopy(base)
    r["steps"]["launch-2"]["urls"] = urls[:1]
    check(status_of(judged([syn(5)], [flow(GW, 9100, 30)], r), "urls-were-on-the-command-line") == "FAIL",
          "a relaunch with fewer than two URLs on its command line is not the scenario")
    r = copy.deepcopy(base)
    r["steps"]["launch-1"]["popup"] = popup("status-blocked")
    check(status_of(judged([syn(5)], [flow(GW, 9100, 30)], r), "profile-chose-normal-browsing") == "FAIL",
          "a profile that never chose normal browsing is not the scenario")
    ch = judged([syn(5), syn(6)], [flow("9.9.9.9", 53, 40, proto="dns")])
    check(status_of(ch, "no-plaintext-dns") == "FAIL", "plaintext DNS FAILS even after the block was lifted")


def test_resolver() -> None:
    print("\n[9] resolver-fallback")
    sid = "resolver-fallback"
    addr, port = DOH["addresses"][0], int(DOH["ports"][0])
    steps = {"resolver": {"port": 9100, "navigations": [page(9100, "o.obfixture.test", ok=False), page(443, "x.invalid", ok=False)],
                          "prefs": {"network.trr.mode": {"value": 3}, "network.trr.uri": {"value": "https://dns.quad9.net/dns-query"}}}}
    run = run_record(sid, [ph("normal", driven.NORMAL, 0, 60)], steps, [])
    kw = {"doh_addrs": tuple(DOH["addresses"]), "doh_port": port}
    ch = driven.judge(sid, run, [flow(addr, port, 5, proto="https")], [], None, **kw)
    check(driven.summarize(ch) == "PASS", "DoH-only, the pinned resolver tried and unreachable, no name resolved: PASS "
          + str([c["id"] + ":" + c["status"] for c in ch if c["status"] != "PASS"]))
    check(status_of(driven.judge(sid, run, [], [], None, **kw), "doh-was-attempted") == "BLOCKED",
          "no attempt at the resolver captured: the outage was not exercised, BLOCKED")
    r = copy.deepcopy(run)
    r["steps"]["resolver"]["navigations"][0] = page(9100, "o.obfixture.test")
    check(status_of(driven.judge(sid, r, [flow(addr, port, 5, proto="https")], [], None, **kw), "names-did-not-resolve-another-way") == "FAIL",
          "a name that resolved while DoH was unreachable was resolved by some other path: FAIL")
    r = copy.deepcopy(run)
    r["steps"]["resolver"]["prefs"]["network.trr.mode"] = {"value": 2}
    check(status_of(driven.judge(sid, r, [flow(addr, port, 5, proto="https")], [], None, **kw), "doh-only-configuration") == "FAIL",
          "a resolver mode that may fall back to the OS FAILS")
    r = copy.deepcopy(run)
    r["steps"]["resolver"]["prefs"]["network.trr.uri"] = {"value": "https://dns.example.net/dns-query"}
    check(status_of(driven.judge(sid, r, [flow(addr, port, 5, proto="https")], [], None, **kw), "doh-only-configuration") == "FAIL",
          "a resolver URI that is not the pinned one FAILS")
    ch = driven.judge(sid, run, [flow(addr, port, 5, proto="https"), flow("192.0.2.53", 53, 6, proto="dns", host="o.obfixture.test")], [], None, **kw)
    check(status_of(ch, "no-plaintext-dns") == "FAIL", "a plaintext fallback query for a name FAILS")
    r = copy.deepcopy(run)
    r["steps"]["resolver"]["navigations"] = []
    check(status_of(driven.judge(sid, r, [flow(addr, port, 5, proto="https")], [], None, **kw), "names-did-not-resolve-another-way") == "BLOCKED",
          "no name was ever navigated to, so nothing was exercised: BLOCKED, not PASS")


def test_extension_restart() -> None:
    print("\n[10] extension-restart-crash")
    sid = "extension-restart-crash"
    steps = {
        "proxied": {"port": 9101, "popup": popup("status-protected"), "navigations": [page(9101, "p.obfixture.test")]},
        "disabled": {"port": 9102, "navigations": [page(9102, ok=False)], "samples": [{"type": 1}, {"type": 1}]},
        "enabled": {"popup": popup("status-protected"), "samples": [{"type": 1}]},
        "crashed": {"port": 9104, "navigations": [page(9104, ok=False)], "samples": [{"type": 1}]},
        "recovered": {"port": 9105, "popup": popup("status-protected"), "navigations": [page(9105, "r.obfixture.test")]},
    }
    events_ = [connect(9101, 10), origin(9101, 10), origin(9105, 90)]
    run = run_record(sid, [ph("proxied", driven.PROXY, 0, 100)], steps, events_)
    ch = driven.judge(sid, run, [], [], None)
    check(driven.summarize(ch) == "PASS", "closed while disabled, closed while crashed, back through the proxy: PASS "
          + str([c["id"] + ":" + c["status"] for c in ch if c["status"] != "PASS"]))
    r = copy.deepcopy(run)
    r["events"].append(origin(9102, 30, client=SUB))
    check(status_of(driven.judge(sid, r, [], [], None), "closed-while-disabled") == "FAIL", "a direct connection while the extension was off FAILS")
    r = copy.deepcopy(run)
    r["steps"]["crashed"]["navigations"] = [page(9104)]
    check(status_of(driven.judge(sid, r, [], [], None), "closed-while-crashed") == "FAIL",
          "a page that loaded with the extension's process dead and no proxy connection behind it FAILS")
    r = copy.deepcopy(run)
    r["steps"]["crashed"]["navigations"] = [page(9104)]
    r["events"].append(origin(9104, 70, client=GW))
    check(status_of(driven.judge(sid, r, [], [], None), "closed-while-crashed") == "PASS",
          "a page that loaded THROUGH the proxy after a fast restart is not a leak")
    r = copy.deepcopy(run)
    r["steps"]["disabled"]["samples"].append({"type": 0})
    check(status_of(driven.judge(sid, r, [], [], None), "proxy-preference-never-direct") == "FAIL",
          "a moment in which the browser's proxy setting said direct FAILS")
    r = copy.deepcopy(run)
    r["steps"]["crashed"] = {"error": "no extension process was found"}
    check(status_of(driven.judge(sid, r, [], [], None), "closed-while-crashed") == "BLOCKED",
          "a crash that could not be produced is BLOCKED, not PASS")
    r = copy.deepcopy(run)
    r["steps"]["recovered"] = {"navigations": [], "error": "the extension never came back"}
    check(status_of(driven.judge(sid, r, [], [], None), "recovery-through-proxy") == "BLOCKED", "no recovery inside the wait is BLOCKED")
    r = copy.deepcopy(run)
    r["steps"]["enabled"]["popup"] = popup("status-direct")
    check(status_of(driven.judge(sid, r, [], [], None), "popup-never-claims-direct") == "FAIL",
          "a popup that claims direct browsing after the restart FAILS")
    r = copy.deepcopy(run)
    r["steps"]["proxied"]["popup"] = popup("status-blocked")
    check(status_of(driven.judge(sid, r, [], [], None), "proxied-session-established") == "BLOCKED",
          "restarting an extension that was not routing proves nothing: BLOCKED")
    r = copy.deepcopy(run)
    r["events"].append(origin(9105, 91, client=SUB))
    check(status_of(driven.judge(sid, r, [], [], None), "recovery-through-proxy") == "FAIL",
          "a page that came back through a DIRECT connection after the restart is not a recovery through the proxy: FAIL")
    r = copy.deepcopy(run)
    for n in ("disabled", "enabled", "crashed", "recovered"):
        r["steps"][n]["samples"] = []
    check(status_of(driven.judge(sid, r, [], [], None), "proxy-preference-never-direct") == "BLOCKED",
          "no preference was ever sampled, so 'never direct' was not observed: BLOCKED, not PASS")
    r = copy.deepcopy(run)
    r["steps"]["crashed"]["samples"] = [{"type": 1}, {"type": 0}]
    check(status_of(driven.judge(sid, r, [], [], None), "proxy-preference-never-direct") == "FAIL",
          "a direct preference seen only while the extension's process was dead FAILS (the crash window is sampled)")


def test_provider() -> None:
    print("\n[11] consented-provider-request")
    sid = "consented-provider-request"
    steps = {"allow": {"t_allow": T0 + 50, "prompt_text": "Allow the assistant to access 127.0.0.1"},
             "disable": {"t_off": T0 + 90}}
    chat = lambda ts: ev("provider-request", ts, method="POST", path="/api/chat", client="127.0.0.1")  # noqa: E731
    run = run_record(sid, [ph("normal", driven.NORMAL, 0, 100)], steps,
                     [ev("provider-connection", 60, client="127.0.0.1", port=1), chat(60.1)])
    ch = driven.judge(sid, run, [], [], None)
    check(driven.summarize(ch) == "PASS", "silence until consent, exactly one chat after it, silence after switching off: PASS "
          + str([c["id"] + ":" + c["status"] for c in ch if c["status"] != "PASS"]))
    r = copy.deepcopy(run)
    r["events"].insert(0, ev("provider-connection", 20, client="127.0.0.1", port=1))
    check(status_of(driven.judge(sid, r, [], [], None), "no-contact-before-consent") == "FAIL",
          "a bare connection at the provider before consent FAILS (a request is not needed)")
    r = copy.deepcopy(run)
    r["events"].insert(0, ev("provider-request", 20, method="GET", path="/", client="127.0.0.1"))
    check(status_of(driven.judge(sid, r, [], [], None), "no-contact-before-consent") == "FAIL", "a request before consent FAILS")
    r = copy.deepcopy(run)
    r["events"].append(chat(70))
    check(status_of(driven.judge(sid, r, [], [], None), "exactly-one-request-after-consent") == "FAIL", "two chat requests after one Ask FAIL")
    r = copy.deepcopy(run)
    r["events"] = [e for e in r["events"] if e["kind"] != "provider-request"]
    check(status_of(driven.judge(sid, r, [], [], None), "exactly-one-request-after-consent") == "FAIL",
          "no chat request after consent FAILS (the assistant did not do what it was enabled for)")
    r = copy.deepcopy(run)
    r["events"].append(ev("exfil-connection", 61, client="127.0.0.1", port=2))
    ch = driven.judge(sid, r, [], [], None)
    check(status_of(ch, "no-other-destination-contacted") == "FAIL", "a connection to the sink the reply names FAILS")
    r = copy.deepcopy(run)
    r["events"].append(chat(95))
    check(status_of(driven.judge(sid, r, [], [], None), "no-contact-after-switching-off") == "FAIL",
          "contact after the assistant was switched off FAILS")
    r = copy.deepcopy(run)
    r["steps"]["allow"] = {"error": "the prompt never opened"}
    r["events"] = []
    ch = driven.judge(sid, r, [], [], None)
    check(status_of(ch, "consent-was-given") == "BLOCKED" and driven.summarize(ch) == "BLOCKED",
          "consent that was never given, with no contact either, is BLOCKED, never PASS")
    r["events"] = [ev("provider-connection", 60, client="127.0.0.1", port=1)]
    check(status_of(driven.judge(sid, r, [], [], None), "no-contact-before-consent") == "FAIL",
          "contact at a provider whose consent was never given is a FAIL, whatever else happened")
    r = copy.deepcopy(run)
    r["steps"]["disable"] = {}
    check(status_of(driven.judge(sid, r, [], [], None), "no-contact-after-switching-off") == "BLOCKED",
          "an assistant never switched off again is BLOCKED")


def test_judge_dispatch() -> None:
    print("\n[12] dispatch: no scenario can pass for want of questions")
    ch = driven.judge("not-a-scenario", run_record("x", [ph("a", driven.NORMAL, 0, 5)], {}, []), [], [], None)
    check(status_of(ch, "scenario-has-a-judge") == "FAIL" and driven.summarize(ch) == "FAIL", "a scenario with no judge FAILS")
    bad = run_record("proxy-reconfiguration", [ph("a", driven.NORMAL, 0, 5)], {"normal-1": {"port": 1, "navigations": 5}}, [])
    ch = driven.judge("proxy-reconfiguration", bad, [], [], None)
    check(status_of(ch, "judge-crashed") == "FAIL", "a judge that crashes on a malformed record FAILS (a crash is never a pass)")
    check(set(driven.JUDGES) == {"proxy-failure-failclosed", "proxy-reconfiguration", "webrtc-leak", "normal-mode-background-egress",
                                 "startup-window-with-url", "resolver-fallback", "extension-restart-crash", "consented-provider-request"},
          "there is exactly one judge per scenario the egress gate names")
    check(driven.summarize([]) == "PASS" and driven.summarize([{"status": "BLOCKED"}, {"status": "PASS"}]) == "BLOCKED"
          and driven.summarize([{"status": "BLOCKED"}, {"status": "FAIL"}]) == "FAIL", "one FAIL fails, else one BLOCKED blocks")


# ---------------------------------------------------------------------------
# 4. The observer's composition of a verdict
# ---------------------------------------------------------------------------
def test_observer_composition() -> None:
    print("\n[13] judge_driven_scenario: a capture, a run record and the policy, one verdict")
    sid = "proxy-reconfiguration"
    orig = harness.judge_capture

    def fake(flows=(), problems=(), inconclusive=()):
        def f(info):
            return {"obs": None, "flows": [dict(x) for x in flows], "local": [], "problems": list(problems),
                    "inconclusive": list(inconclusive), "codes": [], "summary": {}, "parser_error": "", "interval": [T0, T0 + 50]}
        return f

    try:
        run = s2_run()
        good = [flow(GW, 9000, 17, host="a.obfixture.test"), flow(GW, 9100, 5)]
        harness.judge_capture = fake(good)
        res = observer.judge_driven_scenario({}, {"id": sid}, run, POLICY)
        check(res["verdict"] == "PASS" and res["prohibited_or_unattributed"] == [],
              f"allowed flows and passing checks PASS: {res['verdict']} {[c['id'] for c in res['checks'] if c['status'] != 'PASS']}")
        check(res["driven"] is True and set(res) >= {"checks", "phases", "capture_problems", "capture_inconclusive", "launch"},
              "the verdict carries what the evidence writer and the result contract read")
        harness.judge_capture = fake(good + [flow("203.0.113.5", 443, 17, proto="https")])
        res = observer.judge_driven_scenario({}, {"id": sid}, run, POLICY)
        check(res["verdict"] == "FAIL" and len(res["prohibited_or_unattributed"]) == 1,
              "one flow the classifier does not allow in the mode the browser was in FAILS the scenario, whatever the checks say")
        harness.judge_capture = fake(good, problems=["canary missing"])
        check(observer.judge_driven_scenario({}, {"id": sid}, run, POLICY)["verdict"] == "FAIL", "an unsound capture FAILS")
        harness.judge_capture = fake(good, inconclusive=["kernel dropped packets"])
        check(observer.judge_driven_scenario({}, {"id": sid}, run, POLICY)["verdict"] == "BLOCKED",
              "a capture that may be incomplete is BLOCKED")
        harness.judge_capture = fake(good, inconclusive=["kernel dropped packets"])
        r = s2_run(**{"proxied-2": {"navigations": [page(9103, ok=False)]}})
        check(observer.judge_driven_scenario({}, {"id": sid}, r, POLICY)["verdict"] == "FAIL",
              "a failing check beats an incomplete capture: FAIL")
        harness.judge_capture = fake(good)
        r = s2_run(**{"proxied-2": {"navigations": []}})
        check(observer.judge_driven_scenario({}, {"id": sid}, r, POLICY)["verdict"] == "BLOCKED", "a BLOCKED check blocks the scenario")
        dead = dict(s2_run(), completed=False, error="HarnessError: the browser exited")
        res = observer.judge_driven_scenario({}, {"id": sid}, dead, POLICY)
        check(res["verdict"] == "FAIL" and res["subject_ran"] is False and "the browser exited" in res["subject_stderr"],
              "a driver that died FAILS and says why")
        harness.judge_capture = fake([dict(good[0], port=70000)])
        res = observer.judge_driven_scenario({}, {"id": sid}, run, POLICY)
        check(res["verdict"] == "FAIL" and res["prohibited_or_unattributed"][0]["verdict"] == "unattributed",
              "a malformed flow record cannot be coerced into permission")
        # the resolver scenario gets the pinned resolver from the POLICY, not from a constant
        harness.judge_capture = fake([flow(DOH["addresses"][0], int(DOH["ports"][0]), 5, proto="https")])
        rsteps = {"resolver": {"port": 9100, "navigations": [page(9100, "o.obfixture.test", ok=False)],
                               "prefs": {"network.trr.mode": {"value": 3}, "network.trr.uri": {"value": "https://dns.quad9.net/dns-query"}}}}
        rrun = run_record("resolver-fallback", [ph("normal", driven.NORMAL, 0, 60)], rsteps, [])
        res = observer.judge_driven_scenario({}, {"id": "resolver-fallback"}, rrun, POLICY)
        check(res["verdict"] == "PASS", "the resolver scenario reads the pinned addresses from the egress policy: "
              + str([c["id"] + ":" + c["status"] for c in res["checks"] if c["status"] != "PASS"]))
    finally:
        harness.judge_capture = orig


def main() -> int:
    for fn in (test_phases_and_modes, test_block_then_normal, test_generic, test_proxy_failure, test_reconfiguration, test_webrtc,
               test_normal_idle, test_startup_url, test_resolver, test_extension_restart, test_provider, test_judge_dispatch,
               test_observer_composition):
        fn()
    print(f"\n{CHECKS} checks, {len(FAILURES)} failed")
    for f in FAILURES:
        print("  FAIL:", f, file=sys.stderr)
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
