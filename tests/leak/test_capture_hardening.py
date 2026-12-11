#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Stream D3 regressions for the verification-validity review (review4).

Every case builds a capture byte by byte and drives the PRODUCTION decoders and
verdict code (pcap.parse / to_flows, harness.judge_capture / collector_completeness,
observer.judge_scenario / observe / launch_record, result_contract.validate):

  V1  direction comes from SYN/SYN-ACK and subject-address ownership, not from the
      first packet captured
  V2  an allowed flow must satisfy the policy for the NAME and the ADDRESS and must
      carry a payload the policy can read (non-TLS bytes, an unnamed hello, a split
      hello with a gap, UDP junk, a TCP header that hides payload are all refused)
  V3  loopback is recorded, never silently dropped
  V4  received > captured is loss (BLOCKED)
  plus the reversed-canary check, observe() exit codes, scenario-id completion
  matching, and the decoder/lifecycle details the review's mutation run left alive.

Nothing here needs docker or a browser. Fixture traffic is synthetic.
"""
from __future__ import annotations

import ipaddress
import os
import struct
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_capture_validity as v  # noqa: E402  (builders, observer, harness, pcap, POLICY)
from test_capture_validity import (ACK, FIN, PSH, RST, SYN, SYNACK, T0, harness, judge, mk_info,  # noqa: E402
                                   observer, pcap, pcap_bytes, tcp_f, tp, udp_f)

POLICY = v.POLICY
checks = 0
failures: list = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        failures.append(msg)


TEL = "incoming.telemetry.mozilla.org"
SETTINGS = "firefox.settings.services.mozilla.com"
td = Path(tempfile.mkdtemp(prefix="d3-"))
_n = [0]


def run(frames, **kw):
    _n[0] += 1
    return judge(mk_info(td, frames, name=f"c{_n[0]}.pcap", **kw))


def seg(dst, dport, sport, flags, payload=b"", *, seq=0, ts=0.0, remote=False, src="10.0.0.2", doff=5, opts=b""):
    """A TCP segment with a real sequence number and optional header options."""
    hdr_len = 20 + len(opts)
    if remote:
        s = struct.pack("!HHIIBBHHH", dport, sport, seq, 0, (hdr_len // 4) << 4, flags, 0, 0, 0) + opts + payload
        return (T0 + ts, tp.eth(tp.ipv4(s, 6, src=dst, dst=src), 0x0800))
    s = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, (hdr_len // 4) << 4, flags, 0, 0, 0) + opts + payload
    return (T0 + ts, tp.eth(tp.ipv4(s, 6, src=src, dst=dst), 0x0800))


def handshake(dst, dport, sport, ts=2.0):
    return [seg(dst, dport, sport, SYN, seq=999, ts=ts),
            seg(dst, dport, sport, SYNACK, seq=5000, ts=ts + .01, remote=True),
            seg(dst, dport, sport, ACK, seq=1000, ts=ts + .02)]


def conn(dst, payload, dport=443, sport=50001, ts=2.0, split=None, order=None):
    fr = handshake(dst, dport, sport, ts)
    if split is None:
        fr.append(seg(dst, dport, sport, PSH, payload, seq=1000, ts=ts + .03))
    else:
        parts = [(1000, payload[:split]), (1000 + split, payload[split:])]
        for i in (order or range(len(parts))):
            fr.append(seg(dst, dport, sport, PSH, parts[i][1], seq=parts[i][0], ts=ts + .03 + i * .01))
    return fr


def hello_nosni():
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00" + struct.pack("!H", 0)
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def quic_initial(dcid=b"\x01" * 8, total=1252):
    hdr = bytes([0xC0]) + struct.pack("!I", 1) + bytes([len(dcid)]) + dcid + b"\x00" + b"\x00"
    body_len = total - len(hdr) - 2
    return hdr + struct.pack("!H", 0x4000 | body_len) + b"\x00" * body_len


def bad(r):
    return [(x["verdict"], x["flow"]["addr"], x["flow"]["host"]) for x in r["prohibited_or_unattributed"]]


# ================================================================== V1 direction
def test_direction() -> None:
    hello = tp.tls_client_hello(TEL)
    # remote-first ACK on the tuple, then the subject sends a forbidden hello
    r = run([seg("203.0.113.9", 443, 50003, ACK, ts=2.0, remote=True),
             seg("203.0.113.9", 443, 50003, PSH, hello, ts=2.1)])
    check(r["verdict"] == "FAIL" and r["observed_flows"] >= 1 and any(b[0] == "prohibited" for b in bad(r)),
          f"V1: remote-first ACK then a subject forbidden hello FAILS as prohibited ({r['verdict']}, {bad(r)})")
    # remote SYN first, then the subject (never SYN-ACKing) sends a forbidden hello on that tuple
    r = run([seg("203.0.113.9", 443, 50004, SYN, ts=2.0, remote=True),
             seg("203.0.113.9", 443, 50004, PSH, hello, ts=2.1)])
    check(r["verdict"] == "FAIL" and any(b[0] == "prohibited" for b in bad(r)),
          f"V1: remote SYN first then a subject forbidden hello FAILS ({r['verdict']}, {bad(r)})")
    # the subject's non-hello bytes after a remote-first ACK are judged too (not an 'inbound reply')
    r = run([seg("203.0.113.9", 443, 50005, ACK, ts=2.0, remote=True),
             seg("203.0.113.9", 443, 50005, PSH, b"EXFIL" * 40, ts=2.1)])
    check(r["verdict"] == "FAIL" and r["observed_flows"] >= 1,
          f"V1: opaque subject bytes after a remote-first ACK are judged, not set aside ({r['verdict']})")
    # POSITIVE: a genuine inbound connection (remote SYN, subject SYN-ACK, replies) stays set aside
    fr = [seg("198.51.100.20", 8080, 40100, SYN, seq=1, ts=2.0, remote=True),
          seg("198.51.100.20", 8080, 40100, SYNACK, seq=9, ts=2.01),
          seg("198.51.100.20", 8080, 40100, ACK, seq=2, ts=2.02, remote=True),
          seg("198.51.100.20", 8080, 40100, PSH, b"reply" * 10, seq=10, ts=2.03)]
    r = run(fr)
    check(r["verdict"] == "PASS" and r["observed_flows"] == 0 and r["local_flows_excluded"] >= 1,
          f"V1 control: a real inbound connection is recorded as set aside, not judged ({r['verdict']}, local={r['local_flows_excluded']})")
    # UDP: remote-first datagram, then the subject sends a DNS query to a resolver port
    rem = (T0 + 2.0, tp.eth(tp.ipv4(tp.udp(b"x", sport=53, dport=40200), 17, src="203.0.113.9", dst="10.0.0.2"), 0x0800))
    r = run([rem, udp_f("203.0.113.9", 53, tp.dns_query(TEL), sport=40200, ts=2.1)])
    check(r["verdict"] == "FAIL" and r["observed_flows"] >= 1,
          f"V1: UDP remote-first then a subject DNS query to port 53 is judged ({r['verdict']})")


# ================================================================== V2 name AND address, readable payload
def test_allow_binding() -> None:
    hello = tp.tls_client_hello(TEL)
    quad9 = tp.tls_client_hello("dns.quad9.net")
    # POSITIVE controls: the policy's own DoH shape still PASSES
    r = run(conn("9.9.9.9", quad9))
    check(r["verdict"] == "PASS" and r["observed_flows"] == 1,
          f"V2 control: SNI dns.quad9.net to 9.9.9.9:443 PASSES ({r['verdict']}, {bad(r)})")
    r = run(conn("9.9.9.9", quad9, split=30))
    check(r["verdict"] == "PASS", f"V2 control: the same hello split in two in-order segments is reassembled and PASSES ({r['verdict']}, {bad(r)})")
    r = run(conn("9.9.9.9", quad9, split=30, order=(1, 0)))
    check(r["verdict"] == "PASS", f"V2 control: out-of-order segments are reassembled ({r['verdict']}, {bad(r)})")
    r = run(handshake("9.9.9.9", 443, 50010))
    check(r["verdict"] == "PASS", f"V2 control: a bare handshake (no payload) to the pinned address PASSES ({r['verdict']})")
    r = run([udp_f("9.9.9.9", 443, quic_initial(), ts=2.0)])
    check(r["verdict"] == "PASS", f"V2 control: a QUIC-Initial-shaped datagram to the pinned resolver PASSES ({r['verdict']}, {bad(r)})")
    r = run(conn("34.1.2.3", tp.tls_client_hello(SETTINGS)))
    check(r["verdict"] == "PASS", f"V2 control: allowed SNI to a host-only rule PASSES ({r['verdict']}, {bad(r)})")

    # HOLES from review4
    r = run(conn("9.9.9.9", hello, split=len(hello) - 20))
    check(r["verdict"] == "FAIL", f"V2: forbidden SNI split across two segments to the allowed address 9.9.9.9 FAILS ({r['verdict']}, {bad(r)})")
    check(any(b[0] == "prohibited" for b in bad(r)), "V2: ... and is read (reassembled) as the PROHIBITED name, not merely unattributed")
    # a hello cut before its SNI with the rest never captured (gap) cannot be read: opaque
    first = hello[:20]
    r = run(handshake("9.9.9.9", 443, 50011) + [seg("9.9.9.9", 443, 50011, PSH, first, seq=1000, ts=2.05)])
    check(r["verdict"] == "FAIL", f"V2: a hello whose SNI is not in the captured bytes to 9.9.9.9 FAILS ({r['verdict']}, {bad(r)})")
    r = run(conn("9.9.9.9", hello_nosni()))
    check(r["verdict"] == "FAIL", f"V2: a ClientHello with no SNI to 9.9.9.9 FAILS ({r['verdict']}, {bad(r)})")
    r = run(conn("9.9.9.9", b"EXFIL" * 1000))
    check(r["verdict"] == "FAIL", f"V2: 5 KB of non-TLS bytes to 9.9.9.9:443 FAILS ({r['verdict']}, {bad(r)})")
    r = run([udp_f("9.9.9.9", 443, b"\xc0" + b"\x00" * 1200, ts=2.0)])
    check(r["verdict"] == "FAIL", f"V2: UDP/443 junk to 9.9.9.9 FAILS ({r['verdict']}, {bad(r)})")
    r = run([udp_f("9.9.9.9", 443, b"\x40" + b"\x01" * 1300, ts=2.0)])
    check(r["verdict"] == "FAIL", f"V2: a short-header datagram opening a UDP/443 flow to 9.9.9.9 FAILS ({r['verdict']})")
    # TCP data offset 15: the header claims 60 bytes and the hello sits inside it
    hidden = struct.pack("!HHIIBBHHH", 50012, 443, 1000, 0, 15 << 4, PSH, 0, 0, 0) + (hello[:40].ljust(40, b"\x00"))
    fr = handshake("9.9.9.9", 443, 50012) + [(T0 + 2.05, tp.eth(tp.ipv4(hidden, 6, src="10.0.0.2", dst="9.9.9.9"), 0x0800))]
    r = run(fr)
    check(r["verdict"] == "FAIL" and any("TCP options" in p for p in r["capture_problems"]),
          f"V2: TCP data-offset 15 hiding bytes in the options area to 9.9.9.9 FAILS as undecoded ({r['verdict']}, {r['capture_problems']})")
    ts_opt = b"\x01\x01\x08\x0a" + b"\x00" * 8     # NOP NOP + a well-formed timestamp option
    r = run(handshake("9.9.9.9", 443, 50013) + [seg("9.9.9.9", 443, 50013, PSH, quad9, seq=1000, ts=2.05, opts=ts_opt)])
    check(r["verdict"] == "PASS", f"V2 control: real TCP options (NOP NOP TS) do not trip the options check ({r['verdict']}, {r['capture_problems']})")
    r = run(handshake("9.9.9.9", 443, 50014)[:1] + [(T0 + 2.05, tp.eth(tp.ipv4(
        struct.pack("!HHIIBBHHH", 50014, 443, 1000, 0, 3 << 4, PSH, 0, 0, 0) + b"abcd", 6, src="10.0.0.2", dst="9.9.9.9"), 0x0800))])
    check(r["verdict"] == "FAIL" and any("data offset" in p for p in r["capture_problems"]),
          f"V2: a TCP data offset below 20 bytes is undecoded, not read as payload ({r['capture_problems']})")
    # a name that is not the rule's, on an address the rule allows
    r = run(conn("9.9.9.9", tp.tls_client_hello("unlisted.example.org")))
    check(r["verdict"] == "FAIL", f"V2: an unlisted SNI to the allowed address FAILS (host AND address, not OR) ({r['verdict']}, {bad(r)})")
    # the pinned name on the wrong pinned-address pair
    r = run(conn("203.0.113.9", quad9))
    check(r["verdict"] == "FAIL", f"V2: dns.quad9.net (a host AND address rule) sent to an unrelated address FAILS ({r['verdict']})")
    # Production classifier: payload class gates every rule
    f = {"proto": "https", "host": "", "addr": "9.9.9.9", "port": 443, "ipv6": False, "is_dns": False,
         "mode": "normal", "via_proxy": False, "user_initiated": False, "doh_down": False, "bypasses_route": False}
    for pcl, want in (("none", "allowed"), ("tls-unnamed", "unattributed"), ("opaque", "unattributed")):
        got = observer.classify_flow(dict(f, payload_class=pcl), POLICY)
        check(got == want, f"V2: classify_flow(addr 9.9.9.9, no name, payload_class={pcl}) -> {got} (want {want})")
    got = observer.classify_flow(dict(f, host=SETTINGS, addr="203.0.113.9", payload_class="tls-named"), POLICY)
    check(got == "allowed",
          "V2 documented LIMIT kept: an allowed SNI to an address a host-only rule does not pin is judged on the name "
          "alone (no resolution evidence under DoH); see release/egress-policy.json acceptance_requires")
    got = observer.classify_flow(dict(f, host="dns.quad9.net", addr="203.0.113.9", payload_class="tls-named"), POLICY)
    check(got == "unattributed", f"V2: a rule pinning host AND address requires both ({got})")
    # every captured flow carries a payload_class
    obs = pcap.parse(pcap_bytes(conn("34.1.2.3", tp.tls_client_hello(SETTINGS))))
    check(all("payload_class" in x for x in pcap.to_flows(obs)), "V2: every flow produced by to_flows carries payload_class")


# ================================================================== V3 loopback recorded
def test_loopback() -> None:
    for dst, port, label in (("127.0.0.11", 53, "docker embedded DNS"), ("127.0.0.1", 8080, "a loopback relay")):
        r = run([udp_f(dst, port, b"exfil-over-loopback", ts=2.0)])
        loc = [x for x in r["_local"] if x["addr"] == dst]
        check(r["observed_flows"] == 0 and r["local_flows_excluded"] >= 1 and loc and loc[0]["scope"] == "loopback",
              f"V3: UDP to {dst}:{port} ({label}) is recorded as local-excluded with scope loopback ({r['local_flows_excluded']}, {loc})")
    fr = handshake("127.0.0.1", 8080, 50020) + [seg("127.0.0.1", 8080, 50020, PSH, b"GET / HTTP/1.0\r\n\r\n", seq=1000, ts=2.05)]
    r = run(fr)
    check(r["local_flows_excluded"] >= 1 and r["observed_flows"] == 0, "V3: TCP over loopback is recorded, not judged as internet egress")
    check("loopback" in pcap.to_flows.__doc__ and "dropped" not in pcap.to_flows.__doc__.split("Loopback")[1][:60],
          "V3: the to_flows docstring no longer claims loopback is dropped")
    # negative control: the loopback probe must be visible in the local list
    probes = [{"proto": "dns", "addr": "8.8.8.8", "port": 53, "is_dns": True},
              {"proto": "dns", "addr": "9.9.9.9", "port": 53, "is_dns": True},
              {"proto": "udp", "addr": "198.51.100.7", "port": 9}, {"proto": "http", "addr": "1.1.1.1", "port": 80},
              {"proto": "tcp", "addr": "2606:4700:4700::1111", "port": 80}]
    lo = [{"proto": "udp", "addr": "127.0.0.1", "port": 9, "scope": "loopback"}]
    check(harness.assess_negative_control(probes, lo, ipv6_route=True, require_loopback=True) == (True, []),
          "V3: negative control with every probe plus the loopback probe is OK")
    ok, missing = harness.assess_negative_control(probes, [], ipv6_route=True, require_loopback=True)
    check(not ok and "loopback-UDP" in missing, f"V3: a collector blind to loopback fails the negative control ({missing})")
    check("127.0.0.1/9" in harness.NEGATIVE_CONTROL, "V3: the negative-control program really emits the loopback probe")
    ok, _m = harness.assess_negative_control(probes, [{"proto": "udp", "addr": "127.0.0.1", "port": 9, "scope": "link-local"}],
                                             ipv6_route=True, require_loopback=True)
    check(not ok, "V3: a non-loopback local record at that address does not satisfy the loopback probe")


# ================================================================== V4 and canary order
def test_completeness_and_canary() -> None:
    out = harness.collector_completeness({"captured": 3, "received": 50, "dropped": 0}, 0, "")
    check(any(c == "received-exceeds-captured" and soft for c, _m, soft in out),
          f"V4: received 50 > captured 3 with dropped 0 is a soft (BLOCKED) loss ({out})")
    check(not harness.collector_completeness({"captured": 7, "received": 7, "dropped": 0}, 0, ""),
          "V4 control: received == captured, dropped 0 is complete")
    # judge_scenario only reads harness evidence; completeness lands via harness_inconclusive in capture(), so
    # drive that path the way capture() does:
    info = mk_info(td, [], name="v4.pcap", harness_inconclusive=[m for _c, m, s in out if s],
                   harness_codes=["received-exceeds-captured"])
    r = judge(info)
    check(r["verdict"] == "BLOCKED", f"V4: a capture flagged received>captured is BLOCKED, not PASS ({r['verdict']})")

    # reversed canary order
    can = harness.make_canary("order")
    fr = [udp_f(can["addr"], can["port"], can["token_end"].encode(), ts=0.5),
          udp_f(can["addr"], can["port"], can["token_start"].encode(), ts=90.0)]
    pc = td / "rev.pcap"
    pc.write_bytes(pcap_bytes(fr))
    obs = pcap.parse(pc.read_bytes())
    probs = harness.check_canary(obs, can)
    check(any("out of order" in p for p in probs), f"canary: an end canary before the start canary is reported ({probs})")
    info = mk_info(td, [], name="rev2.pcap", canaries=())
    info["canary"] = can
    (td / "rev2.pcap").write_bytes(pcap_bytes(fr))
    r = judge(info)
    check(r["verdict"] == "FAIL" and "canary-missing" in r["capture_codes"],
          f"canary: a quiet capture with reversed canaries FAILS ({r['verdict']}, {r['capture_problems']})")


# ================================================================== observer completion + observe() exits
def test_observer_exits() -> None:
    scen = {"id": "first-launch-idle", "launches": 1}
    other = "profile-dir=/tmp/p\nSCENARIO-OK some-other-scenario launches=1 profile=/tmp/p\n"
    r = judge(mk_info(td, [], name="id.pcap", stdout=other), scen)
    check(r["verdict"] == "FAIL" and r["launch"]["status"] != "completed",
          f"another scenario's completion line is not accepted ({r['launch']['status']}, {r['verdict']})")
    check(observer.launch_record(mk_info(td, [], name="id2.pcap", stdout=other), scen)["status"] == "no-completion-report",
          "launch_record: a foreign SCENARIO-OK is 'no-completion-report'")
    r = judge(mk_info(td, [], name="id3.pcap", stdout="profile-dir=/tmp/p\nSCENARIO-OK first-launch-idle launches=2 profile=/tmp/p\n"), scen)
    check(r["verdict"] == "FAIL", f"a completion line with the wrong launch count FAILS ({r['verdict']})")

    sys.path.insert(0, str(v.TREE / "capture"))
    real = (harness.negative_control, harness.evaluate_control, harness.capture, harness.subject_image)
    good_ctl = {"ok": True, "missing": [], "problems": [], "inconclusive": [], "codes": [], "flows": [], "local": [], "warnings": []}
    try:
        harness.negative_control = lambda d, seconds=25: (d.mkdir(parents=True, exist_ok=True) or {"pcap_bytes": 0})
        harness.evaluate_control = lambda info: dict(good_ctl)
        harness.subject_image = lambda *a, **k: "img"

        def boom(*a, **k):
            raise harness.HarnessError("collector image missing")
        harness.capture = boom
        out = td / "obs-nobrowser"
        rc = observer.observe(out, browser_root="")
        doc = __import__("json").loads((out / "verdicts.json").read_text())
        check(rc == 77 and doc["verdict"] == "BLOCKED",
              f"observe(): 'pipeline verified, no browser' exits 77 (BLOCKED), not 0 ({rc}, {doc.get('verdict')})")
        out = td / "obs-harnesserr"
        rc = observer.observe(out, browser_root=str(td))
        doc = __import__("json").loads((out / "verdicts.json").read_text())
        check(rc == 1 and doc["verdict"] == "FAIL" and any(s.get("verdict") == "FAIL" for s in doc["scenarios"].values()),
              f"observe(): a HarnessError on a scenario exits 1 with a FAIL scenario recorded ({rc}, {doc.get('verdict')})")
        harness.evaluate_control = lambda info: dict(good_ctl, ok=False, missing=["loopback-UDP"])
        out = td / "obs-blind"
        rc = observer.observe(out, browser_root="")
        check(rc == 1, f"observe(): a blind negative control exits 1 ({rc})")
    finally:
        harness.negative_control, harness.evaluate_control, harness.capture, harness.subject_image = real


# ================================================================== result contract invariants
def test_contract() -> None:
    rc = v.rc

    def doc(controls, **kw):
        d = {"contract": rc.CONTRACT, "controls": controls}
        d.update(kw)
        d["counts"] = {"executed": sum(c["status"] in ("PASS", "FAIL") for c in controls),
                       "passed": sum(c["status"] == "PASS" for c in controls),
                       "failed": sum(c["status"] == "FAIL" for c in controls),
                       "blocked": sum(c["status"] == "BLOCKED" for c in controls),
                       "skipped": sum(c["status"] == "SKIP" for c in controls), "controls": len(controls)}
        d["exit_code"] = rc.exit_for(c["status"] for c in controls)
        d["status"] = {0: "PASS", 1: "FAIL", 77: "BLOCKED"}[d["exit_code"]]
        return d

    def ctl(id_="a", status="PASS", executed=1, passed=1, failed=0, reason="", kind="unit", refs=(), ident=None, required=True):
        return {"id": id_, "status": status, "required": required, "evidence_kind": kind, "command": "x",
                "assertions": {"executed": executed, "passed": passed, "failed": failed},
                "prerequisite": {"missing": [], "reason": reason}, "reason": reason,
                "identity": ident or {}, "log_refs": list(refs)}

    def rejects(d, frag):
        try:
            rc.validate(d)
        except rc.ContractError as exc:
            return frag in str(exc)
        return False

    check(not rejects(doc([ctl()]), ""), "contract control: an honest PASS validates")
    check(rejects(doc([ctl(executed=3, passed=2)]), "passed=2"), "contract: PASS with passed != executed is refused")
    check(rejects(doc([ctl(status="FAIL", executed=0, passed=0, failed=0)]), "neither a failed assertion nor a reason"),
          "contract: FAIL with no failed assertion and no reason is refused")
    check(rejects(doc([ctl("dup"), ctl("dup")]), "duplicated"), "contract: duplicate control ids are refused")
    check(rejects(doc([ctl(kind="installed-candidate")]), "installed-candidate"),
          "contract: an installed-candidate PASS with no identity and no log hash is refused")
    ok = ctl(kind="installed-candidate", ident={"candidate_sha256": "a" * 64}, refs=[{"path": "l.log", "sha256": "b" * 64}])
    check(not rejects(doc([ok]), ""), "contract: an installed-candidate PASS bound to a candidate hash and a log hash validates")
    rs = rc.ResultSet(expected=["required-one", "required-two"])
    rs.add(id="required-one", status="PASS", required=True, command="c", executed=1, passed=1)
    d = rs.to_dict()
    check(d["exit_code"] == 77 and d["status"] == "BLOCKED"
          and any(c["id"] == "required-two" and c["status"] == "BLOCKED" for c in d["controls"]),
          f"contract: an expected required control that never reported makes the set BLOCKED ({d['status']})")
    rs2 = rc.ResultSet(expected=["required-one"])
    rs2.add(id="required-one", status="PASS", required=True, command="c", executed=1, passed=1)
    check(rs2.to_dict()["exit_code"] == 0, "contract control: every expected control reported and passing is PASS")
    forged = doc([ctl("required-one")], expected_required=["required-one", "gone"])
    check(rejects(forged, "gone"), "contract: a document whose expected_required control is absent is refused")


# ================================================================== decoder / lifecycle survivors
def test_decoders() -> None:
    hello = tp.tls_client_hello(TEL)
    frames = [udp_f("203.0.113.9", 9999, b"x", ts=2.0)]

    def flows_for(raw):
        return pcap.to_flows(pcap.parse(raw))

    def pc(frames, magic, endian, nano=False, link=1):
        out = struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, 65535, link)
        for ts, fr in frames:
            sec = int(ts)
            frac = int(round((ts - sec) * (1e9 if nano else 1e6)))
            out += struct.pack(endian + "IIII", sec, frac, len(fr), len(fr)) + fr
        return out

    base = [udp_f("203.0.113.9", 9999, b"x", ts=2.0)]
    for name, magic, endian, nano in (("LE micro", 0xA1B2C3D4, "<", False), ("BE micro", 0xA1B2C3D4, ">", False),
                                      ("LE nano", 0xA1B23C4D, "<", True), ("BE nano", 0xA1B23C4D, ">", True)):
        obs = pcap.parse(pc(base, magic, endian, nano))
        check(len(obs.packets) == 1 and abs(obs.packets[0].ts - (T0 + 2.0)) < 1e-3 and not obs.problems(),
              f"pcap {name}: timestamp decoded to {obs.packets[0].ts if obs.packets else None} (want {T0 + 2.0})")
    for name, link, build in (
            ("SLL", 113, lambda ip: b"\x00\x00\x00\x01\x00\x06" + b"\xaa" * 6 + b"\x00\x00\x08\x00" + ip),
            ("SLL2", 276, lambda ip: b"\x08\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x06" + b"\xaa" * 6 + b"\x00\x00" + ip),
            ("RAW", 101, lambda ip: ip), ("NULL", 0, lambda ip: struct.pack("<I", 2) + ip)):
        ip = tp.ipv4(tp.udp(b"x", dport=9999), 17, dst="203.0.113.9")
        obs = pcap.parse(pcap_bytes([(T0 + 2.0, build(ip))], link=link))
        check(len(obs.packets) == 1 and obs.packets[0].dst == "203.0.113.9" and obs.packets[0].dport == 9999,
              f"link type {name}: the inner IP/UDP packet is decoded at the right offset ({obs.packets[:1] and obs.packets[0].dst})")
    ip6 = tp.ipv6(tp.udp(b"x", dport=9999), 17, dst="2001:db8::9")
    obs = pcap.parse(pcap_bytes([(T0 + 2.0, struct.pack("<I", 30) + ip6)], link=0))
    check(len(obs.packets) == 1 and obs.packets[0].ipv6, "link type NULL: an AF_INET6 (30) frame is decoded as IPv6")
    obs = pcap.parse(pcap_bytes([(T0 + 2.0, ip6)], link=101))
    check(len(obs.packets) == 1 and obs.packets[0].ipv6, "link type RAW: the IP version nibble selects IPv6")
    # VLAN / QinQ
    ipv4_ = tp.ipv4(tp.udp(b"x", dport=9999), 17, dst="203.0.113.9")
    tagged = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!HHH", 0x8100, 5, 0x0800) + ipv4_
    obs = pcap.parse(pcap_bytes([(T0 + 2.0, tagged)]))
    check(len(obs.packets) == 1 and obs.packets[0].dst == "203.0.113.9" and not obs.undecoded,
          "VLAN 802.1Q: the tagged frame is decoded to its inner packet")
    qinq = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!HHHH", 0x88A8, 5, 0x8100, 6) + struct.pack("!H", 0x0800) + ipv4_
    obs = pcap.parse(pcap_bytes([(T0 + 2.0, qinq)]))
    check(len(obs.packets) + sum(obs.undecoded.values()) >= 1 and (obs.undecoded or obs.packets),
          f"QinQ 0x88A8: decoded or reported undecoded, never silently dropped ({len(obs.packets)}, {obs.undecoded})")
    obs = pcap.parse(pcap_bytes([(T0 + 2.0, b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!HHH", 0x9100, 5, 0x0800) + ipv4_)]))
    check(obs.undecoded and not obs.packets, "QinQ 0x9100: reported undecoded, not decoded as a plain frame")
    # IPv6 extension headers
    udp6 = tp.udp(b"x", dport=9999)
    for name, nxt, ext in (("hop-by-hop", 0, bytes([17, 0]) + b"\x01\x04\x00\x00\x00\x00"),
                           ("destination options", 60, bytes([17, 0]) + b"\x01\x04\x00\x00\x00\x00"),
                           ("routing", 43, bytes([17, 0, 0, 0, 0, 0, 0, 0]))):
        hdr = struct.pack("!IHBB", 6 << 28, len(ext) + len(udp6), nxt, 64)
        raw = hdr + ipaddress.IPv6Address("fd00::2").packed + ipaddress.IPv6Address("2001:db8::9").packed + ext + udp6
        obs = pcap.parse(pcap_bytes([(T0 + 2.0, tp.eth(raw, 0x86DD))]))
        check(len(obs.packets) == 1 and obs.packets[0].dport == 9999 and obs.packets[0].proto == "udp",
              f"IPv6 {name} header is walked to the UDP datagram ({len(obs.packets)} packets)")
    frag = struct.pack("!BBHI", 17, 0, (1 << 3), 7) + udp6
    hdr = struct.pack("!IHBB", 6 << 28, len(frag), 44, 64)
    raw = hdr + ipaddress.IPv6Address("fd00::2").packed + ipaddress.IPv6Address("2001:db8::9").packed + frag
    obs = pcap.parse(pcap_bytes([(T0 + 2.0, tp.eth(raw, 0x86DD))]))
    check(len(obs.packets) == 1 and obs.packets[0].proto == "ip-fragment",
          f"IPv6 non-first fragment is an ip-fragment packet, not read as UDP ({[p.proto for p in obs.packets]})")
    # UDP idle split
    cs = pcap.build_connections(pcap.parse(pcap_bytes([udp_f("203.0.113.9", 9999, b"a", ts=2.0),
                                                       udp_f("203.0.113.9", 9999, b"b", ts=2.0 + pcap.UDP_IDLE_SECONDS + 1)])).packets)
    check(len(cs) == 2, f"UDP idle beyond UDP_IDLE_SECONDS starts a NEW conversation ({len(cs)})")
    cs = pcap.build_connections(pcap.parse(pcap_bytes([udp_f("203.0.113.9", 9999, b"a", ts=2.0),
                                                       udp_f("203.0.113.9", 9999, b"b", ts=2.0 + pcap.UDP_IDLE_SECONDS - 1)])).packets)
    check(len(cs) == 1, f"UDP packets within the idle bound stay ONE conversation ({len(cs)})")
    # TCP lifecycle: SYN-ACK first, reset/FIN, port reuse
    cs = pcap.build_connections(pcap.parse(pcap_bytes([seg("203.0.113.9", 443, 50030, SYNACK, remote=True, ts=2.0),
                                                       seg("203.0.113.9", 443, 50030, ACK, ts=2.01)])).packets, own=["10.0.0.2"])
    check(len(cs) == 1 and cs[0].init_addr == "10.0.0.2" and cs[0].established,
          "a SYN-ACK from the remote makes the SUBJECT the initiator of that connection")
    cs = pcap.build_connections(pcap.parse(pcap_bytes(handshake("203.0.113.9", 443, 50031)
                                                      + [seg("203.0.113.9", 443, 50031, RST, ts=2.05),
                                                         seg("203.0.113.9", 443, 50031, SYN, ts=2.1)])).packets, own=["10.0.0.2"])
    check(len(cs) == 2 and cs[0].closed, f"RST closes a connection and a fresh SYN starts a new one ({len(cs)})")
    cs = pcap.build_connections(pcap.parse(pcap_bytes(handshake("203.0.113.9", 443, 50032)
                                                      + [seg("203.0.113.9", 443, 50032, FIN, ts=2.05),
                                                         seg("203.0.113.9", 443, 50032, FIN, ts=2.06, remote=True),
                                                         seg("203.0.113.9", 443, 50032, SYN, ts=2.1)])).packets, own=["10.0.0.2"])
    check(len(cs) == 2 and cs[0].closed, f"FINs from both sides close a connection ({len(cs)})")
    cs = pcap.build_connections(pcap.parse(pcap_bytes(handshake("203.0.113.9", 443, 50033)
                                                      + [seg("203.0.113.9", 443, 50033, FIN, ts=2.05),
                                                         seg("203.0.113.9", 443, 50033, ACK, ts=2.1, remote=True)])).packets, own=["10.0.0.2"])
    check(len(cs) == 1 and not cs[0].closed, f"a FIN from ONE side alone does not close it ({len(cs)})")
    # DNS: reserved label type and pointer into the header are malformed, not names
    for label, qn in (("reserved 0x40 label", b"\x40abc\x00"), ("pointer into the header", b"\xc0\x05")):
        msg = struct.pack("!HHHHHH", 0x1111, 0x0100, 1, 0, 0, 0) + qn + struct.pack("!HH", 1, 1)
        obs = pcap.parse(pcap_bytes([udp_f("8.8.8.8", 53, msg, ts=2.0)]))
        check(bool(obs.undecoded) and not obs.dns_queries, f"DNS {label}: reported as malformed, never a query name ({obs.undecoded})")
    # DNS-over-TCP query direction (only to port 53)
    dq = tp.dns_query(TEL)
    obs = pcap.parse(pcap_bytes(handshake("8.8.8.8", 53, 50040) + [seg("8.8.8.8", 53, 50040, PSH, struct.pack("!H", len(dq)) + dq, seq=1000, ts=2.05)]))
    check(len(obs.dns_queries) == 1 and obs.dns_queries[0][3] == "8.8.8.8", "DNS over TCP to port 53 is a recorded query")
    # canary protocol: a TCP segment carrying the canary token to the canary address is NOT the canary
    can = harness.make_canary("proto")
    obs = pcap.parse(pcap_bytes([seg(can["addr"], can["port"], 50041, PSH, can["token_start"].encode(), ts=1.0)]))
    check(not harness.canary_packets(obs, can)["start"], "a TCP segment with the canary token is not the UDP canary")
    # 'inbound' means the subject owns the RESPONDER address only
    fl, loc = pcap.to_flows(pcap.parse(pcap_bytes(handshake("203.0.113.9", 443, 50042))), own_addresses=["10.0.0.2"], return_local=True)
    check(len(fl) == 1 and not loc, "an outbound connection from an own address is judged, not set aside")


def main() -> int:
    for t in (test_direction, test_allow_binding, test_loopback, test_completeness_and_canary,
              test_observer_exits, test_contract, test_decoders):
        print(f"-- {t.__name__}")
        try:
            t()
        except Exception as exc:  # noqa: BLE001
            import traceback
            traceback.print_exc()
            check(False, f"{t.__name__} crashed: {type(exc).__name__}: {exc}")
    print(f"\n{checks} checks, {len(failures)} failures")
    for f in failures:
        print("  FAILED:", f)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
