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
  V4  received > captured is loss (BLOCKED), where "captured" includes the outgoing loopback
      copies libpcap discards by design (counters taken from real gate runs)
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

    # strip_canary removes ONLY the exact canary datagrams
    fixed = harness.make_canary("fixed-for-strip-test")
    real_mc = harness.make_canary
    harness.make_canary = lambda label: fixed
    try:
        extra = udp_f(fixed["addr"], fixed["port"], b"exfil-to-the-canary-address", ts=3.0)
        r = judge(mk_info(td, [extra], name="strip2.pcap"))
        r0 = judge(mk_info(td, [], name="strip3.pcap"))
    finally:
        harness.make_canary = real_mc
    check(r0["verdict"] == "PASS", f"(control) the same canary capture without the extra datagram PASSES ({r0['verdict']})")
    check(r["verdict"] == "FAIL" and r["observed_flows"] >= 1,
          f"a NON-canary datagram to the canary's address and port is still judged ({r['verdict']}, flows {r['observed_flows']})")
    # no canary recorded at all
    info = mk_info(td, [], name="nocan.pcap")
    info["canary"] = None
    r = judge(info)
    check(r["verdict"] == "FAIL" and any("no canary" in p for p in r["capture_problems"]) and "canary-missing" in r["capture_codes"],
          f"a capture with no canary recorded FAILS with the reason stated ({r['verdict']}, {r['capture_problems']})")
    # no pcap path at all
    info = mk_info(td, [], name="nopath.pcap")
    info["pcap"] = ""
    r = judge(info)
    check(r["verdict"] == "FAIL" and "missing-capture" in r["capture_codes"], f"an evidence bundle with no pcap path FAILS as missing-capture, no exception ({r['verdict']})")
    # negative control: IPv6 link-local evidence satisfies the v6 probe ONLY when no v6 route exists
    probes4 = [{"proto": "dns", "addr": "8.8.8.8", "port": 53, "is_dns": True}, {"proto": "dns", "addr": "9.9.9.9", "port": 53, "is_dns": True},
               {"proto": "udp", "addr": "198.51.100.7", "port": 9}, {"proto": "http", "addr": "1.1.1.1", "port": 80}]
    v6local = [{"proto": "udp", "addr": "ff02::fb", "port": 5353, "ipv6": True, "scope": "link-local"}]
    ok, missing = harness.assess_negative_control(probes4, v6local, ipv6_route=True)
    check(not ok and missing == ["IPv6"], f"with a v6 route, link-local v6 does NOT satisfy the v6 probe ({missing})")
    ok, missing = harness.assess_negative_control(probes4, v6local, ipv6_route=None)
    check(not ok and missing == ["IPv6"], f"with an unknown v6 route it does not either ({missing})")
    ok, _m = harness.assess_negative_control(probes4, v6local, ipv6_route=False)
    check(ok, "only a reported ABSENCE of a v6 route accepts link-local evidence for that probe")
    # evaluate_control: a problem in the capture makes the control not ok even if every probe was seen
    pf = [udp_f("8.8.8.8", 53, tp.dns_query("l.example.net"), ts=1.0), udp_f("9.9.9.9", 53, tp.dns_query("l.example.net"), ts=1.1, sport=40001),
          udp_f("198.51.100.7", 9, b"leak", ts=1.2), tcp_f("1.1.1.1", 80, 40002, PSH, b"GET / HTTP/1.0\r\n\r\n", ts=1.3),
          udp_f("127.0.0.1", 9, b"leak", ts=1.35, sport=40004),
          (T0 + 1.4, tp.eth(tp.ipv6(tp.tcp(b"", sport=40003, dport=80), 6), 0x86DD))]
    good = mk_info(td, pf, name="ctl-ok.pcap", stdout="ipv6-default-route=yes\nnegative-control-done\n")
    res = harness.evaluate_control(good)
    check(res["ok"] and not res["missing"], f"(control) every probe incl. loopback seen on a sound capture -> ok ({res['missing']}, {res['problems']})")
    bad_c = mk_info(td, pf, name="ctl-bad.pcap", canaries=("start",), stdout="ipv6-default-route=yes\nnegative-control-done\n")
    res = harness.evaluate_control(bad_c)
    check(not res["missing"] and res["problems"] and not res["ok"], f"all probes seen but the capture has a problem -> NOT ok ({res['problems']})")


# ================================================================== observer completion + observe() exits
def _sll2(arphrd: int, pkttype: int, *, ifindex: int = 1, dst: str = "127.0.0.1", ts: float = 0.0):
    """One LINUX_SLL2 record: 20-byte cooked header + an IPv4/UDP packet."""
    hdr = struct.pack("!HHIHBB", 0x0800, 0, ifindex, arphrd, pkttype, 6) + b"\x00" * 8
    body = tp.ipv4(tp.udp(b"x", sport=40000, dport=9), 17, src="10.0.0.2", dst=dst)
    return (T0 + ts, hdr + body)


def _sll1(arphrd: int, pkttype: int, *, dst: str = "127.0.0.1", ts: float = 0.0):
    """One LINUX_SLL (v1) record: 16-byte cooked header + an IPv4/UDP packet."""
    hdr = struct.pack("!HHH", pkttype, arphrd, 6) + b"\x00" * 8 + struct.pack("!H", 0x0800)
    body = tp.ipv4(tp.udp(b"x", sport=40000, dport=9), 17, src="10.0.0.2", dst=dst)
    return (T0 + ts, hdr + body)


def test_loopback_accounting() -> None:
    """libpcap discards the OUTGOING copy of each loopback frame after the kernel has counted it, so
    "received by filter" exceeds "captured" by exactly the loopback frames in the file. The counters
    below are the real ones tcpdump 4.99.4 / libpcap 1.10.4 printed in the first installed-candidate
    runs; with the unmodified V4 rule every one of them was a false soft BLOCKED."""
    LO, ETH, OUT = 772, 1, 4
    cc = lambda st, lo=0: [c for c, _m, _s in harness.collector_completeness(st, 0, "", lo)]  # noqa: E731

    # --- the counter -------------------------------------------------------------------
    mixed = pcap_bytes([_sll2(LO, 0), _sll2(LO, 0), _sll2(LO, 0), _sll2(ETH, 0), _sll2(ETH, 0),
                        _sll2(ETH, OUT), _sll2(ETH, OUT), _sll2(LO, OUT)], link=pcap.LINKTYPE_LINUX_SLL2)
    check(pcap.count_loopback_records(mixed) == 3,
          f"SLL2: counts the 3 incoming loopback frames, not the ethernet ones nor an outgoing loopback one ({pcap.count_loopback_records(mixed)})")
    v1 = pcap_bytes([_sll1(LO, 0), _sll1(LO, 0), _sll1(LO, OUT), _sll1(ETH, 0), _sll1(ETH, OUT)], link=pcap.LINKTYPE_LINUX_SLL)
    check(pcap.count_loopback_records(v1) == 2, f"SLL v1: counts the 2 incoming loopback frames ({pcap.count_loopback_records(v1)})")
    for lay, mk in (("SLL2", _sll2), ("SLL v1", _sll1)):
        check(pcap.count_loopback_records(pcap_bytes([mk(LO, 0), mk(LO, 0)], link=pcap.LINKTYPE_ETHERNET)) == 0,
              f"an ethernet capture whose frames merely look like {lay} loopback frames yields 0 (no excuse is invented)")
    for label, raw in (("empty file", b""), ("short header", b"\xd4\xc3\xb2\xa1" + b"\x00" * 8),
                       ("pcapng magic", b"\x0a\x0d\x0d\x0a" + b"\x00" * 40), ("random bytes", bytes(range(200)))):
        check(pcap.count_loopback_records(raw) == 0, f"{label} yields 0 (as strict as before)")
    cut = mixed[:-7]
    check(pcap.count_loopback_records(cut) == 3, "a capture cut inside its last record still counts the readable loopback frames")
    short = struct.pack("!HHIHB", 0x0800, 0, 1, LO, 0)      # 11 bytes: reads as loopback/incoming, but is not a whole header
    check(pcap.count_loopback_records(pcap_bytes([(T0, short)], link=pcap.LINKTYPE_LINUX_SLL2)) == 0,
          "an SLL2 record shorter than its header is not counted (and does not crash)")
    short1 = struct.pack("!HHH", 0, LO, 6)                  # 6 bytes: reads as loopback/incoming, but is not a whole header
    check(pcap.count_loopback_records(pcap_bytes([(T0, short1)], link=pcap.LINKTYPE_LINUX_SLL)) == 0,
          "an SLL v1 record shorter than its header is not counted (and does not crash)")

    # --- the production reader of the file ------------------------------------------------
    path = td / "lo-allow.pcap"
    path.write_bytes(mixed)
    check(harness.loopback_allowance(path) == 3, "loopback_allowance reads the written capture (3)")
    check(harness.loopback_allowance(td / "does-not-exist.pcap") == 0, "a missing capture yields 0")
    check(harness.loopback_allowance(td) == 0, "a directory yields 0")
    junk = td / "junk.pcap"
    junk.write_bytes(b"not a pcap at all")
    check(harness.loopback_allowance(junk) == 0, "an unreadable capture yields 0")

    # --- the rule, on real counters ---------------------------------------------------
    real = (("AI gate, loopback only", {"captured": 930, "received": 1860, "dropped": 0}, 930),
            ("AI gate (first run)", {"captured": 926, "received": 1852, "dropped": 0}, 926),
            ("proxy gate, control", {"captured": 292, "received": 476, "dropped": 0}, 184),
            ("proxy gate, protected", {"captured": 830, "received": 1317, "dropped": 0}, 487),
            ("egress negative control", {"captured": 23, "received": 25, "dropped": 0}, 2))
    for label, st, lo in real:
        check(cc(st) == ["received-exceeds-captured"], f"{label}: without the loopback count the old rule flags it ({cc(st)})")
        check(cc(st, lo) == [], f"{label}: {lo} loopback frame(s) in the file explain the surplus exactly ({cc(st, lo)})")
        check(cc(dict(st, received=st["received"] + 1), lo) == ["received-exceeds-captured"],
              f"{label}: ONE unexplained packet beyond the loopback duplicates is still loss")
        check(cc(st, lo - 1) == ["received-exceeds-captured"], f"{label}: an allowance one short of the real count still flags it")
        check(cc(dict(st, captured=st["captured"] - 1), lo) == ["received-exceeds-captured"],
              f"{label}: a packet the collector matched but did not write is still loss")

    # --- the allowance only ever raises the threshold, by the loopback count ------------------
    check(cc({"captured": 9, "received": 12, "dropped": 3}, 5) == ["kernel-drops"], "kernel drops are still reported with an allowance")
    check(cc({"captured": 10, "received": 30, "dropped": 0}, 8) == ["received-exceeds-captured"],
          "8 loopback duplicates do not excuse 20 missing packets")
    check(cc({"captured": 7, "received": 7, "dropped": 0}, 7) == [], "received == captured with an allowance that is not needed: complete")
    check(cc({}, 4) == ["collector-stats-missing"], "no statistics is still unknown, whatever the allowance")
    check([c for c, _m, _s in harness.collector_completeness({"captured": 1, "received": 1, "dropped": 0}, 2, "", 9)]
          == ["collector-unclean-exit"], "a collector that did not exit cleanly is still a hard problem")
    for bad_allowance in (-5, None, "3", "1", 2.5, 1.0, True, [3]):
        check(cc({"captured": 3, "received": 4, "dropped": 0}, bad_allowance) == ["received-exceeds-captured"],
              f"an unusable allowance ({bad_allowance!r}) is treated as zero: a surplus of one packet is still loss")
    msg = harness.collector_completeness({"captured": 9, "received": 30, "dropped": 0}, 0, "", 4)
    check(bool(msg) and "4 loopback duplicate" in msg[0][1] and msg[0][2] is True,
          f"the message says how many loopback duplicates were already excused, and stays soft ({msg and msg[0][1]})")

    # --- both production callers pass the file's loopback count ---------------------------------
    root = HERE.parents[1]
    for rel in ("tests/leak/capture/harness.py", "tests/acceptance/observed_browser.py"):
        src = (root / rel).read_text(encoding="utf-8")
        calls = [m.start() for m in __import__("re").finditer(r"collector_completeness\(", src)
                 if not src[max(0, m.start() - 4):m.start()] == "def "]
        wired = 0
        for at in calls:
            depth, i = 0, src.index("(", at)
            while i < len(src):
                depth += (src[i] == "(") - (src[i] == ")")
                if depth == 0:
                    break
                i += 1
            wired += "loopback_allowance(" in src[at:i + 1]
        check(len(calls) == 1 and wired == 1,
              f"{rel}: its collector_completeness call passes loopback_allowance(<capture>) ({len(calls)} call(s), {wired} wired)")


def test_observer_exits() -> None:
    scen = {"id": "first-launch-idle", "launches": 1}
    other = "profile-dir=/tmp/p\nSCENARIO-OK some-other-scenario launches=1 profile=/tmp/p\n"
    r = judge(mk_info(td, [], name="id.pcap", stdout=other), scen)
    check(r["verdict"] == "FAIL" and r["launch"]["status"] != "completed",
          f"another scenario's completion line is not accepted ({r['launch']['status']}, {r['verdict']})")
    check(observer.launch_record(mk_info(td, [], name="id2.pcap", stdout=other), scen)["status"] == "no-completion-report",
          "launch_record: a foreign SCENARIO-OK is 'no-completion-report'")
    # subject_ran / the stated reason when the subject exited 0 without the completion line
    r = judge(mk_info(td, [], name="sx.pcap", subject_exit=20, stdout="", stderr="the browser exited after 3s (launch 1)"), scen)
    check(r["verdict"] == "FAIL" and r["subject_ran"] is False and r["launch"]["status"] == "exited-early",
          f"a subject that exited 20 did not 'run' and is exited-early ({r['subject_ran']}, {r['launch']['status']})")
    r = judge(mk_info(td, [], name="sy.pcap", stdout="profile-dir=/tmp/p\n"), scen)
    check(r["verdict"] == "FAIL" and r["subject_ran"] is True and any("never reported" in p for p in r["capture_problems"]),
          f"exit 0 with no completion line FAILS with the reason stated ({r['capture_problems']})")
    # classifier: a rule that pins ports does not allow a flow with no port
    f = {"proto": "https", "host": SETTINGS, "port": None, "ipv6": False, "mode": "normal", "via_proxy": False,
         "user_initiated": False, "doh_down": False, "bypasses_route": False, "is_dns": False}
    check(observer.classify_flow(f, POLICY) == "unattributed", "a port-pinned rule does not allow a flow that carries no port")
    check(observer.classify_flow(dict(f, port=443), POLICY) == "allowed", "(control) the same flow with port 443 is allowed")
    # contract: an unknown scenario verdict is a FAIL control, never PASS
    d = observer._contract({"policy_sha256": "ab", "scenarios": {"s1": {"verdict": "WEIRD", "capture_problems": ["x"], "evidence": {}}}},
                           td / "wd", browser_root="/opt/x")
    check({c["id"]: c["status"] for c in d["controls"]}["s1"] == "FAIL", "an unrecognised scenario verdict maps to a FAIL control")
    # main(): a missing prerequisite is exit 77
    real_pre, real_argv = observer._missing_prereqs, sys.argv
    observer._missing_prereqs = lambda require_browser=True: ["docker (test)"]
    sys.argv = ["x", "--negative-control-only"]
    try:
        import contextlib, io
        with contextlib.redirect_stdout(io.StringIO()):
            rc_main = observer.main()
    finally:
        observer._missing_prereqs, sys.argv = real_pre, real_argv
    check(rc_main == 77, f"main() with a missing prerequisite exits 77, not 0 ({rc_main})")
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

    base = [udp_f("203.0.113.9", 9999, b"x", ts=2.5)]
    for name, magic, endian, nano in (("LE micro", 0xA1B2C3D4, "<", False), ("BE micro", 0xA1B2C3D4, ">", False),
                                      ("LE nano", 0xA1B23C4D, "<", True), ("BE nano", 0xA1B23C4D, ">", True)):
        obs = pcap.parse(pc(base, magic, endian, nano))
        check(len(obs.packets) == 1 and abs(obs.packets[0].ts - (T0 + 2.5)) < 1e-3 and not obs.problems(),
              f"pcap {name}: timestamp decoded to {obs.packets[0].ts if obs.packets else None} (want {T0 + 2.5})")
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
    check(len(obs.packets) == 1 and obs.packets[0].dst == "203.0.113.9" and not obs.undecoded,
          f"QinQ 0x88A8 (S-tag) then 0x8100 (C-tag): both tags are skipped and the inner packet decoded ({len(obs.packets)}, {obs.undecoded})")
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


def test_decoder_residuals() -> None:
    """Mutations the first D3 pass left alive: each asserts the production decoder's exact output."""
    # IPv4 total-length bound: Ethernet padding after the IP datagram is not payload
    pkt = tp.ipv4(tp.udp(b"x", dport=9999), 17, dst="203.0.113.9")
    padded = tp.eth(pkt + b"\x00" * 20, 0x0800)
    obs = pcap.parse(pcap_bytes([(T0 + 2.0, padded)]))
    check(len(obs.packets) == 1 and obs.packets[0].payload == b"x", f"IPv4 total length bounds the payload (Ethernet padding is not data): {obs.packets[0].payload!r}")
    # records the reader must refuse rather than guess at
    hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    big = hdr + struct.pack("<IIII", 1, 0, 0x50000, 0x50000) + b"\x00" * 0x50000
    obs = pcap.parse(big)
    check(obs.corrupt_tail_bytes > 0 and obs.records == 0, f"a record claiming caplen 0x50000 is a partial-record tail, not a packet ({obs.corrupt_tail_bytes})")
    lie = hdr + struct.pack("<IIII", 1, 0, 60, 10) + b"\x00" * 60
    obs = pcap.parse(lie)
    check(obs.corrupt_tail_bytes > 0 and obs.records == 0, f"a record whose original length is below its captured length is refused ({obs.corrupt_tail_bytes})")
    # short / malformed headers are REPORTED, never silently dropped
    bad_ip = tp.eth(b"\x45" + b"\x00" * 5, 0x0800)
    obs = pcap.parse(pcap_bytes([(T0 + 2.0, bad_ip)]))
    check(any("malformed IP header" in k for k in obs.undecoded), f"a truncated IPv4 header is reported ({obs.undecoded})")
    short_tcp = tp.eth(tp.ipv4(b"\x00" * 10, 6, dst="203.0.113.9"), 0x0800)
    obs = pcap.parse(pcap_bytes([(T0 + 2.0, short_tcp)]))
    check(any("TCP segment shorter" in k for k in obs.undecoded), f"a TCP segment shorter than its header is reported ({obs.undecoded})")
    short_udp = tp.eth(tp.ipv4(b"\x00" * 4, 17, dst="203.0.113.9"), 0x0800)
    obs = pcap.parse(pcap_bytes([(T0 + 2.0, short_udp)]))
    check(any("UDP datagram shorter" in k for k in obs.undecoded), f"a UDP datagram shorter than its header is reported ({obs.undecoded})")
    # SNI is recorded lower-cased, per connection and per endpoint
    hello = tp.tls_client_hello("Incoming.Telemetry.Mozilla.ORG")
    obs = pcap.parse(pcap_bytes(conn("203.0.113.9", hello)))
    fl = pcap.to_flows(obs, own_addresses=["10.0.0.2"])
    check([f["host"] for f in fl] == ["incoming.telemetry.mozilla.org"], f"the SNI is lower-cased in the flow ({[f['host'] for f in fl]})")
    check(obs.sni_conn.get(("10.0.0.2", 50001, "203.0.113.9", 443)) == {"incoming.telemetry.mozilla.org"}
          and obs.sni.get(("203.0.113.9", 443)) == {"incoming.telemetry.mozilla.org"},
          "the SNI is recorded per connection (sni_conn) and per endpoint (sni)")
    # a subject UDP datagram FROM port 53 is a DNS-shaped flow
    fl = pcap.to_flows(pcap.parse(pcap_bytes([udp_f("203.0.113.9", 9999, b"x", sport=53, ts=2.0)])), own_addresses=["10.0.0.2"])
    check(len(fl) == 1 and fl[0]["is_dns"] and fl[0]["proto"] == "dns", f"traffic from the subject's port 53 is DNS-shaped ({fl and (fl[0]['proto'], fl[0]['is_dns'])})")
    # own -> own is NOT 'inbound': the destination is judged
    fl, loc = pcap.to_flows(pcap.parse(pcap_bytes([udp_f("10.0.0.3", 9999, b"x", ts=2.0)])),
                            own_addresses=["10.0.0.2", "10.0.0.3"], return_local=True)
    check(len(fl) == 1 and not loc, f"a datagram between two of the subject's own addresses is judged, not set aside as inbound ({len(fl)}, {loc})")
    # a duplicate SYN-ACK is NOT a new connection
    dup = handshake("203.0.113.9", 443, 50050) + [seg("203.0.113.9", 443, 50050, PSH, tp.tls_client_hello(TEL), seq=1000, ts=2.05),
                                                  seg("203.0.113.9", 443, 50050, SYNACK, seq=5000, ts=2.06, remote=True),
                                                  seg("203.0.113.9", 443, 50050, ACK, seq=1100, ts=2.07)]
    cs = pcap.build_connections(pcap.parse(pcap_bytes(dup)).packets, own=["10.0.0.2"])
    check(len(cs) == 1, f"a retransmitted SYN-ACK stays in the same connection ({len(cs)})")

    # first packet not a SYN -> midstream
    cs = pcap.build_connections(pcap.parse(pcap_bytes([seg("203.0.113.9", 443, 50060, ACK, ts=2.0)])).packets, own=["10.0.0.2"])
    check(len(cs) == 1 and cs[0].midstream, "a connection whose first packet is not a SYN is flagged midstream")
    cs = pcap.build_connections(pcap.parse(pcap_bytes([seg("203.0.113.9", 443, 50061, SYN, ts=2.0)])).packets, own=["10.0.0.2"])
    check(len(cs) == 1 and not cs[0].midstream, "a connection opened by a SYN is not midstream")
    # a subject datagram that is a DNS RESPONSE sent to a resolver port is not a query
    resp = struct.pack("!HHHHHH", 0x2222, 0x8180, 1, 0, 0, 0) + tp.dns_name(TEL) + struct.pack("!HH", 1, 1)
    obs = pcap.parse(pcap_bytes([udp_f("8.8.8.8", 53, resp, ts=2.0)]))
    check(obs.dns_queries == [], f"a response-flagged datagram to port 53 is not recorded as a query ({obs.dns_queries})")
    # a reserved label type (0x80) with room to spare is malformed, not a 128-character name
    qn = b"\x80" + b"a" * 128 + b"\x00"
    msg = struct.pack("!HHHHHH", 0x3333, 0x0100, 1, 0, 0, 0) + qn + struct.pack("!HH", 1, 1)
    obs = pcap.parse(pcap_bytes([udp_f("8.8.8.8", 53, msg, ts=2.0)]))
    check(any("malformed DNS" in k for k in obs.undecoded) and obs.dns_queries == [],
          f"a reserved DNS label type is malformed even when the bytes would parse as a long label ({obs.undecoded}, {obs.dns_queries})")
    # ICMP to two destinations is two conversations
    def icmp(dst, ts):
        return (T0 + ts, tp.eth(tp.ipv4(b"\x08\x00\x00\x00" + b"X" * 8, 1, dst=dst), 0x0800))
    fl = pcap.to_flows(pcap.parse(pcap_bytes([icmp("203.0.113.9", 2.0), icmp("198.51.100.4", 2.1)])), own_addresses=["10.0.0.2"])
    check(sorted(f["addr"] for f in fl) == ["198.51.100.4", "203.0.113.9"], f"ICMP to two destinations yields two judged flows ({[f['addr'] for f in fl]})")
    # two hello segments with the SAME sequence number but different names: BOTH names are judged
    h1, h2 = tp.tls_client_hello(SETTINGS), tp.tls_client_hello(TEL)
    fr = handshake("203.0.113.9", 443, 50062) + [seg("203.0.113.9", 443, 50062, PSH, h1, seq=1000, ts=2.05),
                                                 seg("203.0.113.9", 443, 50062, PSH, h2, seq=1000, ts=2.06)]
    fl = pcap.to_flows(pcap.parse(pcap_bytes(fr)), own_addresses=["10.0.0.2"])
    check(sorted(f["host"] for f in fl) == sorted([SETTINGS, TEL]),
          f"conflicting overlapping hello segments cannot hide a name: every one is judged ({[f['host'] for f in fl]})")


def test_new_code_pins() -> None:
    """Pins for the reorientation, reassembly, TCP options and QUIC-shape code added in D3."""
    hello = tp.tls_client_hello(TEL)
    quad9 = tp.tls_client_hello("dns.quad9.net")
    # a tuple seen ONLY from the remote (stray ACK / RST) is set aside, not a subject flow
    r = run([seg("203.0.113.9", 443, 50070, ACK, ts=2.0, remote=True), seg("203.0.113.9", 443, 50071, RST, ts=2.1, remote=True)])
    check(r["verdict"] == "PASS" and r["observed_flows"] == 0 and r["local_flows_excluded"] >= 1,
          f"remote-only stray ACK/RST is recorded as set aside, never a FAIL ({r['verdict']}, {r['local_flows_excluded']})")
    # remote SYN, subject SYN-ACK (a real server), then the subject sends a ClientHello: it acted as a client too
    fr = [seg("203.0.113.9", 443, 50072, SYN, seq=1, ts=2.0, remote=True), seg("203.0.113.9", 443, 50072, SYNACK, seq=9, ts=2.01),
          seg("203.0.113.9", 443, 50072, PSH, hello, seq=10, ts=2.02)]
    r = run(fr)
    check(r["verdict"] == "FAIL" and any(b[0] == "prohibited" for b in bad(r)),
          f"a subject ClientHello on a connection it answered as a server is still judged ({r['verdict']}, {bad(r)})")
    # after re-orientation the flow's payload class is the SUBJECT's own bytes
    fl = pcap.to_flows(pcap.parse(pcap_bytes([seg("203.0.113.9", 443, 50073, ACK, ts=2.0, remote=True),
                                              seg("203.0.113.9", 443, 50073, PSH, b"EXFIL" * 30, seq=5, ts=2.1)])), own_addresses=["10.0.0.2"])
    check(len(fl) == 1 and fl[0]["payload_class"] == "opaque", f"re-oriented flow carries the subject's payload class ({fl and fl[0]['payload_class']})")
    # reassembly: a GAP stops the stream (the hello is then unreadable), overlap is trimmed
    p1, p2 = quad9[:30], quad9[30:]
    r = run(handshake("9.9.9.9", 443, 50074) + [seg("9.9.9.9", 443, 50074, PSH, p1, seq=1000, ts=2.05),
                                                seg("9.9.9.9", 443, 50074, PSH, p2, seq=1000 + 30 + 100, ts=2.06)])
    check(r["verdict"] == "FAIL", f"a hello with a 100-byte hole in the captured stream is not read across the hole ({r['verdict']}, {bad(r)})")
    r = run(handshake("9.9.9.9", 443, 50075) + [seg("9.9.9.9", 443, 50075, PSH, quad9[:30], seq=1000, ts=2.05),
                                                seg("9.9.9.9", 443, 50075, PSH, quad9[20:], seq=1020, ts=2.06)])
    check(r["verdict"] == "PASS", f"overlapping (retransmitted) hello segments are joined without duplicating bytes ({r['verdict']}, {bad(r)})")
    # TCP options: EOL followed by non-zero bytes, an unknown kind, a known kind with the wrong length
    for label, opts in (("EOL then hidden bytes", b"\x00" + b"\x16\x03\x01\x00\x30\x01\x00\x00"),
                        ("unknown option kind 99", b"\x63\x04ab"),
                        ("MSS with length 3", b"\x02\x03a\x01"),
                        ("option running past the area", b"\x08\x0a\x00\x00")):
        fr = handshake("9.9.9.9", 443, 50076) + [seg("9.9.9.9", 443, 50076, PSH, quad9, seq=1000, ts=2.05, opts=opts)]
        r = run(fr)
        check(r["verdict"] == "FAIL" and any("TCP options" in x for x in r["capture_problems"]),
              f"TCP options '{label}' are refused as hiding data ({r['verdict']}, {r['capture_problems'][:1]})")
    for label, opts in (("MSS + SACK-perm + TS + WS", b"\x02\x04\x05\xb4\x04\x02\x08\x0a" + b"\x00" * 8 + b"\x01\x03\x03\x07"),
                        ("EOL then zero padding", b"\x01\x01\x01\x00")):
        r = run(handshake("9.9.9.9", 443, 50077) + [seg("9.9.9.9", 443, 50077, PSH, quad9, seq=1000, ts=2.05, opts=opts)])
        check(r["verdict"] == "PASS", f"(control) well-formed TCP options '{label}' pass ({r['verdict']}, {r['capture_problems'][:1]})")
    # QUIC Initial shape
    q = pcap._quic_initial_shape
    good = quic_initial()
    check(q(good), "(control) a v1 Initial-shaped datagram is accepted")
    v2 = bytearray(good)
    v2[0] = 0xD0
    v2[1:5] = struct.pack("!I", 0x6B3343CF)
    check(q(bytes(v2)), "(control) a QUIC v2 Initial (type 1) is accepted")
    check(not q(good[:1199]), "a datagram under 1200 bytes is not an Initial")
    check(not q(quic_initial(total=1100)), "a self-consistent datagram under 1200 bytes is not an Initial")
    check(q(quic_initial(total=1200)), "(control) exactly 1200 bytes is accepted")
    check(not q(quic_initial(dcid=b"\x01" * 21)), "a self-consistent Initial with a 21-byte destination connection id is refused")
    check(q(quic_initial(dcid=b"\x01" * 20)), "(control) a 20-byte destination connection id is accepted")
    v3 = bytearray(good)
    v3[0] = 0xD0
    v3[1:5] = struct.pack("!I", 3)
    check(not q(bytes(v3)), "an unknown version whose type bits look like v2's Initial is not an Initial")
    check(not q(bytes([0x40]) + good[1:]), "a short-header first byte is not an Initial")
    check(not q(bytes([0x80]) + good[1:]), "a first byte without the fixed bit is not an Initial")
    z = bytearray(good)
    z[1:5] = b"\x00\x00\x00\x00"
    check(not q(bytes(z)), "version 0 (negotiation) is not an Initial")
    z[1:5] = struct.pack("!I", 2)
    check(not q(bytes(z)), "an unknown version is not an Initial")
    z = bytearray(good)
    z[0] = 0xE0          # Handshake type
    check(not q(bytes(z)), "a v1 long-header packet of the wrong type is not an Initial")
    z = bytearray(good)
    z[0] = 0xD0          # v1 with the v2 Initial type bits
    check(not q(bytes(z)), "v1 with Initial type bits of v2 is not an Initial")
    z = bytearray(good)
    z[5] = 21
    check(not q(bytes(z)), "a destination connection id longer than 20 bytes is not an Initial")
    z = bytearray(good)
    z[6 + 8] = 21        # source connection id length
    check(not q(bytes(z)), "a source connection id longer than 20 bytes is not an Initial")
    z = bytearray(good)
    z[6 + 8 + 1 + 1:6 + 8 + 1 + 3] = struct.pack("!H", 0x4000 | 5000)   # claimed length beyond the datagram
    check(not q(bytes(z)), "a length field running past the datagram is not an Initial")
    z = bytearray(good)
    z[6 + 8 + 1 + 1:6 + 8 + 1 + 3] = struct.pack("!H", 0x4000 | 3)      # length too small to be an Initial
    check(not q(bytes(z)), "an implausibly small length field is not an Initial")
    # a nameless flow is allowed only through an address the rule pins
    f = {"proto": "https", "host": "", "addr": "203.0.113.9", "port": 443, "ipv6": False, "is_dns": False,
         "mode": "normal", "via_proxy": False, "user_initiated": False, "doh_down": False, "bypasses_route": False,
         "payload_class": "none"}
    check(observer.classify_flow(f, POLICY) == "unattributed", "a nameless flow to an address no rule pins is unattributed")
    check(observer.classify_flow(dict(f, addr="9.9.9.9"), POLICY) == "allowed", "(control) a nameless handshake to a pinned address is allowed")
    # evaluate_control requires the loopback probe
    pf = [udp_f("8.8.8.8", 53, tp.dns_query("l.example.net"), ts=1.0), udp_f("9.9.9.9", 53, tp.dns_query("l.example.net"), ts=1.1, sport=40001),
          udp_f("198.51.100.7", 9, b"leak", ts=1.2), tcp_f("1.1.1.1", 80, 40002, PSH, b"GET / HTTP/1.0\r\n\r\n", ts=1.3),
          (T0 + 1.4, tp.eth(tp.ipv6(tp.tcp(b"", sport=40003, dport=80), 6), 0x86DD))]
    res = harness.evaluate_control(mk_info(td, pf, name="ctl-nolo.pcap", stdout="ipv6-default-route=yes\nnegative-control-done\n"))
    check(not res["ok"] and "loopback-UDP" in res["missing"], f"evaluate_control: every probe but loopback seen -> blind to loopback ({res['missing']})")
    # result contract: an installed-candidate PASS needs BOTH a candidate hash in identity and a hashed log
    rc = v.rc
    base = {"id": "a", "status": "PASS", "required": True, "evidence_kind": "installed-candidate", "command": "x",
            "assertions": {"executed": 1, "passed": 1, "failed": 0}, "prerequisite": {"missing": [], "reason": ""}, "reason": ""}
    for label, ident, refs in (("identity without a hash key", {"note": "x"}, [{"path": "l", "sha256": "b" * 64}]),
                               ("a hash but no hashed log", {"candidate_sha256": "a" * 64}, [{"path": "l", "sha256": None}]),
                               ("an empty hash value", {"candidate_sha256": ""}, [{"path": "l", "sha256": "b" * 64}])):
        d = {"contract": rc.CONTRACT, "controls": [dict(base, identity=ident, log_refs=refs)],
             "counts": {"executed": 1, "passed": 1, "failed": 0, "blocked": 0, "skipped": 0, "controls": 1}, "exit_code": 0, "status": "PASS"}
        try:
            rc.validate(d)
            ok = False
        except rc.ContractError:
            ok = True
        check(ok, f"contract: installed-candidate PASS with {label} is refused")
    # a required control reported as SKIP is not a substitute for the expected PASS
    rs = rc.ResultSet(expected=["only"])
    check(rs.to_dict()["controls"][0]["status"] == "BLOCKED" and rs.to_dict()["exit_code"] == 77,
          "an expected required control that never reports is a BLOCKED control (not SKIP, not absent)")


def main() -> int:
    for t in (test_direction, test_allow_binding, test_loopback, test_completeness_and_canary, test_loopback_accounting,
              test_observer_exits, test_contract, test_decoders, test_decoder_residuals, test_new_code_pins):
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
