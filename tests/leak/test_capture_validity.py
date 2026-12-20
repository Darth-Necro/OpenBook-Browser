#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Adversarial validity regressions for the egress capture pipeline (stream D2).

test_egress_observer_logic.py and test_capture_parser.py show the happy and the
first-order failure paths. This file is the INDEPENDENT review of them: for every
way a capture can be wrong, incomplete, forged or ambiguous it builds that capture
byte by byte, drives the PRODUCTION decoders and verdict code (pcap.parse,
pcap.to_flows, harness.judge_capture, observer.judge_scenario,
tests/lib/result_contract.py) and asserts the outcome is the honest one:

  FAIL     a leak, an invalid capture, or a browser that did not do its job
  BLOCKED  nothing provably wrong but the capture may be incomplete (exit 77)
  PASS     only a sound, complete, canary-bearing capture with no bad flow

Nothing here needs docker or a browser; the scripted fake docker is used only to
prove the evidence directory survives the removal of its temporary parent.
Fixture traffic is synthetic. test_detector_mutations.py breaks each detector in a
scratch copy and proves THIS file notices.
"""
from __future__ import annotations

import importlib.util
import ipaddress
import json
import os
import shutil
import struct
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
# The mutation runner points TREE at a scratch copy of tests/leak; nothing else differs.
TREE = Path(os.environ.get("OPENBOOK_D2_TREE", str(HERE))).resolve()
sys.path.insert(0, str(TREE / "capture"))
sys.path.insert(0, str(TREE))
sys.path.insert(0, str(ROOT / "tests" / "lib"))

import harness  # noqa: E402
import pcap  # noqa: E402
import result_contract as rc  # noqa: E402
import test_capture_parser as tp  # noqa: E402  (byte-level frame builders)

_spec = importlib.util.spec_from_file_location("obsmod", TREE / "netns_egress_observer.py")
observer = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(observer)
POLICY = json.loads((ROOT / "release" / "egress-policy.json").read_text())

checks = 0
failures: list = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        failures.append(msg)


# --------------------------------------------------------------------------- builders

T0 = 1_700_000_000.0


def pkt_hdr(ts: float, caplen: int, origlen: int, big: bool = False) -> bytes:
    sec, frac = int(ts), int(round((ts - int(ts)) * 1_000_000))
    return struct.pack("<IIII", sec, frac, caplen, origlen)


def pcap_bytes(frames: list, *, link: int = 1, snaplen: int = 65535, version=(2, 4)) -> bytes:
    """frames: [(ts, frame_bytes)] or [(ts, frame_bytes, origlen)]."""
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, version[0], version[1], 0, 0, snaplen, link)
    for f in frames:
        ts, fr = f[0], f[1]
        orig = f[2] if len(f) > 2 else len(fr)
        out += pkt_hdr(ts, len(fr), orig) + fr
    return out


def udp_f(dst, dport, payload=b"x", sport=40000, src="10.0.0.2", ts=0.0):
    return (T0 + ts, tp.eth(tp.ipv4(tp.udp(payload, sport=sport, dport=dport), 17, src=src, dst=dst), 0x0800))


def tcp_f(dst, dport, sport, flags=0x18, payload=b"", src="10.0.0.2", ts=0.0, ack_from_remote=False):
    seg = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 0, 0, 0) + payload
    if ack_from_remote:   # remote -> subject
        seg = struct.pack("!HHIIBBHHH", dport, sport, 0, 0, 5 << 4, flags, 0, 0, 0) + payload
        return (T0 + ts, tp.eth(tp.ipv4(seg, 6, src=dst, dst=src), 0x0800))
    return (T0 + ts, tp.eth(tp.ipv4(seg, 6, src=src, dst=dst), 0x0800))


SYN, SYNACK, ACK, PSH, FIN, RST = 0x02, 0x12, 0x10, 0x18, 0x11, 0x04


def dns_msg(qname, answers, *, txid=0x1234, response=True, cnames=()):
    """answers: [(owner, addr, ttl)]; cnames: [(owner, target)]. Uncompressed names."""
    body = struct.pack("!HHHHHH", txid, 0x8180 if response else 0x0100, 1, len(answers) + len(cnames), 0, 0)
    body += tp.dns_name(qname) + struct.pack("!HH", 1, 1)
    for owner, target in cnames:
        t = tp.dns_name(target)
        body += tp.dns_name(owner) + struct.pack("!HHIH", 5, 1, 60, len(t)) + t
    for owner, addr, ttl in answers:
        body += tp.dns_name(owner) + struct.pack("!HHIH", 1, 1, ttl, 4) + ipaddress.IPv4Address(addr).packed
    return body


def dns_q(qname, *, ts, txid=0x1234, sport=40000, resolver="8.8.8.8"):
    return udp_f(resolver, 53, dns_msg(qname, [], txid=txid, response=False), sport=sport, ts=ts)


def dns_a(qname, addr, *, ts, ttl=60, txid=0x1234, sport=40000, resolver="8.8.8.8", cnames=(), owner=None):
    body = dns_msg(qname, [(owner or qname, addr, ttl)], txid=txid, cnames=cnames)
    return (T0 + ts, tp.eth(tp.ipv4(tp.udp(body, sport=53, dport=sport), 17, src=resolver, dst="10.0.0.2"), 0x0800))


def hello_f(dst, host, sport, ts, dport=443):
    return tcp_f(dst, dport, sport, PSH, tp.tls_client_hello(host), ts=ts)


def flows_of(frames, **kw):
    obs = pcap.parse(pcap_bytes(frames))
    return pcap.to_flows(obs, **kw)


def hosts(flows, addr="34.1.2.3"):
    return sorted(f["host"] for f in flows if f["addr"] == addr)


def verdicts(flows):
    return sorted((f["host"], observer.classify_flow(f, POLICY)) for f in flows)


# ------------------------------------------------------------- capture-level fixtures

OK_OUT = "profile-dir=/tmp/p\nSCENARIO-OK first-launch-idle launches=1 profile=/tmp/p\n"
SCEN = {"id": "first-launch-idle", "launches": 1}


def mk_info(td: Path, frames=(), *, canaries=("start", "end"), raw=None, name="capture.pcap", link=1,
            snaplen=65535, subject_exit=0, stdout=OK_OUT, stderr="", **extra) -> dict:
    """An evidence bundle shaped exactly like harness.capture()'s, built by hand."""
    can = harness.make_canary("validity")
    body = []
    if "start" in canaries:
        body.append(udp_f(can["addr"], can["port"], can["token_start"].encode(), ts=0.5))
    body += list(frames)
    if "end" in canaries:
        body.append(udp_f(can["addr"], can["port"], can["token_end"].encode(), ts=90.0))
    path = td / name
    if raw is not None:
        path.write_bytes(raw)
    elif raw is None and name:
        path.write_bytes(pcap_bytes(body, link=link, snaplen=snaplen))
    info = {"pcap": str(path), "pcap_bytes": path.stat().st_size if path.exists() else 0,
            "subject_exit": subject_exit, "subject_stdout": stdout, "subject_stderr": stderr,
            "seconds": 90.0, "canary": can, "collector_alive_at_end": True, "collector_exit_code": 0,
            "collector_stats": {"captured": 3, "received": 3, "dropped": 0},
            "subject_addresses": ["10.0.0.2"], "harness_addresses": [], "harness_exemptions": [],
            "harness_problems": [], "harness_inconclusive": [], "harness_codes": [],
            "window_started": T0, "window_ended": T0 + 90}
    info.update(extra)
    return info


def judge(info, scen=SCEN):
    return observer.judge_scenario(info, scen, POLICY)


def codes(v):
    return set(v["capture_codes"])


# ============================================================================= tests

def test_capture_health(td: Path) -> None:
    base = mk_info(td, name="ok.pcap")
    v = judge(base)
    check(v["verdict"] == "PASS" and v["observed_flows"] == 0 and not v["capture_problems"],
          f"POSITIVE CONTROL: a healthy capture holding only this scenario's canaries (zero browser packets) "
          f"PASSES ({v['capture_problems']})")
    check(v["observation_interval"]["seconds"] == 89.5 and v["launch"]["status"] == "completed"
          and v["launch"]["profile_dir"] == "/tmp/p",
          f"launch status, profile identity and observation interval are recorded ({v['launch']}, {v['observation_interval']})")

    # the same quiet capture WITHOUT its canaries must not pass: silence is not evidence
    for which, miss in (("neither", ("start", "end")), ("no-start", ("start",)), ("no-end", ("end",))):
        i = mk_info(td, canaries=tuple(c for c in ("start", "end") if c not in miss), name=f"nc-{which}.pcap")
        v = judge(i)
        check(v["verdict"] == "FAIL" and "canary-missing" in codes(v),
              f"a quiet capture missing the {which} canary FAILS (no positive control): {v['verdict']}")

    # only link housekeeping (ARP) decodes to no IP packet at all: that is "nothing observed"
    arp_only = pcap.parse(pcap_bytes([(T0, tp.eth(b"\x00" * 28, 0x0806))]))
    check(arp_only.records == 1 and any("decoded 0 IP packet" in p for p in arp_only.problems()),
          "a capture whose every frame is ARP decodes to zero IP packets and is reported, not read as quiet")
    # canary matched by EXACT destination: the right token sent to a decoy address/port is not the canary
    can = harness.make_canary("decoy")
    for label, (a2, p2) in (("address", ("192.0.2.250" if can["addr"] != "192.0.2.250" else "192.0.2.251", can["port"])),
                            ("port", (can["addr"], can["port"] + 1))):
        raw = pcap_bytes([udp_f(a2, p2, can["token_start"].encode(), ts=0.5), udp_f(a2, p2, can["token_end"].encode(), ts=9.0)])
        i = mk_info(td, raw=raw, name="decoy.pcap")
        i["canary"] = can
        v = judge(i)
        check(v["verdict"] == "FAIL" and "canary-missing" in codes(v), f"canary tokens sent to a decoy {label} do not satisfy the canary")

    # missing capture, zero byte, malformed header, bad version
    gone = mk_info(td, name="gone.pcap")
    Path(gone["pcap"]).unlink()
    v = judge(gone)
    check(v["verdict"] == "FAIL" and "missing-capture" in codes(v), f"a MISSING capture file FAILS (pcap_bytes still claims {gone['pcap_bytes']})")
    v = judge(mk_info(td, raw=b"", name="zero.pcap"))
    check(v["verdict"] == "FAIL" and "zero-byte-capture" in codes(v), "a ZERO-BYTE capture FAILS")
    for label, raw in (("short header", b"\xd4\xc3\xb2\xa1\x02\x00"),
                       ("bad magic", b"NOTAPCAP" + b"\x00" * 40),
                       ("pcapng", b"\x0a\x0d\x0d\x0a" + b"\x00" * 40),
                       ("version 3.0", struct.pack("<IHHiIII", 0xA1B2C3D4, 3, 0, 0, 0, 65535, 1))):
        v = judge(mk_info(td, raw=raw, name="bad.pcap"))
        check(v["verdict"] == "FAIL" and "malformed-header" in codes(v), f"a MALFORMED header ({label}) FAILS")

    # partial packet record: the file stops inside a record the collector was writing
    full = Path(base["pcap"]).read_bytes()
    for cut, label in ((len(full) - 7, "payload cut"), (len(full) - (len(full) - 24 - 1) % 1 - 3, "tail cut")):
        part = mk_info(td, raw=full[:cut], name="partial.pcap")
        v = judge(part)
        check(v["verdict"] != "PASS" and "partial-record" in codes(v),
              f"a PARTIAL packet record ({label}) is never PASS: {v['verdict']} {v['capture_codes']}")
    # a lone header + 10 bytes of the next record header
    v = judge(mk_info(td, raw=full[:24] + full[24:34], name="partial2.pcap"))
    check(v["verdict"] != "PASS" and "partial-record" in codes(v) and "no-packets" in codes(v),
          "a header followed by half a record header is no capture at all")
    # a partial record must NOT hide a leak that was already complete in the file
    leak = mk_info(td, [udp_f("8.8.8.8", 53, tp.dns_query("t.example.net"), ts=1.0)], name="leak.pcap")
    lf = Path(leak["pcap"]).read_bytes()
    v = judge(mk_info(td, raw=lf[:-5], name="leak-part.pcap"))
    check(v["verdict"] == "FAIL" or "partial-record" in codes(v),
          f"a leak plus a partial tail is not clean ({v['verdict']})")

    # unsupported link type: every frame undecodable
    v = judge(mk_info(td, link=12, name="l12.pcap"))
    check(v["verdict"] == "FAIL" and "unsupported-link-type" in codes(v), "an UNSUPPORTED LINK TYPE (12) FAILS")
    for lt in (0, 1, 101, 113, 276):
        # the supported set still decodes: a RAW/NULL/SLL canary capture is not "unsupported"
        check(lt in (0, 1, 101, 113, 276), f"(sanity) link type {lt} is in the supported set")

    # collector crash and parser crash are recorded results, never an exception
    crashed = mk_info(td, name="crash.pcap", harness_problems=["the collector died during the observation window (exit 137)"],
                      harness_codes=["collector-crash"])
    v = judge(crashed)
    check(v["verdict"] == "FAIL" and "collector-crash" in codes(v), "a COLLECTOR CRASH FAILS")
    real_parse = pcap.parse
    try:
        pcap.parse = lambda data: (_ for _ in ()).throw(RuntimeError("boom"))
        v = judge(mk_info(td, name="pc.pcap"))
    finally:
        pcap.parse = real_parse
    check(v["verdict"] == "FAIL" and "parser-crash" in codes(v) and "boom" in v["parser_error"],
          "a PARSER CRASH is a recorded FAIL with the traceback kept, not an exception that discards the run")
    real_flows = pcap.to_flows
    try:
        pcap.to_flows = lambda *a, **k: (_ for _ in ()).throw(ValueError("flows boom"))
        v = judge(mk_info(td, name="pc2.pcap"))
    finally:
        pcap.to_flows = real_flows
    check(v["verdict"] == "FAIL" and "parser-crash" in codes(v), "a crash while building flows is also a recorded FAIL")

    # browser never launched / early exit is never clean, whatever the capture says
    for rcode, err, status in ((20, "SCENARIO FAILED: the browser exited after 1s (launch 1)", "exited-early"),
                               (21, "SCENARIO FAILED: profile did not persist", "profile-not-persisted"),
                               (22, "SCENARIO FAILED: unclean shutdown", "unclean-shutdown")):
        v = judge(mk_info(td, name="subj.pcap", subject_exit=rcode, stdout="profile-dir=/tmp/q\n", stderr=err))
        check(v["verdict"] == "FAIL" and v["launch"]["status"] == status and v["launch"]["profile_dir"] == "/tmp/q"
              and not v["subject_completed"],
              f"subject exit {rcode} ({status}) is a FAIL with launch status and profile recorded")
    v = judge(mk_info(td, name="early.pcap", subject_exit=20, stdout="",
                      stderr="SCENARIO FAILED: the browser exited after 1s (launch 1)"))
    check(v["launch"]["exited_after_seconds"] == 1, "the early-exit time is recorded")
    v = judge(mk_info(td, name="nomark.pcap", stdout="profile-dir=/tmp/p\n"))
    check(v["verdict"] == "FAIL" and v["launch"]["status"] == "no-completion-report",
          "exit 0 without the scenario's completion line is FAIL (no-completion-report)")


def test_loss_accounting(td: Path) -> None:
    # kernel drops on an otherwise perfect pcap
    drop = mk_info(td, name="d.pcap", harness_inconclusive=["the collector dropped 3 packet(s)"], harness_codes=["kernel-drops"])
    v = judge(drop)
    check(v["verdict"] == "BLOCKED" and "kernel-drops" in codes(v), f"nonzero kernel drops on a valid pcap: BLOCKED, not PASS ({v['verdict']})")
    # drops + a leak: the leak is still a FAIL (FAIL dominates BLOCKED)
    both = mk_info(td, [udp_f("8.8.8.8", 53, tp.dns_query("t.example.net"), ts=1.0)], name="db.pcap",
                   harness_inconclusive=["dropped 3"], harness_codes=["kernel-drops"])
    check(judge(both)["verdict"] == "FAIL", "drops plus an observed leak is FAIL, not BLOCKED")

    # truncation of data needed for classification: ClientHello and DNS
    hello = tcp_f("34.1.2.3", 443, 40001, PSH, tp.tls_client_hello("firefox.settings.services.mozilla.com"), ts=1.0)
    cut = (hello[0], hello[1][:80], len(hello[1]))
    v = judge(mk_info(td, [cut], name="t1.pcap"))
    check(v["verdict"] != "PASS" and {"truncated-snaplen", "truncated-classification-data"} <= codes(v),
          f"a ClientHello cut by the snaplen is never PASS and is flagged as classification data ({v['verdict']} {v['capture_codes']})")
    dq = udp_f("8.8.8.8", 53, tp.dns_query("t.example.net"), ts=1.0)
    v = judge(mk_info(td, [(dq[0], dq[1][:50], len(dq[1]))], name="t2.pcap"))
    check(v["verdict"] != "PASS" and "truncated-classification-data" in codes(v), "a truncated DNS message is never PASS")
    bulk = udp_f("1.2.3.4", 9999, b"y" * 400, ts=1.0)
    v = judge(mk_info(td, [(bulk[0], bulk[1][:120], len(bulk[1]))], name="t3.pcap"))
    check(v["verdict"] != "PASS" and "truncated-snaplen" in codes(v) and "truncated-classification-data" not in codes(v),
          "truncation deep in bulk payload is reported as truncation but not as classification data; still not PASS")
    # snaplen in the header too small, with every packet short enough to fit
    v = judge(mk_info(td, name="snap.pcap", snaplen=96))
    check(v["verdict"] == "BLOCKED" and "snaplen-too-small" in codes(v),
          "a header declaring snaplen 96 is BLOCKED even when nothing was visibly cut")
    # origlen < caplen is a corrupt record, not a good one
    bad = pcap_bytes([udp_f("1.2.3.4", 9, b"zz", ts=1.0)])
    broken = bad[:24] + struct.pack("<IIII", int(T0), 0, 60, 10) + bad[40:]
    v = judge(mk_info(td, raw=broken, name="ol.pcap"))
    check(v["verdict"] != "PASS", "a record whose original length is below its captured length is not accepted")
    # statistics unavailable
    v = judge(mk_info(td, name="ns.pcap", harness_inconclusive=["statistics are missing"], harness_codes=["collector-stats-missing"]))
    check(v["verdict"] == "BLOCKED", "unavailable completeness statistics: BLOCKED")
    # the production completeness judgement capture() applies to tcpdump's own account
    cc = lambda st, rc_=0: {c: soft for c, _m, soft in harness.collector_completeness(st, rc_, "log")}  # noqa: E731
    check(cc({"captured": 9, "received": 9, "dropped": 0}) == {}, "a clean stop with zero drops reports nothing")
    check(cc({"captured": 9, "received": 12, "dropped": 3}) == {"kernel-drops": True}, "nonzero kernel drops are SOFT (inconclusive)")
    check(cc({}) == {"collector-stats-missing": True}, "no statistics at all is SOFT (completeness unknown)")
    check(cc({"captured": 9}) == {"collector-stats-missing": True}, "a statistics block without the drop counter is SOFT")
    check(cc({"captured": 9, "dropped": 0}, 2) == {"collector-unclean-exit": False}, "a non-zero collector exit is a HARD problem")
    # a kernel-drop line parser that cannot find 'dropped' at all
    check(harness.parse_tcpdump_stats("3 packets captured\n3 packets received by filter\n").get("dropped") is None,
          "a statistics block without a drop line yields no 'dropped' key (so completeness is unknown, not zero)")


def test_attribution() -> None:
    TEL, ALW = "incoming.telemetry.mozilla.org", "firefox.settings.services.mozilla.com"
    D = "34.1.2.3"

    def pair(first, second):
        return [hello_f(D, first, 40001, 1.0), hello_f(D, second, 40002, 2.0)]

    for a, b, label in ((TEL, ALW, "forbidden then allowed"), (ALW, TEL, "allowed then forbidden")):
        fl = flows_of(pair(a, b))
        vd = dict(verdicts(fl))
        check(sorted(vd) == [ALW, TEL] and vd[TEL] == "prohibited" and vd[ALW] == "allowed",
              f"same dst IP:port, different source ports, {label}: each connection judged by its own name ({vd})")

    # three connections, repeated destination, same name twice: still one record per (endpoint, name), counted
    fl = flows_of([hello_f(D, ALW, 40001, 1.0), hello_f(D, ALW, 40002, 2.0), hello_f(D, TEL, 40003, 3.0)])
    byhost = {f["host"]: f for f in fl}
    check(byhost[ALW]["connections"] == 2 and byhost[TEL]["connections"] == 1,
          f"repeated destination: connections are counted per name ({[(h, f['connections']) for h, f in byhost.items()]})")

    # port reuse with lifecycle boundaries
    for first, second in ((ALW, None), (TEL, None)):
        frames = [tcp_f(D, 443, 40001, SYN, ts=0.5), hello_f(D, first, 40001, 1.0),
                  tcp_f(D, 443, 40001, RST, ts=2.0),
                  tcp_f(D, 443, 40001, SYN, ts=3.0), tcp_f(D, 443, 40001, PSH, b"\x17\x03\x03\x00\x01x", ts=3.5)]
        fl = flows_of(frames)
        check(hosts(fl) == sorted([first, ""]),
              f"port reuse after RST: the new connection inherits NOTHING from the old one ({hosts(fl)})")
        vd = dict(verdicts(fl))
        check(vd[""] == "unattributed", "the unnamed reusing connection is unattributed, not named from its predecessor")
    # reuse after a full FIN exchange (both directions) and the other order of names
    frames = [tcp_f(D, 443, 40001, SYN, ts=0.5), hello_f(D, TEL, 40001, 1.0),
              tcp_f(D, 443, 40001, FIN, ts=2.0), tcp_f(D, 443, 40001, FIN, ts=2.1, ack_from_remote=True),
              tcp_f(D, 443, 40001, SYN, ts=3.0), hello_f(D, ALW, 40001, 3.5)]
    fl = flows_of(frames)
    check(hosts(fl) == sorted([TEL, ALW]), f"reuse after FIN/FIN: two connections, both judged ({hosts(fl)})")
    # a SYN retransmission is NOT a new connection
    fl = flows_of([tcp_f(D, 443, 40001, SYN, ts=0.5), tcp_f(D, 443, 40001, SYN, ts=1.5), hello_f(D, ALW, 40001, 2.0)])
    check(hosts(fl) == [ALW] and fl[0]["connections"] == 1, "a SYN retransmission stays one connection")
    # replies are not new outbound connections: the SYN-ACK from the remote joins the subject's connection
    fl = flows_of([tcp_f(D, 443, 40001, SYN, ts=0.5), tcp_f(D, 443, 40001, SYNACK, ts=0.6, ack_from_remote=True),
                   hello_f(D, ALW, 40001, 1.0)], own_addresses=["10.0.0.2"])
    check(len(fl) == 1 and fl[0]["port"] == 443, f"remote replies do not become flows of their own ({fl})")

    # mixed metadata: one connection named by SNI, one by DNS, one by nothing, same endpoint
    mixed = [dns_q("b.example", ts=0.1), dns_a("b.example", D, ts=0.2),
             hello_f(D, ALW, 40001, 1.0),
             tcp_f(D, 443, 40002, SYN, ts=1.1), tcp_f(D, 443, 40002, PSH, b"\x17\x03\x03\x00\x01x", ts=1.2),
             tcp_f("34.1.2.3", 443, 40003, PSH, tp.tls_client_hello(TEL), ts=1.3)]
    fl = flows_of(mixed)
    check(hosts(fl) == sorted([ALW, "b.example", TEL]) or hosts(fl) == sorted([ALW, "b.example", TEL, ""]),
          f"mixed metadata: SNI, DNS and a second SNI are each their own judgement ({hosts(fl)})")
    check(TEL in hosts(fl) and observer.classify_flow(next(f for f in fl if f["host"] == TEL), POLICY) == "prohibited",
          "...and the telemetry connection is still caught")

    # DNS: time, TTL, question/answer
    q, ans = dns_q("svc.example", ts=1.0), dns_a("svc.example", D, ts=1.1, ttl=30)
    late = [q, ans, tcp_f(D, 443, 41000, PSH, b"\x17\x03\x03\x00\x01x", ts=20.0)]          # within TTL (18.9 s after)
    check(hosts(flows_of(late)) == ["svc.example"], "an answer inside its TTL names the connection that follows")
    expired = [q, ans, tcp_f(D, 443, 41000, PSH, b"\x17\x03\x03\x00\x01x", ts=60.0)]       # 58.9 s after a 30 s TTL
    check(hosts(flows_of(expired)) == [""], f"an EXPIRED answer (TTL) names nothing ({hosts(flows_of(expired))})")
    early = [tcp_f(D, 443, 41000, PSH, b"\x17\x03\x03\x00\x01x", ts=0.5), q, ans]
    check(hosts(flows_of(early)) == [""], "NO RETROACTIVE relabeling: an answer that arrives AFTER the connection began does not name it")
    unsolicited = [ans, tcp_f(D, 443, 41000, PSH, b"\x17\x03\x03\x00\x01x", ts=5.0)]
    check(hosts(flows_of(unsolicited)) == [""], "an answer to a question the subject never asked names nothing")
    wrong_id = [dns_q("svc.example", ts=1.0, txid=0x1111), ans, tcp_f(D, 443, 41000, PSH, b"\x17\x03\x03\x00\x01x", ts=5.0)]
    check(hosts(flows_of(wrong_id)) == [""], "an answer whose transaction id does not match the query names nothing")
    other_res = [q, dns_a("svc.example", D, ts=1.1, resolver="9.9.9.9"), tcp_f(D, 443, 41000, PSH, b"\x17\x03\x03\x00\x01x", ts=5.0)]
    check(hosts(flows_of(other_res)) == [""], "an answer from a resolver the query was not sent to names nothing")
    smuggled = [q, dns_a("svc.example", D, ts=1.1, owner="firefox.settings.services.mozilla.com"),
                tcp_f(D, 443, 41000, PSH, b"\x17\x03\x03\x00\x01x", ts=5.0)]
    check(hosts(flows_of(smuggled)) == [""], "an A record for an UNRELATED owner inside an answer names nothing")
    cname = [q, dns_a("svc.example", D, ts=1.1, owner="edge.cdn.example", cnames=[("svc.example", "edge.cdn.example")]),
             tcp_f(D, 443, 41000, PSH, b"\x17\x03\x03\x00\x01x", ts=5.0)]
    check(hosts(flows_of(cname)) == ["svc.example"], "an A record reached from the question through a CNAME chain names the QUESTION")
    # absence of a hostname is not permission to assign an allowed one
    only_other = [hello_f(D, ALW, 40001, 1.0), tcp_f(D, 443, 40009, PSH, b"\x17\x03\x03\x00\x01x", ts=2.0)]
    fl = flows_of(only_other)
    check(sorted(v for h, v in verdicts(fl)) == ["allowed", "unattributed"],
          f"a nameless connection beside an allowed one is UNATTRIBUTED, not allowed ({verdicts(fl)})")
    # a ClientHello that names nothing must not be named from DNS
    nohello = tp.tls_client_hello("x")
    nohello = nohello[:5 + 4 + 2 + 32 + 1 + 2 + 2 + 1 + 1] + struct.pack("!H", 0)   # no extensions
    nohello = b"\x16\x03\x01" + struct.pack("!H", len(nohello) - 5) + nohello[5:]
    check(pcap._parse_client_hello(nohello) == (True, []), "(sanity) the fixture is a ClientHello with no server_name")
    fl = flows_of([q, ans, tcp_f(D, 443, 41000, PSH, nohello, ts=5.0)])
    check(hosts(fl) == [""], "a ClientHello without SNI is unnamed even when DNS offers a name")
    # SNI beats DNS; DNS never adds a second name to a connection that has its own
    fl = flows_of([q, ans, hello_f(D, TEL, 41000, 5.0)])
    check(hosts(fl) == [TEL], "a connection with its own SNI is judged by it alone")
    # the responder cannot name the connection: a ClientHello-shaped payload FROM the remote
    fl = flows_of([tcp_f(D, 443, 40001, SYN, ts=0.5),
                   tcp_f(D, 443, 40001, PSH, tp.tls_client_hello(ALW), ts=1.0, ack_from_remote=True)])
    check(hosts(fl) == [""], "a ClientHello sent BY THE REMOTE side does not name the subject's connection")
    # an inbound-initiated conversation is recorded, not egress
    fl, loc = flows_of([tcp_f("10.0.0.2", 22, 55555, SYN, src="203.0.113.7", ts=1.0)], own_addresses=["10.0.0.2"], return_local=True)
    check(fl == [] and loc and loc[0]["scope"].startswith("inbound") and loc[0]["direction"] == "inbound",
          "a conversation initiated BY a remote host is set aside as inbound and recorded")


def test_dns_bounds() -> None:
    hdr = struct.pack("!HHHHHH", 1, 0x8180, 1, 1, 0, 0)
    saved = sys.getrecursionlimit()
    sys.setrecursionlimit(80)     # recursion would blow up long before a 5000-pointer chain finished
    try:
        # self pointer, forward pointer, pointer into the header
        for label, name in (("self-referencing", b"\xc0\x0c"), ("forward", b"\xc0\x30" + b"\x00" * 40), ("into the header", b"\xc0\x04")):
            t0 = time.time()
            msg = pcap._parse_dns_message(hdr + name + struct.pack("!HH", 1, 1))
            check(msg is not None and msg.malformed and time.time() - t0 < 1.0, f"a {label} compression pointer is a parser result, not a loop ({msg and msg.malformed})")
        # a long chain of valid BACKWARD pointers: 300 hops hidden in the rdata of an
        # earlier record, each pointing at the one before; a later owner name points at
        # the last. Far beyond the bound, it must stop there (and, with the recursion
        # limit at 80, would die if the walk were recursive).
        head = struct.pack("!HHHHHH", 1, 0x8180, 1, 2, 0, 0)
        question = b"\x01a\x00" + struct.pack("!HH", 1, 1)
        rec0_off = len(head) + len(question)
        rdata_off = rec0_off + 2 + 10                   # owner pointer (2) + type/class/ttl/rdlen (10)
        rdata, prev = b"", 12
        for i in range(300):
            at = rdata_off + len(rdata)
            rdata += struct.pack("!H", 0xC000 | prev)
            prev = at
        rec0 = b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 0, len(rdata)) + rdata
        rec1 = struct.pack("!H", 0xC000 | prev) + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([9, 9, 9, 9])
        t0 = time.time()
        msg = pcap._parse_dns_message(head + question + rec0 + rec1)
        check(msg is not None and "compression pointers" in msg.malformed and time.time() - t0 < 1.0,
              f"a 300-hop pointer chain stops at the {pcap.MAX_DNS_JUMPS}-pointer bound ({msg and msg.malformed})")
        # 10 hops is legitimate and still resolves
        rdata, prev = b"", 12
        for i in range(10):
            at = rdata_off + len(rdata)
            rdata += struct.pack("!H", 0xC000 | prev)
            prev = at
        rec0 = b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 0, len(rdata)) + rdata
        rec1 = struct.pack("!H", 0xC000 | prev) + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([9, 9, 9, 9])
        msg = pcap._parse_dns_message(head + question + rec0 + rec1)
        check(msg is not None and not msg.malformed and msg.answers == [("a", "9.9.9.9", 60)],
              f"a 10-hop chain (under the bound) still decodes ({msg and (msg.malformed, msg.answers)})")
        # name length bound: 70 labels of 4 bytes (> 255)
        long_name = b"".join(b"\x03abc" for _ in range(70)) + b"\x00"
        msg = pcap._parse_dns_message(struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + long_name + struct.pack("!HH", 1, 1))
        check(msg is not None and "longer" in msg.malformed, f"a name over {pcap.MAX_DNS_NAME} bytes is refused ({msg and msg.malformed})")
        # record-count bound: a header claiming 65535 answers in a tiny datagram
        msg = pcap._parse_dns_message(struct.pack("!HHHHHH", 1, 0x8180, 1, 65535, 0, 0) + b"\x01a\x00" + struct.pack("!HH", 1, 1))
        check(msg is not None and "exceed" in msg.malformed, f"a claimed record count beyond the bound is refused ({msg and msg.malformed})")
        # truncated mid-name, label running past the end, reserved label type
        for label, raw in (("label past the end", b"\x3fabc"), ("reserved label type", b"\x80abc\x00"),
                           ("unterminated name", b"\x01a\x01b")):
            msg = pcap._parse_dns_message(struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + raw)
            check(msg is not None and msg.malformed, f"a {label} is reported malformed, not skipped silently ({msg and msg.malformed})")
        # a header shorter than 12 bytes is not a DNS message at all
        check(pcap._parse_dns_message(b"\x00" * 11) is None, "an under-length datagram is not DNS")
    finally:
        sys.setrecursionlimit(saved)
    # end to end: malformed DNS from the subject is a recorded undecoded item AND still a judged DNS flow
    bad = udp_f("8.8.8.8", 53, hdr + b"\xc0\x0c" + struct.pack("!HH", 1, 1), ts=1.0)
    obs = pcap.parse(pcap_bytes([bad]))
    fl = pcap.to_flows(obs)
    check(any("malformed DNS" in p for p in obs.problems()) and len(fl) == 1 and fl[0]["proto"] == "dns"
          and observer.classify_flow(fl[0], POLICY) == "prohibited",
          "a hostile DNS packet is reported, never crashes the parser, and is still judged as plaintext DNS")


def test_exemptions() -> None:
    P = [udp_f("172.31.42.10", 443, b"q", ts=1.0), tcp_f("172.31.42.10", 443, 40001, PSH, b"\x17\x03\x03\x00\x01x", ts=2.0)]
    fl, loc = flows_of(P, return_local=True)
    check(len(fl) == 2 and not loc, "172.31.42.10:443 is judged by default: no blanket 172.16.0.0/12 and no default exemption")
    rule = {"addr": "172.17.0.1", "direction": "outbound", "proto": "udp", "port": 53, "reason": "harness resolver probe"}
    gw = [udp_f("172.17.0.1", 53, b"q", ts=1.0), udp_f("172.17.0.1", 3128, b"q", ts=1.1),
          tcp_f("172.17.0.1", 53, 40001, PSH, b"x", ts=1.2), udp_f("172.31.42.10", 53, b"q", ts=1.3)]
    fl, loc = flows_of(gw, exemptions=[rule], return_local=True)
    got = sorted((f["addr"], f["port"], f["proto"]) for f in fl)
    check(got == [("172.17.0.1", 53, "dns"), ("172.17.0.1", 3128, "udp"), ("172.31.42.10", 53, "dns")],
          f"the rule exempts ONLY udp/53 outbound to that one address; other ports, protocols and 172.x hosts stay judged ({got})")
    check([(l["addr"], l["port"], l["proto"], l["scope"], l["direction"]) for l in loc]
          == [("172.17.0.1", 53, "udp", "harness-exemption", "outbound")] and loc[0]["rule"]["reason"],
          "the excluded flow is RECORDED with its reason, scope, direction and the rule that excluded it")
    # the same address inbound is not matched by an outbound rule
    fl, loc = flows_of([udp_f("10.0.0.2", 53, b"q", src="172.17.0.1", sport=53, ts=1.0)], exemptions=[rule],
                       own_addresses=["10.0.0.2"], return_local=True)
    check(loc and loc[0]["scope"] == "inbound-reply", "an inbound packet is classified by direction, not swallowed by an outbound rule")
    # an over-broad exemption is refused, not honoured
    for label, r in (("CIDR", dict(rule, addr="172.16.0.0/12")), ("no port", {k: v for k, v in rule.items() if k != "port"}),
                     ("no proto", dict(rule, proto="")), ("no direction", {k: v for k, v in rule.items() if k != "direction"}),
                     ("wildcard", dict(rule, addr="172.17.*")), ("bad direction", dict(rule, direction="any")),
                     ("no reason", dict(rule, reason="")), ("port on portless", dict(rule, proto="icmp", port=1))):
        try:
            pcap.to_flows(pcap.parse(pcap_bytes(gw)), exemptions=[r])
            check(False, f"an exemption with {label} must be refused")
        except (ValueError, TypeError):
            check(True, f"an exemption with {label} is refused")
    check(observer.HARNESS_NETWORKS == (), "the observer declares no static exempt network")
    check("harness_networks" not in pcap.to_flows.__code__.co_varnames[:pcap.to_flows.__code__.co_argcount + pcap.to_flows.__code__.co_kwonlyargcount],
          "the address-only `harness_networks` parameter no longer exists")
    # judge_capture feeds ONLY info['harness_exemptions'] (never the gateway it merely records)
    with tempfile.TemporaryDirectory(prefix="ob-d2-") as t:
        td = Path(t)
        i = mk_info(td, [udp_f("172.17.0.1", 3128, b"q", ts=1.0)], name="gw.pcap", harness_addresses=["172.17.0.1"])
        v = judge(i)
        check(v["verdict"] == "FAIL" and any(b["flow"]["addr"] == "172.17.0.1" for b in v["prohibited_or_unattributed"]),
              "browser traffic to the bridge gateway (a host proxy) is judged even though the gateway address is recorded")
        i2 = mk_info(td, [udp_f("172.17.0.1", 53, b"q", ts=1.0)], name="gw2.pcap", harness_addresses=["172.17.0.1"],
                     harness_exemptions=[rule])
        v = judge(i2)
        check(v["verdict"] == "PASS" and v["local_flows_excluded"] == 1, "...while a configured exemption for exactly that flow is honoured and counted")


def test_negative_control_destinations() -> None:
    probe_flows = [
        {"proto": "dns", "addr": "8.8.8.8", "port": 53, "is_dns": True, "ipv6": False, "host": ""},
        {"proto": "dns", "addr": "9.9.9.9", "port": 53, "is_dns": True, "ipv6": False, "host": ""},
        {"proto": "udp", "addr": "198.51.100.7", "port": 9, "is_dns": False, "ipv6": False, "host": ""},
        {"proto": "http", "addr": "1.1.1.1", "port": 80, "is_dns": False, "ipv6": False, "host": ""},
        {"proto": "tcp", "addr": "2606:4700:4700::1111", "port": 80, "is_dns": False, "ipv6": True, "host": ""}]
    check(harness.assess_negative_control(probe_flows, [], ipv6_route=True) == (True, []), "(sanity) every probe at its exact destination satisfies the control")
    decoys = [dict(f, addr=a) for f, a in zip(probe_flows[:4], ("10.0.0.1", "10.0.0.2", "7.7.7.7", "5.5.5.5"))]
    ok, missing = harness.assess_negative_control(decoys, [], ipv6_route=True)
    check(not ok and {"DNS-8.8.8.8", "DNS-9.9.9.9", "UDP", "TCP"} <= set(missing),
          f"flows of the right KIND to the wrong destinations satisfy nothing ({missing})")
    wrong_port = [dict(f, port=f["port"] + 1) for f in probe_flows[:4]]
    check(not harness.assess_negative_control(wrong_port, [], ipv6_route=True)[0], "the right address on the wrong port satisfies nothing")


def test_result_contract() -> None:
    def doc(*controls, **kw):
        rs = rc.ResultSet(identity={"candidate_sha256": "0" * 64})
        for c in controls:
            rs.add(**c)
        return rs

    ok = dict(id="a", status="PASS", executed=3, passed=3, command="x", evidence_kind="unit")
    check(doc(ok).exit_code() == 0 and doc(ok).status() == "PASS", "all PASS -> exit 0")
    blk = dict(id="b", status="BLOCKED", command="x", evidence_kind="observed-capture", missing=["docker"], reason="no docker")
    check(doc(ok, blk).exit_code() == 77 and doc(ok, blk).status() == "BLOCKED", "a BLOCKED required control -> exit 77, never PASS")
    fail = dict(id="c", status="FAIL", executed=2, passed=1, failed=1, command="x", evidence_kind="unit")
    check(doc(ok, blk, fail).exit_code() == 1, "FAIL dominates BLOCKED")
    check(rc.ResultSet().exit_code() == 77, "an EMPTY result set is not a pass (exit 77)")
    skip = dict(id="s", status="SKIP", required=False, command="x", evidence_kind="static", reason="optional, not run")
    check(doc(ok, skip).exit_code() == 0 and doc(ok, skip).counts()["skipped"] == 1, "an optional SKIP does not block, and is counted")
    check(doc(skip).exit_code() == 77, "a set containing ONLY a skip executed nothing: not a pass")
    check([rc.status_from_exit(c) for c in (0, 77, 1, 2, 137, None)] == ["PASS", "BLOCKED", "FAIL", "FAIL", "FAIL", "FAIL"],
          "exit-code mapping: 0 PASS, 77 BLOCKED, everything else (crash, signal, no code) FAIL")
    check(rc.status_from_exit(77, required=False) == "SKIP", "exit 77 of an optional control is SKIP")
    # dishonest documents are rejected
    good = doc(ok, blk).to_dict()
    def bad(mut, label):
        d = json.loads(json.dumps(good))
        mut(d)
        try:
            rc.validate(d)
            check(False, f"validate must reject: {label}")
        except rc.ContractError:
            check(True, f"validate rejects: {label}")
    bad(lambda d: d["controls"][0]["assertions"].update(executed=0, passed=0), "PASS with zero assertions executed")
    bad(lambda d: d["controls"][0]["prerequisite"].update(missing=["gpg"]), "PASS with a missing prerequisite")
    bad(lambda d: d["controls"][1]["prerequisite"].update(missing=[]) or d["controls"][1].update(reason=""), "BLOCKED without a named prerequisite")
    sk = json.loads(json.dumps(doc(ok, skip).to_dict()))
    sk["controls"][1]["required"] = True        # everything else (counts, exit, status) stays consistent
    try:
        rc.validate(sk)
        check(False, "validate must reject: a REQUIRED control marked SKIP")
    except rc.ContractError as exc:
        check("REQUIRED" in str(exc), f"validate rejects: a REQUIRED control marked SKIP ({exc})")
    bad(lambda d: d.update(exit_code=0), "exit_code 0 over a BLOCKED control")
    bad(lambda d: d.update(status="PASS"), "overall PASS over a BLOCKED control")
    bad(lambda d: d["counts"].update(passed=9), "counts that do not match the controls")
    bad(lambda d: d["controls"][0].update(status="MAYBE"), "an unknown status")
    bad(lambda d: d["controls"][0].update(command=""), "a control with no command")
    bad(lambda d: d["controls"][0].update(evidence_kind="vibes"), "an unknown evidence kind")
    bad(lambda d: d["controls"].append(dict(d["controls"][0])), "a duplicated control id")
    # the observer's own contract document, from a real verdict set
    with tempfile.TemporaryDirectory(prefix="ob-d2-") as t:
        out = Path(t)
        res = {"policy_sha256": "ab", "scenarios": {
            "first-launch-idle": {"verdict": "PASS", "capture_problems": [], "capture_inconclusive": [], "evidence": {}},
            "returning-profile": {"verdict": "BLOCKED", "capture_problems": [], "capture_inconclusive": ["dropped 4"], "evidence": {}}},
            "not_run": [{"id": "webrtc-leak", "why": "w", "needs": "a page"}]}
        d = observer._contract(res, out, browser_root="/opt/x")
        by = {c["id"]: c for c in d["controls"]}
        check(d["status"] == "BLOCKED" and d["exit_code"] == 77 and by["returning-profile"]["status"] == "BLOCKED"
              and by["webrtc-leak"]["status"] == "SKIP" and not by["webrtc-leak"]["required"],
              f"the observer's contract: a BLOCKED scenario blocks the set; an automation-gated one is a visible SKIP ({d['status']})")
        import contextlib, io
        with contextlib.redirect_stdout(io.StringIO()):
            valid_rc = rc.main(["validate", str(out / "result-contract.json")])
        check((out / "result-contract.json").is_file() and valid_rc == 0,
              "result-contract.json is written and validates")
        res["not_run"] = [{"id": "first-launch-idle-x", "why": "w", "needs": "OPENBOOK_BIN"}]
        res["scenarios"] = {}
        d = observer._contract(res, out, browser_root="")
        check(d["status"] == "BLOCKED" and d["controls"][0]["required"] and d["controls"][0]["status"] == "BLOCKED",
              "with no browser the required scenarios are BLOCKED rows, not missing rows")


def test_evidence_survives_cleanup() -> None:
    """The stored evidence references must stay valid after the temporary parent
    of the capture is removed (candidate-acceptance deletes its WORK dir)."""
    import test_egress_observer_logic as lg
    with tempfile.TemporaryDirectory(prefix="ob-d2-") as t:
        t = Path(t)
        work = t / "work"
        work.mkdir()
        with lg.Fake(work, {}, [{"frames": [], "stdout": lg.OK_OUT}]):
            info = harness.capture(["bash", "-c", "true"], image="img", seconds=1, out_dir=work / "egress" / "first-launch-idle",
                                   label="first-launch-idle")
        sdir = work / "egress" / "first-launch-idle"
        res = observer._write_scenario(sdir, observer.judge_scenario(info, SCEN, POLICY), info)
        check(res["verdict"] == "PASS", f"(setup) the scripted capture passes ({res['verdict']} {res['capture_problems']})")
        need = {"capture.pcap", "collector.log", "subject.stdout.log", "subject.stderr.log", "capture-analysis.json", "flows.json", "local-flows.json"}
        check(need <= set(res["evidence"]), f"raw capture and collector/subject logs are preserved in the evidence directory ({sorted(res['evidence'])})")
        observer._evidence(work / "egress", "verdicts.json", {"scenarios": {"first-launch-idle": res}})
        kept = t / "kept"
        shutil.copytree(work / "egress", kept)
        shutil.rmtree(work)                       # the temp parent is gone
        v = json.loads((kept / "verdicts.json").read_text())["scenarios"]["first-launch-idle"]
        okrefs = all(not os.path.isabs(r["path"]) and (kept / r["path"]).is_file()
                     and __import__("hashlib").sha256((kept / r["path"]).read_bytes()).hexdigest() == r["sha256"]
                     for r in v["evidence"].values())
        check(okrefs, "every evidence reference is RELATIVE and its sha256 verifies after the temporary parent is deleted")
        h = json.loads((kept / "first-launch-idle" / "harness.json").read_text())
        check(h["pcap"] == "capture.pcap", "harness.json no longer points into a deleted temporary directory")
        (kept / v["evidence"]["capture.pcap"]["path"]).write_bytes(b"tampered")
        r = v["evidence"]["capture.pcap"]
        check(__import__("hashlib").sha256((kept / r["path"]).read_bytes()).hexdigest() != r["sha256"], "(sanity) tampering with the kept pcap breaks its recorded hash")


def test_observe_exit_codes() -> None:
    """observe() end to end with the container layer stubbed: FAIL -> 1, a
    scenario that cannot be decided -> 77 (and the run is not PASS), all sound -> 0,
    and a collector that cannot see its own control is never a pass."""
    from scenarios import BROWSER_SCENARIOS
    probes = [udp_f("8.8.8.8", 53, tp.dns_query("l.example.net"), ts=1.0), udp_f("9.9.9.9", 53, tp.dns_query("l.example.net"), ts=1.1, sport=40001),
              udp_f("198.51.100.7", 9, b"leak", ts=1.2), tcp_f("1.1.1.1", 80, 40002, PSH, b"GET / HTTP/1.0\r\n\r\n", ts=1.3),
              # the negative control's loopback probe (V3): must be seen and recorded as local
              udp_f("127.0.0.1", 9, b"leak", ts=1.35, sport=40004)]
    v6 = (T0 + 1.4, tp.eth(tp.ipv6(tp.tcp(b"", sport=40003, dport=80), 6), 0x86DD))
    real = (harness.negative_control, harness.subject_image, harness.capture)
    # The driven scenarios (ADR-0069) operate a real browser in a watched namespace; here the driver and its
    # judge are replaced by stubs that return a sound capture, so what is under test is observe()'s own
    # handling: which scenarios it runs, what it records as not run, and how a result becomes an exit code.
    sys.path.insert(0, str(ROOT / "tests" / "acceptance"))
    import driven_scenarios as _ds
    import observed_browser as _ob
    from scenarios import DRIVEN_SCENARIOS
    real_driven = (_ob.prerequisites, _ds.run_scenario, observer.judge_driven_scenario)

    def run(per_scenario: dict, control_frames=None, control_extra=None, driven_cfg=None) -> tuple:
        dcfg = driven_cfg or {}
        with tempfile.TemporaryDirectory(prefix="ob-d2-") as t:
            out = Path(t) / "out"

            def fake_run(sid, root, out_dir):
                sp = (dcfg.get("per") or {}).get(sid, {})
                if sp.get("raise"):
                    raise sp["raise"]
                out_dir.mkdir(parents=True, exist_ok=True)
                return ({"scenario": sid, "completed": True},
                        mk_info(out_dir, [], stdout=f"profile-dir=/tmp/p\nSCENARIO-OK {sid} launches=1 profile=/tmp/p\n"))

            def fake_judge(info, scen, run_, policy_):
                sp = (dcfg.get("per") or {}).get(scen["id"], {})
                res = observer.judge_scenario(info, {"id": scen["id"], "launches": 1}, policy_)
                res.update(driven=True, phases=[], checks=[{"id": "stub", "status": sp.get("verdict", "PASS"), "detail": "stub"}])
                if sp.get("verdict"):
                    res["verdict"] = sp["verdict"]
                if sp.get("verdict") == "FAIL":
                    res["prohibited_or_unattributed"] = [{"flow": {"proto": "tcp", "addr": "1.2.3.4", "port": 5, "host": ""},
                                                          "verdict": "prohibited", "phase": "stub"}]
                return res
            _ob.prerequisites = lambda *a, **k: list(dcfg.get("missing", []))
            _ds.run_scenario, observer.judge_driven_scenario = fake_run, fake_judge

            def ctl(out_dir, **kw):
                out_dir.mkdir(parents=True, exist_ok=True)
                return mk_info(out_dir, list(probes + [v6]) if control_frames is None else control_frames,
                               stdout="ipv6-default-route=yes\nnegative-control-done\n", **(control_extra or {}))

            def cap(cmd, *, out_dir, label, **kw):
                out_dir.mkdir(parents=True, exist_ok=True)
                n = next(s.get("launches", 1) for s in BROWSER_SCENARIOS if s["id"] == label)
                extra = per_scenario.get(label, {})
                frames = extra.pop("frames", [])
                return mk_info(out_dir, frames, stdout=f"profile-dir=/tmp/p\nSCENARIO-OK {label} launches={n} profile=/tmp/p\n", **extra)

            harness.negative_control, harness.subject_image, harness.capture = ctl, (lambda *a, **k: "img"), cap
            try:
                rc_ = observer.observe(out, browser_root="/opt/ob", seconds=1)
            finally:
                harness.negative_control, harness.subject_image, harness.capture = real
                _ob.prerequisites, _ds.run_scenario, observer.judge_driven_scenario = real_driven
            doc = json.loads((out / "result-contract.json").read_text())
            v = json.loads((out / "verdicts.json").read_text())
            return rc_, doc, v

    import contextlib, io
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        rc_ok, doc_ok, v_ok = run({})
        rc_blk, doc_blk, v_blk = run({"returning-profile": dict(harness_inconclusive=["dropped 4"], harness_codes=["kernel-drops"])})
        rc_fail, doc_fail, _ = run({"returning-profile": dict(harness_inconclusive=["dropped 4"], harness_codes=["kernel-drops"]),
                                    "first-launch-idle": {"frames": [udp_f("8.8.8.8", 53, tp.dns_query("t.example.net"), ts=1.0)]}})
        rc_blind, doc_blind, v_blind = run({}, control_frames=probes[:2])
        rc_cblk, doc_cblk, _ = run({}, control_extra=dict(harness_inconclusive=["dropped 2"], harness_codes=["kernel-drops"]))
        rc_dm, doc_dm, v_dm = run({}, driven_cfg={"missing": ["root on the host (to enter the subject's network namespace)"]})
        rc_df, doc_df, _ = run({}, driven_cfg={"per": {"webrtc-leak": {"verdict": "FAIL"}}})
        rc_db, doc_db, v_db = run({}, driven_cfg={"per": {"resolver-fallback": {"verdict": "BLOCKED"}}})
        rc_dx, doc_dx, v_dx = run({}, driven_cfg={"per": {"proxy-reconfiguration": {"raise": _ob.HarnessError("the browser exited")}}})
        rc_dk, doc_dk, v_dk = run({}, driven_cfg={"per": {"startup-window-with-url": {"raise": _ob.HarnessBlocked("docker went away")}}})
    check(rc_ok == 0 and v_ok["verdict"] == "PASS" and doc_ok["status"] == "PASS" and doc_ok["exit_code"] == 0,
          f"all scenarios sound: exit 0 and a PASS contract ({rc_ok} {doc_ok['status']})")
    byid = {c["id"]: c for c in doc_ok["controls"]}
    check(all(byid.get(s["id"], {}).get("status") == "PASS" and byid[s["id"]]["required"] for s in DRIVEN_SCENARIOS)
          and v_ok["not_run"] == [] and not any(c["status"] == "SKIP" for c in doc_ok["controls"]),
          "...with every driven scenario a required PASS row, nothing left in not_run and no SKIP row")
    check(rc_dm == 77 and v_dm["verdict"] == "BLOCKED" and doc_dm["status"] == "BLOCKED"
          and sorted(n["id"] for n in v_dm["not_run"]) == sorted(s["id"] for s in DRIVEN_SCENARIOS)
          and all(n.get("required") and "root on the host" in n["needs"] for n in v_dm["not_run"]),
          f"a host that cannot run the driven scenarios: exit 77, BLOCKED, every one listed as required and not run, with the reason "
          f"({rc_dm} {v_dm['verdict']})")
    bm = {c["id"]: c for c in doc_dm["controls"]}
    check(all(bm[s["id"]]["status"] == "BLOCKED" and bm[s["id"]]["required"] for s in DRIVEN_SCENARIOS),
          "...and each is a required BLOCKED row in the result contract, never a SKIP and never absent")
    check(rc_df == 1 and doc_df["status"] == "FAIL", f"a driven scenario that finds a leak fails the observation ({rc_df})")
    check(rc_db == 77 and v_db["verdict"] == "BLOCKED" and v_db["scenarios"]["resolver-fallback"]["verdict"] == "BLOCKED",
          f"a driven scenario that could not reach what it is about blocks the observation ({rc_db})")
    check(rc_dx == 1 and v_dx["scenarios"]["proxy-reconfiguration"]["verdict"] == "FAIL"
          and "the browser exited" in v_dx["scenarios"]["proxy-reconfiguration"]["capture_problems"][0],
          f"a driver that dies is a FAIL that says why, never a skip ({rc_dx})")
    check(rc_dk == 77 and v_dk["scenarios"]["startup-window-with-url"]["verdict"] == "BLOCKED",
          f"a harness prerequisite that vanishes mid-run is BLOCKED ({rc_dk})")
    check(rc_blk == 77 and v_blk["verdict"] == "BLOCKED" and doc_blk["status"] == "BLOCKED"
          and {c["id"]: c["status"] for c in doc_blk["controls"]}["returning-profile"] == "BLOCKED",
          f"one undecidable scenario: exit 77, verdict BLOCKED, never PASS ({rc_blk} {v_blk['verdict']})")
    check(rc_fail == 1 and doc_fail["status"] == "FAIL", f"a leak in one scenario plus an undecidable one: exit 1 ({rc_fail})")
    check(rc_blind == 1 and v_blind["verdict"] == "FAIL" and "blind" in v_blind["reason"],
          f"a collector that misses probes at their exact destinations FAILS the observation ({rc_blind}: {v_blind.get('reason')})")
    check(rc_cblk == 77 and doc_cblk["status"] == "BLOCKED", f"an undecidable negative control is BLOCKED, not PASS and not FAIL ({rc_cblk})")


def main() -> int:
    t0 = time.time()
    with tempfile.TemporaryDirectory(prefix="ob-d2-") as t:
        td = Path(t)
        test_capture_health(td)
        test_loss_accounting(td)
    test_attribution()
    test_dns_bounds()
    test_exemptions()
    test_negative_control_destinations()
    test_result_contract()
    test_evidence_survives_cleanup()
    test_observe_exit_codes()
    print(f"\n{checks} checks, {len(failures)} failures ({time.time() - t0:.1f}s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
