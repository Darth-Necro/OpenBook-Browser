#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""The egress observer's attribution logic, tested without Docker or a browser.

OB6-08's harness needs root/containers, so the part that decides *what was sent
and to whom* is tested here on synthetic packets that this file builds byte by
byte. If attribution is wrong the capture is worse than useless — it would report
a clean run while traffic went unrecognised — so every path that turns packets
into policy flow records is exercised: DNS queries and answers, TLS SNI, IPv6,
QUIC, plaintext DNS, loopback suppression and unnamed destinations.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "capture"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import pcap  # noqa: E402

checks = 0
failures: list[str] = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        failures.append(msg)


# --- synthetic packet construction ------------------------------------------

def eth(payload: bytes, etype: int) -> bytes:
    return b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!H", etype) + payload


def ipv4(payload: bytes, proto: int, src="10.0.0.2", dst="1.1.1.1") -> bytes:
    import ipaddress
    total = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, proto, 0,
                      ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
    return hdr + payload


def ipv6(payload: bytes, proto: int, src="fd00::2", dst="2606:4700:4700::1111") -> bytes:
    import ipaddress
    hdr = struct.pack("!IHBB", 6 << 28, len(payload), proto, 64)
    return hdr + ipaddress.IPv6Address(src).packed + ipaddress.IPv6Address(dst).packed + payload


def udp(payload: bytes, sport=40000, dport=53) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def tcp(payload: bytes, sport=40000, dport=443, syn=False) -> bytes:
    flags = 0x02 if syn else 0x18
    return struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 0, 0, 0) + payload


def dns_name(name: str) -> bytes:
    out = b""
    for label in name.split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def dns_query(name: str, qid=0x1234) -> bytes:
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + dns_name(name) + struct.pack("!HH", 1, 1)


def dns_response(name: str, addr: str, qid=0x1234) -> bytes:
    import ipaddress
    body = struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0)
    body += dns_name(name) + struct.pack("!HH", 1, 1)
    body += dns_name(name) + struct.pack("!HHIH", 1, 1, 60, 4)
    body += ipaddress.IPv4Address(addr).packed
    return body


def tls_client_hello(host: str) -> bytes:
    sni_entry = b"\x00" + struct.pack("!H", len(host)) + host.encode()
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    exts = struct.pack("!H", len(ext)) + ext
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00" + exts
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def pcap_file(frames: list) -> bytes:
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, pcap.LINKTYPE_ETHERNET)
    for i, f in enumerate(frames):
        out += struct.pack("<IIII", 1700000000 + i, 0, len(f), len(f)) + f
    return out


# --- regression fixtures for the findings in the egress review (H1, H2, M1) ----

def pcap_link(frames: list, link: int, *, snaplen: int = 65535, orig_extra: int = 0) -> bytes:
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, link)
    for i, f in enumerate(frames):
        out += struct.pack("<IIII", 1700000000 + i, 0, len(f), len(f) + orig_extra) + f
    return out


def ipv4_frag(payload: bytes, proto: int, *, offset8: int, more: bool, dst="203.0.113.9") -> bytes:
    import ipaddress
    total = 20 + len(payload)
    flags_frag = (0x2000 if more else 0) | offset8
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 7, flags_frag, 64, proto, 0,
                      ipaddress.IPv4Address("10.0.0.2").packed, ipaddress.IPv4Address(dst).packed)
    return hdr + payload


def judged(frames, **kw):
    obs = pcap.parse(pcap_file(frames))
    return obs, pcap.to_flows(obs, **kw)


def extra_checks() -> None:
    # H1: nothing observed must be a PROBLEM, not silence
    hdr_only = pcap.parse(pcap_file([]))
    check(any("zero packets" in p for p in hdr_only.problems()),
          "a header-only capture is reported as a problem (it used to pass as 'nothing sent')")
    check(hdr_only.link_types == {pcap.LINKTYPE_ETHERNET}, "the link type of an empty capture is still recorded")
    odd = pcap.parse(pcap_link([b"\x00" * 40], 12))
    check(any("unknown link type" in p for p in odd.problems()), "an unknown link type is a problem")
    trunc = pcap.parse(pcap_link([eth(ipv4(udp(b"x" * 10), 17, dst="1.2.3.4"), 0x0800)[:30]], 1, orig_extra=100))
    check(trunc.truncated == 1 and any("truncated" in p for p in trunc.problems()),
          "a snaplen-truncated packet is a problem")
    good = pcap_file([eth(ipv4(udp(b"x"), 17, dst="1.2.3.4"), 0x0800)])
    tail = pcap.parse(good + struct.pack("<IIII", 1, 0, 9999, 9999) + b"junk")
    check(tail.corrupt_tail_bytes > 0 and any("could not be parsed" in p for p in tail.problems()),
          "a corrupt record leaves unparsed bytes that are reported, not silently dropped")
    check(pcap.parse(good).problems() == [], "a sound capture reports no problems")

    # undecoded L3/L4 protocols become judged flows, never vanish
    for num, name in ((1, "icmp"), (47, "gre"), (50, "esp"), (132, "sctp"), (4, "ipip"), (99, "ip-99")):
        obs, flows = judged([eth(ipv4(b"\x08\x00" + b"\x00" * 14, num, dst="203.0.113.5"), 0x0800)])
        check(len(flows) == 1 and flows[0]["proto"] == name and flows[0]["addr"] == "203.0.113.5",
              f"IP protocol {num} is kept as a {name} flow instead of being dropped ({flows})")
    obs = pcap.parse(pcap_file([eth(b"\x00" * 30, 0x88CC)]))
    check(any("0x88cc" in p for p in obs.problems()), "an unrelated non-IP ethertype is reported as undecoded")
    arp = pcap.parse(pcap_file([eth(b"\x00" * 28, 0x0806), eth(ipv4(udp(b"x"), 17, dst="1.2.3.4"), 0x0800)]))
    check(arp.problems() == [], "ARP is ordinary link housekeeping and is not a problem")
    v6ah = ipv6(b"\x11\x01" + b"\x00" * 10 + udp(b"x", dport=9999), 51, dst="2001:db8::5")
    obs, flows = judged([eth(v6ah, 0x86DD)])
    check(len(flows) == 1 and flows[0]["port"] == 9999 and flows[0]["ipv6"],
          f"IPv6 behind an AH header is attributed to its real transport ({flows})")
    obs, flows = judged([eth(ipv6(b"\x00" * 24, 50, dst="2001:db8::6"), 0x86DD)])
    check(len(flows) == 1 and flows[0]["proto"] == "esp", f"IPv6 ESP is a flow, not a drop ({flows})")

    # fragments
    first = ipv4_frag(udp(b"A" * 8, dport=9999), 17, offset8=0, more=True)
    rest = ipv4_frag(b"\x00\x35\x00\x35" + b"B" * 12, 17, offset8=2, more=False)
    obs, flows = judged([eth(first, 0x0800), eth(rest, 0x0800)])
    protos = sorted(f["proto"] for f in flows)
    check("ip-fragment" in protos and not any(f["port"] == 53 for f in flows if f["proto"] != "ip-fragment"),
          f"a non-first fragment is NOT read as a UDP header (its payload bytes forged port 53): {protos}")

    # H2: several names on one endpoint are ALL judged, in either order
    a, b = tls_client_hello("incoming.telemetry.mozilla.org"), tls_client_hello("firefox.settings.services.mozilla.com")
    for order in ((a, b), (b, a)):
        frames = [eth(ipv4(tcp(order[0], sport=40001, dport=443), 6, dst="34.1.2.3"), 0x0800),
                  eth(ipv4(tcp(order[1], sport=40002, dport=443), 6, dst="34.1.2.3"), 0x0800)]
        obs, flows = judged(frames)
        hosts = sorted(f["host"] for f in flows)
        check(hosts == ["firefox.settings.services.mozilla.com", "incoming.telemetry.mozilla.org"],
              f"both connections to a shared address are judged, whatever the order ({hosts})")
    one = [eth(ipv4(tcp(tls_client_hello("allowed.example"), sport=40001), 6, dst="34.1.2.3"), 0x0800),
           eth(ipv4(tcp(b"\x17\x03\x03", sport=40009), 6, dst="34.1.2.3"), 0x0800)]
    obs, flows = judged(one)
    # CORRECTED CONTRACT (ADR D2): this used to expect ["allowed.example"], i.e. the
    # second connection (no ClientHello of its own) silently inherited the FIRST
    # connection's allowed name. That is the failure the test's own message names.
    # A connection with no name of its own is UNNAMED, and the policy denies it.
    check(sorted(f["host"] for f in flows) == ["", "allowed.example"],
          f"a connection with no ClientHello of its own is NOT named from another connection ({flows})")
    two_dns = [eth(ipv4(udp(dns_query("a.example"), sport=40000, dport=53), 17, dst="8.8.8.8"), 0x0800),
               eth(ipv4(udp(dns_response("a.example", "5.5.5.5"), sport=53, dport=40000), 17, src="8.8.8.8", dst="10.0.0.2"), 0x0800),
               eth(ipv4(udp(dns_query("b.example"), sport=40000, dport=53), 17, dst="8.8.8.8"), 0x0800),
               eth(ipv4(udp(dns_response("b.example", "5.5.5.5"), sport=53, dport=40000), 17, src="8.8.8.8", dst="10.0.0.2"), 0x0800),
               eth(ipv4(tcp(b"\x17\x03", dport=443), 6, dst="5.5.5.5"), 0x0800)]
    obs, flows = judged(two_dns)
    check(sorted(f["host"] for f in flows if f["addr"] == "5.5.5.5") == ["a.example", "b.example"],
          "every DNS name observed for an address is judged, not the last one")
    forged = eth(ipv4(udp(dns_response("firefox.settings.services.mozilla.com", "6.6.6.6"), sport=40000, dport=53),
                      17, dst="8.8.8.8"), 0x0800)
    obs = pcap.parse(pcap_file([forged]))
    check(obs.dns_answers == {}, "a datagram the subject sends TO port 53 cannot teach the observer a name")

    # M1: exclusions are exact
    from_6 = [eth(ipv6(udp(b"x", dport=9999), 17, dst=d), 0x86DD) for d in ("::1:2", "::10:1")]
    obs, flows = judged(from_6)
    check(len(flows) == 2, f"IPv6 addresses that merely START with '::1' are not loopback ({len(flows)} judged)")
    obs, flows = judged([eth(ipv6(udp(b"x", dport=9999), 17, dst="::1"), 0x86DD)])
    check(flows == [], "::1 itself is loopback")
    for dst in ("169.254.169.254", "224.1.1.1", "239.255.0.1"):
        obs, flows = judged([eth(ipv4(udp(b"x", dport=80), 17, dst=dst), 0x0800)])
        check(len(flows) == 1, f"{dst} is judged as egress, not set aside as LAN-scope")
    obs, flows = judged([eth(ipv6(udp(b"x", dport=80), 17, dst="ff0e::1234"), 0x86DD)])
    check(len(flows) == 1, "global-scope IPv6 multicast is judged")
    for dst in ("224.0.0.251", "255.255.255.255"):
        obs, flows = judged([eth(ipv4(udp(b"x", dport=5353), 17, dst=dst), 0x0800)])
        check(flows == [], f"{dst} (link-scope) is set aside")
    for dst in ("fe80::1", "ff02::fb"):
        obs, flows, = judged([eth(ipv6(udp(b"x", dport=5353), 17, dst=dst), 0x86DD)])
        check(flows == [], f"{dst} (link-scope) is set aside")
    obs = pcap.parse(pcap_file([eth(ipv4(udp(b"x", dport=53), 17, dst="172.20.0.5"), 0x0800),
                                eth(ipv4(udp(b"x", dport=53), 17, dst="172.17.0.1"), 0x0800)]))
    # CORRECTED CONTRACT (ADR D2): `harness_networks` (an address-only exemption: every
    # port and protocol to the bridge gateway) is replaced by `exemptions`, each pinning
    # address + direction + protocol + port. An address-only rule would hide a browser
    # talking to a host proxy or resolver at the gateway.
    rule = {"addr": "172.17.0.1", "direction": "outbound", "proto": "udp", "port": 53, "reason": "test"}
    flows, local = pcap.to_flows(obs, exemptions=[rule], return_local=True)
    check([f["addr"] for f in flows] == ["172.20.0.5"] and [l["addr"] for l in local] == ["172.17.0.1"],
          "only the exact harness flow is set aside; other 172.x traffic is judged")
    flows, local = pcap.to_flows(pcap.parse(pcap_file([
        eth(ipv4(udp(b"x", sport=53, dport=40000), 17, src="8.8.8.8", dst="172.17.0.2"), 0x0800)])),
        own_addresses=["172.17.0.2"], return_local=True)
    check(flows == [] and local[0]["scope"] == "inbound-reply", "replies addressed to the subject are recorded, not judged as egress")

    # DNS compression pointer loops must not crash or recurse
    loop = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1)
    try:
        res = pcap._parse_dns(loop)
        check(True, f"a self-referential DNS compression pointer terminates ({res})")
    except RecursionError:
        check(False, "a self-referential DNS compression pointer must not recurse")
    chain = struct.pack("!HHHHHH", 1, 0x8180, 1, 1, 0, 0) + dns_name("ok.example") + struct.pack("!HH", 1, 1) \
        + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([9, 9, 9, 9])
    res = pcap._parse_dns(chain)
    check(res and res[1] == [("ok.example", "9.9.9.9")], f"a legitimate compression pointer still resolves ({res})")


def main() -> int:
    frames = [
        # plaintext DNS query to a non-pinned resolver, and its answer
        eth(ipv4(udp(dns_query("tracker.example.net"), dport=53), 17, dst="8.8.8.8"), 0x0800),
        eth(ipv4(udp(dns_response("tracker.example.net", "93.184.216.34"), sport=53, dport=40000),
                 17, src="8.8.8.8", dst="10.0.0.2"), 0x0800),
        # HTTPS with SNI
        eth(ipv4(tcp(tls_client_hello("dns.quad9.net"), dport=443), 6, dst="9.9.9.9"), 0x0800),
        # HTTPS to the address the DNS answer named (no SNI on this one)
        eth(ipv4(tcp(b"\x17\x03\x03\x00\x10", dport=443), 6, dst="93.184.216.34"), 0x0800),
        # plain HTTP to an unnamed address
        eth(ipv4(tcp(b"GET / HTTP/1.1\r\n", dport=80), 6, dst="1.2.3.4"), 0x0800),
        # IPv6 QUIC
        eth(ipv6(udp(b"\xc0quic", sport=50000, dport=443), 17), 0x86DD),
        # loopback traffic must NOT count as egress
        eth(ipv4(tcp(b"local", dport=8080), 6, dst="127.0.0.1"), 0x0800),
    ]
    data = pcap_file(frames)
    obs = pcap.parse(data)

    check(len(obs.packets) == 7, f"every frame is parsed ({len(obs.packets)}/7)")
    check(obs.link_types == {pcap.LINKTYPE_ETHERNET}, "link type recorded")
    names = [q[1] for q in obs.dns_queries]
    check(names == ["tracker.example.net"], f"DNS query name extracted ({names})")
    check(obs.dns_answers.get("93.184.216.34") == {"tracker.example.net"},
          "DNS answer maps the address back to the name it resolved")
    check(obs.sni.get(("9.9.9.9", 443)) == {"dns.quad9.net"},
          f"TLS ClientHello SNI extracted ({obs.sni})")

    flows = pcap.to_flows(obs)
    by_addr = {(f["addr"], f["port"]): f for f in flows}
    check(("127.0.0.1", 8080) not in by_addr, "loopback is not reported as egress")
    check(("8.8.8.8", 53) in by_addr, "plaintext DNS to a foreign resolver is reported")
    check(by_addr[("8.8.8.8", 53)]["proto"] == "dns" and by_addr[("8.8.8.8", 53)]["is_dns"],
          "DNS is typed as dns so the resolver policy applies")
    check(by_addr[("9.9.9.9", 443)]["host"] == "dns.quad9.net" and
          by_addr[("9.9.9.9", 443)]["proto"] == "https",
          "an SNI-named HTTPS flow carries its host name")
    check(by_addr[("93.184.216.34", 443)]["host"] == "tracker.example.net",
          "a flow with no SNI is named from the observed DNS answer")
    check(by_addr[("1.2.3.4", 80)]["host"] == "" and by_addr[("1.2.3.4", 80)]["proto"] == "http",
          "an unnamed destination stays unnamed rather than being guessed")
    v6 = [f for f in flows if f["ipv6"]]
    check(len(v6) == 1 and v6[0]["proto"] == "quic" and v6[0]["bypasses_route"],
          f"IPv6 QUIC is reported and flagged as a route bypass ({v6})")

    # The records must satisfy the classifier's strict schema and be judged.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "obsmod", Path(__file__).resolve().parent / "netns_egress_observer.py")
    observer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(observer)
    import json
    policy = json.loads((Path(__file__).resolve().parents[2] / "release" / "egress-policy.json").read_text())
    verdicts = {}
    for f in flows:
        try:
            observer.validate_flow(f)
            ok_schema = True
        except observer.FlowSchemaError as exc:
            ok_schema = False
            check(False, f"flow record rejected by the strict schema: {exc}")
        if ok_schema:
            verdicts[(f["addr"], f["port"])] = observer.classify_flow(f, policy)
    check(all(v for v in verdicts.values()), "every parsed flow is schema-valid and classifiable")
    check(verdicts.get(("8.8.8.8", 53)) == "prohibited",
          f"plaintext DNS to a foreign resolver is PROHIBITED ({verdicts.get(('8.8.8.8', 53))})")
    check(verdicts.get(("1.2.3.4", 80)) == "unattributed",
          f"an unnamed background HTTP flow is UNATTRIBUTED ({verdicts.get(('1.2.3.4', 80))})")

    # Malformed captures must fail loudly, never silently produce "no traffic".
    for bad, label in ((b"", "an empty file"),
                       (b"\x0a\x0d\x0d\x0a" + b"\x00" * 32, "a pcapng file"),
                       (b"nonsense-header-data" + b"\x00" * 16, "a non-pcap file")):
        try:
            pcap.parse(bad)
            check(False, f"{label} must be rejected, not read as an empty capture")
        except pcap.PcapError:
            check(True, f"{label} is rejected rather than read as an empty capture")

    extra_checks()
    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
