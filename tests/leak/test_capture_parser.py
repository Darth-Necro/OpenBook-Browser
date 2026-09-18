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
    check(obs.dns_answers.get("93.184.216.34") == "tracker.example.net",
          "DNS answer maps the address back to the name it resolved")
    check(obs.sni.get(("9.9.9.9", 443)) == "dns.quad9.net",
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

    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
