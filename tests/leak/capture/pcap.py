#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Dependency-free pcap reader and flow attribution for the egress observer.

The observer must run on a bare build host and inside the packaging container,
so this parses libpcap files with the standard library only — no scapy, no dpkt.

It answers one question: *what did the browser actually send, and to whom*. That
means turning packets into the strict flow records `classify_flow` already
consumes, which needs a destination NAME, not just an address. Two sources give
us names without trusting the browser:

  * DNS queries and answers observed on the wire (A/AAAA -> address map), and
  * the TLS ClientHello SNI, which names the host even when the answer was
    resolved earlier or over DoH.

Anything we cannot attribute stays unattributed, which the policy treats as a
failure. That is deliberate: an observer that guesses is worse than none.
"""
from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field

# pcap link types we handle; anything else is reported rather than guessed at.
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_LINUX_SLL2 = 276
LINKTYPE_NULL = 0


class PcapError(ValueError):
    pass


@dataclass
class Packet:
    ts: float
    proto: str          # "tcp" | "udp"
    src: str
    dst: str
    sport: int
    dport: int
    ipv6: bool
    payload: bytes
    tcp_syn: bool = False


@dataclass
class Observation:
    """Everything the capture saw, ready to be turned into policy flow records."""
    packets: list = field(default_factory=list)
    dns_queries: list = field(default_factory=list)      # (ts, qname, proto, dst, port)
    dns_answers: dict = field(default_factory=dict)      # address -> hostname
    sni: dict = field(default_factory=dict)              # (dst, dport) -> hostname
    link_types: set = field(default_factory=set)
    truncated: int = 0


def _iter_records(data: bytes):
    if len(data) < 24:
        raise PcapError("file is too short to be a pcap")
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, nano = "<", False
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, nano = ">", False
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, nano = "<", True
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, nano = ">", True
    elif magic in (b"\x0a\x0d\x0d\x0a",):
        raise PcapError("pcapng is not supported — capture with -F pcap")
    else:
        raise PcapError(f"not a pcap file (magic {magic!r})")
    (_vmaj, _vmin, _tz, _sig, _snap, link) = struct.unpack(endian + "HHiIII", data[4:24])
    off = 24
    while off + 16 <= len(data):
        ts_sec, ts_frac, caplen, origlen = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        if caplen > len(data) - off:
            break  # truncated final record
        pkt = data[off:off + caplen]
        off += caplen
        ts = ts_sec + (ts_frac / 1e9 if nano else ts_frac / 1e6)
        yield link, ts, pkt, origlen > caplen


def _strip_link(link: int, pkt: bytes):
    """Return (ethertype, payload) or (None, None) when the frame is not IP."""
    if link == LINKTYPE_ETHERNET:
        if len(pkt) < 14:
            return None, None
        etype = struct.unpack("!H", pkt[12:14])[0]
        rest = pkt[14:]
        while etype in (0x8100, 0x88A8):  # VLAN tags
            if len(rest) < 4:
                return None, None
            etype = struct.unpack("!H", rest[2:4])[0]
            rest = rest[4:]
        return etype, rest
    if link == LINKTYPE_RAW:
        if not pkt:
            return None, None
        v = pkt[0] >> 4
        return (0x0800 if v == 4 else 0x86DD if v == 6 else None), pkt
    if link == LINKTYPE_LINUX_SLL:
        if len(pkt) < 16:
            return None, None
        return struct.unpack("!H", pkt[14:16])[0], pkt[16:]
    if link == LINKTYPE_LINUX_SLL2:
        if len(pkt) < 20:
            return None, None
        return struct.unpack("!H", pkt[0:2])[0], pkt[20:]
    if link == LINKTYPE_NULL:
        if len(pkt) < 4:
            return None, None
        fam = struct.unpack("<I", pkt[:4])[0]
        return (0x0800 if fam == 2 else 0x86DD if fam in (24, 28, 30) else None), pkt[4:]
    return None, None


def _parse_ip(etype: int, data: bytes):
    """Return (proto, src, dst, payload, ipv6) or None."""
    if etype == 0x0800:
        if len(data) < 20:
            return None
        ihl = (data[0] & 0x0F) * 4
        if ihl < 20 or len(data) < ihl:
            return None
        proto = data[9]
        total = struct.unpack("!H", data[2:4])[0]
        src = str(ipaddress.IPv4Address(data[12:16]))
        dst = str(ipaddress.IPv4Address(data[16:20]))
        body = data[ihl:total] if 0 < total <= len(data) else data[ihl:]
        return proto, src, dst, body, False
    if etype == 0x86DD:
        if len(data) < 40:
            return None
        nxt = data[6]
        src = str(ipaddress.IPv6Address(data[8:24]))
        dst = str(ipaddress.IPv6Address(data[24:40]))
        body = data[40:]
        # Walk the common extension headers so a fragmented/optioned packet is
        # still attributed rather than silently dropped.
        for _ in range(8):
            if nxt in (0, 43, 60):  # hop-by-hop, routing, dest options
                if len(body) < 8:
                    return None
                ext_len = (body[1] + 1) * 8
                nxt, body = body[0], body[ext_len:]
            elif nxt == 44:  # fragment
                if len(body) < 8:
                    return None
                nxt, body = body[0], body[8:]
            else:
                break
        return nxt, src, dst, body, True
    return None


def _parse_dns(payload: bytes):
    """Return (qname, [(name, address)...]) from a DNS message, or None."""
    if len(payload) < 12:
        return None
    qdcount, ancount = struct.unpack("!HH", payload[4:8])
    off = 12

    def read_name(o: int):
        labels, hops = [], 0
        while o < len(payload):
            ln = payload[o]
            if ln == 0:
                return ".".join(labels), o + 1
            if ln & 0xC0 == 0xC0:  # compression pointer
                if o + 1 >= len(payload) or hops > 8:
                    return None, o + 2
                ptr = struct.unpack("!H", payload[o:o + 2])[0] & 0x3FFF
                sub, _ = read_name(ptr)
                if sub:
                    labels.append(sub)
                return ".".join(labels), o + 2
            o += 1
            if o + ln > len(payload):
                return None, o
            labels.append(payload[o:o + ln].decode("ascii", "replace"))
            o += ln
            hops += 1
        return None, o

    qname = None
    for i in range(qdcount):
        name, off = read_name(off)
        if i == 0:
            qname = name
        off += 4
        if off > len(payload):
            return (qname, [])
    answers = []
    for _ in range(ancount):
        name, off = read_name(off)
        if off + 10 > len(payload):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", payload[off:off + 10])
        off += 10
        rdata = payload[off:off + rdlen]
        off += rdlen
        try:
            if rtype == 1 and rdlen == 4:
                answers.append((name or qname, str(ipaddress.IPv4Address(rdata))))
            elif rtype == 28 and rdlen == 16:
                answers.append((name or qname, str(ipaddress.IPv6Address(rdata))))
        except (ipaddress.AddressValueError, ValueError):
            pass
    return qname, answers


def _parse_tls_sni(payload: bytes):
    """Extract the SNI host name from a TLS ClientHello, or None."""
    # TLS record: type(1) version(2) length(2); handshake: type(1) length(3)
    if len(payload) < 43 or payload[0] != 0x16:
        return None
    if payload[5] != 0x01:  # not a ClientHello
        return None
    off = 5 + 4 + 2 + 32  # handshake header + client_version + random
    if off >= len(payload):
        return None
    sid_len = payload[off]
    off += 1 + sid_len
    if off + 2 > len(payload):
        return None
    cs_len = struct.unpack("!H", payload[off:off + 2])[0]
    off += 2 + cs_len
    if off + 1 > len(payload):
        return None
    comp_len = payload[off]
    off += 1 + comp_len
    if off + 2 > len(payload):
        return None
    ext_total = struct.unpack("!H", payload[off:off + 2])[0]
    off += 2
    end = min(len(payload), off + ext_total)
    while off + 4 <= end:
        etype, elen = struct.unpack("!HH", payload[off:off + 4])
        off += 4
        if etype == 0x0000 and off + 5 <= len(payload):  # server_name
            list_end = off + elen
            p = off + 2
            while p + 3 <= min(list_end, len(payload)):
                ntype = payload[p]
                nlen = struct.unpack("!H", payload[p + 1:p + 3])[0]
                p += 3
                if ntype == 0 and p + nlen <= len(payload):
                    return payload[p:p + nlen].decode("ascii", "replace")
                p += nlen
            return None
        off += elen
    return None


def parse(data: bytes) -> Observation:
    obs = Observation()
    for link, ts, pkt, truncated in _iter_records(data):
        obs.link_types.add(link)
        if truncated:
            obs.truncated += 1
        etype, body = _strip_link(link, pkt)
        if etype is None:
            continue
        parsed = _parse_ip(etype, body)
        if parsed is None:
            continue
        proto_num, src, dst, l4, ipv6 = parsed
        if proto_num == 6 and len(l4) >= 20:
            sport, dport = struct.unpack("!HH", l4[:4])
            doff = (l4[12] >> 4) * 4
            flags = l4[13]
            payload = l4[doff:] if doff <= len(l4) else b""
            p = Packet(ts, "tcp", src, dst, sport, dport, ipv6, payload,
                       tcp_syn=bool(flags & 0x02) and not bool(flags & 0x10))
            obs.packets.append(p)
            if payload:
                host = _parse_tls_sni(payload)
                if host:
                    obs.sni[(dst, dport)] = host
                if dport == 53 and len(payload) > 2:  # DNS over TCP (2-byte length prefix)
                    res = _parse_dns(payload[2:])
                    if res:
                        obs.dns_queries.append((ts, res[0], "tcp", dst, dport))
        elif proto_num == 17 and len(l4) >= 8:
            sport, dport = struct.unpack("!HH", l4[:4])
            payload = l4[8:]
            obs.packets.append(Packet(ts, "udp", src, dst, sport, dport, ipv6, payload))
            if dport == 53 or sport == 53:
                res = _parse_dns(payload)
                if res:
                    qname, answers = res
                    if dport == 53:
                        obs.dns_queries.append((ts, qname, "udp", dst, dport))
                    for name, addr in answers:
                        obs.dns_answers[addr] = name
    return obs


def _scope_of(addr: str) -> str:
    """Classify a destination by reachability: 'loopback', 'link-local'
    (LAN-scope: link-local unicast and multicast, which never leave the segment),
    or 'routable'. Judging LAN-scope discovery traffic as internet egress made the
    first real observation report a leak that could not reach the internet, while
    saying nothing about what actually left the host."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return "routable"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return "link-local"
    return "routable"


def to_flows(obs: Observation, *, local_prefixes=("127.", "::1"), mode: str = "normal",
             harness_networks=(), return_local: bool = False):
    """Turn an Observation into the strict flow records classify_flow consumes.

    One record per (dst, dport, proto) conversation. Loopback is dropped: the
    capture shares the browser's namespace, so its own internal traffic is not
    egress. Plaintext DNS is emitted as proto "dns" so the policy's resolver rules
    apply; everything else is named by SNI or by an observed DNS answer, and stays
    unnamed (hence unattributed) when neither is available.
    """
    seen = {}
    local: dict = {}
    harness_nets = []
    for n in harness_networks or ():
        try:
            harness_nets.append(ipaddress.ip_network(n, strict=False))
        except ValueError:
            pass

    def _harness(addr: str) -> bool:
        """Traffic inside the observation harness's OWN container network is
        infrastructure (the embedded DNS resolver, the bridge peer), not browser
        egress. Only the networks the caller declares are excluded, so a real
        proxy on a private address is still judged."""
        if not harness_nets:
            return False
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return False
        return any(ip in n for n in harness_nets)

    for p in obs.packets:
        if any(p.dst.startswith(pref) for pref in local_prefixes):
            continue
        scope = _scope_of(p.dst)
        key = (p.dst, p.dport, p.proto)
        if scope != "routable" or _harness(p.dst):
            # Recorded, never silently dropped: the observer writes these to the
            # evidence so a reviewer sees exactly what was set aside and why.
            if key not in local:
                local[key] = {"proto": p.proto, "addr": p.dst, "port": int(p.dport),
                              "ipv6": bool(p.ipv6),
                              "scope": "harness-network" if _harness(p.dst) else scope}
            continue
        if key in seen:
            continue
        is_dns = p.dport == 53 or p.sport == 53
        host = obs.sni.get((p.dst, p.dport)) or obs.dns_answers.get(p.dst) or ""
        if is_dns:
            proto = "dns"
        elif p.proto == "tcp" and p.dport == 443:
            proto = "https"
        elif p.proto == "tcp" and p.dport == 80:
            proto = "http"
        elif p.proto == "udp" and p.dport == 443:
            proto = "quic"
        else:
            proto = p.proto
        seen[key] = {
            "proto": proto,
            "host": host,
            "addr": p.dst,
            "port": int(p.dport),
            "ipv6": bool(p.ipv6),
            "is_dns": bool(is_dns),
            "mode": mode,
            "via_proxy": False,
            "bypasses_route": bool(p.ipv6),
            "user_initiated": False,
            "doh_down": False,
        }
    if return_local:
        return list(seen.values()), list(local.values())
    return list(seen.values())
