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
    # Non-TCP/UDP datagrams (ICMP, GRE, ESP, SCTP, IP-in-IP, non-first fragments)
    # are real packets to a real destination. They are kept as packets with a
    # protocol name and no ports, so they become flows and are judged - they used
    # to vanish, which let any exfiltration over them read as a clean capture.
    other: bool = False


@dataclass
class Observation:
    """Everything the capture saw, ready to be turned into policy flow records."""
    packets: list = field(default_factory=list)
    dns_queries: list = field(default_factory=list)      # (ts, qname, proto, dst, port)
    # EVERY name seen for an address / endpoint, never the last one: two
    # connections to one anycast IP:443 (one to telemetry, one to an allowed
    # service) must both be judged, whatever order the packets arrived in.
    dns_answers: dict = field(default_factory=dict)      # address -> {hostnames}
    sni: dict = field(default_factory=dict)              # (dst, dport) -> {hostnames}
    sni_conn: dict = field(default_factory=dict)         # (src, sport, dst, dport) -> {hostnames}
    link_types: set = field(default_factory=set)
    truncated: int = 0
    records: int = 0
    undecoded: dict = field(default_factory=dict)        # reason -> packet count
    corrupt_tail_bytes: int = 0                          # bytes left unparsed at EOF
    # Non-IP ethertypes that are ordinary link housekeeping and carry no payload
    # the browser could exfiltrate through. Everything else non-IP is counted.
    benign_ethertypes = (0x0806,)                        # ARP

    def note_undecoded(self, reason: str) -> None:
        self.undecoded[reason] = self.undecoded.get(reason, 0) + 1

    def problems(self, *, min_packets: int = 1) -> list:
        """Reasons this capture cannot support a verdict. An empty list means the
        capture is complete enough to judge; anything else must FAIL the run,
        because "the parser saw nothing" and "the browser sent nothing" look
        identical to the caller."""
        out = []
        if self.records == 0:
            out.append("capture holds zero packets (header only): nothing was observed")
        elif len(self.packets) < min_packets:
            out.append(f"capture decoded {len(self.packets)} IP packet(s), need >= {min_packets}")
        known = (LINKTYPE_ETHERNET, LINKTYPE_RAW, LINKTYPE_LINUX_SLL, LINKTYPE_LINUX_SLL2, LINKTYPE_NULL)
        unknown = sorted(lt for lt in self.link_types if lt not in known)
        if unknown:
            out.append(f"unknown link type(s) {unknown}: frames cannot be decoded")
        if self.truncated:
            out.append(f"{self.truncated} packet(s) truncated by the snaplen: payload not fully seen")
        if self.corrupt_tail_bytes:
            out.append(f"{self.corrupt_tail_bytes} byte(s) at the end of the capture could not be parsed")
        for why, n in sorted(self.undecoded.items()):
            out.append(f"{n} packet(s) not decoded: {why}")
        return out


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
    yield ("header", link)
    off = 24
    while off + 16 <= len(data):
        ts_sec, ts_frac, caplen, origlen = struct.unpack(endian + "IIII", data[off:off + 16])
        if caplen > len(data) - off - 16 or caplen > 0x40000:
            # A record that runs past EOF (or claims an absurd length): everything
            # from here on is unreadable. Say so instead of dropping it silently.
            yield ("tail", len(data) - off)
            return
        off += 16
        pkt = data[off:off + caplen]
        off += caplen
        ts = ts_sec + (ts_frac / 1e9 if nano else ts_frac / 1e6)
        yield ("record", link, ts, pkt, origlen > caplen)
    if off < len(data):
        yield ("tail", len(data) - off)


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
    """Return (proto, src, dst, payload, ipv6, fragment) or None.

    `fragment` is True for a datagram fragment that is NOT the first: it has no
    transport header, so reading its bytes as one would invent ports. It is
    reported as a flow of its own instead of being mis-decoded or dropped."""
    if etype == 0x0800:
        if len(data) < 20 or data[0] >> 4 != 4:
            return None
        ihl = (data[0] & 0x0F) * 4
        if ihl < 20 or len(data) < ihl:
            return None
        proto = data[9]
        total = struct.unpack("!H", data[2:4])[0]
        frag = struct.unpack("!H", data[6:8])[0] & 0x1FFF  # fragment offset (8-byte units)
        src = str(ipaddress.IPv4Address(data[12:16]))
        dst = str(ipaddress.IPv4Address(data[16:20]))
        body = data[ihl:total] if ihl < total <= len(data) else data[ihl:]
        return proto, src, dst, body, False, frag != 0
    if etype == 0x86DD:
        if len(data) < 40 or data[0] >> 4 != 6:
            return None
        nxt = data[6]
        src = str(ipaddress.IPv6Address(data[8:24]))
        dst = str(ipaddress.IPv6Address(data[24:40]))
        body = data[40:]
        frag = False
        # Walk the extension headers so an optioned packet is still attributed.
        # AH(51) has its own length unit; ESP(50), Mobility(135) and HIP(139) are
        # not walked into - they surface as an "ip-<n>" flow, never a silent drop.
        for _ in range(12):
            if nxt in (0, 43, 60, 135, 139):  # hop-by-hop, routing, dest opts, mobility, HIP
                if nxt in (135, 139) or len(body) < 8:
                    break
                ext_len = (body[1] + 1) * 8
                if ext_len > len(body):
                    return None
                nxt, body = body[0], body[ext_len:]
            elif nxt == 51:  # AH: length in 4-byte units minus 2
                if len(body) < 12:
                    break
                ext_len = (body[1] + 2) * 4
                if ext_len > len(body):
                    return None
                nxt, body = body[0], body[ext_len:]
            elif nxt == 44:  # fragment header
                if len(body) < 8:
                    return None
                off = struct.unpack("!H", body[2:4])[0] >> 3
                if off:
                    frag = True
                nxt, body = body[0], body[8:]
            else:
                break
        return nxt, src, dst, body, True, frag
    return None


def _parse_dns(payload: bytes):
    """Return (qname, [(name, address)...]) from a DNS message, or None."""
    if len(payload) < 12:
        return None
    qdcount, ancount = struct.unpack("!HH", payload[4:8])
    off = 12

    def read_name(o: int):
        """Iterative, with a jump budget: a compression pointer that points at
        itself (or loops) used to recurse until the interpreter gave up, turning
        one crafted datagram into a crash of the observer."""
        labels, jumps, end = [], 0, None
        while o < len(payload):
            ln = payload[o]
            if ln == 0:
                return ".".join(labels), (end if end is not None else o + 1)
            if ln & 0xC0 == 0xC0:  # compression pointer
                if o + 1 >= len(payload):
                    return None, (end if end is not None else o + 2)
                if end is None:
                    end = o + 2
                jumps += 1
                if jumps > 16:
                    return None, end
                o = struct.unpack("!H", payload[o:o + 2])[0] & 0x3FFF
                continue
            if ln & 0xC0:
                return None, (end if end is not None else o + 1)
            o += 1
            if o + ln > len(payload):
                return None, (end if end is not None else o)
            labels.append(payload[o:o + ln].decode("ascii", "replace"))
            o += ln
            if len(labels) > 127:
                return None, (end if end is not None else o)
        return None, (end if end is not None else o)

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


def _parse_tls_sni(payload: bytes) -> list:
    """Every SNI host name in a TLS ClientHello (normally one), or []."""
    # TLS record: type(1) version(2) length(2); handshake: type(1) length(3)
    if len(payload) < 43 or payload[0] != 0x16:
        return []
    if payload[5] != 0x01:  # not a ClientHello
        return []
    off = 5 + 4 + 2 + 32  # handshake header + client_version + random
    if off >= len(payload):
        return []
    sid_len = payload[off]
    off += 1 + sid_len
    if off + 2 > len(payload):
        return []
    cs_len = struct.unpack("!H", payload[off:off + 2])[0]
    off += 2 + cs_len
    if off + 1 > len(payload):
        return []
    comp_len = payload[off]
    off += 1 + comp_len
    if off + 2 > len(payload):
        return []
    ext_total = struct.unpack("!H", payload[off:off + 2])[0]
    off += 2
    end = min(len(payload), off + ext_total)
    names = []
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
                    names.append(payload[p:p + nlen].decode("ascii", "replace").lower())
                p += nlen
        off += elen
    return names


_IP_PROTO_NAMES = {1: "icmp", 2: "igmp", 4: "ipip", 41: "ip6in4", 47: "gre", 50: "esp", 51: "ah",
                   58: "icmpv6", 89: "ospf", 103: "pim", 112: "vrrp", 132: "sctp", 136: "udplite"}


def _other_proto(proto_num: int) -> str:
    return _IP_PROTO_NAMES.get(proto_num, f"ip-{proto_num}")


def parse(data: bytes) -> Observation:
    obs = Observation()
    for rec in _iter_records(data):
        if rec[0] == "header":
            obs.link_types.add(rec[1])
            continue
        if rec[0] == "tail":
            obs.corrupt_tail_bytes += rec[1]
            continue
        _kind, link, ts, pkt, truncated = rec
        obs.records += 1
        obs.link_types.add(link)
        if truncated:
            obs.truncated += 1
        etype, body = _strip_link(link, pkt)
        if etype is None:
            obs.note_undecoded(f"link type {link} frame is not decodable")
            continue
        if etype not in (0x0800, 0x86DD):
            if etype not in obs.benign_ethertypes:
                obs.note_undecoded(f"non-IP ethertype 0x{etype:04x}")
            continue
        parsed = _parse_ip(etype, body)
        if parsed is None:
            obs.note_undecoded("malformed IP header")
            continue
        proto_num, src, dst, l4, ipv6, fragment = parsed
        if fragment:
            # No transport header in a non-first fragment; do not read its bytes as one.
            obs.packets.append(Packet(ts, "ip-fragment", src, dst, 0, 0, ipv6, b"", other=True))
            continue
        if proto_num == 6:
            if len(l4) < 20:
                obs.note_undecoded("TCP segment shorter than its header")
                continue
            sport, dport = struct.unpack("!HH", l4[:4])
            doff = (l4[12] >> 4) * 4
            flags = l4[13]
            payload = l4[doff:] if doff <= len(l4) else b""
            p = Packet(ts, "tcp", src, dst, sport, dport, ipv6, payload,
                       tcp_syn=bool(flags & 0x02) and not bool(flags & 0x10))
            obs.packets.append(p)
            if payload:
                for host in _parse_tls_sni(payload):
                    obs.sni.setdefault((dst, dport), set()).add(host)
                    obs.sni_conn.setdefault((src, sport, dst, dport), set()).add(host)
                if dport == 53 and len(payload) > 2:  # DNS over TCP (2-byte length prefix)
                    res = _parse_dns(payload[2:])
                    if res:
                        obs.dns_queries.append((ts, res[0], "tcp", dst, dport))
        elif proto_num == 17:
            if len(l4) < 8:
                obs.note_undecoded("UDP datagram shorter than its header")
                continue
            sport, dport = struct.unpack("!HH", l4[:4])
            payload = l4[8:]
            obs.packets.append(Packet(ts, "udp", src, dst, sport, dport, ipv6, payload))
            if dport == 53 or sport == 53:
                res = _parse_dns(payload)
                if res:
                    qname, answers = res
                    if dport == 53:
                        obs.dns_queries.append((ts, qname, "udp", dst, dport))
                    elif sport == 53:
                        # Only a datagram that comes FROM port 53 can answer. A
                        # packet the subject sends TO a resolver port must not be
                        # able to teach the observer which names to trust.
                        for name, addr in answers:
                            if name:
                                obs.dns_answers.setdefault(addr, set()).add(name)
        else:
            obs.packets.append(Packet(ts, _other_proto(proto_num), src, dst, 0, 0, ipv6, b"", other=True))
    return obs


def _scope_of(addr: str) -> str:
    """Classify a destination by reachability: 'loopback', 'link-local'
    (LAN-scope traffic that cannot cross a router), or 'routable'.

    Narrow on purpose. Only addresses that provably stay on the segment are set
    aside: IPv6 fe80::/10 and multicast of interface/link scope (ff01, ff02),
    IPv4 224.0.0.0/24 multicast, the limited broadcast and the unspecified
    address. Everything else is judged, including 169.254.0.0/16 (the cloud
    metadata endpoint lives at 169.254.169.254, an egress target, not a LAN
    peer) and multicast of wider scope, which a router can forward."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return "routable"
    if ip.is_loopback:
        return "loopback"
    if ip.is_unspecified:
        return "link-local"
    if ip.version == 4:
        if ip in ipaddress.ip_network("224.0.0.0/24") or ip == ipaddress.ip_address("255.255.255.255"):
            return "link-local"
        return "routable"
    if ip in ipaddress.ip_network("fe80::/10"):
        return "link-local"
    if ip.is_multicast and (ip.packed[1] & 0x0F) in (1, 2):
        return "link-local"
    return "routable"


def to_flows(obs: Observation, *, mode: str = "normal", harness_networks=(),
             own_addresses=(), return_local: bool = False):
    """Turn an Observation into the strict flow records classify_flow consumes.

    One record per (connection endpoint, name): a connection is judged by the name
    IT carried, and an endpoint that carried several names yields one record per
    name, so an allowed name can never mask a prohibited one on a shared address.
    Loopback is dropped (the capture shares the browser's namespace). Plaintext DNS
    is emitted as proto "dns" so the resolver rules apply. A destination with no
    observed name stays unnamed, which the policy treats as unattributed.

    `own_addresses` are the subject's own addresses: packets addressed TO them are
    inbound replies, not egress, and are recorded as set aside. `harness_networks`
    are the harness's exact infrastructure addresses (the bridge gateway); nothing
    broader is excluded.
    """
    seen = {}
    local: dict = {}
    harness_nets = []
    for n in harness_networks or ():
        try:
            harness_nets.append(ipaddress.ip_network(n, strict=False))
        except ValueError:
            pass
    own = set()
    for a in own_addresses or ():
        try:
            own.add(ipaddress.ip_address(a))
        except ValueError:
            pass

    def _in_harness(addr: str) -> bool:
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return False
        return any(ip in n for n in harness_nets)

    def _is_own(addr: str) -> bool:
        try:
            return ipaddress.ip_address(addr) in own
        except ValueError:
            return False

    def _names(p) -> list:
        conn = obs.sni_conn.get((p.src, p.sport, p.dst, p.dport))
        names = sorted(conn or obs.sni.get((p.dst, p.dport)) or obs.dns_answers.get(p.dst) or ())
        return names or [""]

    for p in obs.packets:
        scope = _scope_of(p.dst)
        if scope == "loopback":
            continue
        key = (p.dst, p.dport, p.proto)
        why = ("inbound-reply" if _is_own(p.dst) else
               "harness-network" if _in_harness(p.dst) else
               scope if scope != "routable" else "")
        if why:
            # Recorded, never silently dropped: the observer writes these to the
            # evidence so a reviewer sees exactly what was set aside and why.
            if key not in local:
                local[key] = {"proto": p.proto, "addr": p.dst, "port": int(p.dport),
                              "ipv6": bool(p.ipv6), "scope": why}
            continue
        is_dns = (not p.other) and (p.dport == 53 or p.sport == 53)
        for host in ([""] if p.other else _names(p)):
            fkey = key + (host,)
            if fkey in seen:
                continue
            if p.other:
                proto = p.proto
            elif is_dns:
                proto = "dns"
            elif p.proto == "tcp" and p.dport == 443:
                proto = "https"
            elif p.proto == "tcp" and p.dport == 80:
                proto = "http"
            elif p.proto == "udp" and p.dport == 443:
                proto = "quic"
            else:
                proto = p.proto
            seen[fkey] = {
                "proto": proto,
                "host": host,
                "addr": p.dst,
                "port": None if p.other else int(p.dport),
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
