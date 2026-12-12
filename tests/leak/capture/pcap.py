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
    # Transport detail the per-connection model needs. flags is the raw TCP flag
    # byte; caplen/origlen are the captured and on-the-wire sizes of the frame
    # (origlen > caplen means the snapshot length cut the packet).
    flags: int = 0
    caplen: int = 0
    origlen: int = 0
    # A TLS ClientHello seen in THIS packet, and the names it carried. A hello
    # that names nothing is still a hello: it must not be named from elsewhere.
    hello: bool = False
    sni: tuple = ()
    seq: int = 0            # TCP sequence number (stream reassembly of the first bytes)
    quic_initial: bool = False   # UDP payload has the shape of a QUIC Initial (see _quic_initial_shape)


@dataclass
class DnsAnswer:
    """One address a DNS response gave for a question, with the facts that decide
    whether a later connection may be named from it."""
    ts: float
    ttl: int
    qname: str          # the name the subject ASKED for (the name it will connect by)
    addr: str
    resolver: str       # the address that answered
    client: str         # the address that asked


@dataclass
class Connection:
    """One transport conversation: a 5-tuple plus a lifecycle, not an endpoint.

    Two connections to the same address and port are different connections with
    different names; a connection that reuses a closed connection's ports is a
    NEW one and inherits nothing from it."""
    proto: str
    init_addr: str
    init_port: int
    resp_addr: str
    resp_port: int
    ipv6: bool
    first_ts: float
    last_ts: float
    other: bool = False
    midstream: bool = False        # first packet seen was not a TCP SYN
    packets: int = 0
    init_packets: int = 0          # packets sent by the initiator
    resp_packets: int = 0
    init_payload: int = 0          # payload bytes sent by the initiator
    names: set = field(default_factory=set)   # SNI of the initiator's own ClientHello(s)
    hello_seen: bool = False       # a ClientHello was sent, whether or not it named anything
    established: bool = False
    closed: bool = False
    fin_from: set = field(default_factory=set)
    # What the RESPONDER side sent, kept so a connection can be re-oriented (swap)
    # when the subject turns out to be the real initiator.
    resp_payload: int = 0
    resp_names: set = field(default_factory=set)
    resp_hello: bool = False
    init_segs: list = field(default_factory=list)   # [(seq, payload)] first bytes the initiator sent
    resp_segs: list = field(default_factory=list)
    quic_initial: bool = False     # initiator sent a datagram shaped like a QUIC Initial
    resp_quic: bool = False
    own_synack: bool = False       # the subject itself answered a SYN (a real inbound connection)
    reoriented: bool = False


# Bounds on everything a hostile datagram can make the DNS decoder do.
MAX_DNS_JUMPS = 16          # compression pointers followed per name
MAX_DNS_NAME = 255          # RFC 1035 name length
MAX_DNS_RECORDS = 64        # question + answer records decoded per message
MAX_DNS_MESSAGE = 65535
UDP_IDLE_SECONDS = 120.0    # a UDP 5-tuple silent for longer starts a new conversation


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
    version: tuple = (2, 4)                              # pcap file format version
    snaplen: int = 0                                     # snapshot length the header declares
    truncated_needed: int = 0                            # truncated packets whose cut data matters
    dns_records: list = field(default_factory=list)      # DnsAnswer, only answers to a real query
    dns_unmatched: int = 0                               # answers with no preceding matching query
    # Non-IP ethertypes that are ordinary link housekeeping and carry no payload
    # the browser could exfiltrate through. Everything else non-IP is counted.
    benign_ethertypes = (0x0806,)                        # ARP

    def note_undecoded(self, reason: str) -> None:
        self.undecoded[reason] = self.undecoded.get(reason, 0) + 1

    # Snapshot length below this cannot hold a ClientHello's SNI behind a modern
    # key share or a full DNS answer: a header declaring less is a collector
    # misconfiguration whatever the packets look like.
    MIN_SNAPLEN = 1600

    def inconclusive(self) -> list:
        """Reasons the capture MAY be missing information, as opposed to being
        provably wrong. These make the run BLOCKED (cannot decide), not clean and
        not necessarily a leak: the capture is incomplete, so no verdict is safe."""
        out = []
        if self.snaplen and self.snaplen < self.MIN_SNAPLEN:
            out.append(f"snapshot length {self.snaplen} is below {self.MIN_SNAPLEN}: payload that names "
                       f"a destination (SNI, DNS) may be cut off by design")
        if self.truncated:
            out.append(f"{self.truncated} packet(s) truncated by the snaplen (captured < original length)"
                       + (f"; {self.truncated_needed} of them cut data needed for classification "
                          f"(a TLS ClientHello, a DNS message or a protocol header)" if self.truncated_needed else ""))
        if self.corrupt_tail_bytes:
            out.append(f"{self.corrupt_tail_bytes} byte(s) at the end of the capture could not be parsed "
                       f"(a partial packet record: the collector was cut off mid-write)")
        return out

    def problems(self, *, min_packets: int = 1) -> list:
        """Reasons this capture cannot support a verdict. An empty list means the
        capture is complete enough to judge; anything else must FAIL the run,
        because "the parser saw nothing" and "the browser sent nothing" look
        identical to the caller. Includes inconclusive() reasons."""
        out = []
        if self.records == 0:
            out.append("capture holds zero packets (header only): nothing was observed")
        elif len(self.packets) < min_packets:
            out.append(f"capture decoded {len(self.packets)} IP packet(s), need >= {min_packets}")
        known = (LINKTYPE_ETHERNET, LINKTYPE_RAW, LINKTYPE_LINUX_SLL, LINKTYPE_LINUX_SLL2, LINKTYPE_NULL)
        unknown = sorted(lt for lt in self.link_types if lt not in known)
        if unknown:
            out.append(f"unknown link type(s) {unknown}: frames cannot be decoded")
        out += self.inconclusive()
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
    (vmaj, vmin, _tz, _sig, snap, link) = struct.unpack(endian + "HHiIII", data[4:24])
    if (vmaj, vmin) != (2, 4):
        raise PcapError(f"unsupported pcap version {vmaj}.{vmin} (this reader decodes 2.4 only)")
    yield ("header", link, snap, (vmaj, vmin))
    off = 24
    while off + 16 <= len(data):
        ts_sec, ts_frac, caplen, origlen = struct.unpack(endian + "IIII", data[off:off + 16])
        if caplen > len(data) - off - 16 or caplen > 0x40000 or origlen < caplen:
            # A record that runs past EOF (or claims an absurd length): everything
            # from here on is unreadable. Say so instead of dropping it silently.
            yield ("tail", len(data) - off)
            return
        off += 16
        pkt = data[off:off + caplen]
        off += caplen
        ts = ts_sec + (ts_frac / 1e9 if nano else ts_frac / 1e6)
        yield ("record", link, ts, pkt, origlen > caplen, origlen)
    if off < len(data):
        yield ("tail", len(data) - off)


ARPHRD_LOOPBACK = 772        # Linux device type of "lo" (include/uapi/linux/if_arp.h)
SLL_PACKET_OUTGOING = 4      # "sent by us": sll_pkttype PACKET_OUTGOING


def count_loopback_records(data: bytes) -> int:
    """How many records of a Linux "cooked" capture are frames the loopback device
    delivered INCOMING.

    This is NOT an egress judgement (loopback never leaves the namespace; to_flows
    records those flows as scope `loopback` and does not judge them). It is the
    arithmetic that lets the collector's own packet counters be checked exactly.
    On Linux the kernel hands a capture socket TWO copies of every loopback frame
    (once outgoing, once incoming) and counts both in "packets received by filter";
    libpcap then discards the outgoing copy in user space so that tcpdump does not
    show the packet twice (pcap-linux.c, linux_check_direction(): "If this is from
    the loopback device, reject it; we'll see the packet as an incoming packet as
    well, and we don't want to see it twice"). So for every loopback frame in the
    file the kernel count carries exactly one more packet than the file does.

    Returns 0 for any other link type and for a file that cannot be read, which
    makes the caller as strict as it was before this function existed.
    """
    n = 0
    try:
        link = None
        for rec in _iter_records(data):
            if rec[0] == "header":
                link = rec[1]
                if link not in (LINKTYPE_LINUX_SLL, LINKTYPE_LINUX_SLL2):
                    return 0
            elif rec[0] == "record":
                pkt = rec[3]
                if link == LINKTYPE_LINUX_SLL2:
                    # SLL2: proto(2) rsvd(2) ifindex(4) arphrd(2) pkttype(1) alen(1) addr(8)
                    if len(pkt) < 20:
                        continue
                    arphrd, pkttype = struct.unpack("!H", pkt[8:10])[0], pkt[10]
                else:
                    # SLL: pkttype(2) arphrd(2) alen(2) addr(8) proto(2)
                    if len(pkt) < 16:
                        continue
                    pkttype, arphrd = struct.unpack("!H", pkt[0:2])[0], struct.unpack("!H", pkt[2:4])[0]
                if arphrd == ARPHRD_LOOPBACK and pkttype != SLL_PACKET_OUTGOING:
                    n += 1
    except (PcapError, struct.error):
        return 0
    return n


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


@dataclass
class DnsMessage:
    txid: int = 0
    response: bool = False
    qname: str = ""
    answers: list = field(default_factory=list)    # (owner, address, ttl) for A / AAAA
    cnames: dict = field(default_factory=dict)     # owner -> canonical target
    malformed: str = ""                            # why the message could not be fully decoded


def _read_dns_name(payload: bytes, o: int):
    """Decode a (possibly compressed) name at `o`. Returns (name | None, next
    offset, error). ITERATIVE with hard bounds: a pointer must go strictly
    backwards (a self-referencing or forward pointer is the only way to loop, and
    is refused outright), at most MAX_DNS_JUMPS pointers are followed, and the
    decoded name may not exceed MAX_DNS_NAME. A hostile datagram can therefore
    cost a fixed number of steps and never recursion."""
    labels, jumps, end, total = [], 0, None, 0
    steps = 0
    while True:
        steps += 1
        if steps > MAX_DNS_NAME + MAX_DNS_JUMPS + 2 or o >= len(payload):
            return None, (end if end is not None else o), "name runs past the message"
        ln = payload[o]
        if ln == 0:
            return ".".join(labels).lower(), (end if end is not None else o + 1), ""
        if ln & 0xC0 == 0xC0:
            if o + 1 >= len(payload):
                return None, (end if end is not None else o + 2), "truncated compression pointer"
            target = struct.unpack("!H", payload[o:o + 2])[0] & 0x3FFF
            if end is None:
                end = o + 2
            jumps += 1
            if jumps > MAX_DNS_JUMPS:
                return None, end, f"more than {MAX_DNS_JUMPS} compression pointers"
            if target >= o:
                return None, end, "compression pointer does not point backwards (loop or forward reference)"
            if target < 12:
                return None, end, "compression pointer into the header"
            o = target
            continue
        if ln & 0xC0:
            return None, (end if end is not None else o + 1), "reserved label type"
        o += 1
        if o + ln > len(payload):
            return None, (end if end is not None else o), "label runs past the message"
        total += ln + 1
        if total > MAX_DNS_NAME:
            return None, (end if end is not None else o), f"name longer than {MAX_DNS_NAME}"
        labels.append(payload[o:o + ln].decode("ascii", "replace"))
        o += ln


def _parse_dns_message(payload: bytes):
    """Decode a DNS message into a DnsMessage, or None when it is not even a
    header. Every failure is reported in `.malformed` instead of raised."""
    if len(payload) < 12:
        return None
    if len(payload) > MAX_DNS_MESSAGE:
        return DnsMessage(malformed="message larger than 65535 bytes")
    txid, flags, qdcount, ancount = struct.unpack("!HHHH", payload[:8])
    msg = DnsMessage(txid=txid, response=bool(flags & 0x8000))
    if qdcount > MAX_DNS_RECORDS or ancount > MAX_DNS_RECORDS:
        msg.malformed = f"record counts {qdcount}/{ancount} exceed the decoder bound {MAX_DNS_RECORDS}"
        return msg
    off = 12
    for i in range(qdcount):
        name, off, err = _read_dns_name(payload, off)
        if err or name is None:
            msg.malformed = f"question {i}: {err}"
            return msg
        if i == 0:
            msg.qname = name
        off += 4
        if off > len(payload):
            msg.malformed = "question runs past the message"
            return msg
    for i in range(ancount):
        name, off, err = _read_dns_name(payload, off)
        if err or name is None:
            msg.malformed = f"answer {i}: {err}"
            return msg
        if off + 10 > len(payload):
            msg.malformed = "answer header runs past the message"
            return msg
        rtype, _rclass, ttl, rdlen = struct.unpack("!HHIH", payload[off:off + 10])
        off += 10
        if off + rdlen > len(payload):
            msg.malformed = "answer data runs past the message"
            return msg
        rdata = payload[off:off + rdlen]
        if rtype == 5:      # CNAME: the target name may itself be compressed
            target, _n, terr = _read_dns_name(payload, off)
            if terr or target is None:
                msg.malformed = f"answer {i} CNAME target: {terr}"
                return msg
            msg.cnames[name] = target
        off += rdlen
        try:
            if rtype == 1 and rdlen == 4:
                msg.answers.append((name, str(ipaddress.IPv4Address(rdata)), ttl))
            elif rtype == 28 and rdlen == 16:
                msg.answers.append((name, str(ipaddress.IPv6Address(rdata)), ttl))
        except (ipaddress.AddressValueError, ValueError):
            pass
    return msg


def _answers_for_question(msg: DnsMessage) -> list:
    """The (address, ttl) records of a response that actually ANSWER its question:
    the record's owner is the asked name itself or is reached from it by a CNAME
    chain inside the same message. An unrelated record carried in the answer
    section (an additional name smuggled in) names nothing."""
    reach, cur = {msg.qname}, msg.qname
    for _ in range(MAX_DNS_JUMPS):
        nxt = msg.cnames.get(cur)
        if nxt is None or nxt in reach:
            break
        reach.add(nxt)
        cur = nxt
    return [(addr, ttl) for owner, addr, ttl in msg.answers if owner in reach]


def _parse_dns(payload: bytes):
    """Return (qname, [(name, address)...]) from a DNS message, or None."""
    msg = _parse_dns_message(payload)
    if msg is None:
        return None
    return msg.qname or None, [(o, a) for o, a, _t in msg.answers]


def _parse_client_hello(payload: bytes):
    """(is_client_hello, [SNI host names]). A hello with no server_name extension
    is (True, []): it IS a hello, and it names nothing."""
    # TLS record: type(1) version(2) length(2); handshake: type(1) length(3)
    if len(payload) < 43 or payload[0] != 0x16:
        return False, []
    if payload[5] != 0x01:  # not a ClientHello
        return False, []
    off = 5 + 4 + 2 + 32  # handshake header + client_version + random
    if off >= len(payload):
        return True, []
    sid_len = payload[off]
    off += 1 + sid_len
    if off + 2 > len(payload):
        return True, []
    cs_len = struct.unpack("!H", payload[off:off + 2])[0]
    off += 2 + cs_len
    if off + 1 > len(payload):
        return True, []
    comp_len = payload[off]
    off += 1 + comp_len
    if off + 2 > len(payload):
        return True, []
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
    return True, names


def _parse_tls_sni(payload: bytes) -> list:
    """Every SNI host name in a TLS ClientHello (normally one), or []."""
    return _parse_client_hello(payload)[1]


_IP_PROTO_NAMES = {1: "icmp", 2: "igmp", 4: "ipip", 41: "ip6in4", 47: "gre", 50: "esp", 51: "ah",
                   58: "icmpv6", 89: "ospf", 103: "pim", 112: "vrrp", 132: "sctp", 136: "udplite"}


def _other_proto(proto_num: int) -> str:
    return _IP_PROTO_NAMES.get(proto_num, f"ip-{proto_num}")


_TCP_OPTION_LENGTHS = {2: (4,), 3: (3,), 4: (2,), 5: (10, 18, 26, 34), 8: (10,), 19: (18,), 28: (4,),
                       34: (2, 6, 10, 14, 18)}


def _tcp_options_ok(opts: bytes) -> bool:
    """True if `opts` is a well-formed TCP options area of KNOWN options with their
    exact lengths (NOP/EOL padding allowed, EOL followed only by zero bytes). A
    data offset that claims 40 option bytes but holds arbitrary bytes - or a
    ClientHello - is not options, and must not make the payload vanish."""
    i = 0
    while i < len(opts):
        kind = opts[i]
        if kind == 0:
            return not any(opts[i + 1:])
        if kind == 1:
            i += 1
            continue
        if i + 1 >= len(opts):
            return False
        ln = opts[i + 1]
        if ln not in _TCP_OPTION_LENGTHS.get(kind, ()) or i + ln > len(opts):
            return False
        i += ln
    return True


def _quic_varint(b: bytes, o: int):
    if o >= len(b):
        return None, o
    n = 1 << (b[o] >> 6)
    if o + n > len(b):
        return None, o
    v = b[o] & 0x3F
    for x in b[o + 1:o + n]:
        v = (v << 8) | x
    return v, o + n


def _quic_initial_shape(payload: bytes) -> bool:
    """Does this UDP payload look like a client QUIC Initial (RFC 9000 long header,
    version 1 or 2, a datagram of at least 1200 bytes, consistent length fields)?
    SHAPE ONLY: the packet is encrypted and is not decrypted here, so what is
    inside a well-formed Initial to an allowed address is a documented limit
    (release/egress-policy.json, docs/ACCEPTANCE.md). Junk, a version-negotiation
    probe or a short-header datagram opening a flow is NOT an Initial."""
    if len(payload) < 1200 or payload[0] & 0xC0 != 0xC0:
        return False
    ver = struct.unpack("!I", payload[1:5])[0]
    if ver not in (1, 0x6B3343CF):
        return False
    if (payload[0] >> 4) & 3 != (0 if ver == 1 else 1):
        return False
    dcil = payload[5]
    if dcil > 20 or 6 + dcil >= len(payload):
        return False
    off = 6 + dcil
    scil = payload[off]
    if scil > 20:
        return False
    off += 1 + scil
    tok, off = _quic_varint(payload, off)
    if tok is None or off + tok >= len(payload):
        return False
    ln, off = _quic_varint(payload, off + tok)
    return ln is not None and ln >= 20 and off + ln <= len(payload)


def _reassemble(segs: list):
    """Contiguous prefix of a TCP byte stream from (seq, payload) segments, in
    sequence order, tolerant of reordering and retransmission. Stops at the first
    gap. Overlapping bytes keep the FIRST copy seen; the caller also judges each
    segment on its own, so a conflicting overlap cannot hide a name."""
    if not segs:
        return b""
    base = segs[0][0]
    rel = sorted((((s - base + 2**31) & 0xFFFFFFFF) - 2**31, d) for s, d in segs)
    pos = rel[0][0]
    out = bytearray()
    for r, d in rel:
        if r > pos:
            break
        if r + len(d) > pos:
            out += d[pos - r:]
            pos = r + len(d)
    return bytes(out)


def _needed_data_cut(link: int, pkt: bytes, etype, l4: bytes, proto_num, sport, dport) -> bool:
    """Is a snaplen-truncated packet cut inside data classification needs: a
    protocol header, a DNS message, or the start of a TLS handshake (where the
    SNI lives)? A packet cut deep inside bulk payload is less serious, but the
    capture is still reported as truncated either way."""
    if etype is None or proto_num is None:
        return True
    if proto_num == 6:
        if len(l4) < 20:
            return True
        doff = (l4[12] >> 4) * 4
        body = l4[doff:] if doff <= len(l4) else b""
        return bool(body[:1] == b"\x16" or dport == 53 or sport == 53 or doff > len(l4))
    if proto_num == 17:
        return len(l4) < 8 or dport == 53 or sport == 53 or l4[8:9] == b"\x16"
    return False


def parse(data: bytes) -> Observation:
    obs = Observation()
    pending_q: dict = {}   # (client, cport, resolver, rport, txid, qname) -> ts of the query
    for rec in _iter_records(data):
        if rec[0] == "header":
            obs.link_types.add(rec[1])
            obs.snaplen, obs.version = rec[2], rec[3]
            continue
        if rec[0] == "tail":
            obs.corrupt_tail_bytes += rec[1]
            continue
        _kind, link, ts, pkt, truncated, origlen = rec
        obs.records += 1
        obs.link_types.add(link)
        caplen = len(pkt)
        etype, body = _strip_link(link, pkt)
        if truncated:
            obs.truncated += 1
        if etype is None:
            obs.note_undecoded(f"link type {link} frame is not decodable")
            if truncated:
                obs.truncated_needed += 1
            continue
        if etype not in (0x0800, 0x86DD):
            if etype not in obs.benign_ethertypes:
                obs.note_undecoded(f"non-IP ethertype 0x{etype:04x}")
            if truncated:
                obs.truncated_needed += 1
            continue
        parsed = _parse_ip(etype, body)
        if parsed is None:
            obs.note_undecoded("malformed IP header")
            if truncated:
                obs.truncated_needed += 1
            continue
        proto_num, src, dst, l4, ipv6, fragment = parsed
        sp = dp = 0
        if len(l4) >= 4 and proto_num in (6, 17):
            sp, dp = struct.unpack("!HH", l4[:4])
        if truncated and _needed_data_cut(link, pkt, etype, l4, proto_num, sp, dp):
            obs.truncated_needed += 1
        if fragment:
            # No transport header in a non-first fragment; do not read its bytes as one.
            obs.packets.append(Packet(ts, "ip-fragment", src, dst, 0, 0, ipv6, b"", other=True,
                                      caplen=caplen, origlen=origlen))
            continue
        if proto_num == 6:
            if len(l4) < 20:
                obs.note_undecoded("TCP segment shorter than its header")
                continue
            sport, dport = sp, dp
            doff = (l4[12] >> 4) * 4
            flags = l4[13]
            seq = struct.unpack("!I", l4[4:8])[0]
            if doff < 20:
                obs.note_undecoded("TCP data offset below the 20-byte minimum header")
                continue
            if doff > len(l4):
                if not truncated:
                    obs.note_undecoded("TCP data offset beyond the segment")
                payload = b""
            else:
                payload = l4[doff:]
                if doff > 20 and not _tcp_options_ok(l4[20:doff]):
                    # A header that claims room for options but holds something else
                    # can hide payload (a ClientHello) from every decoder below.
                    obs.note_undecoded("TCP options are malformed or carry data (header may hide payload)")
            is_hello, names = _parse_client_hello(payload) if payload else (False, [])
            p = Packet(ts, "tcp", src, dst, sport, dport, ipv6, payload,
                       tcp_syn=bool(flags & 0x02) and not bool(flags & 0x10),
                       flags=flags, caplen=caplen, origlen=origlen, hello=is_hello, sni=tuple(names),
                       seq=seq)
            obs.packets.append(p)
            if payload:
                for host in names:
                    obs.sni.setdefault((dst, dport), set()).add(host)
                    obs.sni_conn.setdefault((src, sport, dst, dport), set()).add(host)
                if dport == 53 and len(payload) > 2:  # DNS over TCP (2-byte length prefix)
                    msg = _parse_dns_message(payload[2:])
                    if msg is not None:
                        if msg.malformed:
                            obs.note_undecoded(f"malformed DNS message to {dst}:53 ({msg.malformed})")
                        else:
                            obs.dns_queries.append((ts, msg.qname, "tcp", dst, dport))
        elif proto_num == 17:
            if len(l4) < 8:
                obs.note_undecoded("UDP datagram shorter than its header")
                continue
            sport, dport = sp, dp
            payload = l4[8:]
            obs.packets.append(Packet(ts, "udp", src, dst, sport, dport, ipv6, payload,
                                      caplen=caplen, origlen=origlen,
                                      quic_initial=_quic_initial_shape(payload)))
            if dport == 53 or sport == 53:
                msg = _parse_dns_message(payload)
                if msg is not None and msg.malformed:
                    obs.note_undecoded(f"malformed DNS message {src}:{sport} -> {dst}:{dport} ({msg.malformed})")
                elif msg is not None:
                    if dport == 53 and not msg.response:
                        obs.dns_queries.append((ts, msg.qname, "udp", dst, dport))
                        pending_q[(src, sport, dst, dport, msg.txid, msg.qname)] = ts
                    elif sport == 53 and msg.response:
                        # Only a datagram that comes FROM port 53, answering a query
                        # THIS subject made (same client port, resolver, id and
                        # question), can name anything. A packet the subject sends
                        # to a resolver port, or an unsolicited "answer", must not
                        # teach the observer which names to trust.
                        asked = pending_q.get((dst, dport, src, sport, msg.txid, msg.qname))
                        if asked is None or asked > ts:
                            obs.dns_unmatched += 1
                        else:
                            for addr, ttl in _answers_for_question(msg):
                                obs.dns_records.append(DnsAnswer(ts, ttl, msg.qname, addr, src, dst))
                                obs.dns_answers.setdefault(addr, set()).add(msg.qname)
        else:
            obs.packets.append(Packet(ts, _other_proto(proto_num), src, dst, 0, 0, ipv6, b"", other=True,
                                      caplen=caplen, origlen=origlen))
    return obs


_SEG_CAP = 64          # segments kept per direction for reassembly of the first bytes
_BYTES_CAP = 65536


def _swap(c: Connection) -> None:
    """Make the other endpoint the initiator (the subject turned out to have
    started this conversation): exchange everything recorded per side."""
    c.init_addr, c.resp_addr = c.resp_addr, c.init_addr
    c.init_port, c.resp_port = c.resp_port, c.init_port
    c.init_packets, c.resp_packets = c.resp_packets, c.init_packets
    c.init_payload, c.resp_payload = c.resp_payload, c.init_payload
    c.names, c.resp_names = c.resp_names, c.names
    c.hello_seen, c.resp_hello = c.resp_hello, c.hello_seen
    c.init_segs, c.resp_segs = c.resp_segs, c.init_segs
    c.quic_initial, c.resp_quic = c.resp_quic, c.quic_initial
    c.reoriented = True


def build_connections(packets: list, own=()) -> list:
    """Group packets into per-connection records. A connection is the 5-tuple
    (protocol, both endpoints) PLUS a lifecycle: a fresh SYN on a tuple whose
    previous connection was established or closed starts a NEW connection, as
    does a UDP tuple that was idle past UDP_IDLE_SECONDS. A new connection
    inherits nothing - not names, not direction - from the one before it.

    Direction is NOT "whoever spoke first in the capture" (a lost SYN, a remote
    probe or a reply-first datagram would turn every later subject packet into an
    inbound reply and hide it). It is decided, in order, by:
      1. TCP flags: a pure SYN's sender is the initiator, a SYN-ACK's sender is the
         responder;
      2. evidence the subject acted as a client (needs `own`, the subject's addresses): if the subject sends a ClientHello
         - or, for TCP, payload it never answered a SYN to produce, or, for UDP, a
         datagram to a resolver/web port - on a connection the REMOTE appears to
         have opened, the connection is re-oriented and judged outbound.
    A tuple the capture sees ONLY from the remote (a stray ACK/RST, an outside probe)
    stays remote-initiated and is recorded as set aside: nothing the subject sent is
    hidden by that, because any subject payload on it re-orients it (rule 2).
    Without `own` (no subject addresses known) rule 1 and the first packet decide."""
    own = {str(a) for a in own}
    conns: list = []
    cur: dict = {}
    for p in packets:
        if p.other:
            key = (p.proto, p.src, p.dst)
        else:
            key = (p.proto,) + tuple(sorted(((p.src, p.sport), (p.dst, p.dport))))
        c = cur.get(key)
        pure_syn = p.proto == "tcp" and p.tcp_syn
        synack = p.proto == "tcp" and (p.flags & 0x12) == 0x12
        if c is not None:
            if p.proto == "tcp":
                if pure_syn and (c.established or c.closed):
                    c = None
            elif not p.other and p.ts - c.last_ts > UDP_IDLE_SECONDS:
                c = None
        if c is None:
            src_init = not synack
            a, ap, b, bp = (p.src, p.sport, p.dst, p.dport) if src_init else (p.dst, p.dport, p.src, p.sport)
            c = Connection(proto=p.proto, init_addr=a, init_port=ap, resp_addr=b,
                           resp_port=bp, ipv6=p.ipv6, first_ts=p.ts, last_ts=p.ts, other=p.other,
                           midstream=(p.proto == "tcp" and not pure_syn))
            cur[key] = c
            conns.append(c)
        fwd = (p.src, p.sport) == (c.init_addr, c.init_port)
        if (not fwd and own and p.src in own and not p.other and not c.reoriented and p.payload):
            if p.proto == "tcp":
                acted_client = p.hello or not c.own_synack
            else:
                acted_client = p.hello or p.dport in (53, 80, 443, 853)
            if acted_client:
                _swap(c)
                fwd = True
        c.last_ts = max(c.last_ts, p.ts)
        c.packets += 1
        if fwd:
            c.init_packets += 1
            c.init_payload += len(p.payload)
            if p.hello:
                c.hello_seen = True
                c.names.update(p.sni)
            if p.quic_initial:
                c.quic_initial = True
            if p.proto == "tcp" and p.payload and len(c.init_segs) < _SEG_CAP:
                c.init_segs.append((p.seq, p.payload))
        else:
            c.resp_packets += 1
            c.resp_payload += len(p.payload)
            if p.hello:
                c.resp_hello = True
                c.resp_names.update(p.sni)
            if p.quic_initial:
                c.resp_quic = True
            if p.proto == "tcp" and p.payload and len(c.resp_segs) < _SEG_CAP:
                c.resp_segs.append((p.seq, p.payload))
            if synack and own and p.src in own:
                c.own_synack = True
        if p.proto == "tcp":
            if (p.flags & 0x12) == 0x12 or (not pure_syn and not fwd) or (p.payload and fwd):
                c.established = True
            if p.flags & 0x04:
                c.closed = True
            if p.flags & 0x01:
                c.fin_from.add("i" if fwd else "r")
                if len(c.fin_from) == 2:
                    c.closed = True
    for c in conns:
        if c.proto == "tcp" and c.init_segs:
            hello, names = _parse_client_hello(_reassemble(c.init_segs))
            if hello:
                c.hello_seen = True
                c.names.update(names)
    return conns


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


def _payload_class(c: Connection) -> str:
    """What the initiator's own bytes on this connection were, as far as the
    capture can read them. The policy allows a flow to a pinned address only when
    this is one it can stand behind:
      none          the initiator sent no payload (a SYN, a reset, an empty datagram);
      tls-named     a ClientHello (reassembled across segments) that names a host;
      tls-unnamed   a ClientHello with no server_name: names nothing, not allowed by address;
      quic-initial  a UDP datagram shaped like a QUIC Initial (shape only, not decrypted);
      opaque        anything else: non-TLS bytes, a hello cut by a gap, UDP junk."""
    if c.other or not c.init_payload:
        return "none"
    if c.proto == "tcp":
        if c.hello_seen:
            return "tls-named" if c.names else "tls-unnamed"
        return "opaque"
    if c.proto == "udp" and c.quic_initial:
        return "quic-initial"
    return "opaque"


def _conn_names(obs: Observation, c: Connection, remote: str, is_dns: bool) -> list:
    """The name(s) THIS connection carried, or [""] when it carried none.

    Only evidence that belongs to this connection counts:
      1. the SNI of ClientHello(s) the initiator itself sent on it;
      2. if it sent a ClientHello that names nothing, it is unnamed - a hello with
         no server_name must not be given a name from somewhere else;
      3. otherwise, a DNS answer to a question THIS subject asked, that arrived
         BEFORE the connection began and had not expired (TTL) when it did.
    Another connection's SNI, an answer that arrived later, or an expired answer
    never name it. Absence of a name is "unattributed", never an allowed name."""
    if is_dns:
        return [""]
    if c.names:
        return sorted(c.names)
    if c.hello_seen:
        return [""]
    names = {a.qname for a in obs.dns_records
             if a.addr == remote and a.ts <= c.first_ts <= a.ts + a.ttl}
    return sorted(names) or [""]


_PORTLESS = {"icmp", "icmpv6", "igmp", "ipip", "ip6in4", "gre", "esp", "ah", "ospf", "pim", "vrrp",
             "sctp", "udplite", "ip-fragment"}


def validate_exemption(rule: dict) -> dict:
    """An exemption names ONE piece of harness infrastructure and ONE kind of
    traffic to it: an exact address, a direction, a protocol and a port. No
    CIDR, no wildcard, no omitted field - a rule that leaves any of them open is
    refused, because "everything to that address" is how a browser's own traffic
    to a host proxy or resolver was once hidden."""
    if not isinstance(rule, dict):
        raise ValueError("exemption must be an object")
    for k in ("addr", "direction", "proto", "reason"):
        if not rule.get(k) or not isinstance(rule[k], str):
            raise ValueError(f"exemption must pin {k!r}")
    if "/" in rule["addr"] or "*" in rule["addr"]:
        raise ValueError(f"exemption address must be one exact address, not {rule['addr']!r}")
    ipaddress.ip_address(rule["addr"])
    if rule["direction"] not in ("outbound", "inbound"):
        raise ValueError("exemption direction must be 'outbound' or 'inbound'")
    port = rule.get("port")
    if rule["proto"] in _PORTLESS:
        if port is not None:
            raise ValueError("a port-less protocol takes no port")
    elif isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("exemption must pin a port 1..65535")
    return rule


def to_flows(obs: Observation, *, mode: str = "normal", exemptions=(),
             own_addresses=(), return_local: bool = False):
    """Turn an Observation into the strict flow records classify_flow consumes.

    The unit is the CONNECTION (build_connections: 5-tuple + direction + lifecycle),
    and a connection is judged by the name IT carried (_conn_names). Two
    connections to one address and port are two judgements: an allowed name on one
    can never mask or relabel a prohibited one on the other, in either order, and a
    connection that reuses a closed one's ports inherits nothing from it. Flow
    records are then de-duplicated per (remote endpoint, protocol, name) with a
    connection count and first-seen time.

    Loopback (127/8, ::1: a local relay, docker's embedded DNS at 127.0.0.11, an
    in-container proxy) is not internet egress but is NEVER dropped: it is recorded
    in the returned `local` list with scope "loopback", so a reviewer sees it and the
    negative control can prove the collector sees it. Plaintext DNS
    is emitted as proto "dns" so the resolver rules apply. A connection with no
    name of its own stays unnamed, which the policy treats as unattributed.

    `own_addresses` are the subject's own addresses: a conversation INITIATED by a
    remote host toward them is not egress and is recorded as set aside.
    `exemptions` are explicit harness-infrastructure rules (validate_exemption:
    exact address + direction + protocol + port); a connection is set aside only
    when it matches one of them completely. There is no address-only exemption
    and no default one: the bridge gateway, the host's resolver and a host proxy
    are all things the browser must not be talking to, so they stay judged unless a
    rule names the one flow that is the harness's own. Every exclusion is returned
    with the reason and the rule.
    """
    rules = [validate_exemption(dict(r)) for r in (exemptions or ())]
    seen: dict = {}
    local: dict = {}
    own = set()
    for a in own_addresses or ():
        try:
            own.add(ipaddress.ip_address(a))
        except ValueError:
            pass

    def _exempt(c: Connection, remote: str, rport: int, inbound: bool):
        for r in rules:
            if (r["direction"] == ("inbound" if inbound else "outbound")
                    and r["proto"] == c.proto and r["addr"] == remote
                    and (c.other or r["port"] == rport)):
                return r
        return None

    def _is_own(addr: str) -> bool:
        try:
            return ipaddress.ip_address(addr) in own
        except ValueError:
            return False

    for c in build_connections(obs.packets, own=[str(a) for a in own]):
        init_own, resp_own = _is_own(c.init_addr), _is_own(c.resp_addr)
        inbound = resp_own and not init_own
        if inbound:
            remote, rport = c.init_addr, c.init_port
        else:
            remote, rport = c.resp_addr, c.resp_port
        scope = _scope_of(remote)
        key = (remote, rport, c.proto)
        rule = _exempt(c, remote, rport, inbound)
        why = ("harness-exemption" if rule else
               ("inbound-reply" if c.resp_packets == 0 else "inbound-connection") if inbound else
               scope if scope != "routable" else "")
        if why:
            # Recorded, never silently dropped: the observer writes these to the
            # evidence so a reviewer sees exactly what was set aside and why.
            if key not in local:
                local[key] = {"proto": c.proto, "addr": remote, "port": int(rport),
                              "ipv6": bool(c.ipv6), "scope": why,
                              "direction": "inbound" if inbound else "outbound"}
                if rule:
                    local[key]["rule"] = rule
            continue
        is_dns = (not c.other) and (c.resp_port == 53 or c.init_port == 53)
        for host in _conn_names(obs, c, remote, is_dns or c.other):
            fkey = key + (host,)
            if fkey in seen:
                seen[fkey]["connections"] += 1
                seen[fkey]["first_ts"] = min(seen[fkey]["first_ts"], c.first_ts)
                continue
            if c.other:
                proto = c.proto
            elif is_dns:
                proto = "dns"
            elif c.proto == "tcp" and rport == 443:
                proto = "https"
            elif c.proto == "tcp" and rport == 80:
                proto = "http"
            elif c.proto == "udp" and rport == 443:
                proto = "quic"
            else:
                proto = c.proto
            seen[fkey] = {
                "proto": proto,
                "host": host,
                "addr": remote,
                "port": None if c.other else int(rport),
                "ipv6": bool(c.ipv6),
                "is_dns": bool(is_dns),
                "mode": mode,
                "via_proxy": False,
                "bypasses_route": bool(c.ipv6),
                "user_initiated": False,
                "doh_down": False,
                "direction": "outbound",
                "payload_class": _payload_class(c),
                "connections": 1,
                "first_ts": c.first_ts,
            }
    if return_local:
        return list(seen.values()), list(local.values())
    return list(seen.values())
