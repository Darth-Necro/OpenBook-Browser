#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Pieces the two installed-extension gate harnesses share: the sub-check and
gate-status vocabulary, capture decoding, and writing the verdict.

Everything except capture_facts() and emit() is pure and is unit-tested in
tests/release/test_extension_gate_verdicts.py.
"""
from __future__ import annotations

import datetime
import hashlib
import json
from pathlib import Path

EXIT_PASS, EXIT_FAIL, EXIT_BLOCKED = 0, 1, 77
PASS, FAIL, BLOCKED = "PASS", "FAIL", "BLOCKED"


def sub(sid: str, status: str, detail: str, **evidence) -> dict:
    return {"id": sid, "status": status, "detail": detail, "evidence": evidence}


def gate_status(subchecks: list) -> str:
    """FAIL beats BLOCKED beats PASS. No sub-check at all is BLOCKED, and a
    status outside the vocabulary is FAIL: neither can ever read as PASS."""
    if not subchecks:
        return BLOCKED
    st = {s.get("status") for s in subchecks}
    if FAIL in st or (st - {PASS, FAIL, BLOCKED}):
        return FAIL
    return BLOCKED if BLOCKED in st else PASS


def exit_code(status: str) -> int:
    return {PASS: EXIT_PASS, FAIL: EXIT_FAIL}.get(status, EXIT_BLOCKED)


def dns_qname(payload: bytes) -> str | None:
    """The question name of a DNS QUERY message, or None if this is not one."""
    for off in (0, 2):  # UDP, or TCP with its 2-byte length prefix
        p = payload[off:]
        if len(p) < 17:
            continue
        if off and int.from_bytes(payload[:2], "big") != len(p):
            continue  # not a TCP-framed message: do not re-read a UDP one shifted
        flags = int.from_bytes(p[2:4], "big")
        qd = int.from_bytes(p[4:6], "big")
        if flags & 0x8000 or qd != 1 or int.from_bytes(p[6:8], "big") != 0:
            continue
        labels, i = [], 12
        ok = False
        while i < len(p):
            n = p[i]
            if n == 0:
                ok = True
                break
            if n > 63 or i + 1 + n > len(p):
                break
            label = p[i + 1:i + 1 + n]
            if not all(33 <= c < 127 for c in label):
                break
            labels.append(label.decode("ascii"))
            i += 1 + n
        if ok and labels and i + 5 <= len(p):
            return ".".join(labels).lower()
    return None


def summarize_packets(packets: list, splits: tuple = ()) -> dict:
    """Fold packets into conversations and pull out every DNS query seen.

    `packets` are tests/leak/capture/pcap.py Packet objects (or anything with the
    same attributes). Nothing is filtered here: loopback is kept, because the
    container's resolver is reached over loopback. `splits` are timestamps that
    cut the capture into numbered `epoch`s (0 = before the first split), so a
    packet is attributable to the part of the run it was sent in."""
    convs: dict = {}
    dns: list = []
    cuts = sorted(splits)
    for p in packets:
        epoch = sum(1 for t in cuts if p.ts >= t)
        key = (p.proto, p.src, p.dst, p.dport, bool(p.ipv6), epoch)
        c = convs.setdefault(key, {"proto": p.proto, "src": p.src, "dst": p.dst, "dport": p.dport,
                                   "ipv6": bool(p.ipv6), "epoch": epoch,
                                   "packets": 0, "syn": 0, "payload_bytes": 0,
                                   "first_ts": p.ts, "last_ts": p.ts})
        c["packets"] += 1
        c["last_ts"] = max(c["last_ts"], p.ts)
        c["syn"] += 1 if getattr(p, "tcp_syn", False) else 0
        c["payload_bytes"] += len(p.payload)
        if p.payload:
            name = dns_qname(p.payload) if (p.proto == "udp" or p.dport == 53) else None
            if name:
                dns.append({"name": name, "src": p.src, "dst": p.dst, "dport": p.dport,
                            "proto": p.proto, "ts": p.ts, "epoch": epoch})
    return {"conversations": sorted(convs.values(), key=lambda c: c["first_ts"]), "dns_queries": dns}


def capture_facts(ns, pcapmod, splits: tuple = ()) -> dict:
    """Stop the collector and decode what it wrote."""
    path = ns.stop_capture()
    data = path.read_bytes() if path.exists() else b""
    if len(data) < 24:
        raise RuntimeError("the collector wrote no capture")
    obs = pcapmod.parse(data)
    return {**summarize_packets(obs.packets, splits), "pcap": str(path), "pcap_bytes": len(data),
            "pcap_sha256": hashlib.sha256(data).hexdigest(), "packets_decoded": len(obs.packets),
            "link_types": sorted(obs.link_types)}


def write_json(path: Path, doc) -> None:
    path.write_text(json.dumps(doc, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")


def emit(gate: str, out: Path, doc: dict) -> int:
    """Decide the gate from its sub-checks, write verdict.json, print, return the exit status."""
    subs = list(doc.get("subchecks", []))
    if doc.get("blocked_reason"):
        # An observed failure stays a failure even if the run could not finish.
        subs.append({"status": BLOCKED})
    doc["status"] = gate_status(subs)
    doc["observed_utc"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    write_json(out / "verdict.json", doc)
    print(f"{gate}: {doc['status']}")
    if doc.get("blocked_reason"):
        print(f"  BLOCKED: {doc['blocked_reason']}")
    for s in doc.get("subchecks", []):
        print(f"  {s['status']:<7} {s['id']}: {s.get('detail', '')}")
    print(f"evidence: {out}")
    return exit_code(doc["status"])
