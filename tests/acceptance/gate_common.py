#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Pieces the two installed-extension gate harnesses share: the sub-check and
gate-status vocabulary, capture validity, and writing the verdict.

The capture is decoded and judged by the repository's ONE capture stack
(tests/leak/capture/pcap.py, tests/leak/capture/harness.py judge_capture — ADR-0045,
ADR-0047, ADR-0054): a capture that is provably unsound FAILS the gate, one that may
be incomplete (kernel drops, truncation, a partial record, missing statistics)
BLOCKS it, and neither can be read as "nothing was sent". The verdict is also
written as a tests/lib/result_contract.py document (`result-contract.json`), one
control per sub-check, so a sub-check that never reported is BLOCKED rather than
absent.

Everything except capture_facts() and emit() is pure and is unit-tested in
tests/release/test_extension_gate_verdicts.py. See docs/DECISIONS.md ADR-0057.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[0] / "lib"))

import result_contract as rc  # noqa: E402  (tests/lib/result_contract.py)

EXIT_PASS, EXIT_FAIL, EXIT_BLOCKED = rc.EXIT_PASS, rc.EXIT_FAIL, rc.EXIT_BLOCKED
PASS, FAIL, BLOCKED = rc.PASS, rc.FAIL, rc.BLOCKED
CAPTURE_VALIDITY = "capture-validity"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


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


# ---------------------------------------------------------------------------
# What the capture holds
# ---------------------------------------------------------------------------
def _off_port_query(payload: bytes, pcapmod) -> str | None:
    """The question name of a datagram that is SHAPED like one DNS query, decoded
    by the repository parser's own message decoder. Used only for datagrams that
    are not addressed to port 53 (the parser itself attributes those): a container
    runtime's embedded resolver is reached on loopback through a NAT rule, so the
    query is on the wire with another destination port. The shape rule (exactly one
    question, no answer, a printable name) keeps a STUN request or a canary datagram
    from being called DNS."""
    if len(payload) < 17:
        return None
    flags, qd, an = struct.unpack("!HHH", payload[2:8])
    if flags & 0x8000 or qd != 1 or an != 0:
        return None
    msg = pcapmod._parse_dns_message(payload)
    if msg is None or msg.malformed or msg.response or not msg.qname:
        return None
    if not all(33 <= ord(c) < 127 for c in msg.qname):
        return None
    return msg.qname


def dns_queries(obs, pcapmod, splits: tuple = ()) -> list:
    """Every resolver query in the capture: the ones the parser attributes (port
    53, UDP and TCP) plus query-shaped datagrams to any other port. Loopback is
    kept on purpose. Each carries the `epoch` (see summarize_packets) it was sent in."""
    cuts = sorted(splits)

    def epoch(ts):
        return sum(1 for t in cuts if ts >= t)

    out = [{"name": q[1], "proto": q[2], "dst": q[3], "dport": q[4], "ts": q[0], "epoch": epoch(q[0]),
            "via": "parser"} for q in obs.dns_queries]
    for p in obs.packets:
        if p.proto != "udp" or p.dport == 53 or p.sport == 53 or not p.payload:
            continue
        name = _off_port_query(p.payload, pcapmod)
        if name:
            out.append({"name": name, "proto": "udp", "dst": p.dst, "dport": p.dport, "ts": p.ts,
                        "epoch": epoch(p.ts), "via": "query-shaped datagram to another port"})
    return sorted(out, key=lambda q: q["ts"])


def summarize_packets(packets: list, splits: tuple = ()) -> list:
    """Fold packets into conversations.

    `packets` are tests/leak/capture/pcap.py Packet objects (or anything with the
    same attributes). Nothing is filtered here: loopback is kept, because the
    container's resolver is reached over loopback. `splits` are timestamps that
    cut the capture into numbered `epoch`s (0 = before the first split), so a
    packet is attributable to the part of the run it was sent in."""
    convs: dict = {}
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
    return sorted(convs.values(), key=lambda c: c["first_ts"])


def capture_facts(ns, pcapmod, splits: tuple = ()) -> dict:
    """Stop the collector, then decode and judge what it wrote with the shared
    capture stack. The canary datagrams are removed from the judged packets by
    judge_capture (exact address, port and token), never by a wider rule."""
    import harness as capture_harness  # tests/leak/capture/harness.py
    info = ns.stop_capture()
    j = capture_harness.judge_capture(info)
    path = Path(info["pcap"])
    data = path.read_bytes() if path.is_file() else b""
    obs = j["obs"]
    return {
        "conversations": summarize_packets(obs.packets, splits) if obs is not None else [],
        "dns_queries": dns_queries(obs, pcapmod, splits) if obs is not None else [],
        "pcap": str(path), "pcap_bytes": len(data), "pcap_sha256": hashlib.sha256(data).hexdigest(),
        "packets_decoded": len(obs.packets) if obs is not None else 0,
        "link_types": sorted(obs.link_types) if obs is not None else [],
        "capture_validity": {"problems": list(j["problems"]), "inconclusive": list(j["inconclusive"]),
                             "codes": list(j["codes"]), "summary": j["summary"], "interval": j["interval"],
                             "parser_error": j["parser_error"],
                             "collector_stats": info.get("collector_stats"),
                             "collector_exit_code": info.get("collector_exit_code"),
                             "canary": info.get("canary")},
    }


def capture_validity_subcheck(captures: dict) -> dict:
    """ONE sub-check over every capture of a gate. `captures` maps a namespace
    label to that namespace's facts (or None when it never produced a capture).

    A capture that is provably unsound is FAIL; one that may be incomplete, or that
    does not exist, is BLOCKED. Because FAIL beats BLOCKED beats PASS at the gate, a
    leak seen in an incomplete capture is still a FAIL, and a clean reading of an
    incomplete capture is never a PASS."""
    problems, soft, missing = [], [], []
    for label, facts in captures.items():
        v = (facts or {}).get("capture_validity")
        if not v:
            missing.append(label)
            continue
        problems += [f"{label}: {p}" for p in v.get("problems") or []]
        soft += [f"{label}: {p}" for p in v.get("inconclusive") or []]
    evidence = {"problems": problems, "inconclusive": soft, "captures_missing": missing,
                "codes": sorted({c for f in captures.values()
                                 for c in ((f or {}).get("capture_validity") or {}).get("codes", [])})}
    if problems:
        return sub(CAPTURE_VALIDITY, FAIL, "the capture cannot support a verdict: " + "; ".join(problems[:6]),
                   **evidence)
    if soft or missing:
        why = soft[:6] + [f"{m}: no capture was produced" for m in missing]
        return sub(CAPTURE_VALIDITY, BLOCKED, "the capture may be incomplete, so its silence proves nothing: "
                   + "; ".join(why), **evidence)
    return sub(CAPTURE_VALIDITY, PASS,
               "every capture (%s) is complete by the collector's own account: start and end canaries seen, "
               "no kernel drop, no truncation, no undecoded frame, a clean collector exit" % ", ".join(captures),
               **evidence)


def judge_configuration(launches: dict) -> dict:
    """Was every browser launch the SHIPPED configuration? `launches` maps a launch
    label to Browser.automation_prefs_applied (True: Marionette rewrote default
    preferences; None: not read, the launch did not get that far)."""
    rewritten = sorted(k for k, v in launches.items() if v is True)
    unread = sorted(k for k, v in launches.items() if v is None)
    if rewritten:
        return sub("shipped-configuration", BLOCKED,
                   "the automation rewrote default preferences in: %s — what was observed there is not the "
                   "shipped product (remote.prefs.recommended must stay false)" % ", ".join(rewritten),
                   launches=launches)
    if unread or not launches:
        return sub("shipped-configuration", BLOCKED,
                   "whether the automation left the shipped preferences alone could not be read in: "
                   + (", ".join(unread) or "any launch"), launches=launches)
    return sub("shipped-configuration", PASS,
               "in every launch (%s) Marionette's recommended preferences were NOT applied: the browser ran "
               "with the preferences it ships with" % ", ".join(sorted(launches)), launches=launches)


# ---------------------------------------------------------------------------
# The verdict
# ---------------------------------------------------------------------------
def write_json(path: Path, doc) -> None:
    path.write_text(json.dumps(doc, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")


def contract_document(gate: str, doc: dict, out: Path, required: tuple) -> dict:
    """The result-contract document for one gate run: one control per sub-check.
    `required` are the sub-check ids the gate must report; one that never did is a
    BLOCKED control (ResultSet's `expected`), never an absence."""
    sha = doc.get("candidate_sha256") or ""
    command = f"{doc.get('harness', gate)} --binary <install>/openbook --out <dir> --candidate-sha256 <hex>"
    refs = [rc.log_ref(p, out) for p in sorted(out.rglob("*"))
            if p.is_file() and p.name not in ("verdict.json", "result-contract.json")]
    rs = rc.ResultSet(identity={"gate": gate, "candidate_sha256": sha}, expected=list(required))
    reported = set()
    for s in doc.get("subchecks", []):
        st = s.get("status") if s.get("status") in (PASS, FAIL, BLOCKED) else FAIL
        if s["id"] in reported:      # a duplicate id is a harness defect, never a second vote
            continue
        reported.add(s["id"])
        if st == PASS and (not SHA256_RE.match(sha) or not refs):
            st = BLOCKED             # an installed-candidate PASS needs the hash and a hashed log
        detail = s.get("detail", "")
        rs.add(id=s["id"], status=st, required=True, evidence_kind="installed-candidate", command=command,
               executed=1 if st in (PASS, FAIL) else 0, passed=1 if st == PASS else 0,
               failed=1 if st == FAIL else 0, missing=[detail] if st == BLOCKED else [],
               reason="" if st == PASS else (detail or "no detail recorded"),
               identity={"candidate_sha256": sha}, log_refs=refs if st == PASS else [])
    if doc.get("blocked_reason"):
        rs.add(id="harness-run", status=BLOCKED, required=True, evidence_kind="installed-candidate",
               command=command, missing=[doc["blocked_reason"]], reason=doc["blocked_reason"],
               identity={"candidate_sha256": sha})
    return rs.to_dict()


def emit(gate: str, out: Path, doc: dict, required: tuple = ()) -> int:
    """Decide the gate, write verdict.json and result-contract.json, print, and
    return the exit status (0 PASS, 1 FAIL, 77 BLOCKED).

    The status is the result contract's: a required sub-check that never reported is
    BLOCKED, and so is a sub-check that claims PASS without a candidate hash."""
    contract = contract_document(gate, doc, out, required)
    subs = list(doc.get("subchecks", []))
    if doc.get("blocked_reason"):
        # An observed failure stays a failure even if the run could not finish.
        subs.append({"status": BLOCKED})
    own = gate_status(subs)
    # Two derivations of one answer; the stricter wins, so neither can be gamed alone.
    order = {PASS: 0, BLOCKED: 1, FAIL: 2}
    doc["status"] = max(own, contract["status"], key=lambda s: order[s])
    doc["not_reported"] = [c["id"] for c in contract["controls"] if c.get("command") == "(never reported)"]
    doc["observed_utc"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    write_json(out / "verdict.json", doc)
    write_json(out / "result-contract.json", contract)
    print(f"{gate}: {doc['status']}")
    if doc.get("blocked_reason"):
        print(f"  BLOCKED: {doc['blocked_reason']}")
    for s in doc.get("subchecks", []):
        print(f"  {s['status']:<7} {s['id']}: {s.get('detail', '')}")
    for sid in doc["not_reported"]:
        print(f"  BLOCKED {sid}: this required sub-check never reported a result")
    print(f"evidence: {out}")
    return exit_code(doc["status"])
