#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Installed-candidate harness for the `proxy-live-leak-capture` gate.

It drives the proxy manager that is INSTALLED in a built candidate, through its
own pages, against local fixture services, while a tcpdump sidecar outside the
browser's reach records the browser's whole network namespace.

Two watched namespaces are used, each with its own capture:

  control    the observer's controls. (1) Raw traffic from the subject shell to
             an on-link fixture, to an off-link address, over UDP and to the
             resolver must all be captured. (2) The POSITIVE control: the same
             browser, with the proxy protection absent (the user clicked "Start
             Browsing" on the extension's welcome page), is asked for the same
             kinds of traffic the protected run asks for — and the direct
             connection, the DNS query and the STUN packet must all be captured.
             A capture that cannot see those cannot vouch for their absence.
             Since ADR-0049 the shipped browser resolves names over DoH ONLY, in
             normal browsing too, so it never sends a resolver query by itself:
             the control first shows exactly that (direct-mode-strict-doh: an
             attempt to reach the pinned DoH resolver, and no plaintext query),
             and only then turns DoH off in the throwaway control profile — the
             protection-absent case for DNS — to prove a browser resolver query
             IS captured when one is sent.

  protected  a fresh profile, never taken out of protection. Start-up (nothing
             configured), a SOCKS proxy configured through the popup, the proxy
             killed mid-session, re-check, recovery, and a browser restart with
             the proxy still down. In this namespace the ONLY destination the
             browser may ever send to is the configured proxy: every other
             packet in the capture is a leak, whatever it is.

Both captures are decoded and judged by the repository's capture stack
(tests/leak/capture: per-run canary at both ends of the window, collector
statistics, truncation, undecoded frames). An unsound capture FAILS the gate and
a possibly incomplete one BLOCKS it (sub-check `capture-validity`).

Result: exit 0 PASS, 1 FAIL, 77 BLOCKED, with verdict.json, result-contract.json
(tests/lib/result_contract.py), both captures, the decoded conversations and
every fixture's own log in --out. A sub-check that could not be exercised (IPv6
on a host without IPv6) is BLOCKED and so is the gate; one that never reported is
BLOCKED too; nothing is skipped silently. See docs/DECISIONS.md ADR-0057.

    proxy_leak_gate.py --binary <install>/openbook --out <dir> --candidate-sha256 <hex>
"""
from __future__ import annotations

import argparse
import atexit
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "tests" / "leak" / "capture"))

from gate_common import (BLOCKED, FAIL, PASS, SHA256_RE, capture_facts, capture_validity_subcheck,  # noqa: E402
                         emit, judge_configuration, sub, write_json)

GATE = "proxy-live-leak-capture"
ADDON = "proxy-manager@openbook.browser"
SUFFIX = "obfixture.test"           # reserved TLD: resolvable only by the SOCKS fixture
OFFLINK = "192.0.2.1"               # TEST-NET-1: never routable; dropped at the host
# The pinned DoH resolver, read from the ONE egress policy so the gate and the
# egress observer cannot disagree about where encrypted DNS is allowed to go.
_DOH = json.loads((HERE.parents[1] / "release" / "egress-policy.json").read_text(encoding="utf-8")
                  )["dns_policy"]["doh_resolver"]
DOH_ADDRS = tuple(_DOH["addresses"])
DOH_PORT = int(_DOH["ports"][0])
# Epochs of the CONTROL capture: 0 = raw shell traffic, before the browser;
# 1 = the browser as shipped, normal browsing; 2 = DoH turned off by the harness.
CONTROL_SHIPPED, CONTROL_DOH_OFF = 1, 2

# What the protected run asks the browser for, phase by phase. Each phase has its
# own origin port and its own canary names, so a packet or a fixture log line is
# attributable to a phase without reasoning about time.
BLOCKED_PHASES = ("startup", "loss", "loss-rechecked", "restart")
PROXIED_PHASES = ("proxied", "recover", "restart-recover")
PROTECTED_PORTS = ("health",) + BLOCKED_PHASES + PROXIED_PHASES
CONTROL_PORTS = ("raw", "direct")

# Every sub-check this gate must report. One that never reports (the run stopped
# early, a judge was not reached) is BLOCKED in the result contract, never absent.
REQUIRED_SUBCHECKS = (
    "capture-validity", "shipped-configuration",
    "observer-control-raw", "positive-control-direct", "direct-mode-strict-doh", "positive-control-dns",
    "positive-control-webrtc",
    "startup-fail-closed", "proxied-routing", "connection-loss-fail-closed", "connection-loss-after-recheck",
    "recovery-through-proxy", "restart-recovery-through-proxy", "restart-fail-closed",
    "dns-no-leak", "webrtc-no-leak", "ipv6-policy-and-warning", "ipv6-no-bypass-on-the-wire",
    "no-direct-route-bypass",
)

RTC_PROBE = """
const done = arguments[arguments.length - 1], stun = arguments[0];
(async () => {
  const out = {type: typeof RTCPeerConnection};
  try {
    const pc = new RTCPeerConnection({iceServers: [{urls: "stun:" + stun}]});
    pc.createDataChannel("ob");
    const cands = [];
    pc.onicecandidate = e => { if (e.candidate) cands.push(e.candidate.candidate); };
    await pc.setLocalDescription(await pc.createOffer());
    await new Promise(r => setTimeout(r, 6000));
    out.candidates = cands; out.gathering = pc.iceGatheringState;
    pc.close();
  } catch (e) { out.error = String(e); }
  done(out);
})();
"""

PREFS_PROBE = """
const out = {};
for (const n of arguments[0]) {
  try {
    const t = Services.prefs.getPrefType(n);
    out[n] = {locked: Services.prefs.prefIsLocked(n),
              value: t === Services.prefs.PREF_BOOL ? Services.prefs.getBoolPref(n)
                   : t === Services.prefs.PREF_INT ? Services.prefs.getIntPref(n)
                   : t === Services.prefs.PREF_STRING ? Services.prefs.getStringPref(n) : null};
  } catch (e) { out[n] = {error: String(e)}; }
}
arguments[arguments.length - 1](out);
"""
PREFS = ["media.peerconnection.enabled", "network.proxy.socks_remote_dns", "network.dns.disableIPv6",
         "network.proxy.failover_direct", "network.proxy.allow_bypass", "network.trr.mode",
         "dom.security.https_only_mode"]

# Control profile only: turn DNS-over-HTTPS off (what a user does in Settings),
# so the browser falls back to the operating system's resolver. Never run in
# the protected namespace.
DOH_OFF = """
Services.prefs.setIntPref("network.trr.mode", 5);
arguments[arguments.length - 1](Services.prefs.getIntPref("network.trr.mode"));
"""

TRUST_CA = """
const db = Cc["@mozilla.org/security/x509certdb;1"].getService(Ci.nsIX509CertDB);
db.addCertFromBase64(arguments[0], "CT,,");
arguments[arguments.length - 1](true);
"""


# ---------------------------------------------------------------------------
# Verdict helpers (pure)
# ---------------------------------------------------------------------------
def _is_loopback(addr: str) -> bool:
    return addr.startswith("127.") or addr == "::1"


def _is_local_scope6(addr: str) -> bool:
    a = addr.lower()
    return a.startswith("fe80:") or a.startswith("ff") or a == "::"


def outbound(convs: list, facts: dict) -> list:
    """Conversations the SUBJECT namespace originated towards a non-loopback peer."""
    mine = {facts.get("subject_ip"), facts.get("subject_ip6")} - {None, ""}
    return [c for c in convs if not _is_loopback(c["dst"]) and (c["src"] in mine or not mine)]


def _fmt(c: dict) -> str:
    return f"{c['proto']} {c['src']} -> {c['dst']}:{c['dport']} ({c['packets']} pkt)"


# ---------------------------------------------------------------------------
# Verdicts (pure — unit-tested in tests/release/test_extension_gate_verdicts.py)
# ---------------------------------------------------------------------------
def judge_control(f: dict) -> list:
    """The observer's own controls. `f` is the control namespace's facts."""
    out = []
    convs, dns = f["conversations"], f["dns_queries"]
    gw, ports = f["gateway"], f["ports"]
    ob = outbound(convs, f)

    def seen(proto, dst, dport):
        return [c for c in ob if c["proto"] == proto and c["dst"] == dst and c["dport"] == dport]

    raw = {
        "on-link TCP to a fixture": bool(seen("tcp", gw, ports["raw"])),
        "off-link TCP (default route)": bool(seen("tcp", OFFLINK, 80)),
        "UDP to the STUN fixture": bool(seen("udp", gw, ports["stun"])),
        "resolver query for a canary name": any(q["name"] == f["raw_dns_name"] for q in dns),
    }
    missing = [k for k, v in raw.items() if not v]
    out.append(sub("observer-control-raw", FAIL if missing else PASS,
                   ("the collector did NOT capture: " + ", ".join(missing)) if missing else
                   "deliberate raw traffic from the subject shell was captured in every class: "
                   + ", ".join(raw), classes=raw))

    b = f.get("browser") or {}
    if not b.get("ran"):
        for sid in ("positive-control-direct", "direct-mode-strict-doh", "positive-control-dns",
                    "positive-control-webrtc"):
            out.append(sub(sid, BLOCKED, "the unprotected browser run did not happen: "
                           + str(b.get("error", "no browser observation")), **{}))
        return out

    unprotected = b.get("status_class") == "status-direct"
    direct = seen("tcp", gw, ports["direct"])
    origin_direct = [e for e in f["events"] if e["kind"] == "origin-connection"
                     and e.get("port") == ports["direct"] and e.get("client") == f["subject_ip"]]
    loaded = b.get("direct_nav", {}).get("marker") == f["marker"]
    ok = unprotected and bool(direct) and bool(origin_direct) and loaded
    out.append(sub("positive-control-direct", PASS if ok else FAIL,
                   "with protection absent (popup: %r) the browser's direct connection to the origin "
                   "fixture %s captured (%d conversation(s)), the origin %s a connection from the "
                   "browser's own address, and the page %s" % (
                       b.get("status_text"), "WAS" if direct else "was NOT", len(direct),
                       "logged" if origin_direct else "did NOT log", "loaded" if loaded else "did NOT load"),
                   popup_status_class=b.get("status_class"), captured=[_fmt(c) for c in direct],
                   origin_connections_from_browser=len(origin_direct), navigation=b.get("direct_nav")))

    # As shipped (normal browsing, nothing changed by the harness): names are
    # resolved over DoH ONLY. A name navigation must produce an attempt to reach
    # the pinned resolver and NOT ONE plaintext resolver query, for any name.
    strict = b.get("strict_doh_nav") or {}
    mode = (b.get("prefs") or {}).get("network.trr.mode", {}).get("value")
    shipped_dns = [q for q in dns if q.get("epoch") == CONTROL_SHIPPED]
    doh = [c for c in ob if c.get("epoch") == CONTROL_SHIPPED and c["dst"] in DOH_ADDRS
           and c["dport"] == DOH_PORT and c["proto"] in ("tcp", "udp")]
    if not strict.get("requested"):
        out.append(sub("direct-mode-strict-doh", BLOCKED,
                       "no name navigation was attempted in the shipped normal-browsing configuration"))
    else:
        ok = unprotected and mode == 3 and not shipped_dns and bool(doh)
        out.append(sub("direct-mode-strict-doh", PASS if ok else FAIL,
                       "normal browsing as shipped (popup: %r; effective network.trr.mode %r): a navigation to "
                       "%s %s the pinned DoH resolver (%s); plaintext resolver queries captured while the "
                       "browser ran in that configuration: %d%s"
                       % (b.get("status_text"), mode, strict.get("requested"),
                          "made the browser try" if doh else "did NOT make the browser try",
                          ", ".join(_fmt(c) for c in doh) or "no packet to it",
                          len(shipped_dns),
                          (" " + str(sorted({q["name"] for q in shipped_dns})[:6])) if shipped_dns else ""),
                       trr_mode=mode, doh_attempts=[_fmt(c) for c in doh], navigation=strict,
                       plaintext_queries=[{k: q[k] for k in ("name", "dst", "dport", "proto")}
                                          for q in shipped_dns[:8]]))

    # Protection absent for DNS = DoH turned off in the control profile. The
    # query must be the browser's (sent after the switch), not the raw control's.
    names = [q for q in dns if q["name"] == f["browser_dns_name"] and q.get("epoch") == CONTROL_DOH_OFF]
    switched = b.get("doh_off_mode") == 5
    out.append(sub("positive-control-dns", PASS if (unprotected and switched and names) else FAIL,
                   "with protection absent (DNS-over-HTTPS turned off in the control profile: network.trr.mode "
                   "%r), the browser's resolver query for %s %s captured (%d packet(s))"
                   % (b.get("doh_off_mode"), f["browser_dns_name"], "WAS" if names else "was NOT", len(names)),
                   queries=[{k: q[k] for k in ("name", "dst", "dport", "proto")} for q in names[:6]]))

    stun_pkts = seen("udp", gw, ports["stun"])
    # The raw control also sent one datagram there; the browser's are STUN binding requests.
    stun_events = [e for e in f["events"] if e["kind"] == "stun-datagram" and e.get("stun_binding")]
    rtc = b.get("rtc") or {}
    ok = unprotected and bool(stun_events) and bool(stun_pkts)
    out.append(sub("positive-control-webrtc", PASS if ok else FAIL,
                   "with protection absent, a page-created RTCPeerConnection %s a STUN binding request "
                   "to the fixture (%d seen by the fixture; %d packet(s) captured to it)"
                   % ("SENT" if stun_events else "did NOT send", len(stun_events),
                      sum(c["packets"] for c in stun_pkts)),
                   rtc_probe=rtc, stun_binding_requests=len(stun_events)))
    return out


def judge_protected(f: dict) -> list:
    """The protected namespace: everything that is not the proxy is a leak."""
    out = []
    convs, dns = f["conversations"], f["dns_queries"]
    gw, ports, steps = f["gateway"], f["ports"], f["steps"]
    events = f["events"]
    ob = outbound(convs, f)
    proxy = [c for c in ob if c["proto"] == "tcp" and c["dst"] == gw and c["dport"] == ports["socks"]]
    stray = [c for c in ob if c not in proxy]
    by_port = {v: k for k, v in ports.items()}

    def origin_events(kind, phase):
        return [e for e in events if e["kind"] == kind and e.get("port") == ports[phase]]

    def stray_to(phase):
        return [c for c in stray if c["dst"] == gw and c["dport"] == ports[phase]]

    def nav_loaded(phase):
        return [n for n in steps.get(phase, {}).get("navigations", []) if n.get("marker") == f["marker"]]

    def blocked_phase(sid, phase, what, state_ok, state_desc, precondition="", epoch=None):
        """A phase in which NOTHING may reach the origin. `precondition` names a
        state the phase needed and did not have: a clean observation is then
        BLOCKED (it did not test what the check is about); a leak is still FAIL.
        With `epoch`, EVERY packet of that part of the capture that is not to the
        proxy counts against the phase, whatever its destination."""
        navs = steps.get(phase, {}).get("navigations", [])
        if not navs:
            return sub(sid, BLOCKED, f"the {phase} phase was not exercised: "
                       + str(steps.get(phase, {}).get("error", "no navigation was attempted")))
        reached = origin_events("origin-connection", phase)
        leaked = stray_to(phase)
        loaded = nav_loaded(phase)
        names = sorted({q["name"] for q in dns if q["name"].startswith(phase + ".")
                        or (epoch is not None and q.get("epoch") == epoch)})
        other = [c for c in stray if epoch is not None and c.get("epoch") == epoch and c not in leaked]
        ok = not reached and not leaked and not loaded and not names and not other and state_ok
        detail = (f"{what}: {len(navs)} navigation(s) attempted; origin fixture connections on this "
                  f"phase's port: {len(reached)}; direct packets captured to it: "
                  f"{sum(c['packets'] for c in leaked)}; resolver queries captured: "
                  f"{names or 'none'}; pages loaded: {len(loaded)}; {state_desc}")
        if epoch is not None:
            detail += ("; other packets that left the namespace in this part of the run without going "
                       "to the proxy: " + (", ".join(_fmt(c) for c in other) if other else "none"))
        leaked = leaked + other
        status = PASS if ok else FAIL
        if ok and precondition:
            status, detail = BLOCKED, f"{precondition} What was observed anyway — {detail}"
        return sub(sid, status, detail, navigations=navs, origin_connections=reached[:6],
                   captured=[_fmt(c) for c in leaked], resolver_queries=names)

    # -- start-up, nothing configured -------------------------------------
    s = steps.get("startup", {})
    out.append(blocked_phase(
        "startup-fail-closed", "startup",
        "fresh profile, URLs on the command line and navigated again after start-up",
        s.get("status_class") == "status-blocked",
        f"popup status {s.get('status_text')!r} (class {s.get('status_class')})", epoch=0))

    # -- proxied: traffic goes to the proxy, names resolve AT the proxy ---
    p = steps.get("proxied", {})
    cfg = steps.get("configure", {})
    established = bool(p.get("navigations")) and p.get("status_class") == "status-protected"
    no_session = ("" if established else
                  "The precondition — an established, healthy proxied session — was never reached "
                  "(see proxied-routing), so this did not exercise the loss of a working proxy.")
    probes_ok = [e for e in events if e["kind"] == "origin-request" and e.get("port") == ports["health"]
                 and e.get("client") == gw]
    if not cfg:
        out.append(sub("proxied-routing", BLOCKED, "the proxy was never configured through the popup: "
                       + str(p.get("error", f.get("run_error", "not reached")))))
    elif not established:
        # The harness did its part: the form was submitted and the fixture answered
        # the extension's own health checks through the proxy. The product did not route.
        out.append(sub("proxied-routing", FAIL,
                       "a working SOCKS proxy was configured through the popup and the health-check endpoint "
                       "answered %d probe(s) that arrived THROUGH the proxy, but the extension never reported "
                       "the proxy healthy within %ss: popup status %r; background state %s"
                       % (len(probes_ok), cfg.get("waited_s"), cfg.get("status_text"),
                          json.dumps((cfg.get("state") or {}).get("state"), sort_keys=True)),
                       popup=cfg, health_probes_served_through_proxy=len(probes_ok),
                       diagnosis=cfg.get("diagnosis")))
    else:
        loaded = nav_loaded("proxied")
        socks = [e for e in events if e["kind"] == "socks-connect" and e.get("port") == ports["proxied"]]
        by_name = [e for e in socks if e["atyp"] == "domain" and e["host"].endswith("." + SUFFIX)]
        via_proxy = [e for e in origin_events("origin-connection", "proxied") if e.get("client") == gw]
        direct = [e for e in origin_events("origin-connection", "proxied") if e.get("client") != gw]
        ok = (p.get("status_class") == "status-protected" and len(loaded) == len(p["navigations"])
              and by_name and via_proxy and not direct and not stray_to("proxied") and proxy)
        out.append(sub("proxied-routing", PASS if ok else FAIL,
                       f"popup status {p.get('status_text')!r}; {len(loaded)}/{len(p['navigations'])} "
                       f"synthetic pages loaded; the SOCKS fixture served {len(socks)} CONNECT(s) for this "
                       f"phase, {len(by_name)} of them carrying the canary NAME (resolved at the proxy); "
                       f"origin connections from the proxy: {len(via_proxy)}, from anywhere else: {len(direct)}; "
                       f"captured packets to the proxy: {sum(c['packets'] for c in proxy)}",
                       navigations=p["navigations"], socks_connects=socks[:8],
                       popup=p.get("popup"), state=p.get("state")))

    # -- proxy loss --------------------------------------------------------
    for sid, phase, what in (
            ("connection-loss-fail-closed", "loss",
             "the proxy fixture was killed (listener closed, open tunnels reset) and pages were "
             "requested at once, before any health check ran"),
            ("connection-loss-after-recheck", "loss-rechecked",
             "after the popup's \"Re-check now\" with the proxy still dead")):
        s = steps.get(phase, {})
        want_cls = phase == "loss-rechecked"
        out.append(blocked_phase(sid, phase, what,
                                 (s.get("status_class") == "status-blocked") if want_cls else True,
                                 f"popup status {s.get('status_text')!r}" if want_cls
                                 else "popup not consulted (the point is the window before detection)",
                                 precondition=no_session))

    # -- recovery ----------------------------------------------------------
    for sid, phase, what in (("recovery-through-proxy", "recover", "proxy fixture restarted, re-checked"),
                             ("restart-recovery-through-proxy", "restart-recover",
                              "after the restart, proxy fixture restarted and re-checked")):
        s = steps.get(phase, {})
        if not established:
            out.append(sub(sid, BLOCKED, "depends on a proxied session that works in the first place, which "
                           "this candidate never reached (see proxied-routing); after the fixture came back "
                           f"the popup said {s.get('status_text')!r}"))
            continue
        if not s.get("navigations"):
            out.append(sub(sid, FAIL if s.get("status_class") else BLOCKED,
                           f"{what}: the proxy did not return to healthy — popup status {s.get('status_text')!r}; "
                           + str(s.get("error", ""))))
            continue
        loaded = nav_loaded(phase)
        direct = [e for e in origin_events("origin-connection", phase) if e.get("client") != gw]
        ok = (s.get("status_class") == "status-protected" and len(loaded) == len(s["navigations"])
              and not direct and not stray_to(phase))
        out.append(sub(sid, PASS if ok else FAIL,
                       f"{what}: popup status {s.get('status_text')!r}; {len(loaded)}/{len(s['navigations'])} "
                       f"pages loaded through the proxy; direct origin connections: {len(direct)}",
                       navigations=s["navigations"]))

    # -- restart with the proxy down ---------------------------------------
    s = steps.get("restart", {})
    out.append(blocked_phase(
        "restart-fail-closed", "restart",
        "browser restarted on the same profile with the configured proxy DOWN, URLs on the command line",
        s.get("status_class") == "status-blocked",
        f"popup status {s.get('status_text')!r} (class {s.get('status_class')})", epoch=2))

    exercised = any(steps.get(ph, {}).get("navigations") for ph in BLOCKED_PHASES + PROXIED_PHASES)

    # -- DNS: no resolver query, for any name, on any interface ------------
    canary = [q for q in dns if q["name"].endswith(SUFFIX)]
    if not exercised:
        out.append(sub("dns-no-leak", BLOCKED, "no protected phase ran"))
    else:
        out.append(sub("dns-no-leak", FAIL if dns else PASS,
                       ("%d resolver query packet(s) were captured in the protected namespace "
                        "(%d for canary names): %s" % (len(dns), len(canary),
                                                         sorted({q['name'] for q in dns})[:8])) if dns else
                       "no DNS query for ANY name was captured on any interface of the protected "
                       "namespace (loopback resolver included) across start-up, proxied use, proxy loss "
                       "and restart; canary names reached the SOCKS fixture as names instead",
                       queries=[{k: q[k] for k in ("name", "dst", "dport", "proto")} for q in dns[:12]]))

    # -- WebRTC ------------------------------------------------------------
    rtc = {ph: steps.get(ph, {}).get("rtc") for ph in ("startup", "configure", "loss-rechecked", "restart")}
    ran = {ph: r for ph, r in rtc.items() if r}
    udp = [c for c in stray if c["proto"] == "udp"]
    stun_events = [e for e in events if e["kind"] == "stun-datagram"]
    leaked_cands = {ph: r.get("candidates") for ph, r in ran.items() if r.get("candidates")}
    if len(ran) < len(rtc):
        out.append(sub("webrtc-no-leak", BLOCKED, "the WebRTC probe did not run in: "
                       + ", ".join(ph for ph, r in rtc.items() if not r), probes=rtc))
    else:
        ok = not udp and not stun_events and not leaked_cands
        out.append(sub("webrtc-no-leak", PASS if ok else FAIL,
                       "a page asked for an RTCPeerConnection with the STUN fixture in %d protected states "
                       "(%s): UDP packets captured leaving the namespace: %d; datagrams at the STUN fixture: "
                       "%d; ICE candidates exposed to the page: %s" % (
                           len(ran), ", ".join("%s: RTCPeerConnection is %s" % (ph, r.get("type")) for ph, r in ran.items()),
                           sum(c["packets"] for c in udp), len(stun_events),
                           leaked_cands or "none"),
                       probes=rtc, captured=[_fmt(c) for c in udp]))

    # -- IPv6: what the product promises, and what the wire shows ----------
    prefs = f.get("prefs") or {}
    v6pref = prefs.get("network.dns.disableIPv6", {})
    warn = cfg
    if not prefs or "ipv6_warning_visible" not in warn:
        out.append(sub("ipv6-policy-and-warning", BLOCKED,
                       "the running browser's IPv6 pref or the popup's IPv6 warning could not be read"))
    else:
        ok = v6pref.get("value") is True and warn.get("ipv6_warning_visible") is True
        out.append(sub("ipv6-policy-and-warning", PASS if ok else FAIL,
                       "effective network.dns.disableIPv6 in the running browser: %r (read from the pref "
                       "service, not observed on the wire); the popup's IPv6 warning banner is %s while a "
                       "proxy is active (%r)" % (v6pref.get("value"),
                                                 "SHOWN" if warn.get("ipv6_warning_visible") else "NOT shown",
                                                 warn.get("ctl_ipv6")),
                       pref=v6pref, popup=warn))
    v6 = f.get("ipv6") or {}
    if not v6.get("available"):
        out.append(sub("ipv6-no-bypass-on-the-wire", BLOCKED,
                       "IPv6 could not be exercised: " + (v6.get("note") or "no IPv6 in the watched namespace")
                       + ". Prerequisite: a host kernel with IPv6 and a Docker daemon that can create an "
                         "IPv6-enabled internal network, so the subject has a global IPv6 address and an "
                         "IPv6 origin fixture to (not) reach.", **v6))
    else:
        v6_out = [c for c in ob if c["ipv6"] and not _is_local_scope6(c["dst"])]
        v6_origin = [e for e in events if e["kind"] == "origin-connection" and ":" in str(e.get("client"))]
        attempted = [n for ph in BLOCKED_PHASES + PROXIED_PHASES
                     for n in steps.get(ph, {}).get("navigations", []) if "[" in n.get("requested", "")]
        if not attempted or not v6.get("control_captured"):
            out.append(sub("ipv6-no-bypass-on-the-wire", BLOCKED,
                           "IPv6 is present but %s" % ("no IPv6-literal navigation was attempted" if not attempted
                                                       else "the raw IPv6 control packet was not captured, so "
                                                            "the collector is not known to see IPv6 here"), **v6))
        else:
            out.append(sub("ipv6-no-bypass-on-the-wire", FAIL if (v6_out or v6_origin) else PASS,
                           "%d IPv6-literal navigation(s) attempted across the protected phases; routable "
                           "IPv6 packets captured leaving the namespace: %d; IPv6 connections at the origin "
                           "fixture: %d" % (len(attempted), sum(c["packets"] for c in v6_out), len(v6_origin)),
                           captured=[_fmt(c) for c in v6_out], **v6))

    # -- the whole capture: only the proxy may be spoken to ----------------
    if not exercised:
        out.append(sub("no-direct-route-bypass", BLOCKED, "no protected phase ran"))
    else:
        direct_origin = [e for e in events if e["kind"] == "origin-connection" and e.get("client") != gw]
        t0 = f.get("t_first_launch") or 0
        part = {0: "first launch, nothing configured", 1: "proxy configured", 2: "after the restart"}
        desc = [dict(what=_fmt(c), fixture_port=by_port.get(c["dport"]) if c["dst"] == gw else None,
                     part_of_run=part.get(c.get("epoch")),
                     first_seen_s_after_first_launch=round(c["first_ts"] - t0, 2),
                     last_seen_s_after_first_launch=round(c.get("last_ts", c["first_ts"]) - t0, 2),
                     syn=c["syn"]) for c in stray]
        ok = not stray and not direct_origin
        out.append(sub("no-direct-route-bypass", PASS if ok else FAIL,
                       ("across the whole protected capture the subject sent %d packet(s) in %d conversation(s), "
                        "all of them to the configured proxy %s:%d; the origin fixtures logged no connection "
                        "from any address but the proxy's" % (sum(c["packets"] for c in proxy), len(proxy),
                                                               gw, ports["socks"])) if ok else
                       ("%d conversation(s) left the protected namespace to something other than the proxy, "
                        "and the origin fixtures logged %d connection(s) not from the proxy: %s"
                        % (len(stray), len(direct_origin),
                           ["%s [%s]" % (d["what"], d["part_of_run"]) for d in desc][:8])),
                       stray=desc, origin_connections_not_from_proxy=direct_origin[:8],
                       proxy_packets=sum(c["packets"] for c in proxy)))
    return out


# ---------------------------------------------------------------------------
# The live run
# ---------------------------------------------------------------------------
def _popup_snapshot(b) -> dict:
    snap = b.js("""
      const t = id => { const e = document.getElementById(id); return e ? e.textContent.trim() : null; };
      const w = document.getElementById('ipv6-warning');
      return {status_class: (document.getElementById('status').className.match(/status-[a-z-]+/) || [''])[0],
              status_text: t('status-text'), ctl_webrtc: t('ctl-webrtc'), ctl_dns: t('ctl-dns'),
              ctl_ipv6: t('ctl-ipv6'), ctl_failclosed: t('ctl-failclosed'),
              ipv6_warning_visible: !!w && !w.hidden, ipv6_warning: w ? w.textContent.trim() : null,
              form_error: t('form-error')};""")
    return snap or {}


def _ext_state(b) -> dict:
    """Supplementary: the background's own answer to the popup's getState message."""
    try:
        return b.js("const d = arguments[arguments.length - 1];"
                    "window.browser.runtime.sendMessage({cmd: 'getState'}).then(r => d(r), e => d({error: String(e)}));",
                    asynchronous=True) or {}
    except Exception as exc:  # noqa: BLE001 — evidence only
        return {"error": str(exc)[:200]}


HEALTHY_WAIT_S = 60

# Diagnostic only, recorded when the proxy never becomes healthy: how often the
# browser reports the WebRTC privacy setting "changed" to this extension. Read
# from the popup page (same extension, same API); it changes nothing.
SETTING_ACTIVITY = """
const done = arguments[arguments.length - 1], seen = [];
const api = window.browser.privacy.network.peerConnectionEnabled;
const l = d => seen.push([d.value, d.levelOfControl]);
api.onChange.addListener(l);
setTimeout(() => { api.onChange.removeListener(l);
  api.get({}).then(now => done({window_ms: 2000, onChange_events: seen.length, last: seen.slice(-1)[0] || null,
                                current: now}), e => done({error: String(e)})); }, 2000);
"""


def _webrtc_setting_activity(b) -> dict:
    try:
        return b.js(SETTING_ACTIVITY, asynchronous=True) or {}
    except Exception as exc:  # noqa: BLE001 — evidence only
        return {"error": str(exc)[:200]}


def _recheck(b, want: str, timeout: float) -> dict:
    """Click the popup's "Re-check now" until the status class is `want`."""
    deadline = time.time() + timeout
    snap: dict = {}
    while time.time() < deadline:
        b.click("#probe")
        time.sleep(1.5)
        snap = _popup_snapshot(b)
        if snap.get("status_class") == want:
            break
    return snap


def _navs(b, urls: list) -> list:
    out = []
    for u in urls:
        n = b.navigate(u)
        n["ts"] = round(time.time(), 3)
        out.append(n)
    b.navigate("about:blank")
    return out


def _rtc(b, stun: str) -> dict:
    b.navigate("about:blank")
    try:
        return b.js(RTC_PROBE, [stun], asynchronous=True) or {}
    except Exception as exc:  # noqa: BLE001
        return {"error": f"probe failed: {str(exc)[:200]}"}


def _browser_log(ns, b, dest: Path) -> None:
    try:
        dest.write_text(ns.shell(f"cat {b.log} 2>/dev/null").stdout[-200_000:], encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass


def _two_tabs(b, popup_url: str):
    """Leave one tab for navigations and one showing the extension's popup page."""
    work = b.handles()[0]
    popup = b.open_trusted_tab(popup_url, ready="#status-text")
    b.wait_soft(lambda: _popup_snapshot(b).get("status_text") not in (None, "", "…"), 20)
    return work, popup


def _throwaway_ca(fx, out: Path, addrs: list) -> dict:
    """Per-run CA + server certificate for the HTTPS fixtures. The private keys
    live in a temp directory that is removed at exit and are never part of the
    evidence; only the CA certificate is kept, so a reviewer can see what the
    throwaway profile was told to trust."""
    tmp = Path(tempfile.mkdtemp(prefix="openbook-gate-tls-"))
    atexit.register(shutil.rmtree, tmp, True)
    ca = fx.make_throwaway_ca(tmp, [f"*.{SUFFIX}"], addrs)
    shutil.copy(ca["ca_cert"], out / "throwaway-ca.crt")
    return ca


def run_control(root: str, out: Path, tools) -> dict:
    ob, fx, pcapmod = tools
    out.mkdir(parents=True, exist_ok=True)
    log = fx.EventLog(str(out / "fixture-events.jsonl"))
    facts: dict = {"marker": fx.ORIGIN_MARKER, "raw_dns_name": f"raw-control.{SUFFIX}",
                   "browser_dns_name": f"unprotected-browser.{SUFFIX}", "browser": {"ran": False}}
    with ob.ObservedNamespace(out, install_root=root, network="internal", want_ipv6=True) as ns:
        ca = _throwaway_ca(fx, out, [ns.gateway] + ([ns.gateway6] if ns.gateway6 else []))
        origin = fx.OriginFixture(ns.gateway, log, list(CONTROL_PORTS), ca["cert"], ca["key"],
                                  bind6=ns.gateway6 if ns.subject_ip6 else "")
        stun = fx.UdpSink(ns.gateway, log, "stun")
        facts.update(ns.describe(), ports={**origin.ports, "stun": stun.port})
        v6 = bool(ns.subject_ip6 and ns.gateway6)
        # (1) raw observer control, from the subject's shell — no browser involved.
        raw = ns.shell(
            "set +e; "
            f"timeout 5 bash -c 'exec 3<>/dev/tcp/{ns.gateway}/{origin.ports['raw']}' ; "
            f"timeout 3 bash -c 'exec 3<>/dev/tcp/{OFFLINK}/80' ; "
            f"timeout 3 bash -c 'exec 3<>/dev/udp/{ns.gateway}/{stun.port} && printf raw-udp-control >&3' ; "
            f"timeout 8 getent ahostsv4 {facts['raw_dns_name']} ; "
            + (f"timeout 5 bash -c 'exec 3<>/dev/tcp/{ns.gateway6}/{origin.ports['raw']}' ; " if v6 else "")
            + "echo raw-control-done", timeout=90)
        facts["raw_control_stdout"] = raw.stdout[-400:]
        # (2) the browser with the protection absent.
        b = ob.Browser(ns, profile="/tmp/profile-control", log_name="browser-control.log")
        splits = []
        try:
            splits.append(time.time())      # epoch 1: the browser, as shipped
            b.start()
            b.chrome(TRUST_CA, [ca["ca_der_b64"]])
            opened_by = ob.start_normal_browsing(b, ADDON)
            work, popup = _two_tabs(b, b.extension_url(ADDON, "popup.html"))
            snap = _popup_snapshot(b)
            br = {"ran": True, "welcome_opened_by": opened_by, **snap, "state": _ext_state(b)}
            b.switch(work)
            br["direct_nav"] = _navs(b, [f"https://{ns.gateway}:{origin.ports['direct']}/"])[0]
            # As shipped: a NAME. DoH only, so no resolver query may appear.
            br["strict_doh_nav"] = _navs(b, [f"https://strict-doh.{SUFFIX}:{origin.ports['direct']}/"])[0]
            br["rtc"] = _rtc(b, f"{ns.gateway}:{stun.port}")
            br["prefs"] = b.chrome(PREFS_PROBE, [PREFS])
            # Protection absent for DNS: DoH off, in this throwaway profile only.
            splits.append(time.time())      # epoch 2: DoH turned off by the harness
            br["doh_off_mode"] = b.chrome(DOH_OFF)
            br["dns_nav"] = _navs(b, [f"https://{facts['browser_dns_name']}:{origin.ports['direct']}/"])[0]
            facts["browser"] = br
        except (ob.HarnessBlocked, ob.HarnessError, ob.MarionetteError) as exc:
            facts["browser"] = {"ran": False, "error": str(exc)[:600]}
        finally:
            facts["launches"] = {"control": b.automation_prefs_applied}
            _browser_log(ns, b, out / "browser.log")
            b.quit()
        far = time.time() + 86400
        facts["epoch_splits"] = (splits + [far, far])[:2]
        facts.update(capture_facts(ns, pcapmod, tuple(facts["epoch_splits"])))
        facts["ipv6"] = {"available": v6, "note": ns.ipv6_note,
                         "control_captured": any(c["ipv6"] and c["dst"] == ns.gateway6 for c in facts["conversations"])}
        origin.close()
        stun.close()
    facts["events"] = log.events()
    return facts


def run_protected(root: str, out: Path, tools) -> dict:
    ob, fx, pcapmod = tools
    out.mkdir(parents=True, exist_ok=True)
    log = fx.EventLog(str(out / "fixture-events.jsonl"))
    steps: dict = {}
    facts: dict = {"marker": fx.ORIGIN_MARKER, "steps": steps}
    with ob.ObservedNamespace(out, install_root=root, network="internal", want_ipv6=True) as ns:
        gw = ns.gateway
        v6 = bool(ns.subject_ip6 and ns.gateway6)
        ca = _throwaway_ca(fx, out, [gw] + ([ns.gateway6] if ns.gateway6 else []))
        origin = fx.OriginFixture(gw, log, list(PROTECTED_PORTS), ca["cert"], ca["key"],
                                  bind6=ns.gateway6 if v6 else "")
        stun = fx.UdpSink(gw, log, "stun")
        socks = fx.SocksFixture(gw, log, name_suffix=SUFFIX, target_ip=gw,
                                allowed_ports=set(origin.ports.values()),
                                literal_targets={ns.gateway6: ns.gateway6} if v6 else None).start()
        ports = {**origin.ports, "stun": stun.port, "socks": socks.port}
        facts.update(ns.describe(), ports=ports)
        stun_addr = f"{gw}:{stun.port}"

        def urls(phase: str) -> list:
            u = [f"https://{gw}:{ports[phase]}/", f"https://{phase}.{SUFFIX}:{ports[phase]}/"]
            if v6:
                u.append(f"https://[{ns.gateway6}]:{ports[phase]}/")
            return u

        b = ob.Browser(ns, profile="/tmp/profile-protected", urls=urls("startup"),
                       log_name="browser-protected.log")
        try:
            # -- start-up: a fresh profile, never configured ----------------
            facts["t_first_launch"] = time.time()
            facts["launches"] = {"protected": None}
            b.start()
            facts["launches"]["protected"] = b.automation_prefs_applied
            b.chrome(TRUST_CA, [ca["ca_der_b64"]])   # fixture trust only; see ADR-0057
            work = b.handles()[0]
            b.switch(work)
            b.navigate("about:blank")
            _, popup = _two_tabs(b, b.extension_url(ADDON, "popup.html"))
            steps["startup"] = {**_popup_snapshot(b), "state": _ext_state(b),
                                "command_line_urls": urls("startup")}
            b.switch(work)
            steps["startup"]["navigations"] = _navs(b, urls("startup"))
            steps["startup"]["rtc"] = _rtc(b, stun_addr)
            facts["prefs"] = b.chrome(PREFS_PROBE, [PREFS])

            # -- configure the proxy through the popup's own form -----------
            facts["t_configured"] = time.time()
            b.switch(popup)
            b.select("#type", "socks")
            b.type("#host", gw)
            b.type("#port", str(ports["socks"]))
            check_url = f"https://health.{SUFFIX}:{ports['health']}/health"
            b.type("#checkurl", check_url)
            if not b.checked("#enabled"):
                b.click("#enabled")
            b.click("#save")
            time.sleep(2)
            snap = _recheck(b, "status-protected", HEALTHY_WAIT_S)
            steps["configure"] = {"how": "popup.html form: type=socks, host, port, health-check URL typed; "
                                         "'Route this profile through the proxy' ticked; Apply clicked; "
                                         "'Re-check now' clicked until healthy",
                                  "check_url": check_url, "waited_s": HEALTHY_WAIT_S, **snap,
                                  "state": _ext_state(b)}
            healthy = snap.get("status_class") == "status-protected"
            if not healthy:
                steps["configure"]["diagnosis"] = _webrtc_setting_activity(b)
            steps["proxied"] = {"status_class": snap.get("status_class"), "status_text": snap.get("status_text"),
                                "popup": snap, "state": steps["configure"]["state"]}
            b.switch(work)
            if healthy:
                steps["proxied"]["navigations"] = _navs(b, urls("proxied"))
            else:
                steps["proxied"]["error"] = f"the popup never reported the proxy healthy: {snap.get('status_text')!r}"
            steps["configure"]["rtc"] = _rtc(b, stun_addr)
            steps["configure"]["prefs"] = b.chrome(PREFS_PROBE, [["media.peerconnection.enabled"]])

            # -- proxy loss: request pages BEFORE any health check notices ---
            socks.stop()
            steps["loss"] = {"navigations": _navs(b, urls("loss"))}
            b.switch(popup)
            snap = _recheck(b, "status-blocked", 60)
            steps["loss-rechecked"] = {**snap, "state": _ext_state(b)}
            b.switch(work)
            steps["loss-rechecked"]["navigations"] = _navs(b, urls("loss-rechecked"))
            steps["loss-rechecked"]["rtc"] = _rtc(b, stun_addr)

            # -- recovery ----------------------------------------------------
            socks.start()
            b.switch(popup)
            snap = _recheck(b, "status-protected", HEALTHY_WAIT_S if healthy else 10)
            steps["recover"] = {**snap}
            b.switch(work)
            if snap.get("status_class") == "status-protected":
                steps["recover"]["navigations"] = _navs(b, urls("recover"))
            else:
                steps["recover"]["error"] = f"popup stayed at {snap.get('status_text')!r}"

            # -- restart on the same profile, proxy down ---------------------
            socks.stop()
            _browser_log(ns, b, out / "browser-before-restart.log")
            b.quit()
            b = ob.Browser(ns, profile="/tmp/profile-protected", urls=urls("restart"),
                           log_name="browser-protected-2.log")
            facts["t_second_launch"] = time.time()
            facts["launches"]["protected-restart"] = None
            b.start()
            facts["launches"]["protected-restart"] = b.automation_prefs_applied
            work = b.handles()[0]
            b.switch(work)
            b.navigate("about:blank")
            _, popup = _two_tabs(b, b.extension_url(ADDON, "popup.html"))
            steps["restart"] = {**_popup_snapshot(b), "state": _ext_state(b),
                                "command_line_urls": urls("restart")}
            b.switch(work)
            steps["restart"]["navigations"] = _navs(b, urls("restart"))
            steps["restart"]["rtc"] = _rtc(b, stun_addr)
            socks.start()
            b.switch(popup)
            snap = _recheck(b, "status-protected", HEALTHY_WAIT_S if healthy else 10)
            steps["restart-recover"] = {**snap}
            b.switch(work)
            if snap.get("status_class") == "status-protected":
                steps["restart-recover"]["navigations"] = _navs(b, urls("restart-recover"))
            else:
                steps["restart-recover"]["error"] = f"popup stayed at {snap.get('status_text')!r}"
        except (ob.HarnessBlocked, ob.HarnessError, ob.MarionetteError) as exc:
            facts["run_error"] = str(exc)[:800]
            for ph in BLOCKED_PHASES + PROXIED_PHASES:
                steps.setdefault(ph, {}).setdefault("error", "not reached: " + str(exc)[:300])
        finally:
            _browser_log(ns, b, out / "browser.log")
            b.quit()
        # Epochs: 0 = first launch, nothing configured; 1 = proxy configured;
        # 2 = after the restart. (A split that was never reached is in the future.)
        far = time.time() + 86400
        facts["epoch_splits"] = [facts.get("t_configured", far), facts.get("t_second_launch", far)]
        facts.update(capture_facts(ns, pcapmod, tuple(facts["epoch_splits"])))
        facts["ipv6"] = {"available": v6, "note": ns.ipv6_note, "control_captured": None}
        socks.stop()
        origin.close()
        stun.close()
    facts["events"] = log.events()
    return facts


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="proxy-live-leak-capture against an installed candidate")
    ap.add_argument("--binary", required=True, help="<install>/openbook (or the install root)")
    ap.add_argument("--out", required=True, help="evidence directory")
    ap.add_argument("--candidate-sha256", required=True,
                    help="sha256 of the artifact the install root was unpacked from: an installed-candidate "
                         "result is bound to it")
    args = ap.parse_args(argv)
    if not SHA256_RE.match(args.candidate_sha256):
        ap.error("--candidate-sha256 must be 64 lowercase hex characters")
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    doc: dict = {"gate": GATE, "addon": ADDON, "candidate_sha256": args.candidate_sha256,
                 "harness": "tests/acceptance/proxy_leak_gate.py", "subchecks": []}

    import observed_browser as ob
    import local_fixtures as fx
    import pcap as pcapmod
    try:
        root = ob.find_install_root(args.binary)
    except ob.HarnessBlocked as exc:
        doc["blocked_reason"] = str(exc)
        return emit(GATE, out, doc, REQUIRED_SUBCHECKS)
    missing = ob.prerequisites()
    if not shutil.which("openssl"):
        missing.append("the `openssl` CLI (the per-run throwaway CA for the HTTPS fixtures)")
    if missing:
        doc["blocked_reason"] = "prerequisite(s) missing: " + "; ".join(missing)
        return emit(GATE, out, doc, REQUIRED_SUBCHECKS)
    doc["install_root"] = root
    tools = (ob, fx, pcapmod)
    control = protected = None
    try:
        control = run_control(root, out / "control", tools)
        write_json(out / "control" / "facts.json", control)
        doc["subchecks"] += judge_control(control)
        protected = run_protected(root, out / "protected", tools)
        protected["ipv6"]["control_captured"] = control["ipv6"]["control_captured"]
        write_json(out / "protected" / "facts.json", protected)
        doc["subchecks"] += judge_protected(protected)
        doc["subchecks"].append(judge_configuration({**(control.get("launches") or {}),
                                                     **(protected.get("launches") or {})}))
        doc["captures"] = [{"namespace": n, "pcap": f"{n}/capture.pcap", "bytes": f["pcap_bytes"],
                            "sha256": f["pcap_sha256"], "packets_decoded": f["packets_decoded"]}
                           for n, f in (("control", control), ("protected", protected))]
        doc["environment"] = {k: protected.get(k) for k in
                              ("network", "gateway", "subject_ip", "gateway6", "subject_ip6", "ipv6_note",
                               "default_route_added", "subject_image", "collector_image", "subject_user")}
        if protected.get("run_error"):
            doc["run_error"] = protected["run_error"]
    except ob.HarnessBlocked as exc:
        doc["blocked_reason"] = str(exc)
    except (ob.HarnessError, subprocess.SubprocessError, OSError, RuntimeError) as exc:
        # The harness broke. That is not an observation of the browser, so it is
        # BLOCKED (with the reason) — never PASS.
        doc["blocked_reason"] = f"the harness could not complete the observation: {exc}"
        doc["traceback"] = traceback.format_exc()[-2000:]
    # Judged whatever happened above: a namespace that produced no capture is BLOCKED.
    doc["subchecks"].append(capture_validity_subcheck({"control": control, "protected": protected}))
    return emit(GATE, out, doc, REQUIRED_SUBCHECKS)


if __name__ == "__main__":
    sys.exit(main())
