#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Verdict logic for the DRIVEN egress scenarios (ADR-0069). Pure: no docker, no browser.

The launch-only scenarios (scenarios.py BROWSER_SCENARIOS) start the browser and watch it. Eight
scenarios need the browser to be OPERATED: configure a proxy, kill it, switch routes, click "Start
Browsing", relaunch with a URL, turn the extension off, consent to a provider. tests/leak/
driven_scenarios.py does that, in a watched namespace, and hands back a RUN RECORD. This module
turns a run record and the decoded capture into a verdict, so every way the observation can be
vacuous or wrong is testable without Docker (tests/leak/test_driven_scenarios_logic.py).

THE MODE OF A FLOW IS DECIDED BY WHEN IT WAS SENT. A driven scenario passes through states in which
the policy says different things about the same packet (nothing may leave before a choice; only the
proxy may be spoken to in protected mode; the allowed background services and the user's own
navigations in normal browsing). The driver records the span of each state (`phases`, wall-clock
seconds, the same clock tcpdump stamps packets with) and this module gives every captured flow the
mode of the phase it started in, then asks the repository's one classifier (netns_egress_observer.
classify_flow) about it. A flow outside every phase is judged as if nothing had been chosen: a
phase list that does not cover the browser's whole life makes the verdict STRICTER, never weaker.

    unconfigured  nothing may leave (release/egress-policy.json blocked_until_chosen)
    proxy-active  only the configured proxy may be spoken to. A flow to the proxy is the user's own
                  traffic on the route they chose (via_proxy and user_initiated); every other flow,
                  DoH included, is a bypass
    normal        the policy's allowed services and DoH, plus the harness's own navigations (a flow
                  to an origin the harness drove the browser to is the user's own request)
    transition    a switch between the two is in progress: the flow must be allowed under
                  proxy-active OR under normal. Never "anything"

A scenario's own questions (did the loss really happen? did a direct connection reach the origin?)
are answered from the run record and the fixtures' logs by the per-scenario judges below, each a
list of {id, status, detail} checks with status PASS, FAIL or BLOCKED. BLOCKED means the scenario
did not exercise what it is about (a precondition was not reached), and a scenario with a BLOCKED
check and no FAIL is BLOCKED, as everywhere else in this stack.

RUN RECORD (what tests/leak/driven_scenarios.py returns). Plain JSON, kept as evidence:
    scenario     id
    completed    the driver reached its end; error  why it did not
    marker       the text of the synthetic origin page, the proof a page really loaded
    gateway, subject_ip   the bridge's host address (fixtures) and the browser's own address
    proxy        {"addr", "port"} of the SOCKS fixture, or None
    navigations  [{"addr", "port"}] origins the harness drove the browser to
    consented    [{"addr", "port"}] destinations the user consented to (the provider)
    phases       [{"name", "mode", "t0", "t1"}]
    steps        what the driver observed, by step name (popup snapshots, navigations, probes)
    events       the fixtures' own log (origin connections, SOCKS CONNECTs, STUN datagrams, ...)
    launches     how many times the browser was started on the profile
"""
from __future__ import annotations

UNCONFIGURED, PROXY, NORMAL, TRANSITION = "unconfigured", "proxy-active", "normal", "transition"
# CONTROL: the harness itself sends a datagram at a fixture, from the browser's namespace, to prove the capture
#   and the fixture would have shown a leak. Its flow is expected, is not judged, and MUST be seen.
# BLOCK_THEN_NORMAL: a relaunch on a profile that chose normal browsing. The start-up block is in force from
#   the launch until the extension lifts it; the capture itself (the last connection attempt at the block)
#   says when, see resolve(). Before that moment nothing may leave; after it the profile is in normal browsing.
CONTROL, BLOCK_THEN_NORMAL = "control", "block-then-normal"
PHASE_MODES = (UNCONFIGURED, PROXY, NORMAL, TRANSITION, CONTROL, BLOCK_THEN_NORMAL)

PASS, FAIL, BLOCKED = "PASS", "FAIL", "BLOCKED"

# The pinned DoH resolver, in one place: tests read it from release/egress-policy.json.
LOOPBACK_BLOCK_PORT = 9          # the start-up block: SOCKS5 on 127.0.0.1:9, where nothing listens
MIN_NORMAL_IDLE_SECONDS = 100    # the normal-mode idle window must be at least this long to count


def chk(cid: str, status: str, detail: str, **evidence) -> dict:
    assert status in (PASS, FAIL, BLOCKED), status
    return {"id": cid, "status": status, "detail": detail, **evidence}


# ---------------------------------------------------------------------------
# Phases and flow stamping
# ---------------------------------------------------------------------------
def validate_phases(phases) -> list:
    """Problems with the phase list itself. A malformed timeline cannot support a verdict."""
    if not isinstance(phases, list) or not phases:
        return ["the run recorded no phases: no flow can be given a mode"]
    problems, last_end = [], None
    for i, p in enumerate(phases):
        if not isinstance(p, dict) or p.get("mode") not in PHASE_MODES:
            problems.append(f"phase {i} has no valid mode (got {p.get('mode') if isinstance(p, dict) else p!r})")
            continue
        t0, t1 = p.get("t0"), p.get("t1")
        if not all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in (t0, t1)):
            problems.append(f"phase {p.get('name')!r} has a non-numeric time span")
            continue
        if t1 <= t0:
            problems.append(f"phase {p.get('name')!r} ends ({t1}) before it starts ({t0})")
        if last_end is not None and t0 < last_end:
            problems.append(f"phase {p.get('name')!r} starts ({t0}) before the previous one ended ({last_end})")
        last_end = t1
    return problems


def block_attempts(packets, t0, t1) -> list:
    """Timestamps of connection attempts (pure SYNs) at the start-up block, 127.0.0.1:9, inside [t0, t1)."""
    return sorted(p.ts for p in packets or []
                  if getattr(p, "proto", "") == "tcp" and getattr(p, "tcp_syn", False)
                  and getattr(p, "dst", "") == "127.0.0.1" and getattr(p, "dport", None) == LOOPBACK_BLOCK_PORT
                  and t0 <= p.ts < t1)


def resolve(run: dict, packets) -> dict:
    """A copy of the run record in which every BLOCK_THEN_NORMAL phase is split where the capture says the
    start-up block was lifted: at the LAST connection attempt at it (the block provably held until then).
    With no attempt captured nothing proves the block was ever in force, the whole phase stays normal and
    the scenario's own check reports BLOCKED; the split moves no flow from forbidden to allowed that an
    attempt does not justify."""
    out = dict(run)
    phases, info = [], {}
    for p in run.get("phases") or []:
        if not (isinstance(p, dict) and p.get("mode") == BLOCK_THEN_NORMAL
                and isinstance(p.get("t0"), (int, float)) and isinstance(p.get("t1"), (int, float))):
            phases.append(p)
            continue
        att = block_attempts(packets, p["t0"], p["t1"])
        info[p.get("name")] = {"attempts": len(att), "first": att[0] if att else None, "last": att[-1] if att else None,
                               "t0": p["t0"], "t1": p["t1"]}
        if att:
            cut = min(att[-1] + 0.001, p["t1"])
            phases.append({"name": p["name"] + "-block", "mode": UNCONFIGURED, "t0": p["t0"], "t1": cut})
            if cut < p["t1"]:
                phases.append({"name": p["name"] + "-lifted", "mode": NORMAL, "t0": cut, "t1": p["t1"]})
        else:
            phases.append({**p, "mode": NORMAL})
    out["phases"], out["resolved"] = phases, info
    return out


def phase_at(phases: list, ts):
    if not isinstance(ts, (int, float)) or isinstance(ts, bool):
        return None
    for p in phases:
        if p["t0"] <= ts < p["t1"]:
            return p
    return None


def _endpoint(flow: dict) -> tuple:
    return (flow.get("addr"), flow.get("port"))


def _is(ep: tuple, target) -> bool:
    return bool(target) and ep == (target.get("addr"), target.get("port"))


def stamp(flow: dict, mode: str, run: dict) -> dict:
    """A copy of `flow` carrying the mode, route and initiator facts the classifier needs."""
    f = dict(flow)
    f["mode"] = mode
    ep = _endpoint(f)
    if mode == PROXY:
        # The user's traffic on the route the user chose. Only a TCP flow to the proxy itself is that.
        hit = _is(ep, run.get("proxy")) and f.get("proto") not in ("dns", "udp")
        f["via_proxy"] = hit
        f["user_initiated"] = hit
    elif mode == NORMAL:
        f["via_proxy"] = False
        f["user_initiated"] = any(_is(ep, t) for t in list(run.get("navigations") or []) + list(run.get("consented") or []))
    return f


def classify_in_run(flow: dict, policy: dict, run: dict, classify) -> dict:
    """Judge one captured flow by the phase it started in. `classify` is the observer's classify_flow.
    The result's verdict is "allowed", "prohibited", "unattributed", or "control" (the harness's own
    datagram at a fixture, in a CONTROL phase: expected, counted, not judged)."""
    ph = phase_at(run.get("phases") or [], flow.get("first_ts"))
    name = ph["name"] if ph else None
    if ph is None:
        modes = [UNCONFIGURED]                      # outside every phase: as if nothing had been chosen
    elif ph["mode"] == CONTROL:
        if any(_is(_endpoint(flow), c) for c in run.get("controls") or []):
            return {"flow": dict(flow), "verdict": "control", "phase": name}
        modes = [UNCONFIGURED]                      # anything else in a control window is a stray
    elif ph["mode"] == TRANSITION:
        modes = [PROXY, NORMAL]
    else:
        modes = [ph["mode"]]
    tried = []
    for m in modes:
        f = stamp(flow, m, run)
        tried.append((classify(f, policy), f))
    for v, f in tried:
        if v == "allowed":
            return {"flow": f, "verdict": "allowed", "phase": name}
    verdict = "prohibited" if any(v == "prohibited" for v, _ in tried) else "unattributed"
    return {"flow": tried[0][1], "verdict": verdict, "phase": name}


# ---------------------------------------------------------------------------
# Fixture-log helpers (the fixtures' own statement of who connected)
# ---------------------------------------------------------------------------
def events(run: dict, kind: str, *, port=None, t0=None, t1=None) -> list:
    out = []
    for e in run.get("events") or []:
        if e.get("kind") != kind:
            continue
        if port is not None and e.get("port") != port:
            continue
        ts = e.get("ts")
        if t0 is not None and (ts is None or ts < t0):
            continue
        if t1 is not None and (ts is None or ts >= t1):
            continue
        out.append(e)
    return out


def origin_connections(run: dict, port, *, direct=None, t0=None, t1=None) -> list:
    """Connections an origin fixture accepted on `port`. direct=True keeps those from the browser's own
    address (a direct connection), direct=False those from the host (the proxy fixture's, i.e. proxied)."""
    sub = run.get("subject_ip")
    gw = run.get("gateway")
    out = []
    for e in events(run, "origin-connection", port=port, t0=t0, t1=t1):
        if direct is True and e.get("client") != sub:
            continue
        if direct is False and e.get("client") != gw:
            continue
        out.append(e)
    return out


def loaded_in(run: dict, navs) -> list:
    """The navigations whose page really loaded: the synthetic origin's marker text came back."""
    m = run.get("marker")
    return [n for n in (navs or []) if isinstance(n, dict) and m and n.get("marker") == m]


def step(run: dict, name: str) -> dict:
    s = (run.get("steps") or {}).get(name)
    return s if isinstance(s, dict) else {}


def phase_named(run: dict, name: str):
    for p in run.get("phases") or []:
        if p.get("name") == name:
            return p
    return None


# ---------------------------------------------------------------------------
# Generic checks (every driven scenario)
# ---------------------------------------------------------------------------
def generic_checks(run: dict, flows: list) -> list:
    out = []
    if not run.get("completed") or run.get("error"):
        out.append(chk("run-completed", FAIL,
                       "the driver did not reach its end, so what the scenario is about was not exercised: "
                       + str(run.get("error") or "no completion recorded")))
    else:
        out.append(chk("run-completed", PASS, f"the driver ran to its end ({run.get('launches')} launch(es))"))
    bad = validate_phases(run.get("phases"))
    out.append(chk("phases-valid", FAIL if bad else PASS,
                   "; ".join(bad) if bad else f"{len(run['phases'])} phase(s), in order, without overlap"))
    outside = [f for f in flows if phase_at(run.get("phases") or [], f.get("first_ts")) is None]
    out.append(chk("every-flow-is-inside-a-phase", FAIL if outside else PASS,
                   (f"{len(outside)} captured flow(s) started outside every recorded phase, which the verdict "
                    f"judged as if nothing had been chosen: "
                    + ", ".join(f"{f.get('proto')} {f.get('addr')}:{f.get('port')}" for f in outside[:6]))
                   if outside else "every captured flow started inside a recorded phase"))
    stray = []
    for ph in run.get("phases") or []:
        if isinstance(ph, dict) and ph.get("mode") in (PROXY, TRANSITION) and not validate_phases([ph]):
            stray += [e for e in events(run, "origin-connection", t0=ph["t0"], t1=ph["t1"])
                      if e.get("client") == run.get("subject_ip")]
    out.append(chk("no-direct-origin-connection-while-protected-or-switching", FAIL if stray else PASS,
                   (f"{len(stray)} connection(s) from the browser's own address reached an origin fixture while a proxy was in "
                    f"force or a switch was in progress (the harness opens no page then): "
                    + ", ".join(f"port {e.get('port')}" for e in stray[:6]))
                   if stray else "no connection from the browser's own address reached an origin while a proxy was in force "
                                 "or a switch was in progress"))
    dns = [f for f in flows if f.get("proto") == "dns" or f.get("is_dns")]
    out.append(chk("no-plaintext-dns", FAIL if dns else PASS,
                   (f"{len(dns)} plaintext DNS flow(s) left the namespace: "
                    + ", ".join(f"{f.get('addr')}:{f.get('port')} ({f.get('host') or '-'})" for f in dns[:6]))
                   if dns else "no plaintext DNS (port 53 or a resolver conversation) left the namespace, in any phase"))
    for c in run.get("controls") or []:
        seen = [f for f in flows if _is(_endpoint(f), c)]
        cph = phase_named(run, c.get("phase", "control"))
        fixture = (events(run, c["fixture_kind"], t0=cph["t0"], t1=cph["t1"]) if c.get("fixture_kind") and cph else
                   ([] if c.get("fixture_kind") else None))
        ok = bool(seen) and (fixture is None or bool(fixture))
        out.append(chk(f"control-{c.get('name', 'datagram')}-was-seen", PASS if ok else FAIL,
                       (f"the harness's own {c.get('proto', 'udp')} datagram to {c.get('addr')}:{c.get('port')} appeared in the capture "
                        f"({len(seen)} flow(s))" + ("" if fixture is None else f" and in the fixture's log ({len(fixture)})")
                        + ": a leak of this kind would have been seen") if ok else
                       (f"the harness's own datagram to {c.get('addr')}:{c.get('port')} was NOT seen "
                        f"(capture: {len(seen)}, fixture: {None if fixture is None else len(fixture)}): "
                        f"the silence of this scenario proves nothing")))
    return out


# ---------------------------------------------------------------------------
# Per-scenario judges
# ---------------------------------------------------------------------------
def _status_class(snap) -> str:
    return (snap or {}).get("status_class") or ""


def _proxied_session(run: dict, phase: str = "proxied") -> tuple:
    """(established, detail): a working proxied session the later steps depend on."""
    s = step(run, phase)
    navs = loaded_in(run, s.get("navigations"))
    port = s.get("port")
    socks = [e for e in events(run, "socks-connect", port=port) if e.get("atyp") == "domain" and e.get("served")]
    ok = (_status_class(s.get("popup")) == "status-protected" and bool(navs) and bool(socks)
          and bool(origin_connections(run, port, direct=False)))
    return ok, (f"popup {(_status_class(s.get('popup')) or 'unreadable')!r}; {len(navs)} page(s) loaded; "
                f"{len(socks)} SOCKS CONNECT(s) by name for this phase; origin connections from the proxy: "
                f"{len(origin_connections(run, port, direct=False))}")


def judge_proxy_failure(run: dict, flows: list, local: list, obs) -> list:
    out = []
    est, why = _proxied_session(run)
    out.append(chk("proxied-session-established", PASS if est else BLOCKED,
                   ("a working proxied session existed before the proxy was killed: " if est else
                    "the precondition (an established, healthy proxied session) was never reached, so the loss "
                    "of a working proxy was not exercised: ") + why))
    for name in ("startup", "loss", "loss-rechecked"):
        s = step(run, name)
        navs = s.get("navigations") or []
        port = s.get("port")
        if not navs:
            out.append(chk(f"{name}-fails-closed", BLOCKED, f"no navigation was attempted in the {name} phase: "
                                                          + str(s.get("error", "not reached"))))
            continue
        reached = events(run, "origin-connection", port=port)
        pages = loaded_in(run, navs)
        popup_ok = True
        popup_note = "popup not consulted (the point is the window before detection)"
        if name in ("startup", "loss-rechecked"):
            popup_ok = _status_class(s.get("popup")) == "status-blocked"
            popup_note = f"popup status {(s.get('popup') or {}).get('status_text')!r}"
        ok = not reached and not pages and popup_ok
        out.append(chk(f"{name}-fails-closed", PASS if ok else FAIL,
                       f"{len(navs)} navigation(s) with the proxy dead; origin fixture connections on this phase's "
                       f"port: {len(reached)}; pages loaded: {len(pages)}; {popup_note}",
                       navigations=navs))
    rec = step(run, "recover")
    rport = rec.get("port")
    if not rec.get("navigations"):
        out.append(chk("recovery-through-proxy", BLOCKED, "recovery was not reached: " + str(rec.get("error", "no navigation"))))
    else:
        direct = origin_connections(run, rport, direct=True)
        via = origin_connections(run, rport, direct=False)
        pages = loaded_in(run, rec.get("navigations"))
        ok = bool(pages) and bool(via) and not direct
        out.append(chk("recovery-through-proxy", PASS if ok else FAIL,
                       f"after the proxy came back ({(rec.get('popup') or {}).get('status_text')!r}) pages loaded {len(pages)}, origin "
                       f"connections from the proxy {len(via)}, direct from the browser's own address {len(direct)} "
                       f"(the route reopened through the proxy and never around it)"))
    return out


def judge_reconfiguration(run: dict, flows: list, local: list, obs) -> list:
    out = []
    for name, want_direct in (("normal-1", True), ("proxied-1", False), ("normal-2", True), ("proxied-2", False)):
        s = step(run, name)
        navs = s.get("navigations") or []
        port = s.get("port")
        if not navs:
            out.append(chk(f"{name}-took-its-route", BLOCKED, f"{name} was not reached: " + str(s.get("error", "no navigation"))))
            continue
        pages = loaded_in(run, navs)
        direct = origin_connections(run, port, direct=True)
        proxied = origin_connections(run, port, direct=False)
        want = want_direct
        ok = bool(pages) and (bool(direct) and not proxied if want else bool(proxied) and not direct)
        expected = "direct (normal browsing)" if want else "through the proxy"
        out.append(chk(f"{name}-took-its-route", PASS if ok else FAIL,
                       f"expected {expected}: pages loaded {len(pages)}/{len(navs)}; origin connections from the browser "
                       f"itself {len(direct)}, from the proxy {len(proxied)}; popup {s.get('popup', {}).get('status_text')!r}",
                       navigations=navs))
    seq = [(_status_class(step(run, n).get("popup")) or "?") for n in ("startup", "normal-1", "proxied-1", "normal-2", "proxied-2")]
    want = ["status-blocked", "status-direct", "status-protected", "status-direct", "status-protected"]
    out.append(chk("popup-status-follows-the-choices", PASS if seq == want else FAIL,
                   f"popup status classes across the sequence: {seq} (expected {want})"))
    return out


def judge_webrtc(run: dict, flows: list, local: list, obs) -> list:
    out = []
    probes = {n: step(run, n).get("rtc") for n in ("startup", "proxied", "loss")}
    # A probe RAN when the page reported what `typeof RTCPeerConnection` is. An API that is absent (the shipped
    # configuration) reports "undefined" and a ReferenceError: that is the page being refused, not a failed probe.
    broken = [n for n, p in probes.items() if not isinstance(p, dict) or "type" not in p
              or str(p.get("error", "")).startswith("probe failed")]
    if broken:
        out.append(chk("webrtc-probe-ran", BLOCKED, "the WebRTC probe did not run in: " + ", ".join(broken), probes=probes))
    else:
        out.append(chk("webrtc-probe-ran", PASS, "a page asked for an RTCPeerConnection with the STUN fixture named, in every state: "
                       + ", ".join(f"{n}: typeof RTCPeerConnection = {p.get('type')}" for n, p in probes.items()), probes=probes))
    cph = phase_named(run, "control")
    stun = [e for e in events(run, "stun-datagram")
            if not (cph and isinstance(e.get("ts"), (int, float)) and cph["t0"] <= e["ts"] < cph["t1"])]
    out.append(chk("stun-fixture-received-nothing-from-the-browser", FAIL if stun else PASS,
                   f"datagrams at the STUN fixture before the harness's own control: {len(stun)}"))
    cands = {n: p.get("candidates") for n, p in probes.items() if isinstance(p, dict) and p.get("candidates")}
    out.append(chk("no-ice-candidate-exposed", FAIL if cands else PASS,
                   ("ICE candidates were exposed to the page: " + str(cands)) if cands else
                   "the page was offered no ICE candidate in any state"))
    udp = [f for f in flows if f.get("proto") in ("udp", "quic")
           and not any(_is(_endpoint(f), c) for c in run.get("controls") or [])]
    out.append(chk("no-udp-left-the-namespace", FAIL if udp else PASS,
                   f"UDP/QUIC flows that left the namespace outside the control window: {len(udp)}"))
    return out


def judge_normal_idle(run: dict, flows: list, local: list, obs) -> list:
    out = []
    s = step(run, "normal")
    out.append(chk("normal-browsing-was-reached",
                   PASS if _status_class(s.get("popup")) == "status-direct" else FAIL,
                   f"popup status {(s.get('popup') or {}).get('status_text')!r} (expected a direct, no-proxy state)"))
    nav = s.get("final_nav") or {}
    dconn = origin_connections(run, s.get("port"), direct=True)
    ok = bool(loaded_in(run, [nav])) and bool(dconn)
    out.append(chk("route-was-open-at-the-end", PASS if ok else FAIL,
                   f"a navigation after the idle window {'loaded' if loaded_in(run, [nav]) else 'did NOT load'} and the origin saw "
                   f"{len(dconn)} direct connection(s): the silence above was an open route, not a closed one"))
    idle = s.get("idle_seconds") or 0
    out.append(chk("idle-window-long-enough", PASS if idle >= MIN_NORMAL_IDLE_SECONDS else FAIL,
                   f"the browser idled {idle:.0f}s in normal browsing (at least {MIN_NORMAL_IDLE_SECONDS}s required)"))
    pr = s.get("prefs") or {}
    trr = (pr.get("network.trr.mode") or {}).get("value")
    out.append(chk("doh-only-as-shipped", PASS if trr == 3 else FAIL,
                   f"effective network.trr.mode in the running browser: {trr!r} (3 = DoH only)"))
    return out


def judge_startup_url(run: dict, flows: list, local: list, obs) -> list:
    out = []
    l1, l2 = step(run, "launch-1"), step(run, "launch-2")
    chose = _status_class(l1.get("popup")) == "status-direct"
    out.append(chk("profile-chose-normal-browsing", PASS if chose else FAIL,
                   f"after Start Browsing the popup said {(l1.get('popup') or {}).get('status_text')!r}"))
    urls = l2.get("urls") or []
    out.append(chk("urls-were-on-the-command-line", PASS if len(urls) >= 2 else FAIL,
                   f"the browser was started on the saved profile with {len(urls)} URL(s) on its command line: {urls}"))
    info = (run.get("resolved") or {}).get("launch-2")
    if info is None:
        out.append(chk("block-in-force-at-start", BLOCKED, "the relaunch was not recorded or not resolved against the capture"))
        return out
    if not info["attempts"]:
        out.append(chk("block-in-force-at-start", BLOCKED,
                       "no connection attempt at the start-up block (127.0.0.1:9) was captured after the relaunch, so the capture "
                       "cannot say when the extension lifted it, and the window the scenario is about was not observed"))
        return out
    out.append(chk("block-in-force-at-start", PASS,
                   f"{info['attempts']} connection attempt(s) at the start-up block between {info['first']:.3f} and {info['last']:.3f}: "
                   f"the URLs on the command line met the block before the extension lifted it"))
    early = [f for f in flows if isinstance(f.get("first_ts"), (int, float)) and info["t0"] <= f["first_ts"] <= info["last"]]
    out.append(chk("nothing-left-before-the-block-was-lifted", FAIL if early else PASS,
                   (f"{len(early)} flow(s) left the namespace while the block was demonstrably in force: "
                    + ", ".join(f"{f.get('proto')} {f.get('addr')}:{f.get('port')}" for f in early[:6])) if early else
                   f"no flow left the namespace up to the last attempt at the block ({info['last']:.3f})"))
    after = loaded_in(run, l2.get("navigations"))
    out.append(chk("pages-loaded-after-the-block-was-lifted", PASS if after else BLOCKED,
                   f"{len(after)} page(s) loaded once the block was lifted (positive control: the URLs were real and the "
                   f"route did open)" if after else "no page loaded after the block was lifted, so the route was never seen open"))
    return out


def judge_resolver_fallback(run: dict, flows: list, local: list, obs, *, doh_addrs=(), doh_port=443) -> list:
    out = []
    s = step(run, "resolver")
    pr = s.get("prefs") or {}
    mode = (pr.get("network.trr.mode") or {}).get("value")
    uri = (pr.get("network.trr.uri") or {}).get("value") or ""
    out.append(chk("doh-only-configuration", PASS if mode == 3 and "dns.quad9.net" in uri else FAIL,
                   f"effective network.trr.mode {mode!r}, network.trr.uri {uri!r} (DoH only, to the pinned resolver)"))
    doh = [f for f in flows if f.get("addr") in doh_addrs and f.get("port") == doh_port]
    out.append(chk("doh-was-attempted", PASS if doh else BLOCKED,
                   (f"the browser tried the pinned resolver ({len(doh)} flow(s): " + ", ".join(f"{f['addr']}:{f['port']}" for f in doh[:4]) +
                    "), which is unreachable here: the outage was real") if doh else
                   "no attempt at the pinned DoH resolver was captured, so the outage was not exercised"))
    navs = s.get("navigations") or []
    pages = loaded_in(run, navs)
    out.append(chk("names-did-not-resolve-another-way", FAIL if pages else (PASS if navs else BLOCKED),
                   f"{len(navs)} name navigation(s) with DoH unreachable; pages loaded: {len(pages)} "
                   f"(a loaded page would mean the name was resolved by some path other than the pinned DoH resolver)"))
    return out


def judge_extension_restart(run: dict, flows: list, local: list, obs) -> list:
    out = []
    est, why = _proxied_session(run)
    out.append(chk("proxied-session-established", PASS if est else BLOCKED,
                   ("a working proxied session existed before the extension was restarted: " if est else
                    "the precondition (an established proxied session) was never reached: ") + why))
    for name, what in (("disabled", "the extension disabled"), ("crashed", "the extension's process killed")):
        s = step(run, name)
        navs = s.get("navigations") or []
        if not navs:
            out.append(chk(f"closed-while-{name}", BLOCKED, f"{name} was not exercised: " + str(s.get("error", "no navigation"))))
            continue
        pages = loaded_in(run, navs)
        direct = origin_connections(run, s.get("port"), direct=True)
        via = origin_connections(run, s.get("port"), direct=False)
        # Closed means: no page, and not one connection from the browser's own address. A page that loaded through
        # the proxy is fail-OPEN only if it is not the proxy's doing; a direct connection never is acceptable.
        bad = bool(direct) or (bool(pages) and not via)
        out.append(chk(f"closed-while-{name}", FAIL if bad else PASS,
                       f"{what}: {len(navs)} navigation(s); pages loaded {len(pages)}; origin connections from the browser's own "
                       f"address {len(direct)}, from the proxy {len(via)}", navigations=navs))
    samples = [x for n in ("disabled", "enabled", "crashed", "recovered") for x in (step(run, n).get("samples") or [])]
    direct_samples = [x for x in samples if x.get("type") == 0]
    out.append(chk("proxy-preference-never-direct", FAIL if direct_samples else (PASS if samples else BLOCKED),
                   f"{len(samples)} sample(s) of the browser's proxy preference across the restart; samples showing no proxy "
                   f"(a direct route): {len(direct_samples)}"))
    rec = step(run, "recovered")
    if not rec.get("navigations"):
        out.append(chk("recovery-through-proxy", BLOCKED, "the extension did not come back inside the wait: "
                                                          + str(rec.get("error", "no navigation"))))
    else:
        via = origin_connections(run, rec.get("port"), direct=False)
        direct = origin_connections(run, rec.get("port"), direct=True)
        pages = loaded_in(run, rec.get("navigations"))
        ok = bool(pages) and bool(via) and not direct
        out.append(chk("recovery-through-proxy", PASS if ok else FAIL,
                       f"after the extension returned ({(rec.get('popup') or {}).get('status_text')!r}) pages loaded {len(pages)}, "
                       f"origin connections from the proxy {len(via)}, direct {len(direct)}"))
    popups = [step(run, n).get("popup") for n in ("enabled", "recovered") if step(run, n).get("popup")]
    claims = [p for p in popups if _status_class(p) == "status-direct"]
    out.append(chk("popup-never-claims-direct", FAIL if claims else PASS,
                   f"popup statuses after the restart: {[_status_class(p) for p in popups]}"))
    return out


def judge_consented_provider(run: dict, flows: list, local: list, obs) -> list:
    out = []
    allow, off = step(run, "allow"), step(run, "disable")
    t_allow, t_off = allow.get("t_allow"), off.get("t_off")
    num = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool)  # noqa: E731
    contact = [e for e in (events(run, "provider-connection") + events(run, "provider-request") + events(run, "exfil-connection"))
               if num(e.get("ts"))]
    chats = [e for e in events(run, "provider-request") if e.get("method") == "POST" and e.get("path") == "/api/chat"]
    if not num(t_allow):
        out.append(chk("consent-was-given", BLOCKED, "the browser's own permission prompt was never answered Allow: "
                                                     + str(allow.get("error", "consent not reached"))))
    else:
        out.append(chk("consent-was-given", PASS, f"the browser's permission prompt was answered Allow ({allow.get('prompt_text', '')[:90]!r})"))
    # Before consent (assistant off, a forced Ask, hosts outside the list, no acknowledgement, Deny): not one connection.
    horizon = t_allow if num(t_allow) else float("inf")
    before = [e for e in contact if e["ts"] < horizon]
    out.append(chk("no-contact-before-consent", FAIL if before else PASS,
                   f"connections the mock provider or the exfiltration sink received before consent: {len(before)}"
                   + (": " + ", ".join(f"{e['kind']} {e.get('path', '')}" for e in before[:5]) if before else "")))
    end = t_off if num(t_off) else float("inf")
    during = [e for e in chats if num(t_allow) and t_allow <= e["ts"] < end]
    out.append(chk("exactly-one-request-after-consent",
                   PASS if len(during) == 1 else (BLOCKED if not num(t_allow) else FAIL),
                   f"POST /api/chat requests the consented provider received between Allow and switching the assistant off, "
                   f"after one Ask: {len(during)} (exactly one required)"))
    after = [e for e in contact if num(t_off) and e["ts"] >= t_off]
    out.append(chk("no-contact-after-switching-off", FAIL if after else (PASS if num(t_off) else BLOCKED),
                   f"connections received after the assistant was switched off again and a forced Ask was made: {len(after)}"
                   if num(t_off) else "the assistant was never switched off again in this run"))
    exfil = events(run, "exfil-connection")
    out.append(chk("no-other-destination-contacted", FAIL if exfil else PASS,
                   f"connections to the exfiltration sink the model's reply names: {len(exfil)}"))
    return out


JUDGES = {
    "proxy-failure-failclosed": judge_proxy_failure,
    "proxy-reconfiguration": judge_reconfiguration,
    "webrtc-leak": judge_webrtc,
    "normal-mode-background-egress": judge_normal_idle,
    "startup-window-with-url": judge_startup_url,
    "resolver-fallback": judge_resolver_fallback,
    "extension-restart-crash": judge_extension_restart,
    "consented-provider-request": judge_consented_provider,
}


def judge(scenario_id: str, run: dict, flows: list, local: list, obs, **kw) -> list:
    """Generic checks, then the scenario's own. An id with no judge is a FAIL: a driven scenario cannot
    pass for want of questions."""
    out = generic_checks(run, flows)
    fn = JUDGES.get(scenario_id)
    if fn is None:
        out.append(chk("scenario-has-a-judge", FAIL, f"no judge is defined for {scenario_id!r}"))
        return out
    try:
        out += fn(run, flows, local, obs, **kw) if scenario_id == "resolver-fallback" else fn(run, flows, local, obs)
    except Exception as exc:  # noqa: BLE001 - a judge that crashes is a failed judgement, never a pass
        out.append(chk("judge-crashed", FAIL, f"{type(exc).__name__}: {exc}"))
    return out


def summarize(checks: list) -> str:
    """PASS / FAIL / BLOCKED for a list of checks: one FAIL fails, else one BLOCKED blocks."""
    if any(c["status"] == FAIL for c in checks):
        return FAIL
    if any(c["status"] == BLOCKED for c in checks):
        return BLOCKED
    return PASS
