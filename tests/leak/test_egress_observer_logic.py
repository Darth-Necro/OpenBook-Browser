#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""The egress observer's VERDICT logic, driven through a fake docker.

Docker and network namespaces cannot run in a plain checkout, so this puts a
scripted `docker` executable in front of the REAL harness.capture() /
observer.judge_scenario() / observe() and the REAL scenario shell programs, and
feeds them captures this file builds byte by byte. What is under test is every
way an observation can be vacuous - no packets, a collector that died, a canary
that never arrived, a browser that did not do what the scenario says - and that
each one FAILS instead of passing.

It does not prove tcpdump or Gecko behave; it proves the verdict code does not
read silence as safety.
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE / "capture"))
sys.path.insert(0, str(HERE))

import harness  # noqa: E402
import pcap  # noqa: E402
import test_capture_parser as tp  # noqa: E402  (frame builders)

spec = importlib.util.spec_from_file_location("obsmod", HERE / "netns_egress_observer.py")
observer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(observer)

checks = 0
failures: list[str] = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        failures.append(msg)


FAKE_DOCKER = r'''#!/usr/bin/env python3
import json, os, struct, sys, time
S = os.environ["FAKE_DOCKER_STATE"]
CFG = json.load(open(os.path.join(S, "cfg.json")))
args = sys.argv[1:]

def st(name):
    p = os.path.join(S, name + ".json")
    return json.load(open(p)) if os.path.exists(p) else None

def put(name, obj):
    json.dump(obj, open(os.path.join(S, name + ".json"), "w"))

def frame(dst, dport, payload):
    udp = struct.pack("!HHHH", 40000, dport, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                     bytes([10, 0, 0, 2]), bytes(int(x) for x in dst.split("."))) + udp
    return b"\xaa" * 6 + b"\xbb" * 6 + b"\x08\x00" + ip

def append(path, frames_hex):
    with open(path, "ab") as f:
        for h in frames_hex:
            fr = bytes.fromhex(h)
            f.write(struct.pack("<IIII", int(time.time()), 0, len(fr), len(fr)) + fr)

cmd = args[0]
if cmd == "info":
    sys.exit(0)
if cmd == "image":
    sys.exit(0)
if cmd == "run":
    name = args[args.index("--name") + 1]
    if "--network=container:" in " ".join(a for a in args if a.startswith("--network")):
        out = [args[i + 1].split(":")[0] for i, a in enumerate(args) if a == "-v"][0]
        put(name, {"Running": CFG.get("collector_dies_at") != "start", "ExitCode": 0, "out": out, "collector": True})
        if CFG.get("collector_dies_at") == "start":
            put(name, {"Running": False, "ExitCode": 1, "out": out, "collector": True})
        elif not CFG.get("no_header"):
            open(os.path.join(out, "capture.pcap"), "wb").write(
                struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        print(name)
    else:
        put(name, {"Running": True, "ExitCode": 0, "subject": True})
        print(name)
    sys.exit(0)
if cmd == "inspect":
    name = args[-1]
    s = st(name)
    if s is None:
        sys.exit(1)
    if "{{json .State}}" in args:
        print(json.dumps({"Running": s["Running"], "ExitCode": s["ExitCode"]}))
    else:
        print("172.17.0.2 |172.17.0.1 ;")
    sys.exit(0)
if cmd == "logs":
    s = st(args[-1]) or {}
    sys.stderr.write(CFG.get("logs", "tcpdump: listening on any\n3 packets captured\n3 packets received by filter\n0 packets dropped by kernel\n"))
    sys.exit(0)
if cmd == "stop":
    name = args[-1]
    s = st(name)
    if s:
        s["Running"] = False
        if "stop_exit" in CFG:
            s["ExitCode"] = CFG["stop_exit"]
        put(name, s)
    sys.exit(0)
if cmd == "rm":
    sys.exit(0)
if cmd == "exec":
    i = args.index("canary") if "canary" in args else -1
    colls = [f for f in os.listdir(S) if f.startswith("ob-collector")]
    out = st(colls[0][:-5])["out"] if colls else None
    pcap_path = os.path.join(out, "capture.pcap") if out else None
    if i >= 0:
        addr, port, token = args[i + 1], int(args[i + 2]), args[i + 3]
        which = "end" if token.endswith("-end") else "start"
        cs = st(colls[0][:-5]) if colls else None
        skip = CFG.get("skip_canary_" + which) or (cs and not cs["Running"])
        if pcap_path and os.path.exists(pcap_path) and not skip:
            dst = CFG.get("canary_dst_override", addr)
            append(pcap_path, [frame(dst, port, token.encode()).hex()])
        sys.exit(0)
    q = json.load(open(os.path.join(S, "queue.json")))
    item = q.pop(0) if q else {"frames": [], "exit": 0, "stdout": ""}
    json.dump(q, open(os.path.join(S, "queue.json"), "w"))
    if pcap_path and os.path.exists(pcap_path):
        append(pcap_path, item.get("frames", []))
    if item.get("collector_dies"):
        for f in colls:
            s = st(f[:-5]); s["Running"] = False; s["ExitCode"] = 137; put(f[:-5], s)
    sys.stdout.write(item.get("stdout", ""))
    sys.exit(item.get("exit", 0))
sys.exit(0)
'''


class Fake:
    def __init__(self, td: Path, cfg: dict, queue: list):
        self.state = td / "state"
        self.state.mkdir()
        (self.state / "cfg.json").write_text(json.dumps(cfg))
        (self.state / "queue.json").write_text(json.dumps(queue))
        self.bin = td / "docker"
        self.bin.write_text(FAKE_DOCKER)
        self.bin.chmod(0o755)

    def __enter__(self):
        self.old = harness.DOCKER
        harness.DOCKER = str(self.bin)
        os.environ["FAKE_DOCKER_STATE"] = str(self.state)
        return self

    def __exit__(self, *a):
        harness.DOCKER = self.old


def frame_hex(fr: bytes) -> str:
    return fr.hex()


def udp_frame(dst: str, dport: int, payload: bytes = b"x") -> bytes:
    return tp.eth(tp.ipv4(tp.udp(payload, dport=dport), 17, dst=dst), 0x0800)


def tls_frame(dst: str, host: str) -> bytes:
    return tp.eth(tp.ipv4(tp.tcp(tp.tls_client_hello(host), dport=443), 6, dst=dst), 0x0800)


def run_capture(td: Path, cfg: dict, queue: list, label="scn") -> dict:
    with Fake(td, cfg, queue):
        return harness.capture(["bash", "-c", "true"], image="img", seconds=1, out_dir=td / "out", label=label)


def judge(info: dict, sid="first-launch-idle", launches=1, policy=None) -> dict:
    policy = policy or json.loads((ROOT / "release" / "egress-policy.json").read_text())
    return observer.judge_scenario(info, {"id": sid, "launches": launches}, policy)


OK_OUT = "SCENARIO-OK first-launch-idle launches=1 profile=/tmp/x\n"


def verdict(td_name: str, cfg: dict | None = None, queue: list | None = None, **kw) -> tuple[dict, dict]:
    with tempfile.TemporaryDirectory(prefix="ob-logic-") as td:
        info = run_capture(Path(td), cfg or {}, queue if queue is not None else
                           [{"frames": [], "stdout": OK_OUT}])
        return info, judge(info, **kw)


def main() -> int:
    # --- baseline: an honest quiet run PASSES, so the negatives below mean something
    info, v = verdict("quiet")
    check(v["verdict"] == "PASS" and not v["capture_problems"],
          f"a sound capture of a quiet browser (canary at both ends) passes ({v['capture_problems']})")
    check(info["collector_alive_at_end"] and info["collector_exit_code"] == 0 and info["collector_stats"].get("dropped") == 0,
          "collector liveness, exit status and drop counters are recorded")
    check(v["observed_flows"] == 0, "the canary is not reported as browser traffic")

    # --- H1: vacuous passes must FAIL
    with tempfile.TemporaryDirectory(prefix="ob-logic-") as td:
        try:
            run_capture(Path(td), {"no_header": True}, [{"stdout": OK_OUT}])
            check(False, "a collector that never starts capturing must raise, not be waited out by a sleep")
        except harness.HarnessError as exc:
            check("never wrote a pcap header" in str(exc), f"collector readiness is a handshake ({exc})")
    with tempfile.TemporaryDirectory(prefix="ob-logic-") as td:
        try:
            run_capture(Path(td), {"collector_dies_at": "start", "logs": "tcpdump: bad flag\n"}, [{"stdout": OK_OUT}])
            check(False, "a collector that exits at once must raise")
        except harness.HarnessError as exc:
            check("exited before it started capturing" in str(exc), "a collector that exits immediately is detected")

    info, v = verdict("nocanary-start", {"skip_canary_start": True})
    check(v["verdict"] == "FAIL" and any("start canary" in p for p in v["capture_problems"]),
          "a capture without the start canary FAILS (the collector was blind at window start)")
    info, v = verdict("nocanary-end", {"skip_canary_end": True})
    check(v["verdict"] == "FAIL" and any("end canary" in p for p in v["capture_problems"]),
          "a capture without the end canary FAILS (the collector died mid-window)")
    info, v = verdict("decoy", {"canary_dst_override": "192.0.2.250"})
    check(v["verdict"] == "FAIL", "canary packets to a decoy destination do not satisfy the canary (exact destination match)")
    info, v = verdict("collector-died", queue=[{"stdout": OK_OUT, "collector_dies": True}])
    check(v["verdict"] == "FAIL" and any("collector died" in p for p in v["capture_problems"]),
          "a collector killed during the window FAILS")
    info, v = verdict("dropped", {"logs": "tcpdump: listening\n9 packets captured\n9 packets received by filter\n4 packets dropped by kernel\n"})
    check(v["verdict"] == "BLOCKED" and any("dropped 4" in p for p in v["capture_inconclusive"])
          and "kernel-drops" in v["capture_codes"],
          "kernel-dropped packets make the scenario BLOCKED (inconclusive, exit 77), never clean and never a leak claim")
    info, v = verdict("bad-exit", {"stop_exit": 2})
    check(v["verdict"] == "FAIL" and any("exited with status 2" in p for p in v["capture_problems"]),
          "a collector that exits non-zero FAILS")
    info, v = verdict("nostats", {"logs": "tcpdump: listening\n"})
    check(v["verdict"] == "BLOCKED" and any("statistics" in p for p in v["capture_inconclusive"]),
          "missing tcpdump statistics (completeness unknown) make the scenario BLOCKED")

    # a browser that exits 0 without doing the scenario
    info, v = verdict("no-marker", queue=[{"stdout": "hello\n"}])
    check(v["verdict"] == "FAIL" and not v["subject_completed"], "a subject that never reports the scenario's own completion line FAILS")
    info, v = verdict("subject-failed", queue=[{"stdout": "", "exit": 20}])
    check(v["verdict"] == "FAIL" and not v["subject_ran"], "a subject that exited non-zero FAILS")
    info, v = verdict("wrong-launches", queue=[{"stdout": "SCENARIO-OK returning-profile launches=1 profile=/x\n"}],
                      sid="returning-profile", launches=2)
    check(v["verdict"] == "FAIL", "returning-profile reporting ONE launch FAILS")

    # leaks are still caught, alongside the above
    info, v = verdict("leak", queue=[{"stdout": OK_OUT, "frames": [frame_hex(udp_frame("8.8.8.8", 53, tp.dns_query("t.example.net")))]}])
    check(v["verdict"] == "FAIL" and v["prohibited_or_unattributed"], "plaintext DNS to a foreign resolver FAILS")
    info, v = verdict("icmp", queue=[{"stdout": OK_OUT, "frames": [frame_hex(tp.eth(tp.ipv4(b"\x08\x00" + b"\x00" * 6, 1, dst="203.0.113.5"), 0x0800))]}])
    check(v["verdict"] == "FAIL" and v["prohibited_or_unattributed"], "ICMP exfiltration FAILS instead of vanishing")
    info, v = verdict("garbage", queue=[{"stdout": OK_OUT, "frames": [frame_hex(tp.eth(b"\x00" * 30, 0x88CC))]}])
    check(v["verdict"] == "FAIL" and any("0x88cc" in p for p in v["capture_problems"]), "an undecoded protocol FAILS")
    two = [frame_hex(tls_frame("34.1.2.3", "incoming.telemetry.mozilla.org")),
           frame_hex(tls_frame("34.1.2.3", "firefox.settings.services.mozilla.com"))]
    for q in (two, two[::-1]):
        info, v = verdict("sni", queue=[{"stdout": OK_OUT, "frames": q}])
        check(v["verdict"] == "FAIL" and any(b["flow"]["host"] == "incoming.telemetry.mozilla.org"
                                              for b in v["prohibited_or_unattributed"]),
              "telemetry masked behind an allowed name on a shared IP FAILS in either packet order")
    # canary stripping is exact: a different payload to the same destination stays judged
    with tempfile.TemporaryDirectory(prefix="ob-logic-") as td:
        info0 = run_capture(Path(td), {}, [{"stdout": OK_OUT}])
        c = info0["canary"]
        with open(info0["pcap"], "ab") as f:
            fr = udp_frame(c["addr"], c["port"], b"exfil-not-the-canary")
            f.write(struct.pack("<IIII", 1700000099, 0, len(fr), len(fr)) + fr)
        v = judge(info0)
        check(v["verdict"] == "FAIL" and v["prohibited_or_unattributed"],
              "only the exact canary payload is exempt; other traffic to the same address is judged")
    # a bad pcap
    with tempfile.TemporaryDirectory(prefix="ob-logic-") as td:
        info0 = run_capture(Path(td), {}, [{"stdout": OK_OUT}])
        Path(info0["pcap"]).write_bytes(Path(info0["pcap"]).read_bytes()[:24])
        info0["pcap_bytes"] = 24
        v = judge(info0)
        check(v["verdict"] == "FAIL" and any("zero packets" in p for p in v["capture_problems"]),
              "a header-only capture FAILS")
        Path(info0["pcap"]).write_bytes(b"")
        info0["pcap_bytes"] = 0
        v = judge(info0)
        check(v["verdict"] == "FAIL", "an empty capture file FAILS")

    # --- negative control: exact destinations, set-aside traffic never counts
    probe_flows = [
        {"proto": "dns", "addr": "8.8.8.8", "port": 53, "is_dns": True, "ipv6": False, "host": ""},
        {"proto": "dns", "addr": "9.9.9.9", "port": 53, "is_dns": True, "ipv6": False, "host": ""},
        {"proto": "udp", "addr": "198.51.100.7", "port": 9, "is_dns": False, "ipv6": False, "host": ""},
        {"proto": "http", "addr": "1.1.1.1", "port": 80, "is_dns": False, "ipv6": False, "host": ""},
        {"proto": "tcp", "addr": "2606:4700:4700::1111", "port": 80, "is_dns": False, "ipv6": True, "host": ""},
    ]
    ok, missing = harness.assess_negative_control(probe_flows, [], ipv6_route=True)
    check(ok and not missing, "every probe at its exact destination satisfies the control")
    decoys = [
        {"proto": "dns", "addr": "10.0.0.1", "port": 53, "is_dns": True, "ipv6": False, "host": ""},
        {"proto": "tcp", "addr": "5.5.5.5", "port": 80, "is_dns": False, "ipv6": False, "host": ""},
        {"proto": "udp", "addr": "7.7.7.7", "port": 9, "is_dns": False, "ipv6": False, "host": ""},
    ]
    local = [{"proto": "udp", "addr": "ff02::fb", "port": 5353, "ipv6": True, "scope": "link-local"}]
    ok, missing = harness.assess_negative_control(decoys, local, ipv6_route=True)
    check(not ok and {"DNS-8.8.8.8", "DNS-9.9.9.9", "UDP", "TCP", "IPv6"} <= set(missing),
          f"decoy destinations and set-aside mDNS do not satisfy the control ({missing})")
    ok, missing = harness.assess_negative_control(probe_flows[:4], local, ipv6_route=False)
    check(ok, "with no IPv6 route the v6 probe may be shown by link-local decoding alone (recorded as a warning)")
    ok, missing = harness.assess_negative_control(probe_flows[:4], local, ipv6_route=True)
    check(not ok and missing == ["IPv6"], "with an IPv6 route the exact v6 probe is required")
    ok, missing = harness.assess_negative_control(probe_flows, [], ipv6_route=True)
    check(ok, "(sanity) the same set passes when v6 is present")
    ok, missing = harness.assess_negative_control(probe_flows[1:], [], ipv6_route=True)
    check(not ok and missing == ["DNS-8.8.8.8"], "dropping one DNS probe is detected by name")

    # --- narrowed harness exemption
    check(observer.HARNESS_NETWORKS == (), "no static range of the harness network is exempt")

    # --- OPENBOOK_DEB is not a browser root
    env = {k: v for k, v in os.environ.items() if not k.startswith("OPENBOOK_")}
    env["OPENBOOK_DEB"] = "/nonexistent/x.deb"
    cp = subprocess.run([sys.executable, "-I", str(HERE / "netns_egress_observer.py"), "--out", tempfile.mkdtemp()],
                        capture_output=True, text=True, env=env, timeout=60)
    check(cp.returncode == 77 and "BLOCKED" in (cp.stdout + cp.stderr),
          f"a bare .deb is BLOCKED (77), not 'observed' (rc={cp.returncode})")

    # --- ADR-0058: a launch-only scenario runs a profile on which nothing was
    # chosen, so a flow the policy allows in normal browsing FAILS there.
    rs = [frame_hex(tls_frame("34.1.2.3", "firefox.settings.services.mozilla.com"))]
    with tempfile.TemporaryDirectory(prefix="ob-logic-") as td:
        info = run_capture(Path(td), {}, [{"frames": rs, "stdout": OK_OUT}])
        policy = json.loads((ROOT / "release" / "egress-policy.json").read_text())
        plain = observer.judge_scenario(info, {"id": "first-launch-idle", "launches": 1}, policy)
        check(plain["verdict"] == "PASS" and plain["observed_flows"] == 1,
              f"(control) Remote Settings is allowed for a scenario that declares no mode ({plain['verdict']})")
        chosen = observer.judge_scenario(info, {"id": "first-launch-idle", "launches": 1, "mode": "unconfigured"}, policy)
        check(chosen["verdict"] == "FAIL" and len(chosen["prohibited_or_unattributed"]) == 1
              and chosen["prohibited_or_unattributed"][0]["verdict"] == "prohibited",
              f"ADR-0058: the same flow on a profile that has not chosen a mode FAILS ({chosen['verdict']})")
    sys.path.insert(0, str(HERE / "capture"))
    import scenarios as _scn
    check(all(s.get("mode") == "unconfigured" for s in _scn.BROWSER_SCENARIOS),
          "ADR-0058: every launch-only browser scenario declares mode 'unconfigured' (no flow is allowed)")
    driven_ids = {s["id"] for s in _scn.DRIVEN_SCENARIOS}
    check({"normal-mode-background-egress", "startup-window-with-url"} <= driven_ids,
          "ADR-0058/ADR-0069: the normal-mode scenarios launch-only runs cannot reach are DRIVEN scenarios (the browser is operated)")
    sys.path.insert(0, str(ROOT / "tests" / "acceptance"))
    import driven as _drv
    import driven_scenarios as _drs
    check(driven_ids == set(_drs.SCENARIOS) == set(_drv.JUDGES) and len(driven_ids) == 8,
          "every driven scenario the gate names has a driver AND a judge, and nothing has a driver or judge without being named "
          f"({sorted(driven_ids ^ set(_drs.SCENARIOS))} {sorted(driven_ids ^ set(_drv.JUDGES))})")
    check(_scn.AUTOMATION_GATED == [] or not (set(s["id"] for s in _scn.AUTOMATION_GATED) & driven_ids),
          "a scenario is either driven or listed as not automated, never both")
    check(not ({s["id"] for s in _scn.BROWSER_SCENARIOS} & driven_ids), "no scenario is both launch-only and driven")

    scenario_checks()
    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


# --- the scenario programs themselves, run for real against a fake browser ------

FAKE_BROWSER = r'''#!/usr/bin/env python3
# A stand-in that behaves the way the real browser was OBSERVED to behave (ADR-0066): it shuts down, with exit status 0, only when
# it is asked to quit through its Marionette server; SIGTERM keeps its default disposition here, so a scenario that still stopped
# the browser with `kill -TERM` would see it die by the signal (143), as it does with Gecko.
# args: -headless -no-remote -marionette -profile DIR about:blank      env: FB_MARIONETTE_PORT and the FB_* switches below
import json, os, socket, sys, tempfile, time
a = sys.argv[1:]
P = a[a.index("-profile") + 1]
with open(os.path.join(P, "launch-pids"), "a") as fh:
    fh.write("%d\n" % os.getpid())
if os.environ.get("FB_DIE_AFTER"):
    time.sleep(float(os.environ["FB_DIE_AFTER"])); sys.exit(1)
if os.environ.get("FB_FRESH_PROFILE"):
    P = tempfile.mkdtemp()
open(os.path.join(P, "compatibility.ini"), "a").close()
if os.environ.get("FB_NO_MARIONETTE") or "-marionette" not in a:      # no remote-control server: nothing can ask it to quit
    while True:
        time.sleep(0.2)
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", int(os.environ["FB_MARIONETTE_PORT"]))); srv.listen(1)

def shutdown():
    if not os.environ.get("FB_NO_PERSIST"):
        uj = os.path.join(P, "user.js")
        if os.path.exists(uj):          # Gecko writes the user values of LOCKED preferences too: they are inert, not absent
            open(os.path.join(P, "prefs.js"), "w").writelines(open(uj).readlines())
    os._exit(int(os.environ.get("FB_EXIT", "0")))

AI_OK = "browser.ml.enable=false:true;browser.ai.control.default=blocked:true;browser.ai.control.sidebarChatbot=blocked:true"
AI_BAD = "browser.ml.enable=true:false;browser.ai.control.default=available:false;browser.ai.control.sidebarChatbot=available:false"

def send(c, m):
    b = json.dumps(m, separators=(",", ":")).encode()
    c.sendall(b"%d:" % len(b) + b)

def recv(c):
    n = b""
    while True:
        ch = c.recv(1)
        if not ch:
            return None
        if ch == b":":
            break
        n += ch
    need, buf = int(n), b""
    while len(buf) < need:
        chunk = c.recv(need - len(buf))
        if not chunk:
            return None
        buf += chunk
    return json.loads(buf.decode())

while True:
    c, _ = srv.accept()
    send(c, {"applicationType": "gecko", "marionetteProtocol": 3})
    opened = False
    while True:
        m = recv(c)
        if m is None:
            break
        kind, mid, name, params = m
        if name == "WebDriver:NewSession" and kind == 0:
            opened = True
            send(c, [1, mid, None, {"sessionId": "fake", "capabilities": {}}])
        elif name == "Marionette:SetContext" and kind == 0 and opened and params == {"value": "chrome"}:
            send(c, [1, mid, None, {}])
        elif name == "WebDriver:ExecuteScript" and kind == 0 and opened:
            if os.environ.get("FB_DROP_ON_SCRIPT"):      # the connection is lost before the reply
                c.close()
                break
            if os.environ.get("FB_NO_CHROME"):
                send(c, [1, mid, {"error": "unsafe argument", "message": "system access refused"}, None])
            else:
                send(c, [1, mid, None, {"value": AI_BAD if os.environ.get("FB_LEAK_AI") else AI_OK}])
        elif name == "Marionette:Quit" and kind == 0 and opened and params.get("flags") == ["eForceQuit"]:
            send(c, [1, mid, None, {"cause": "shutdown", "forced": True}])
            if os.environ.get("FB_IGNORE_QUIT"):
                continue
            c.close()
            shutdown()
        else:
            send(c, [1, mid, {"error": "unsupported"}, None])
'''


def _free_port() -> int:
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run_scenario(sid: str, env_extra: dict | None = None, cfg_lines: str = "", stop_wait: int = 30) -> subprocess.CompletedProcess:
    import scenarios as _s
    scen = next(x for x in _s.BROWSER_SCENARIOS if x["id"] == sid)
    port = _free_port()
    with tempfile.TemporaryDirectory(prefix="ob-scn-") as td:
        root = Path(td)
        b = root / "openbook"
        b.write_text(FAKE_BROWSER)
        b.chmod(0o755)
        (root / "openbook.cfg").write_text(cfg_lines or
            'lockPref("browser.ml.enable", false);\nlockPref("browser.ai.control.default", "blocked");\n'
            'lockPref("browser.ai.control.sidebarChatbot", "blocked");\n')
        cmd = scen["command"](str(root))
        # shrink the real windows: the program is the one under test, not the clock; move the port to a free one
        script = (cmd[2].replace("seq 1 45", "seq 1 1").replace("seq 1 60", "seq 1 1")
                  .replace("seq 1 30", f"seq 1 {stop_wait}")
                  .replace(f"/dev/tcp/127.0.0.1/{_s.MARIONETTE_PORT}", f"/dev/tcp/127.0.0.1/{port}")
                  # the browser's log lives in this run's own directory: a fixed /tmp path is shared between users and runs
                  # (a root-owned /tmp/browser-1.log made every scenario of an ordinary user fail with "Permission denied")
                  .replace("/tmp/browser-", f"{td}/browser-"))
        env = dict(os.environ, FB_MARIONETTE_PORT=str(port), **(env_extra or {}))
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, timeout=240, cwd=td)
        r.root = root  # type: ignore[attr-defined]
        return r


def survivors(r: subprocess.CompletedProcess) -> list:
    """Pids the fake browser recorded for a run that are still alive afterwards (they are killed here, so a failing check
    does not leave an orphan behind). A zombie counts as dead, and a process that was sent SIGKILL a moment ago is given up to
    3 s to be gone: the signal is delivered asynchronously and the machine running this may be busy."""
    prof = [l.split("=", 1)[1] for l in r.stdout.splitlines() if l.startswith("profile-dir=")]
    pids = Path(prof[0], "launch-pids").read_text().split() if prof and Path(prof[0], "launch-pids").is_file() else []

    def is_alive(pid: int) -> bool:
        try:
            state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
        except (OSError, IndexError):
            return False
        return state not in ("Z", "X")

    deadline = time.monotonic() + 3.0
    alive = [int(x) for x in pids]
    while alive and time.monotonic() < deadline:
        alive = [pid for pid in alive if is_alive(pid)]
        if alive:
            time.sleep(0.05)
    for pid in alive:
        try:
            os.kill(pid, 9)
        except OSError:
            pass
    return alive


def scenario_checks() -> None:
    sys.path.insert(0, str(HERE / "capture"))
    import scenarios  # noqa: F401
    ids = [s["id"] for s in scenarios.BROWSER_SCENARIOS]
    check(len(set(ids)) == len(ids) == 4, "four distinct scenarios (main's newtab-and-preferences added)")
    by_id = {s["id"]: s["command"]("/opt/ob")[2] for s in scenarios.BROWSER_SCENARIOS}
    c1, c2, c3, c4 = (by_id[i] for i in ("first-launch-idle", "returning-profile", "ai-disabled-default", "newtab-and-preferences"))
    norm = lambda t: t.replace("first-launch-idle", "X").replace("returning-profile", "X").replace("ai-disabled-default", "X").replace("newtab-and-preferences", "X")
    check(len({norm(c1), norm(c2), norm(c3), norm(c4)}) == 4,
          "no two scenarios are the same program under different labels (returning-profile and ai-disabled-default used to be)")
    check(c2.count("launch 1") == 1 and c2.count("launch 2") == 1 and c2.count('P=$(mktemp -d)') == 1,
          "returning-profile creates ONE profile directory and launches it twice")
    check("user_pref(\"browser.ai.control.default\", \"available\")" in c3 and "openbook.cfg" in c3,
          "ai-disabled-default is a hostile-profile experiment against the install's AI locks")

    r = run_scenario("first-launch-idle")
    check(r.returncode == 0 and "SCENARIO-OK first-launch-idle launches=1" in r.stdout, f"first-launch runs to completion ({r.returncode}: {r.stderr[-200:]})")
    r = run_scenario("returning-profile")
    prof = [l.split("=", 1)[1] for l in r.stdout.splitlines() if l.startswith("profile-dir=")]
    check(r.returncode == 0 and "SCENARIO-OK returning-profile launches=2" in r.stdout,
          f"returning-profile launches twice and asserts the marker ({r.returncode}: {r.stderr[-300:]})")
    r = run_scenario("returning-profile", {"FB_NO_PERSIST": "1"})
    check(r.returncode == 21, f"a profile that does not persist the marker FAILS the scenario (rc={r.returncode})")
    r = run_scenario("returning-profile", {"FB_FRESH_PROFILE": "1"})
    check(r.returncode == 21, f"a browser that ignores the supplied profile directory FAILS (rc={r.returncode})")
    r = run_scenario("returning-profile", {"FB_DIE_AFTER": "0.3"})
    check(r.returncode == 20, f"a browser that dies during the window FAILS (rc={r.returncode})")
    r = run_scenario("returning-profile", {"FB_EXIT": "3"})
    check(r.returncode == 22, f"an unclean shutdown FAILS (rc={r.returncode})")
    r = run_scenario("first-launch-idle", {"FB_NO_MARIONETTE": "1"})
    check(r.returncode == 22 and "could not be asked to quit through Marionette" in r.stderr,
          f"ADR-0066: a browser that cannot be asked to quit FAILS the scenario and is not left running (rc={r.returncode}: {r.stderr[-160:]})")
    check(r.stderr.count("SCENARIO FAILED") == 1 and "Bad file descriptor" not in r.stderr,
          "ADR-0066: a browser that cannot be asked to quit is reported once, for that cause, and is not driven on over a closed socket "
          f"(a second 'unclean shutdown' for a process the scenario itself killed would blame the browser): {r.stderr[-300:]}")
    left = survivors(r)
    check(left == [], f"ADR-0066: a browser that cannot be asked to quit is not left running (alive: {left})")
    r = run_scenario("first-launch-idle", {"FB_IGNORE_QUIT": "1"}, stop_wait=2)
    check(r.returncode == 22 and "did not shut down within 30s" in r.stderr,
          f"ADR-0066: a browser that acknowledges the quit and keeps running FAILS (a hard kill is not a shutdown) (rc={r.returncode}: {r.stderr[-160:]})")
    left = survivors(r)
    check(left == [], f"ADR-0066: a browser that ignores the quit is killed when the scenario gives up (alive: {left})")
    for s_ in scenarios.BROWSER_SCENARIOS:
        prog = s_["command"]("/opt/ob")[2]
        check("kill -TERM" not in prog and "-marionette" in prog and 'user_pref("remote.prefs.recommended", false);' in prog,
              f"ADR-0066: {s_['id']} stops the browser through Marionette (never SIGTERM, which Gecko turns into death by signal, exit 143) "
              "and keeps Marionette's recommended preferences off")
        check(("MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1" in prog) == (s_["id"] == "ai-disabled-default"),
              f"ADR-0066: {s_['id']}: chrome-context access is granted to the launch only where the scenario reads the AI preferences")
    r = run_scenario("ai-disabled-default")
    check(r.returncode == 0 and "SCENARIO-OK ai-disabled-default" in r.stdout, f"ai scenario passes on a locked install ({r.returncode}: {r.stderr[-300:]})")
    prof = [l.split("=", 1)[1] for l in r.stdout.splitlines() if l.startswith("profile-dir=")]
    persisted_js = Path(prof[0], "prefs.js").read_text() if prof and Path(prof[0], "prefs.js").is_file() else ""
    check('user_pref("browser.ml.enable", true);' in persisted_js and "ai-effective launch 1: " in r.stdout,
          "ADR-0066: the inert user values of the locked AI preferences are persisted by a real shutdown and the scenario still passes, "
          "because it judges the effective, locked values read from the running browser")
    r = run_scenario("ai-disabled-default", cfg_lines="// nothing locked\n")
    check(r.returncode == 23, f"an install that does not lock the AI prefs FAILS before launching (rc={r.returncode})")
    r = run_scenario("ai-disabled-default", {"FB_LEAK_AI": "1"})
    check(r.returncode == 24 and "could switch an AI feature on" in r.stderr,
          f"a profile that can switch AI on FAILS (the running browser reports it unlocked) (rc={r.returncode}: {r.stderr[-200:]})")
    left = survivors(r)
    check(left == [], f"a failed AI check does not leave the browser running (alive: {left})")
    r = run_scenario("ai-disabled-default", {"FB_NO_CHROME": "1"})
    check(r.returncode == 24 and "could not be read from the running browser" in r.stderr and "could switch" not in r.stderr,
          f"ADR-0066: a browser that refuses the read FAILS the scenario, and the log says the read was refused, not that a profile "
          f"switched AI on (rc={r.returncode}: {r.stderr[-260:]})")
    left = survivors(r)
    check(left == [], f"a refused AI read does not leave the browser running (alive: {left})")
    r = run_scenario("ai-disabled-default", {"FB_DROP_ON_SCRIPT": "1"})
    check(r.returncode == 24 and "could not be read from the running browser" in r.stderr and "could switch" not in r.stderr
          and r.stderr.count("SCENARIO FAILED") == 1,
          f"ADR-0066: a connection lost during the read FAILS the scenario as unreadable, once (rc={r.returncode}: {r.stderr[-260:]})")
    left = survivors(r)
    check(left == [], f"a lost AI read does not leave the browser running (alive: {left})")


if __name__ == "__main__":
    sys.exit(main())
