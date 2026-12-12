#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Browser-driving half of the DRIVEN egress scenarios (ADR-0069).

The launch-only scenarios start the installed browser and watch it. These eight OPERATE it, inside the
same kind of watched namespace the proxy leak gate uses (tests/acceptance/observed_browser.py): they
configure a proxy through the extension's own popup, kill it, switch routes, click Start Browsing,
relaunch with a URL, turn the extension off, answer the AI consent prompt. Each scenario gets its own
namespace, its own capture and its own throwaway profile, so what the capture holds is that scenario.

This module only DRIVES and RECORDS. It writes a run record (tests/leak/capture/driven.py documents it:
phases with wall-clock spans, per-step observations, the fixtures' own log) and returns it with the
capture bundle. It decides nothing. tests/leak/netns_egress_observer.py judge_driven_scenario() turns the
two into a verdict with the repository's one classifier, and driven.py holds the logic so it is tested
without Docker. A step that cannot be reached is recorded as such (the judge reports BLOCKED), never
skipped silently; a run that dies is recorded with its error (the judge reports FAIL).

Needs: root (network namespaces, nsenter), Docker with the egress images built, an installed browser
tree. `--binary` is the install root (the directory holding `openbook`). Diagnostic use:

    sudo python3 tests/leak/driven_scenarios.py --binary <install-root> --out <dir> [--scenario <id>|all]
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
for _p in (HERE / "capture", ROOT / "tests" / "acceptance", HERE):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import driven                     # noqa: E402
import local_fixtures as fx       # noqa: E402
import observed_browser as ob     # noqa: E402
import proxy_leak_gate as plg     # noqa: E402  (its helpers: popup snapshot, re-check loop, probes)

ADDON, SUFFIX = plg.ADDON, plg.SUFFIX
IDLE_SECONDS = int(os.environ.get("OPENBOOK_EGRESS_IDLE_SECONDS", "120"))
HEALTH_WAIT_S = plg.HEALTHY_WAIT_S
PREF_NAMES = ["network.proxy.type", "network.proxy.socks", "network.proxy.socks_port", "network.proxy.failover_direct",
              "network.trr.mode", "network.trr.uri", "network.trr.bootstrapAddr", "network.dns.disableIPv6",
              "media.peerconnection.enabled"]


class Env:
    """One watched namespace, the fixtures it needs, and the run record being built."""

    def __init__(self, scenario: str, root: str, out: Path, ports: list, *, socks: bool = False, stun: bool = False):
        self.scenario, self.root, self.out = scenario, root, Path(out)
        self.port_names, self.want_socks, self.want_stun = list(ports), socks, stun
        self.phases: list = []
        self.steps: dict = {}
        self.launches = 0
        self.controls: list = []
        self.error = None

    def __enter__(self) -> "Env":
        self.out.mkdir(parents=True, exist_ok=True)
        self.t_begin = time.time()
        self._stack = contextlib.ExitStack()
        try:
            self.log = fx.EventLog(str(self.out / "fixture-events.jsonl"))
            self.ns = self._stack.enter_context(ob.ObservedNamespace(self.out, install_root=self.root,
                                                                     network="internal", want_ipv6=True))
            self.gw = self.ns.gateway
            addrs = [self.gw] + ([self.ns.gateway6] if self.ns.gateway6 else [])
            self.ca = plg._throwaway_ca(fx, self.out, addrs)
            self.origin = fx.OriginFixture(self.gw, self.log, self.port_names, self.ca["cert"], self.ca["key"])
            self._stack.callback(self.origin.close)
            self.ports = dict(self.origin.ports)
            self.stun = None
            if self.want_stun:
                self.stun = fx.UdpSink(self.gw, self.log, "stun")
                self._stack.callback(self.stun.close)
                self.ports["stun"] = self.stun.port
            self.socks = None
            if self.want_socks:
                self.socks = fx.SocksFixture(self.gw, self.log, name_suffix=SUFFIX, target_ip=self.gw,
                                             allowed_ports=set(self.origin.ports.values())).start()
                self._stack.callback(self.socks.stop)
                self.ports["socks"] = self.socks.port
        except BaseException:
            self._stack.close()
            raise
        self.phase("startup", driven.UNCONFIGURED, at=self.t_begin)
        return self

    def __exit__(self, *exc) -> None:
        self._stack.close()

    # -- the timeline ------------------------------------------------------
    def phase(self, name: str, mode: str, *, at: float | None = None) -> None:
        now = time.time() if at is None else at
        if self.phases:
            self.phases[-1]["t1"] = max(now, self.phases[-1]["t0"] + 0.001)
        self.phases.append({"name": name, "mode": mode, "t0": now, "t1": now + 86400.0})

    def step(self, name: str, **fields) -> dict:
        s = self.steps.setdefault(name, {})
        s.update(fields)
        return s

    # -- browser helpers -----------------------------------------------------
    def launch(self, profile: str, *, urls: list | None = None, log_name: str = "browser.log"):
        b = ob.Browser(self.ns, profile=profile, urls=urls, log_name=log_name)
        b.start()
        self.launches += 1
        b.chrome(plg.TRUST_CA, [self.ca["ca_der_b64"]])
        work = b.handles()[0]
        b.switch(work)
        return b, work

    def popup_tab(self, b):
        _, popup = plg._two_tabs(b, b.extension_url(ADDON, "popup.html"))
        return popup

    def snapshot(self, b, popup, work) -> dict:
        b.switch(popup)
        snap = plg._popup_snapshot(b)
        b.switch(work)
        return snap

    def prefs(self, b, names=None) -> dict:
        return b.chrome(plg.PREFS_PROBE, [list(names or PREF_NAMES)])

    def urls(self, phase: str) -> list:
        p = self.ports[phase]
        return [f"https://{self.gw}:{p}/", f"https://{phase}.{SUFFIX}:{p}/"]

    def navigate(self, b, name: str, **extra) -> dict:
        return self.step(name, port=self.ports[name], navigations=plg._navs(b, self.urls(name)), **extra)

    def click_wait(self, b, popup, work, sel: str, want: str, timeout: float = 30.0) -> dict:
        b.switch(popup)
        b.click(sel)
        deadline, snap = time.time() + timeout, {}
        while time.time() < deadline:
            snap = plg._popup_snapshot(b)
            if snap.get("status_class") == want:
                break
            time.sleep(0.25)
        b.switch(work)
        return snap

    def start_browsing(self, b) -> tuple:
        """The welcome page's Start Browsing, then a FRESH popup (the toolbar popup renders anew each time it is
        opened; a tab left open from before the choice shows what it showed then) until it says the route is
        open. Returns (popup snapshot, the new popup tab)."""
        self.phase("start-browsing", driven.TRANSITION)
        ob.start_normal_browsing(b, ADDON)
        work = b.handles()[0]
        popup = self.popup_tab(b)
        deadline, snap = time.time() + 30, {}
        while time.time() < deadline:
            snap = self.snapshot(b, popup, work)
            if snap.get("status_class") == "status-direct":
                break
            time.sleep(0.5)
        return snap, popup

    def configure_proxy(self, b, popup, work) -> dict:
        """The popup's own form, then Re-check until healthy. Returns the final popup snapshot."""
        b.switch(popup)
        b.select("#type", "socks")
        b.type("#host", self.gw)
        b.type("#port", str(self.ports["socks"]))
        b.type("#checkurl", f"https://health.{SUFFIX}:{self.ports['health']}/health")
        if not b.checked("#enabled"):
            b.click("#enabled")
        b.click("#save")
        time.sleep(2)
        snap = plg._recheck(b, "status-protected", HEALTH_WAIT_S)
        b.switch(work)
        return snap

    # -- the end ---------------------------------------------------------------
    def finish(self, b_list: list) -> tuple:
        for b in b_list:
            try:
                plg._browser_log(self.ns, b, self.out / "browser.log")
            except Exception:  # noqa: BLE001
                pass
            b.quit()
        info = self.ns.stop_capture()
        now = time.time()
        if self.phases:
            self.phases[-1]["t1"] = now + 1.0
        run = {
            "scenario": self.scenario, "completed": self.error is None, "error": self.error,
            "marker": fx.ORIGIN_MARKER, "gateway": self.gw, "subject_ip": self.ns.subject_ip,
            "proxy": {"addr": self.gw, "port": self.socks.port} if self.socks else None,
            "navigations": [{"addr": self.gw, "port": p} for p in self.origin.ports.values()],
            "consented": [], "controls": self.controls, "phases": self.phases, "steps": self.steps,
            "launches": self.launches, "ports": self.ports, "events": self.log.events(),
            "describe": self.ns.describe(),
        }
        return run, info


def _guard(env: Env, fn) -> None:
    """Run a driver body: an error is DATA in the run record (the judge reports FAIL), never a crash that
    loses the capture."""
    try:
        fn()
    except (ob.HarnessBlocked, ob.HarnessError, ob.MarionetteError) as exc:
        env.error = f"{type(exc).__name__}: {str(exc)[:600]}"
    except Exception as exc:  # noqa: BLE001
        env.error = f"{type(exc).__name__}: {str(exc)[:600]}"


# ---------------------------------------------------------------------------
# 1. proxy-failure-failclosed
# ---------------------------------------------------------------------------
def drive_proxy_failure(root: str, out: Path) -> tuple:
    env = Env("proxy-failure-failclosed", root, out,
              ["health", "startup", "proxied", "loss", "loss-rechecked", "recover"], socks=True)
    bs: list = []
    with env:
        def body():
            b, work = env.launch("/tmp/profile-s1")
            bs.append(b)
            popup = env.popup_tab(b)
            b.switch(work)
            env.step("startup", popup=env.snapshot(b, popup, work))
            env.navigate(b, "startup")
            env.phase("configure", driven.TRANSITION)
            snap = env.configure_proxy(b, popup, work)
            env.phase("proxied", driven.PROXY)
            env.step("proxied", popup=snap)
            if snap.get("status_class") == "status-protected":
                env.navigate(b, "proxied")
            else:
                env.step("proxied", error=f"the popup never reported the proxy healthy: {snap.get('status_text')!r}")
            env.phase("loss", driven.PROXY)
            env.socks.stop()
            env.navigate(b, "loss")
            env.phase("loss-rechecked", driven.PROXY)
            b.switch(popup)
            snap = plg._recheck(b, "status-blocked", 60)
            b.switch(work)
            env.step("loss-rechecked", popup=snap)
            env.navigate(b, "loss-rechecked")
            env.phase("recover", driven.PROXY)
            env.socks.start()
            b.switch(popup)
            snap = plg._recheck(b, "status-protected", HEALTH_WAIT_S)
            b.switch(work)
            env.step("recover", popup=snap)
            if snap.get("status_class") == "status-protected":
                env.navigate(b, "recover")
            else:
                env.step("recover", error=f"popup stayed at {snap.get('status_text')!r}")
        _guard(env, body)
        return env.finish(bs)


# ---------------------------------------------------------------------------
# 2. proxy-reconfiguration
# ---------------------------------------------------------------------------
def drive_reconfiguration(root: str, out: Path) -> tuple:
    env = Env("proxy-reconfiguration", root, out,
              ["health", "normal-1", "proxied-1", "normal-2", "proxied-2"], socks=True)
    bs: list = []
    with env:
        def body():
            b, work = env.launch("/tmp/profile-s2")
            bs.append(b)
            popup = env.popup_tab(b)
            b.switch(work)
            env.step("startup", popup=env.snapshot(b, popup, work))
            snap, popup = env.start_browsing(b)
            work = b.handles()[0]
            env.phase("normal-1", driven.NORMAL)
            env.step("normal-1", popup=snap)
            env.navigate(b, "normal-1")
            env.phase("to-proxied-1", driven.TRANSITION)
            snap = env.configure_proxy(b, popup, work)
            env.phase("proxied-1", driven.PROXY)
            env.step("proxied-1", popup=snap)
            if snap.get("status_class") == "status-protected":
                env.navigate(b, "proxied-1")
            env.phase("to-normal-2", driven.TRANSITION)
            snap = env.click_wait(b, popup, work, "#normal", "status-direct")
            env.phase("normal-2", driven.NORMAL)
            env.step("normal-2", popup=snap)
            env.navigate(b, "normal-2")
            env.phase("to-proxied-2", driven.TRANSITION)
            snap = env.configure_proxy(b, popup, work)
            env.phase("proxied-2", driven.PROXY)
            env.step("proxied-2", popup=snap)
            if snap.get("status_class") == "status-protected":
                env.navigate(b, "proxied-2")
        _guard(env, body)
        return env.finish(bs)


# ---------------------------------------------------------------------------
# 3. webrtc-leak
# ---------------------------------------------------------------------------
def drive_webrtc(root: str, out: Path) -> tuple:
    env = Env("webrtc-leak", root, out, ["health"], socks=True, stun=True)
    bs: list = []
    stun_addr = None
    with env:
        stun_addr = f"{env.gw}:{env.stun.port}"

        def body():
            b, work = env.launch("/tmp/profile-s3")
            bs.append(b)
            popup = env.popup_tab(b)
            b.switch(work)
            env.step("startup", popup=env.snapshot(b, popup, work), rtc=plg._rtc(b, stun_addr))
            env.phase("configure", driven.TRANSITION)
            snap = env.configure_proxy(b, popup, work)
            env.phase("proxied", driven.PROXY)
            env.step("proxied", popup=snap, rtc=plg._rtc(b, stun_addr),
                     prefs=env.prefs(b, ["media.peerconnection.enabled"]))
            env.phase("loss", driven.PROXY)
            env.socks.stop()
            env.step("loss", rtc=plg._rtc(b, stun_addr))
        _guard(env, body)
        for b in bs:                       # the browser is gone before the control datagram is sent
            b.quit()
        bs.clear()
        env.phase("control", driven.CONTROL)
        c = env.ns.shell(f"timeout 5 bash -c 'exec 3<>/dev/udp/{env.gw}/{env.stun.port} && printf ob-control >&3'")
        time.sleep(1.0)
        env.controls.append({"name": "stun-udp", "addr": env.gw, "port": env.stun.port, "proto": "udp",
                             "fixture_kind": "stun-datagram", "phase": "control", "sent": c.returncode == 0})
        env.phase("end", driven.UNCONFIGURED)
        return env.finish(bs)


# ---------------------------------------------------------------------------
# 4. normal-mode-background-egress
# ---------------------------------------------------------------------------
def drive_normal_idle(root: str, out: Path) -> tuple:
    env = Env("normal-mode-background-egress", root, out, ["direct"])
    bs: list = []
    with env:
        def body():
            b, work = env.launch("/tmp/profile-s4")
            bs.append(b)
            snap, _ = env.start_browsing(b)
            work = b.handles()[0]
            b.switch(work)
            env.phase("normal", driven.NORMAL)
            b.navigate("about:newtab")
            t0 = time.time()
            time.sleep(IDLE_SECONDS)
            idle = time.time() - t0
            s = env.step("normal", popup=snap, idle_seconds=idle, prefs=env.prefs(b), port=env.ports["direct"])
            s["final_nav"] = plg._navs(b, [f"https://{env.gw}:{env.ports['direct']}/"])[0]
        _guard(env, body)
        return env.finish(bs)


# ---------------------------------------------------------------------------
# 5. startup-window-with-url
# ---------------------------------------------------------------------------
def drive_startup_url(root: str, out: Path) -> tuple:
    env = Env("startup-window-with-url", root, out, ["relaunch"])
    bs: list = []
    with env:
        def body():
            profile = "/tmp/profile-s5"
            b, work = env.launch(profile)
            snap, _ = env.start_browsing(b)
            env.phase("launch-1", driven.NORMAL)
            env.step("launch-1", popup=snap)
            b.quit()
            urls = env.urls("relaunch")
            env.phase("launch-2", driven.BLOCK_THEN_NORMAL)
            b2 = ob.Browser(env.ns, profile=profile, urls=urls, log_name="browser-relaunch.log")
            bs.append(b2)
            b2.start()
            env.launches += 1
            env.step("launch-2", urls=urls, port=env.ports["relaunch"])
            # the pages the command line asked for, once the block is lifted
            deadline, seen = time.time() + 60, []
            while time.time() < deadline and not any(n.get("marker") for n in seen):
                time.sleep(2)
                seen = []
                for h in b2.handles():
                    b2.switch(h)
                    try:
                        seen.append({"requested": ",".join(urls), "url": b2.js("return document.documentURI") or "",
                                     "marker": b2.js("return (document.getElementById('ob-marker')||{}).textContent||''") or ""})
                    except ob.MarionetteError:
                        pass
            env.step("launch-2", navigations=seen)
        _guard(env, body)
        return env.finish(bs)


# ---------------------------------------------------------------------------
# 6. resolver-fallback
# ---------------------------------------------------------------------------
def drive_resolver_fallback(root: str, out: Path) -> tuple:
    env = Env("resolver-fallback", root, out, ["resolver"])
    bs: list = []
    with env:
        def body():
            b, work = env.launch("/tmp/profile-s6")
            bs.append(b)
            snap, _ = env.start_browsing(b)
            work = b.handles()[0]
            b.switch(work)
            env.phase("normal", driven.NORMAL)
            p = env.ports["resolver"]
            names = [f"https://outage-1.{SUFFIX}:{p}/", "https://outage-2.example.invalid/"]
            navs = plg._navs(b, names)
            time.sleep(8)                      # let the resolver's retries show
            env.step("resolver", popup=snap, port=p, navigations=navs, prefs=env.prefs(b))
        _guard(env, body)
        return env.finish(bs)


# ---------------------------------------------------------------------------
# 7. extension-restart-crash
# ---------------------------------------------------------------------------
ADDON_SET = """
const done = arguments[arguments.length - 1];
AddonManager.getAddonByID(arguments[0]).then(async a => { if (arguments[1]) await a.enable(); else await a.disable();
  done({isActive: a.isActive, userDisabled: a.userDisabled}); }, e => done({error: String(e)}));
"""
PROXY_PREFS = """
const done = arguments[arguments.length - 1], P = Services.prefs;
done({type: P.getIntPref("network.proxy.type"), socks: P.getStringPref("network.proxy.socks", ""),
      port: P.getIntPref("network.proxy.socks_port", 0), t: Date.now() / 1000});
"""
EXTENSION_PROCESSES = """
const done = arguments[arguments.length - 1];
done(ChromeUtils.getAllDOMProcesses().map(p => ({remoteType: p.remoteType, pid: p.osPid})));
"""


def _sample(b, n: int, every: float) -> list:
    out = []
    for _ in range(n):
        try:
            out.append(b.chrome(PROXY_PREFS))
        except ob.MarionetteError as exc:
            out.append({"error": str(exc)[:160]})
        time.sleep(every)
    return out


def drive_extension_restart(root: str, out: Path) -> tuple:
    env = Env("extension-restart-crash", root, out,
              ["health", "proxied", "disabled", "enabled", "crashed", "recovered"], socks=True)
    bs: list = []
    with env:
        def body():
            b, work = env.launch("/tmp/profile-s7")
            bs.append(b)
            popup = env.popup_tab(b)
            b.switch(work)
            env.phase("configure", driven.TRANSITION)
            snap = env.configure_proxy(b, popup, work)
            env.phase("proxied", driven.PROXY)
            env.step("proxied", popup=snap)
            if snap.get("status_class") == "status-protected":
                env.navigate(b, "proxied")
            # -- the extension switched off, as a user (or a failed update) can ----
            env.step("disabled", disable=b.chrome(ADDON_SET, [ADDON, False]))
            samples = _sample(b, 6, 0.5)
            env.navigate(b, "disabled", samples=samples)
            # -- and back on -----------------------------------------------------------
            env.step("enabled", enable=b.chrome(ADDON_SET, [ADDON, True]))
            samples = _sample(b, 6, 0.5)
            popup2 = env.popup_tab(b)
            snap = plg._recheck(b, "status-protected", HEALTH_WAIT_S)
            b.switch(work)
            env.step("enabled", samples=samples, popup=snap)
            if snap.get("status_class") == "status-protected":
                env.navigate(b, "enabled")
            # -- the extension's process killed (a crash) ---------------------------------
            procs = b.chrome(EXTENSION_PROCESSES) or []
            pids = [p["pid"] for p in procs if p.get("remoteType") == "extension" and isinstance(p.get("pid"), int)]
            if not pids:
                env.step("crashed", error="no process with remoteType 'extension' was found to kill", processes=procs)
            else:
                k = env.ns.shell(f"kill -9 {' '.join(str(p) for p in pids)}")
                env.step("crashed", killed=pids, kill_rc=k.returncode, t_kill=time.time())
                # the window is short (the browser respawns the process): look at once, then keep looking
                early = _sample(b, 2, 0.05)
                env.navigate(b, "crashed")
                env.step("crashed", samples=early + _sample(b, 4, 0.5))
            # -- and the way back ------------------------------------------------------------
            deadline, snap, popup3 = time.time() + HEALTH_WAIT_S, {}, None
            while time.time() < deadline:
                try:
                    if popup3 is None:
                        popup3 = env.popup_tab(b)
                    snap = plg._recheck(b, "status-protected", 10)
                    if snap.get("status_class") == "status-protected":
                        break
                except (ob.MarionetteError, ob.HarnessError):
                    popup3 = None
                time.sleep(2)
            b.switch(work)
            env.step("recovered", popup=snap, samples=_sample(b, 2, 0.5))
            if snap.get("status_class") == "status-protected":
                env.navigate(b, "recovered")
            else:
                env.step("recovered", error=f"the popup never reported the proxy healthy again: {snap.get('status_text')!r}")
        _guard(env, body)
        return env.finish(bs)


# ---------------------------------------------------------------------------
# 8. consented-provider-request
# ---------------------------------------------------------------------------
def drive_provider(root: str, out: Path) -> tuple:
    import subprocess
    import ai_provider_gate as aig
    env = Env("consented-provider-request", root, out, [])
    bs: list = []
    fixture = None
    with env:
        events_path = env.out / "provider-events.jsonl"

        def body():
            nonlocal fixture
            fixture = subprocess.Popen(
                env.ns.nsenter_cmd([sys.executable, str(ROOT / "tests" / "acceptance" / "local_fixtures.py"),
                                    "serve-ai", "--log", str(events_path)]),
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            line = fixture.stdout.readline()
            if not line:
                raise ob.HarnessBlocked("the mock provider could not be started inside the subject's network namespace")
            info = json.loads(line)
            env.step("fixture", provider_port=info["provider_port"], exfil_port=info["exfil_port"])
            base = f"http://127.0.0.1:{info['provider_port']}"
            b, work = env.launch("/tmp/profile-s8")
            bs.append(b)
            panel = b.open_trusted_tab(b.extension_url(aig.ADDON, "sidebar.html"), ready="#ask")
            settings = b.open_trusted_tab(b.extension_url(aig.ADDON, "settings.html"), ready="#save")
            snap, _ = env.start_browsing(b)
            env.phase("normal", driven.NORMAL)
            env.step("normal", popup=snap)

            def policy():
                return b.chrome(aig.POLICY, [aig.ADDON])

            # the assistant is OFF: a forced Ask (its button is hidden; this is a script click) reaches nobody
            b.switch(panel)
            b.js("document.getElementById('question').value = arguments[0]; document.getElementById('ask').click();", [aig.QUESTION])
            time.sleep(3)
            env.step("forced_ask", status=b.text("#status"))
            # hosts outside the declared list: refused, never prompted, never contacted
            b.switch(settings)
            unlisted = {}
            for key, provider, url in (("remote", "byok", aig.UNLISTED_REMOTE), ("local-other-address", "ollama", aig.UNLISTED_LOCAL)):
                b.select("#provider", provider)
                b.type("#base-url", url)
                b.type("#model", "mock-model")
                if provider == "byok":
                    b.type("#api-key", aig.FAKE_KEY)
                aig._acknowledge(b)
                aig._want_enabled(b)
                pr = aig._wait_prompt(b, 4)
                if pr.get("open"):
                    b.chrome(aig.PROMPT, ["deny"])
                    time.sleep(1)
                unlisted[key] = {"base_url": url, "prompt_open": bool(pr.get("open")), **aig._settings_state(b)}
                if b.checked("#enabled"):
                    b.click("#enabled")
            env.step("unlisted", **unlisted)
            # the mock, no acknowledgement: refused before any prompt
            b.select("#provider", "ollama")
            b.type("#base-url", base)
            b.type("#model", "mock-model")
            if b.checked("#ack-egress"):
                b.click("#ack-egress")
            aig._want_enabled(b)
            pr = aig._wait_prompt(b, 4)
            if pr.get("open"):
                b.chrome(aig.PROMPT, ["deny"])
                time.sleep(1)
            env.step("no_ack", prompt_open=bool(pr.get("open")))
            # acknowledged: the browser's own prompt, Deny
            aig._acknowledge(b)
            aig._want_enabled(b)
            pr = aig._wait_prompt(b, 20)
            time.sleep(1.5)
            b.chrome(aig.PROMPT, ["deny"])
            b.wait_soft(lambda: not (b.chrome(aig.PROMPT, [None]) or {}).get("open"), 10)
            time.sleep(1)
            env.step("deny", prompt_open=bool(pr.get("open")), prompt_text=str(pr.get("text", ""))[:200])
            # Allow
            b.switch(settings)
            aig._acknowledge(b)
            aig._want_enabled(b)
            pr = aig._wait_prompt(b, 20)
            if not pr.get("open"):
                env.step("allow", error="the browser's permission prompt did not open", prompt_text="")
                raise ob.HarnessError("the permission prompt did not open")
            time.sleep(1.5)
            t_allow = time.time()
            b.chrome(aig.PROMPT, ["allow"])
            b.wait_soft(lambda: b.checked("#enabled") is True and "127.0.0.1" in json.dumps(policy()), 15)
            b.switch(panel)
            b.wait_soft(lambda: b.visible("#composer"), 10)
            env.step("allow", t_allow=t_allow, prompt_text=str(pr.get("text", ""))[:200],
                     composer_visible=b.visible("#composer"))
            time.sleep(2)
            # one Ask
            b.type("#question", aig.QUESTION)
            b.type("#context", aig.PAGE_TEXT)
            b.click("#ask")
            b.wait_soft(lambda: b.visible("#copy-response") or (
                not b.visible("#stop") and (b.js("return document.getElementById('status').getAttribute('data-state')")
                                            or "") not in ("", "streaming")), 90)
            time.sleep(3)
            env.step("ask", status=b.text("#status"), output=str(b.js("return document.getElementById('output').textContent"))[:300])
            # off again: a forced Ask reaches nobody
            b.switch(settings)
            t_off = time.time()
            b.click("#enabled")
            b.wait_soft(lambda: (policy() or {}).get("origins") == [], 10)
            b.switch(panel)
            b.js("document.getElementById('ask').click();")
            time.sleep(3)
            env.step("disable", t_off=t_off)
        try:
            _guard(env, body)
        finally:
            if fixture is not None:
                try:
                    fixture.stdin.close()
                    fixture.wait(timeout=10)
                except (OSError, subprocess.TimeoutExpired):
                    fixture.kill()
        run, info = env.finish(bs)
        if events_path.is_file():
            run["events"] = sorted(run["events"] + fx.read_event_file(str(events_path)), key=lambda e: e.get("ts", 0))
        return run, info


# ---------------------------------------------------------------------------
SCENARIOS = {
    "proxy-failure-failclosed": drive_proxy_failure,
    "proxy-reconfiguration": drive_reconfiguration,
    "webrtc-leak": drive_webrtc,
    "normal-mode-background-egress": drive_normal_idle,
    "startup-window-with-url": drive_startup_url,
    "resolver-fallback": drive_resolver_fallback,
    "extension-restart-crash": drive_extension_restart,
    "consented-provider-request": drive_provider,
}


def run_scenario(scenario_id: str, root: str, out: Path) -> tuple:
    """(run record, capture bundle) for one scenario. Raises ob.HarnessBlocked when a prerequisite of the
    harness itself (root, Docker, the images) is missing: that is BLOCKED, not a failed scenario."""
    fn = SCENARIOS.get(scenario_id)
    if fn is None:
        raise ob.HarnessError(f"no driver for the scenario {scenario_id!r}")
    return fn(str(ob.find_install_root(root)), Path(out))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--binary", required=True, help="install root (the directory holding `openbook`)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--scenario", default="all")
    args = ap.parse_args(argv)
    missing = ob.prerequisites()
    if missing:
        print("BLOCKED: " + "; ".join(missing), file=sys.stderr)
        return 77
    sys.path.insert(0, str(HERE))
    import netns_egress_observer as obs_mod
    ids = list(SCENARIOS) if args.scenario == "all" else [args.scenario]
    policy = json.loads(obs_mod.POLICY.read_text(encoding="utf-8"))
    rc, blocked = 0, False
    for sid in ids:
        sdir = Path(args.out) / sid
        try:
            run, info = run_scenario(sid, args.binary, sdir)
        except ob.HarnessBlocked as exc:
            print(f"== {sid}: BLOCKED\n   {exc}")
            blocked = True
            continue
        except ob.HarnessError as exc:
            print(f"== {sid}: FAIL\n   {exc}")
            rc = 1
            continue
        (sdir / "run.json").write_text(json.dumps(run, indent=1, default=str), encoding="utf-8")
        res = obs_mod.judge_driven_scenario(info, {"id": sid}, run, policy)
        (sdir / "verdict.json").write_text(json.dumps({k: v for k, v in res.items() if not k.startswith("_")},
                                                      indent=1, default=str), encoding="utf-8")
        for name, payload in (("bundle.json", info), ("flows.json", res["_flows"]), ("local-flows.json", res["_local"]),
                              ("verdicts.json", res["_verdicts"])):
            (sdir / name).write_text(json.dumps(payload, indent=1, default=str), encoding="utf-8")
        print(f"== {sid}: {res['verdict']}")
        for c in res["checks"]:
            print(f"   [{c['status']}] {c['id']}: {c['detail'][:230]}")
        if res["verdict"] == "FAIL":
            rc = 1
        elif res["verdict"] != "PASS":
            blocked = True
    # FAIL dominates BLOCKED, as everywhere else in the observer (0 PASS, 1 FAIL, 77 BLOCKED).
    return rc or (77 if blocked else 0)


if __name__ == "__main__":
    sys.exit(main())
