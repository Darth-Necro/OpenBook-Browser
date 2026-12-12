#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Run the INSTALLED browser inside a watched network namespace and drive it.

Shared by the two installed-extension acceptance harnesses
(`proxy_leak_gate.py`, `ai_provider_gate.py`). It supplies three things and
decides nothing:

  * ObservedNamespace — a subject container (unprivileged uid, every capability
    dropped, the candidate's install root mounted read-only) plus the tcpdump
    sidecar of tests/leak/capture/harness.py attached to the SAME network
    namespace before any workload exists. The capture is written where the
    browser cannot reach it. The collector follows that module's rules (ADR-0045,
    ADR-0054): it must prove it is capturing before anything runs (pcap header on
    disk), a canary datagram is sent through it before and after the workload,
    and its exit status and kernel counters are recorded, so stop_capture()
    returns the same evidence bundle judge_capture() consumes. The namespace is
    either

      "none"      loopback only — nothing can leave it at all, or
      "internal"  a Docker `--internal` bridge: the only peers are fixtures the
                  harness binds on the bridge's host address, and the host drops
                  everything else (DOCKER-INTERNAL). A default route is added so
                  a packet to ANY off-link address is really emitted and
                  therefore captured; without it the kernel refuses such a
                  connect before a packet exists and a bypass would be invisible.

  * Browser — launches <install>/openbook in that namespace with Marionette and
    connects to it. Marionette listens on the namespace's loopback, so the
    client reaches it through `docker exec` (a bash /dev/tcp relay): nothing is
    published, and no extra tool is installed in the subject image.

  * small page helpers (open a moz-extension:// page as a trusted tab, click,
    type, evaluate) so the harnesses operate the extensions' REAL pages.

The browser is launched the way tests/acceptance/marionette_probe.py launches it
(ADR-0049): `remote.prefs.recommended` is false in the throwaway profile, so
Marionette does not rewrite the shipped default preferences, and whether it did
anyway is read back (`Browser.automation_prefs_applied`).

Prerequisites are reported, never assumed: `prerequisites()` returns the list of
missing ones and the harnesses turn a non-empty list into BLOCKED.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "tests" / "leak" / "capture"))
sys.path.insert(0, str(HERE))

import harness as capture_harness  # noqa: E402  (tests/leak/capture/harness.py)
from marionette_probe import AUTOMATION_PREF, Marionette, MarionetteError  # noqa: E402

DOCKER = capture_harness.DOCKER
SUBJECT_USER = "65534:65534"
MARIONETTE_PORT = 2828
ELEMENT_KEY = "element-6066-11e4-a52e-4f735466cecf"


class HarnessBlocked(RuntimeError):
    """A prerequisite is missing: the observation could not be made."""


class HarnessError(RuntimeError):
    """The harness itself broke (not a verdict about the browser)."""


def _run(cmd: list, **kw) -> subprocess.CompletedProcess:
    kw.setdefault("timeout", 300)
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def prerequisites(*, need_root_netns: bool = True) -> list[str]:
    """What is missing for an observed run on this host (empty = can run)."""
    missing: list[str] = []
    ok, why = capture_harness.have_docker()
    if not ok:
        missing.append(f"a container runtime for the watched namespace ({why})")
    else:
        for tag in (capture_harness.SUBJECT_IMAGE_TAG, capture_harness.COLLECTOR_IMAGE_TAG):
            if _run([DOCKER, "image", "inspect", tag]).returncode != 0:
                try:
                    (capture_harness.subject_image if tag == capture_harness.SUBJECT_IMAGE_TAG
                     else capture_harness.ensure_collector_image)()
                except capture_harness.HarnessError as exc:
                    missing.append(f"the {tag} image ({exc})")
    if need_root_netns:
        if os.geteuid() != 0:
            missing.append("root on the host (to enter the subject's network namespace with nsenter: "
                           "the default route that makes off-link packets observable, and the "
                           "loopback fixtures, are placed there from outside the container)")
        for tool in ("nsenter", "ip"):
            if not shutil.which(tool):
                missing.append(f"`{tool}` on the host")
    return missing


def host_has_ipv6() -> bool:
    return os.path.isdir("/proc/sys/net/ipv6")


class ObservedNamespace:
    """A subject container and a capture sidecar sharing one network namespace."""

    def __init__(self, out_dir: Path, *, install_root: str, network: str = "internal",
                 want_ipv6: bool = False, settle: float = 3.0):
        assert network in ("internal", "none")
        self.out_dir = Path(out_dir)
        self.install_root = str(Path(install_root).resolve())
        self.network_mode = network
        self.want_ipv6 = want_ipv6
        self.settle = settle
        tag = f"{os.getpid()}-{int(time.time() * 1000) % 10_000_000}"
        self.subject = f"ob-gate-subject-{tag}"
        self.collector = f"ob-gate-collector-{tag}"
        self.network = f"ob-gate-net-{tag}" if network == "internal" else ""
        self.gateway = ""          # host-side IPv4 address of the bridge (fixtures bind here)
        self.subject_ip = ""
        self.gateway6 = ""         # host-side IPv6 address, when the network has one
        self.subject_ip6 = ""
        self.ipv6_note = ""
        self.default_route = False
        self._stopped = False
        self._info: dict = {}
        self._problems: list = []      # the capture is provably unsound (FAIL)
        self._codes: list = []
        self.pid = 0
        # The canary must be EMITTED to be captured. With a default route a
        # TEST-NET-1 datagram is; a loopback-only namespace has no route to it,
        # so there the canary goes to loopback (still an exact address, port and
        # per-run token, sent through the same collector).
        self.canary = capture_harness.make_canary(self.subject)
        if network == "none":
            self.canary["addr"] = "127.0.0.1"
        self.addresses: dict = {"own": [], "gateway": []}

    # -- lifecycle -------------------------------------------------------
    def __enter__(self) -> "ObservedNamespace":
        self.out_dir.mkdir(parents=True, exist_ok=True)
        try:
            self._start()
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _start(self) -> None:
        net_args = ["--network", "none"]
        if self.network_mode == "internal":
            created = False
            if self.want_ipv6 and host_has_ipv6():
                r = _run([DOCKER, "network", "create", "--internal", "--ipv6", self.network])
                created = r.returncode == 0
                if not created:
                    self.ipv6_note = f"docker could not create an IPv6 network: {r.stderr.strip()[-200:]}"
            elif self.want_ipv6:
                self.ipv6_note = "the host kernel has no IPv6 (/proc/sys/net/ipv6 is absent)"
            if not created:
                r = _run([DOCKER, "network", "create", "--internal", self.network])
                if r.returncode != 0:
                    raise HarnessError(f"could not create the internal network: {r.stderr[-300:]}")
            cfg = json.loads(_run([DOCKER, "network", "inspect", self.network]).stdout)[0]
            for c in cfg.get("IPAM", {}).get("Config", []):
                gw = c.get("Gateway", "")
                if ":" in gw:
                    self.gateway6 = gw.split("/")[0]
                elif gw:
                    self.gateway = gw
            if not self.gateway:
                raise HarnessError("the internal network has no IPv4 gateway address")
            net_args = ["--network", self.network]
        r = _run([DOCKER, "run", "-d", "--name", self.subject, "--user", SUBJECT_USER,
                  "--cap-drop", "ALL", *net_args,
                  "-v", f"{self.install_root}:{self.install_root}:ro",
                  capture_harness.subject_image(), "sleep", "7200"])
        if r.returncode != 0:
            raise HarnessError(f"could not start the subject container: {r.stderr[-300:]}")
        info = json.loads(_run([DOCKER, "inspect", self.subject]).stdout)[0]
        self.pid = int(info["State"]["Pid"])
        if self.network_mode == "internal":
            n = info["NetworkSettings"]["Networks"][self.network]
            self.subject_ip = n.get("IPAddress", "")
            self.subject_ip6 = n.get("GlobalIPv6Address", "") or ""
            if self.want_ipv6 and not self.subject_ip6 and not self.ipv6_note:
                self.ipv6_note = "the subject namespace was given no global IPv6 address"
        self.addresses = capture_harness._subject_addresses(self.subject)
        # The collector is the only privileged part, and it starts BEFORE any workload.
        (self.out_dir / "capture.pcap").unlink(missing_ok=True)
        r = _run([DOCKER, "run", "-d", "--name", self.collector,
                  f"--network=container:{self.subject}", "--cap-add", "NET_RAW",
                  "-v", f"{self.out_dir}:/out", capture_harness.ensure_collector_image(),
                  "tcpdump", "-i", "any", "-s", "0", "-U", "-w", "/out/capture.pcap"])
        if r.returncode != 0:
            raise HarnessError(f"could not start the collector: {r.stderr[-300:]}")
        # Readiness is proven (header on disk, container running), not slept for.
        try:
            capture_harness._wait_collector_ready(self.collector, self.out_dir / "capture.pcap")
        except capture_harness.HarnessError as exc:
            raise HarnessError(str(exc)) from exc
        if self.network_mode == "internal":
            # Off-link destinations must be EMITTED to be seen. The host never
            # forwards them (DOCKER-INTERNAL drops everything leaving an internal
            # bridge), so this widens what the collector can see, not what can leave.
            r = self.nsenter_run(["ip", "route", "replace", "default", "via", self.gateway])
            self.default_route = r.returncode == 0
            if not self.default_route:
                raise HarnessBlocked("could not add a default route inside the subject namespace "
                                     f"(nsenter/ip as root): {r.stderr.strip()[-200:]}")
            if self.subject_ip6 and self.gateway6:
                self.nsenter_run(["ip", "-6", "route", "replace", "default", "via", self.gateway6])
        if not capture_harness._send_canary(self.subject, SUBJECT_USER, self.canary, "start"):
            self._bad("canary-not-sent", "the start canary could not be sent from the subject namespace")
        time.sleep(self.settle)

    def _bad(self, code: str, msg: str) -> None:
        self._problems.append(msg)
        self._codes.append(code)

    def close(self) -> None:
        self.stop_capture()
        for name in (self.collector, self.subject):
            _run([DOCKER, "rm", "-f", name], timeout=120)
        if self.network:
            _run([DOCKER, "network", "rm", self.network], timeout=120)
            self.network = ""

    def stop_capture(self) -> dict:
        """Send the end canary, stop the collector and return the evidence bundle
        tests/leak/capture/harness.py judge_capture() consumes (pcap path, canary,
        collector statistics, exit status and the problems found so far).
        Idempotent: later calls return the same bundle."""
        if self._stopped:
            return self._info
        self._stopped = True
        pcap = self.out_dir / "capture.pcap"
        inconclusive: list = []
        st = capture_harness._inspect_state(self.collector)
        alive = bool(st and st.get("Running"))
        if not alive:
            self._bad("collector-crash", "the collector was not running at the end of the observation window "
                      f"(exit {None if st is None else st.get('ExitCode')}): "
                      f"{capture_harness._logs(self.collector)[-300:]}")
        elif not capture_harness._send_canary(self.subject, SUBJECT_USER, self.canary, "end"):
            self._bad("canary-not-sent", "the end canary could not be sent from the subject namespace")
        capture_harness._wait_capture_quiet(pcap)   # in-flight packets have landed
        _run([DOCKER, "stop", "-t", "10", self.collector], timeout=120)
        st = capture_harness._inspect_state(self.collector) or {}
        log = capture_harness._logs(self.collector)
        stats = capture_harness.parse_tcpdump_stats(log)
        for code, msg, soft in capture_harness.collector_completeness(
                stats, st.get("ExitCode"), log, capture_harness.loopback_allowance(pcap)):
            (inconclusive if soft else self._problems).append(msg)
            self._codes.append(code)
        try:
            (self.out_dir / "collector.log").write_text(log or "", encoding="utf-8")
        except OSError:
            pass
        self._info = {
            "pcap": str(pcap), "pcap_bytes": pcap.stat().st_size if pcap.exists() else 0,
            "canary": self.canary, "collector_alive_at_end": alive,
            "collector_exit_code": st.get("ExitCode"), "collector_stats": stats,
            "collector_log": (log or "")[-2000:],
            "subject_addresses": list(self.addresses.get("own") or []),
            "harness_addresses": list(self.addresses.get("gateway") or []),
            "harness_exemptions": [],
            "harness_problems": list(self._problems), "harness_inconclusive": inconclusive,
            "harness_codes": list(self._codes),
        }
        return self._info

    # -- running things in the namespace ----------------------------------
    def exec(self, cmd: list, *, detach: bool = False, env: dict | None = None,
             timeout: int = 120) -> subprocess.CompletedProcess:
        args = [DOCKER, "exec", "--user", SUBJECT_USER, "-e", "HOME=/tmp"]
        for k, v in (env or {}).items():
            args += ["-e", f"{k}={v}"]
        if detach:
            args.append("-d")
        return _run([*args, self.subject, *cmd], timeout=timeout)

    def shell(self, script: str, **kw) -> subprocess.CompletedProcess:
        return self.exec(["bash", "-c", script], **kw)

    def nsenter_cmd(self, cmd: list) -> list:
        return ["nsenter", "-t", str(self.pid), "-n", "--", *cmd]

    def nsenter_run(self, cmd: list, **kw) -> subprocess.CompletedProcess:
        return _run(self.nsenter_cmd(cmd), **kw)

    def describe(self) -> dict:
        return {"network": self.network_mode, "gateway": self.gateway, "subject_ip": self.subject_ip,
                "gateway6": self.gateway6, "subject_ip6": self.subject_ip6,
                "ipv6_note": self.ipv6_note, "default_route_added": self.default_route,
                "subject_image": capture_harness.SUBJECT_IMAGE_TAG,
                "collector_image": capture_harness.COLLECTOR_IMAGE_TAG,
                "subject_user": SUBJECT_USER}


# ---------------------------------------------------------------------------
# The browser, inside the namespace.
# ---------------------------------------------------------------------------
class _RelayMarionette(Marionette):
    """Marionette over `docker exec`: one end of a socketpair is the relay's stdio."""

    def __init__(self, ns: ObservedNamespace, timeout: float):
        super().__init__(timeout=timeout)
        self.ns = ns
        self.proc: subprocess.Popen | None = None

    def connect(self, deadline: float) -> dict:
        last = "no attempt was made"
        relay = (f"exec 3<>/dev/tcp/127.0.0.1/{MARIONETTE_PORT} || exit 9; "
                 "cat <&3 & cat >&3; kill %1 2>/dev/null")
        while time.time() < deadline:
            ours, theirs = socket.socketpair()
            proc = subprocess.Popen([DOCKER, "exec", "-i", "--user", SUBJECT_USER, self.ns.subject,
                                     "bash", "-c", relay], stdin=theirs, stdout=theirs,
                                    stderr=subprocess.DEVNULL)
            theirs.close()
            ours.settimeout(20)
            self.sock, self._buf = ours, b""
            try:
                hello = self._recv_raw()
                ours.settimeout(self.timeout)
                self.proc = proc
                return hello
            except (MarionetteError, OSError) as exc:
                last = str(exc)
                ours.close()
                proc.kill()
                proc.wait()
                self.sock = None
                time.sleep(1.0)
        raise MarionetteError(f"Marionette did not answer inside the namespace: {last}")

    def close(self) -> None:
        super().close()
        if self.proc:
            self.proc.kill()
            self.proc.wait()
            self.proc = None


def automation_prefs_script(profile: str) -> str:
    """Shell that creates `profile` and appends the two automation prefs to its user.js."""
    return (f"mkdir -p {profile} && "
            f"printf '%s\\n' 'user_pref(\"marionette.port\", {MARIONETTE_PORT});' "
            f"'user_pref(\"remote.prefs.recommended\", false);' >> {profile}/user.js")


class Browser:
    """One launch of the installed browser in an ObservedNamespace."""

    def __init__(self, ns: ObservedNamespace, *, profile: str, urls: list | None = None,
                 timeout: float = 240.0, log_name: str = "browser.log", page_load_ms: int = 15000):
        self.ns, self.profile, self.timeout = ns, profile, timeout
        # A load the extension cancels never fires a load event, so every blocked
        # navigation waits this long: keep it short, it is data either way.
        self.page_load_ms = page_load_ms
        self.urls = list(urls or ["about:blank"])
        self.log = f"/tmp/{log_name}"
        self.m = _RelayMarionette(ns, timeout)
        self.started = False
        # None = not read. True = Marionette rewrote default-branch preferences, so
        # what was observed is the automation's configuration, not the shipped one.
        self.automation_prefs_applied = None

    def start(self) -> "Browser":
        root = self.ns.install_root
        args = " ".join(f"'{u}'" for u in self.urls)
        # MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: see marionette_probe.launch() — chrome-context
        # automation is refused without it. It affects this launch only.
        # remote.prefs.recommended=false: without it Marionette applies its
        # RecommendedPreferences to the default branch and the run observes those,
        # not the product (marionette_probe.launch(), ADR-0049). Appended, so a
        # relaunch on the same profile keeps it.
        r = self.ns.shell(
            f"{automation_prefs_script(self.profile)} && cd /tmp && "
            f"MOZ_MARIONETTE=1 MOZ_HEADLESS=1 MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1 "
            f"nohup {root}/openbook -marionette -headless -no-remote -profile {self.profile} {args} "
            f"> {self.log} 2>&1 &")
        if r.returncode != 0:
            raise HarnessError(f"could not launch the browser in the namespace: {r.stderr[-300:]}")
        try:
            self.m.connect(time.time() + self.timeout)
            self.m.command("WebDriver:NewSession", {"capabilities": {}})
            self.m.command("WebDriver:SetTimeouts",
                           {"script": int(self.timeout * 1000), "pageLoad": self.page_load_ms, "implicit": 0})
        except (MarionetteError, OSError) as exc:
            raise HarnessBlocked(f"Marionette did not answer in the installed browser: {exc}\n"
                                 f"{self.tail_log()}") from exc
        self.started = True
        try:
            self.automation_prefs_applied = bool(self.chrome(
                "arguments[arguments.length - 1](Services.prefs.getBoolPref(arguments[0], false));",
                [AUTOMATION_PREF]))
        except (MarionetteError, OSError) as exc:
            raise HarnessBlocked(f"chrome-context access was refused in the installed browser: {exc}") from exc
        return self

    def tail_log(self, n: int = 30) -> str:
        return self.ns.shell(f"tail -n {n} {self.log} 2>/dev/null").stdout

    def alive(self) -> bool:
        return self.ns.shell("pgrep -f -- '-marionette' >/dev/null").returncode == 0

    def quit(self) -> None:
        """Ask the browser to quit (so the profile is flushed), then make sure."""
        if self.started:
            try:
                self.m.command("Marionette:Quit", {"flags": ["eForceQuit"]})
            except (MarionetteError, OSError):
                pass
        self.m.close()
        self.started = False
        for _ in range(40):
            if not self.alive():
                return
            time.sleep(0.5)
        self.ns.shell("pkill -f -- '-marionette'; sleep 2; pkill -9 -f -- '-marionette'")

    # -- contexts --------------------------------------------------------
    def chrome(self, script: str, args: list | None = None, *, asynchronous: bool = True):
        """Evaluate privileged JS in the browser's chrome context."""
        self.m.command("Marionette:SetContext", {"value": "chrome"})
        try:
            res = self.m.command(
                "WebDriver:ExecuteAsyncScript" if asynchronous else "WebDriver:ExecuteScript",
                {"script": script, "args": args or [], "sandbox": "system"})
        finally:
            self.m.command("Marionette:SetContext", {"value": "content"})
        return _value(res)

    def js(self, script: str, args: list | None = None, *, asynchronous: bool = False):
        """Evaluate JS in the CURRENT tab's page (content context)."""
        res = self.m.command(
            "WebDriver:ExecuteAsyncScript" if asynchronous else "WebDriver:ExecuteScript",
            {"script": script, "args": args or []})
        return _value(res)

    # -- tabs ------------------------------------------------------------
    def handles(self) -> list:
        return list(_value(self.m.command("WebDriver:GetWindowHandles")) or [])

    def switch(self, handle: str) -> None:
        self.m.command("WebDriver:SwitchToWindow", {"handle": handle, "focus": True})

    def open_trusted_tab(self, url: str, *, ready: str = "", timeout: float = 60.0) -> str:
        """Open `url` in a new foreground tab from the chrome context (Marionette
        refuses to NAVIGATE to moz-extension:// URLs) and switch to it."""
        before = set(self.handles())
        self.chrome(
            "const w = Services.wm.getMostRecentWindow('navigator:browser');"
            "const t = w.gBrowser.addTrustedTab(arguments[0]); w.gBrowser.selectedTab = t;"
            "arguments[arguments.length - 1](true);", [url])
        deadline = time.time() + timeout
        handle = ""
        while time.time() < deadline and not handle:
            new = [h for h in self.handles() if h not in before]
            if new:
                handle = new[-1]
            else:
                time.sleep(0.3)
        if not handle:
            raise HarnessError(f"the tab for {url} never appeared")
        self.switch(handle)
        self.wait(lambda: self.js("return document.readyState") == "complete"
                  and (not ready or bool(self.js("return !!document.querySelector(arguments[0])", [ready]))),
                  timeout, f"{url} to load")
        return handle

    def navigate(self, url: str) -> dict:
        """Navigate the current tab. A refused/blocked load is DATA, not an error."""
        try:
            self.m.command("WebDriver:Navigate", {"url": url})
            err = ""
        except MarionetteError as exc:
            err = str(exc)[:300]
        try:
            seen = self.js("return {url: document.documentURI, title: document.title, "
                           "marker: (document.getElementById('ob-marker') || {}).textContent || ''}")
        except MarionetteError as exc:
            seen = {"url": "", "title": "", "marker": "", "probe_error": str(exc)[:200]}
        return {"requested": url, "navigate_error": err, **(seen or {})}

    # -- elements --------------------------------------------------------
    def _find(self, selector: str) -> str:
        res = self.m.command("WebDriver:FindElement", {"using": "css selector", "value": selector})
        res = _value(res)
        return res[ELEMENT_KEY] if isinstance(res, dict) else res

    def click(self, selector: str) -> None:
        """A real WebDriver click: a trusted input event (user activation)."""
        self.m.command("WebDriver:ElementClick", {"id": self._find(selector)})

    def type(self, selector: str, text: str) -> None:
        el = self._find(selector)
        self.m.command("WebDriver:ElementClear", {"id": el})
        if text:
            self.m.command("WebDriver:ElementSendKeys", {"id": el, "text": text})

    def select(self, selector: str, value: str) -> None:
        """Choose a <select> option the way the page sees a user choice: set the
        value and dispatch the `change` event its handler listens for."""
        self.js("const e = document.querySelector(arguments[0]); e.value = arguments[1];"
                "e.dispatchEvent(new Event('change', {bubbles: true}));", [selector, value])

    def text(self, selector: str) -> str:
        return self.js("const e = document.querySelector(arguments[0]);"
                       "return e ? e.textContent.trim() : null", [selector])

    def visible(self, selector: str) -> bool:
        """Rendered: present, not [hidden], and with a layout box."""
        return bool(self.js(
            "const e = document.querySelector(arguments[0]); if (!e) return false;"
            "for (let n = e; n && n.nodeType === 1; n = n.parentElement) { if (n.hidden) return false; }"
            "return e.getClientRects().length > 0;", [selector]))

    def checked(self, selector: str):
        return self.js("const e = document.querySelector(arguments[0]); return e ? !!e.checked : null",
                       [selector])

    def wait(self, cond, timeout: float, what: str, *, interval: float = 0.4):
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            try:
                last = cond()
                if last:
                    return last
            except MarionetteError as exc:
                last = f"<{exc}>"
            time.sleep(interval)
        raise HarnessError(f"timed out after {timeout:.0f}s waiting for {what} (last: {last!r})")

    def wait_soft(self, cond, timeout: float, *, interval: float = 0.4):
        """Like wait(), but a timeout returns the last falsy value instead of raising."""
        try:
            return self.wait(cond, timeout, "", interval=interval)
        except HarnessError:
            return None

    # -- extensions ------------------------------------------------------
    def extension_host(self, addon_id: str) -> str:
        return self.chrome(
            "const p = WebExtensionPolicy.getByID(arguments[0]);"
            "arguments[arguments.length - 1](p ? p.mozExtensionHostname : null);", [addon_id])

    def extension_url(self, addon_id: str, page: str) -> str:
        host = self.extension_host(addon_id)
        if not host:
            raise HarnessBlocked(f"{addon_id} is not active in the installed browser")
        return f"moz-extension://{host}/{page}"


def start_normal_browsing(b: Browser, proxy_addon: str) -> str:
    """Take the proxy manager out of its default blocked state the way a user
    does: click "Start Browsing" on its welcome page. Returns who opened that
    page. The page closes itself once the choice is persisted."""
    welcome, deadline = None, time.time() + 45
    while time.time() < deadline and not welcome:
        for h in b.handles():
            b.switch(h)
            if "welcome.html" in (b.js("return document.documentURI") or ""):
                welcome = h
                break
        else:
            time.sleep(1)
    opened_by = "the extension, on first run"
    if not welcome:
        welcome = b.open_trusted_tab(b.extension_url(proxy_addon, "welcome.html"), ready="#start-browsing")
        opened_by = "the harness (the first-run tab did not appear)"
    b.switch(welcome)
    b.wait(lambda: b.visible("#start-browsing"), 30, "the welcome page's Start Browsing button")
    b.click("#start-browsing")
    b.wait_soft(lambda: welcome not in b.handles(), 20)
    b.switch(b.handles()[0])
    return opened_by


def _value(res):
    if isinstance(res, dict) and "value" in res and len(res) == 1:
        return res["value"]
    return res


def find_install_root(path: str) -> str:
    """Accept the install root or the launcher itself."""
    p = Path(path).resolve()
    if p.is_file():
        p = p.parent
    if not (p / "openbook").is_file() or not os.access(p / "openbook", os.X_OK):
        raise HarnessBlocked(f"no executable <install>/openbook under {p}")
    return str(p)
