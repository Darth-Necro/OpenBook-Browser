#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""AI sidebar: opt-in with a local mock provider, prompt, completion, interruption, cancellation — keyboard only."""
import os, sys, json, time, threading, http.server, socketserver, traceback
from pathlib import Path
sys.path.insert(0, os.path.dirname(__file__))
from kbd import Session
import local_fixtures as fx

OUT = Path(os.environ["OB_OUT"]); OUT.mkdir(parents=True, exist_ok=True)
AI = "ai-sidebar@openbook.browser"; PROXY = "proxy-manager@openbook.browser"
REPLY = "Synthetic mock reply for the keyboard accessibility run."
QUESTION = "Summarise the synthetic page."

class Mock:
    mode = "complete"       # complete | one-frame | slow | http500
    requests = []
mock = Mock()
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def _empty(self, code):
        self.send_response(code); self.send_header("Content-Length", "0"); self.end_headers()
    def do_GET(self): mock.requests.append(("GET", self.path, mock.mode)); self._empty(404)
    def do_OPTIONS(self): self._empty(204)
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        mode = mock.mode
        mock.requests.append(("POST", self.path, mode, time.time()))
        if self.path != "/api/chat": return self._empty(404)
        if mode == "http500":
            body = b'{"error":"synthetic failure"}'
            self.send_response(500); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body); return
        self.send_response(200); self.send_header("Content-Type", "application/x-ndjson")
        self.send_header("Connection", "close"); self.end_headers()
        frames = fx.ollama_stream(REPLY, "mock-model")
        try:
            if mode == "one-frame":
                self.wfile.write(frames[0]); self.wfile.flush()         # then the connection just ends
            elif mode == "slow":
                for fr in frames[:-1]:
                    self.wfile.write(fr); self.wfile.flush(); time.sleep(4)
                self.wfile.write(frames[-1]); self.wfile.flush()
            else:
                for fr in frames:
                    self.wfile.write(fr); self.wfile.flush(); time.sleep(0.15)
        except OSError:
            mock.requests.append(("client-closed", mode, time.time()))
        self.close_connection = True
class Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
srv = Srv(("127.0.0.1", 0), H); PORT = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
BASE = f"http://127.0.0.1:{PORT}"

PROMPT = """
const w = Services.wm.getMostRecentWindow('navigator:browser');
const panel = w.PopupNotifications.panel, n = panel.firstElementChild;
const r = {open: panel.state === 'open' && !!n};
if (r.open) {
  r.popupid = n.getAttribute('popupid'); r.primary = n.getAttribute('buttonlabel'); r.primary_accesskey = n.getAttribute('buttonaccesskey');
  r.secondary = n.getAttribute('secondarybuttonlabel'); r.secondary_accesskey = n.getAttribute('secondarybuttonaccesskey');
  const fe = w.document.activeElement; r.chrome_focus = fe ? fe.localName + '#' + fe.id + '.' + fe.className : null;
  r.focus_inside_prompt = !!(fe && panel.contains(fe));
  if (arguments[0] === 'allow') n.button.click();
}
arguments[arguments.length - 1](r);
"""
R = {"steps": {}, "errors": {}, "mock": BASE}
def step(name):
    def deco(fn):
        try:
            R["steps"][name] = fn() or {}
        except Exception as e:
            R["steps"][name] = {"INCOMPLETE": str(e)[:300]}
            R["errors"][name] = traceback.format_exc()[-1500:]
            print("STEP FAILED", name, e, file=sys.stderr)
        return fn
    return deco
def brief(f):
    return {k: f.get(k) for k in ("tag", "id", "role", "name", "focusVisible", "outline", "disabled", "inViewport")}
def order(seq): return [brief(f) for f in seq]
def state(s):
    return {"status": s.text("#status"), "data_state": s.attr("#status", "data-state"), "output": s.text("#output"),
            "stop_visible": s.visible("#stop"), "copy_visible": s.visible("#copy-response"), "focus": brief(s.focus())}
def wait_state(s, pred, timeout):
    return s.wait(lambda: pred(s.attr("#status", "data-state") or ""), timeout, interval=0.1)

s = Session(os.environ.get("OB_INSTALL", "/mnt/openbook"), "/mnt/home/profile-ai", OUT).start()
try:
    @step("welcome-start-browsing")
    def _():
        d = {}
        h = s.find_tab("welcome.html", 45)
        if not h:
            s.open_tab(s.ext_url(PROXY, "welcome.html")); time.sleep(1); d["welcome_opened_by"] = "the harness"
        d["first_tab"] = brief(s.key("Tab", step="welcome: Tab"))
        n = len(s.handles())
        s._press(["Enter"]); s.log.append({"step": "welcome: Enter on Start Browsing", "key": "Enter"})
        s.wait(lambda: len(s.handles()) < n, 20)
        d["welcome_closed"] = len(s.handles()) < n
        s.switch(s.handles()[0])
        return d

    tabs = {}
    @step("sidebar-off-state")
    def _():
        d = {"how": "sidebar.html opened as a tab by the harness (the docked sidebar document is not reachable from Marionette's content context)"}
        tabs["panel"] = s.open_tab(s.ext_url(AI, "sidebar.html"))
        time.sleep(1); s.watch()
        d["title"] = s.js("return document.title")
        d["controls"] = s.controls(); d["live"] = s.live()
        d["tab_order"] = order(s.tab_cycle(step="sidebar(off): Tab"))
        s.shot("20-sidebar-off-focus-open-settings")
        before = set(s.handles())
        s.key("Enter", step="sidebar(off): Enter on Open settings")
        s.wait(lambda: len(set(s.handles()) - before) > 0, 15)
        new = list(set(s.handles()) - before)
        d["settings_opened"] = bool(new)
        tabs["settings"] = new[0] if new else None
        return d

    @step("settings-opt-in")
    def _():
        d = {}
        if not tabs.get("settings"):
            tabs["settings"] = s.open_tab(s.ext_url(AI, "settings.html")); d["opened_by_harness"] = True
        s.switch(tabs["settings"])
        s.wait(lambda: s.js("return document.readyState") == "complete", 15); time.sleep(1)
        s.watch()
        d["title"] = s.js("return document.title")
        d["focus_on_load"] = brief(s.focus())
        d["controls_initial"] = s.controls(); d["live_initial"] = s.live()
        d["tab_order_initial"] = order(s.tab_cycle(step="settings: Tab"))
        s.shot("21-settings-initial")
        # enable with no provider: refused?
        s.tab_to("enabled", step="settings: back to Enable")
        s.key("Space", step="settings: Space on Enable (no provider)"); time.sleep(1.5)
        d["enable_without_provider"] = {"checked": s.prop("#enabled", "checked"), "status": s.text("#status"),
                                        "active_line": s.text("#active-line"), "focus": brief(s.focus()), "changes": s.drain()}
        s.shot("22-settings-enable-refused")
        # provider by arrow key
        s.tab_to("provider", step="settings")
        s.key("Down", step="settings: Down selects provider")
        d["provider_value"] = s.prop("#provider", "value")
        d["after_provider"] = {"changes": s.drain(), "controls": [c for c in s.controls() if not c["hidden"]]}
        s.tab_to("model", step="settings"); s.key("Control", "a", step="settings"); s.type("mock-model", step="settings: model")
        s.tab_to("base-url", step="settings"); s.key("Control", "a", step="settings"); s.type(BASE, step="settings: base URL")
        d["base_url_focus"] = brief(s.focus())
        # enable without the acknowledgement
        s.tab_to("enabled", step="settings: back to Enable")
        s.key("Space", step="settings: Space on Enable (no acknowledgement)"); time.sleep(1.5)
        d["enable_without_ack"] = {"checked": s.prop("#enabled", "checked"), "status": s.text("#status"),
                                   "prompt": s.chrome(PROMPT, [None]), "focus": brief(s.focus()), "changes": s.drain()}
        s.shot("23-settings-ack-required")
        s.tab_to("ack-egress", step="settings: to acknowledgement")
        d["ack_focus"] = brief(s.focus())
        s.key("Space", step="settings: Space ticks acknowledgement")
        d["ack_checked"] = s.prop("#ack-egress", "checked")
        s.tab_to("enabled", step="settings: back to Enable")
        if s.prop("#enabled", "checked"):
            s.key("Space", step="settings: Space un-ticks Enable"); time.sleep(1)
        s.key("Space", step="settings: Space on Enable (acknowledged)")
        pr = s.wait(lambda: (lambda r: r if r.get("open") else None)(s.chrome(PROMPT, [None])), 20) or {}
        d["permission_prompt"] = pr
        s.chrome_shot("24-permission-doorhanger")
        time.sleep(1.5)
        # keyboard attempt on Firefox's own doorhanger: its access key (Alt+<key>) in the chrome window
        how = "none"
        if pr.get("open") and pr.get("primary_accesskey"):
            s._press(["Alt", pr["primary_accesskey"].lower()], context="chrome"); time.sleep(1.5)
            if not (s.chrome(PROMPT, [None]) or {}).get("open"):
                how = f"keyboard: Alt+{pr['primary_accesskey']} (the doorhanger's access key)"
        if how == "none" and (s.chrome(PROMPT, [None]) or {}).get("open"):
            s._press(["Enter"], context="chrome"); time.sleep(1.5)
            if not (s.chrome(PROMPT, [None]) or {}).get("open"):
                how = "keyboard: Enter in the chrome window"
        if how == "none" and (s.chrome(PROMPT, [None]) or {}).get("open"):
            s.chrome(PROMPT, ["allow"]); how = "SCRIPT CLICK on Allow (keyboard attempts did not dismiss it in this headless run)"
        d["prompt_answered_by"] = how
        s.wait(lambda: s.prop("#enabled", "checked") is True and "on" in (s.text("#active-line") or "").lower(), 15)
        time.sleep(1)
        d["enabled"] = {"checked": s.prop("#enabled", "checked"), "status": s.text("#status"), "active_line": s.text("#active-line"),
                        "focus": brief(s.focus()), "changes": s.drain(), "live": s.live()}
        s.shot("25-settings-enabled")
        return d

    @step("sidebar-composer")
    def _():
        d = {}
        s.switch(tabs["panel"])
        s.wait(lambda: s.visible("#composer"), 15)
        d["composer_visible"] = s.visible("#composer")
        d["focus_after_enable"] = brief(s.focus())
        d["changes_on_enable"] = s.drain()
        d["provider_label"] = s.text("#provider-label")
        d["controls"] = [c for c in s.controls() if not c["hidden"]]
        d["live"] = s.live()
        d["tab_order"] = order(s.tab_cycle(step="sidebar: Tab"))
        # Ask with no question
        s.tab_to("ask", step="sidebar"); s.key("Enter", step="sidebar: Enter on Ask (empty)"); time.sleep(1)
        d["empty_question"] = {**state(s), "changes": s.drain()}
        return d

    def ask(label):
        s.tab_to("question", step=f"{label}: to question")
        s.key("Control", "a", step=label); s.type(QUESTION, step=f"{label}: question typed")
        s.tab_to("ask", step=f"{label}: to Ask")
        s.drain()
        s._press(["Enter"]); s.log.append({"step": f"{label}: Enter on Ask", "key": "Enter"})

    @step("completion")
    def _():
        mock.mode = "complete"; d = {}
        ask("completion")
        wait_state(s, lambda st: st == "streaming", 5)
        d["while_streaming"] = state(s)
        wait_state(s, lambda st: st not in ("", "streaming"), 30); time.sleep(0.5)
        d["end"] = state(s); d["changes"] = s.drain()
        s.shot("26-sidebar-complete")
        # copy -> confirmation dialog
        s.tab_to("copy-response", step="completion: to Copy")
        s.key("Enter", step="completion: Enter on Copy"); time.sleep(0.6)
        d["dialog_open"] = {"visible": s.visible("#action-confirm-overlay"), "focus": brief(s.focus()),
                            "summary": s.text("#action-confirm-summary"),
                            "dialog_role": s.js("const d = document.querySelector('.action-confirm-dialog'); return d.getAttribute('role')")}
        s.shot("27-sidebar-confirm-dialog")
        trap = [brief(s.key("Tab", step="dialog: Tab")) for _ in range(3)] + [brief(s.key("Shift", "Tab", step="dialog: Shift+Tab")) for _ in range(2)]
        d["dialog_tab_trap"] = trap
        s.key("Escape", step="dialog: Escape"); time.sleep(0.5)
        d["after_escape"] = {"visible": s.visible("#action-confirm-overlay"), **state(s)}
        s.key("Enter", step="completion: Enter on Copy again"); time.sleep(0.6)
        s.tab_to("action-approve", step="dialog: to Allow")
        s.key("Enter", step="dialog: Enter on Allow"); time.sleep(1)
        d["after_allow"] = {"visible": s.visible("#action-confirm-overlay"), **state(s)}
        d["dialog_changes"] = s.drain()
        return d

    @step("interruption")
    def _():
        mock.mode = "one-frame"; d = {}
        ask("interruption")
        wait_state(s, lambda st: st not in ("", "streaming", "complete"), 30); time.sleep(0.5)
        d["end"] = state(s); d["changes"] = s.drain()
        s.shot("28-sidebar-interrupted")
        return d

    @step("cancellation")
    def _():
        mock.mode = "slow"; d = {}
        ask("cancellation")
        wait_state(s, lambda st: st == "streaming", 5); time.sleep(1.5)
        d["while_streaming"] = state(s)
        d["stop_reached"] = order(s.tab_to("stop", step="cancellation: Tab to Stop"))
        s.shot("29-sidebar-streaming-focus-stop")
        s.key("Enter", step="cancellation: Enter on Stop"); time.sleep(0.8)
        d["end"] = state(s); d["changes"] = s.drain()
        s.shot("30-sidebar-cancelled")
        time.sleep(5)
        d["five_seconds_later"] = state(s)
        return d

    @step("cancellation-escape")
    def _():
        mock.mode = "slow"; d = {}
        ask("cancel-esc")
        wait_state(s, lambda st: st == "streaming", 5); time.sleep(1)
        s.key("Escape", step="cancel-esc: Escape while streaming (focus on Ask)"); time.sleep(0.8)
        d["after_escape"] = state(s)
        if d["after_escape"]["data_state"] == "streaming":
            s.tab_to("stop", step="cancel-esc: Tab to Stop"); s.key("Space", step="cancel-esc: Space on Stop"); time.sleep(0.8)
            d["after_space_on_stop"] = state(s)
        d["changes"] = s.drain()
        return d

    @step("provider-error-and-recovery")
    def _():
        mock.mode = "http500"; d = {}
        ask("error")
        wait_state(s, lambda st: st not in ("", "streaming"), 30); time.sleep(0.5)
        d["error"] = state(s); d["changes"] = s.drain()
        s.shot("31-sidebar-error")
        mock.mode = "complete"
        s.tab_to("ask", step="error: to Ask"); s.drain()
        s.key("Enter", step="recovery: Enter on Ask")
        wait_state(s, lambda st: st == "complete", 30); time.sleep(0.5)
        d["recovered"] = state(s); d["recovery_changes"] = s.drain()
        return d

    @step("turn-off-while-focused")
    def _():
        d = {}
        s.switch(tabs["settings"]); s.drain()
        s.tab_to("enabled", step="settings: to Enable")
        s.key("Space", step="settings: Space un-ticks Enable"); time.sleep(2)
        d["settings"] = {"checked": s.prop("#enabled", "checked"), "status": s.text("#status"), "active_line": s.text("#active-line"),
                         "focus": brief(s.focus()), "changes": s.drain()}
        s.switch(tabs["panel"]); time.sleep(1)
        d["panel"] = {"notice_visible": s.visible("#disabled-notice"), "composer_visible": s.visible("#composer"),
                      "focus": brief(s.focus()), "changes": s.drain()}
        s.shot("32-sidebar-off-again")
        return d

    @step("docked-sidebar-reachability")
    def _():
        return s.chrome("""
          const w = Services.wm.getMostRecentWindow('navigator:browser');
          const SC = w.SidebarController;
          const ids = SC.sidebars ? Array.from(SC.sidebars.keys()) : [];
          const id = ids.find(i => i.includes('ai-sidebar')) || null;
          const info = id ? SC.sidebars.get(id) : null;
          arguments[arguments.length - 1]({registered: !!id, id, title: info && (info.title || info.label), isOpen: SC.isOpen,
            keyboard_shortcut_for_sidebar_toggle: (w.document.getElementById('toggleSidebarKb') || {getAttribute(){return null}}).getAttribute('key'),
            view_menu_item: !!w.document.getElementById('menu_sidebar-' + id) || !!w.document.querySelector('[sidebarurl*="sidebar.html"],#' + CSS.escape(id || 'x'))});""")
finally:
    try:
        s.quit()
    finally:
        R["loaded_from_source"] = getattr(s, "loaded_from_source", []); R["keylog"] = s.log; R["mock_requests"] = mock.requests
        (OUT / "ai-run.json").write_text(json.dumps(R, indent=1, default=str))
