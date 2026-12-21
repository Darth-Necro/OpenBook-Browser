#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Welcome flow + proxy controls, keyboard only, built candidate."""
import os, sys, json, time, tempfile, traceback
from pathlib import Path
sys.path.insert(0, os.path.dirname(__file__))
from kbd import Session, REPO
import local_fixtures as fx

OUT = Path(os.environ["OB_OUT"]); OUT.mkdir(parents=True, exist_ok=True)
PROXY = "proxy-manager@openbook.browser"
SUFFIX = "obfixture.test"
TRUST_CA = """
const db = Cc["@mozilla.org/security/x509certdb;1"].getService(Ci.nsIX509CertDB);
db.addCertFromBase64(arguments[0], "CT,,");
arguments[arguments.length - 1](true);
"""
SELECTED = """
const w = Services.wm.getMostRecentWindow('navigator:browser');
const fe = w.document.activeElement;
arguments[arguments.length - 1]({selected_url: w.gBrowser.selectedBrowser.currentURI.spec.replace(/moz-extension:\\/\\/[^/]+/, 'moz-extension://<id>'),
  tabs: w.gBrowser.tabs.length, chrome_focus: fe ? (fe.localName + '#' + fe.id) : null,
  focused_is_content_browser: fe === w.gBrowser.selectedBrowser});
"""
R = {"steps": {}, "errors": {}}
def ring(s):
    """Computed focus ring of the focused element and its contrast-relevant colours."""
    return s.js("""const e = document.activeElement, cs = getComputedStyle(e), b = getComputedStyle(document.body);
      return {id: e.id, outline: cs.outlineStyle + ' ' + cs.outlineWidth + ' ' + cs.outlineColor, offset: cs.outlineOffset,
              control_bg: cs.backgroundColor, page_bg: b.backgroundColor};""")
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
def order(seq):
    return [brief(f) for f in seq]
def region(s, sel):
    return {"text": s.text(sel), "role": s.attr(sel, "role"), "aria_live": s.attr(sel, "aria-live"), "visible": s.visible(sel)}

log = fx.EventLog(str(OUT / "proxy-fixture-events.jsonl"))
# The throwaway CA's private key lives on the namespace's tmpfs (run.sh mounts it at /mnt) and
# disappears with it; it is never written to the evidence directory or the host's /tmp.
CA_PARENT = "/mnt/home" if os.path.isdir("/mnt/home") else None
ca = fx.make_throwaway_ca(Path(tempfile.mkdtemp(prefix="a11y-ca-", dir=CA_PARENT)), [f"*.{SUFFIX}"], ["127.0.0.1"])
origin = fx.OriginFixture("127.0.0.1", log, ["health"], ca["cert"], ca["key"])
socks = fx.SocksFixture("127.0.0.1", log, name_suffix=SUFFIX, target_ip="127.0.0.1",
                        allowed_ports=set(origin.ports.values())).start()
CHECK = f"https://health.{SUFFIX}:{origin.ports['health']}/health"
R["fixtures"] = {"socks_port": socks.port, "health_url": CHECK}

s = Session(os.environ.get("OB_INSTALL", "/mnt/openbook"), "/mnt/home/profile-proxy", OUT).start()
try:
    s.chrome(TRUST_CA, [ca["ca_der_b64"]])   # fixture trust only (as proxy_leak_gate.py does)

    @step("welcome-first-run")
    def _():
        d = {}
        time.sleep(4)
        d["at_start"] = s.chrome(SELECTED)
        h = s.find_tab("welcome.html", 45)
        d["welcome_tab_opened_by_product"] = bool(h)
        if not h:
            s.open_tab(s.ext_url(PROXY, "welcome.html")); time.sleep(1)
            d["welcome_opened_by"] = "the harness (after a temporary source load the first-run tab is not re-opened)"
        d["title"] = s.js("return document.title"); d["lang"] = s.js("return document.documentElement.lang")
        d["controls"] = s.controls()
        d["live_regions_before"] = s.live()
        d["focus_on_load"] = brief(s.focus())
        seq = s.tab_cycle(step="welcome: Tab from top")
        d["tab_order"] = order(seq)
        return d

    @step("welcome-configure-proxy")
    def _():
        d = {}
        s.find_tab("welcome.html", 10)
        s.tab_to("start-browsing", step="welcome: Shift+Tab back"); f1 = s.focus(); d["ring"] = ring(s); s.shot("01-welcome-focus-start-browsing")
        s.tab_to("configure-proxy", step="welcome"); f2 = s.focus(); s.shot("02-welcome-focus-configure-proxy")
        d["focus"] = order([f1, f2])
        before = set(s.handles())
        s.key("Enter", step="welcome: Enter on Configure Proxy")
        s.wait(lambda: len(set(s.handles()) - before) > 0, 15)
        d["opened_new_tab"] = len(set(s.handles()) - before)
        d["chrome_after"] = s.chrome(SELECTED)
        return d

    @step("options-keyboard")
    def _():
        d = {}
        h = s.find_tab("options.html", 20)
        assert h, "options page did not open"
        s.wait(lambda: s.text("#mode") not in (None, "", "…"), 15)
        d["title"] = s.js("return document.title")
        d["focus_on_load"] = brief(s.focus())
        d["mode_initial"] = region(s, "#mode")
        d["controls"] = s.controls()
        seq = s.tab_cycle(step="options: Tab from top")
        d["tab_order"] = order(seq)
        s.watch()
        s.shot("03-options-initial")
        # -- validation error: tick "Route through the proxy" with nothing typed, submit with Enter
        s.tab_to("enabled", step="options: to Route checkbox")
        s.key("Space", step="options: Space ticks Route")
        s.tab_to("save", step="options: to Save")
        s.key("Enter", step="options: Enter on Save (empty host)")
        time.sleep(1)
        d["validation_error"] = {"alert": region(s, "#options-error"), "focus_after": brief(s.focus()),
                                 "host_aria_invalid": s.attr("#host", "aria-invalid"),
                                 "host_describedby": s.attr("#host", "aria-describedby")}
        s.shot("04-options-validation-error")
        # -- recover: go back and fill in (Shift+Tab)
        s.tab_to("type", step="options: Shift+Tab back to type")
        d["type_value_before"] = s.prop("#type", "value")
        s.key("Down", step="options: Down on select"); d["type_value_after_down"] = s.prop("#type", "value")
        s.key("Up", step="options: Up on select"); d["type_value_after_up"] = s.prop("#type", "value")
        s.tab_to("host", step="options"); s.type("127.0.0.1", step="options: host")
        s.tab_to("port", step="options"); s.type("1", step="options: port (closed port 1 = unreachable proxy)")
        s.tab_to("checkurl", step="options"); s.type(CHECK, step="options: health URL")
        s.tab_to("save", step="options")
        mode_before = s.text("#mode")
        s.key("Enter", step="options: Enter on Save (unreachable proxy)")
        t0 = time.time(); hist = []
        while time.time() - t0 < 25:
            cur = (s.text("#mode"), s.text("#health"), s.text("#options-error"))
            if not hist or hist[-1][1:] != cur:
                hist.append((round(time.time() - t0, 1),) + cur)
            time.sleep(0.5)
        d["unreachable"] = {"mode_before": mode_before, "history_t_mode_health_error": hist,
                            "alert": region(s, "#options-error"), "mode": region(s, "#mode"),
                            "health": region(s, "#health"), "focus_after": brief(s.focus())}
        d["unreachable"]["observed_changes"] = s.drain()
        s.shot("05-options-unreachable-proxy")
        # reload shows what the page would say if it were current
        s.js("location.reload()"); time.sleep(2)
        s.wait(lambda: s.text("#mode") not in (None, "", "…"), 15)
        d["unreachable"]["after_reload"] = {"mode": s.text("#mode"), "health": s.text("#health")}
        # -- recover: correct the port
        s.tab_to("port", step="options: recover")
        s.key("Control", "a", step="options: select all in port")
        s.type(str(socks.port), step="options: working port")
        s.tab_to("save", step="options: recover")
        s.key("Enter", step="options: Enter on Save (working proxy)")
        t0 = time.time(); hist = []
        while time.time() - t0 < 40:
            cur = (s.text("#mode"), s.text("#health"), s.text("#options-error"))
            if not hist or hist[-1][1:] != cur:
                hist.append((round(time.time() - t0, 1),) + cur)
            time.sleep(0.5)
        d["recovered"] = {"history_t_mode_health_error": hist, "mode": region(s, "#mode"), "port_value": s.prop("#port", "value"),
                          "focus_after": brief(s.focus()), "save_status": region(s, "#save-status") if s.js("return !!document.getElementById('save-status')") else None,
                          "observed_changes": [c for c in s.drain() if c["kind"] == "live"]}
        s.js("location.reload()"); time.sleep(2)
        s.wait(lambda: s.text("#mode") not in (None, "", "…"), 15)
        d["recovered"]["after_reload"] = {"mode": s.text("#mode"), "health": s.text("#health")}
        s.shot("06-options-after-working-proxy")
        return d

    @step("popup-page-keyboard")
    def _():
        d = {"how": "popup.html opened as a tab by the harness (the toolbar panel's document is not reachable from Marionette's content context)"}
        s.open_tab(s.ext_url(PROXY, "popup.html"))
        s.wait(lambda: s.text("#status-text") not in (None, "", "…"), 20)
        d["title"] = s.js("return document.title")
        d["status_initial"] = {"cls": s.attr("#status", "class"), **region(s, "#status")}
        d["controls"] = s.controls()
        d["tab_order"] = order(s.tab_cycle(step="popup: Tab from top"))
        s.watch()
        def status():
            return {"cls": s.attr("#status", "class"), "text": s.text("#status-text"), "note": s.text("#status-note"),
                    "error": s.text("#form-error"), "failclosed": s.text("#ctl-failclosed")}
        def recheck_until(want, timeout):
            s.tab_to("probe", step="popup: to Re-check")
            t0 = time.time(); hist = []
            while time.time() - t0 < timeout:
                s.key("Enter", step="popup: Enter on Re-check now")
                time.sleep(2.5)
                st = status(); hist.append(st)
                if want in (st["cls"] or ""):
                    break
            return hist
        d["healthy"] = recheck_until("status-protected", 60)[-1]
        d["healthy"]["focus_after_recheck"] = brief(s.focus())
        s.shot("07-popup-protected")
        # details/summary
        s.tab_to("probe", step="popup")
        f = s.key("Shift", "Tab", step="popup: Shift+Tab to Leak controls summary")
        d["summary_focus"] = brief(f)
        s.key("Enter", step="popup: Enter opens details")
        d["details_open"] = s.js("return document.querySelector('details').open")
        # proxy loss
        socks.stop()
        d["loss"] = recheck_until("status-blocked", 60)[-1]
        d["loss"]["live"] = s.live()
        d["loss"]["focus_after"] = brief(s.focus())
        s.shot("08-popup-proxy-lost")
        socks.start()
        d["recovery"] = recheck_until("status-protected", 60)[-1]
        # invalid form: port 0
        s.tab_to("port", step="popup"); s.key("Control", "a", step="popup"); s.type("0", step="popup: port 0")
        s.key("Enter", step="popup: Enter in port field submits")
        time.sleep(1)
        d["invalid"] = {**status(), "alert": region(s, "#form-error"), "focus_after": brief(s.focus()),
                        "port_aria_invalid": s.attr("#port", "aria-invalid")}
        s.shot("09-popup-invalid-port")
        s.key("Control", "a", step="popup"); s.type(str(socks.port), step="popup: port fixed")
        s.key("Enter", step="popup: Enter submits corrected form")
        time.sleep(2)
        d["invalid_recovered"] = status()
        # normal browsing by keyboard
        s.tab_to("normal", step="popup: to Use normal browsing")
        s.shot("10-popup-focus-secondary-button")
        s.key("Enter", step="popup: Enter on Use normal browsing")
        time.sleep(2)
        d["observed_changes"] = s.drain()
        d["normal"] = {**status(), "focus_after": brief(s.focus()), "normal_button_hidden": s.prop("#normal", "hidden")}
        s.shot("11-popup-after-normal")
        return d

    @step("welcome-start-browsing")
    def _():
        d = {}
        h = s.find_tab("welcome.html", 10)
        if not h:
            s.open_tab(s.ext_url(PROXY, "welcome.html")); d["reopened_by_harness"] = True
        s.tab_to("start-browsing", step="welcome: to Start Browsing")
        d["focus_before_enter"] = brief(s.focus())
        n = len(s.handles())
        s._press(["Enter"]); s.log.append({"step": "welcome: Enter on Start Browsing", "key": "Enter"})
        s.wait(lambda: len(s.handles()) < n, 20)
        d["tab_closed"] = len(s.handles()) < n
        s.switch(s.handles()[0])
        d["chrome_after_close"] = s.chrome(SELECTED)
        return d

    @step("toolbar-keyboard-reachability")
    def _():
        # chrome: is the proxy toolbar button keyboard-focusable and named?
        return s.chrome("""
          const w = Services.wm.getMostRecentWindow('navigator:browser');
          const out = [];
          for (const id of ['proxy-manager_openbook_browser-browser-action', 'ai-sidebar_openbook_browser-sidebar-action', 'sidebar-button']) {
            const b = w.document.getElementById(id) || w.document.querySelector('[data-extensionid="' + id + '"]');
            if (!b) { out.push({id, present: false}); continue; }
            const btn = b.querySelector('.unified-extensions-item-action-button') || b;
            out.push({id, present: true, label: btn.getAttribute('label'), tooltip: btn.getAttribute('tooltiptext'),
                      area: w.CustomizableUI.getPlacementOfWidget(id)?.area || null, hidden: b.hidden,
                      keyboardNavigable: w.getComputedStyle(btn).getPropertyValue('-moz-user-focus')});
          }
          arguments[arguments.length - 1](out);""")
finally:
    try:
        s.quit()
    finally:
        R["keylog"] = s.log; R["loaded_from_source"] = getattr(s, "loaded_from_source", [])
        (OUT / "proxy-run.json").write_text(json.dumps(R, indent=1, default=str))
        print(json.dumps({k: v for k, v in R.items() if k != "keylog"}, indent=1, default=str))
