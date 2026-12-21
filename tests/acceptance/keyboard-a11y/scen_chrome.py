#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Real chrome entry points by keyboard: the proxy toolbar popup and the docked assistant sidebar."""
import os, sys, json, time, traceback
from pathlib import Path
sys.path.insert(0, os.path.dirname(__file__))
from kbd import Session
OUT = Path(os.environ["OB_OUT"]); OUT.mkdir(parents=True, exist_ok=True)
CF = r"""
const w = Services.wm.getMostRecentWindow('navigator:browser');
let fe = w.document.activeElement; let sr = 0;
while (fe && fe.shadowRoot && fe.shadowRoot.activeElement && sr++ < 5) fe = fe.shadowRoot.activeElement;
const panel = w.document.querySelector('panel.webextension-popup-browser, #customizationui-widget-panel, panel[viewId]');
const pops = Array.from(w.document.querySelectorAll('panel')).filter(p => p.state === 'open').map(p => p.id);
arguments[arguments.length - 1]({el: fe ? fe.localName : null, id: fe ? fe.id : null,
  label: fe ? (fe.getAttribute('label') || fe.getAttribute('aria-label') || fe.getAttribute('tooltiptext') || fe.getAttribute('title') || (fe.textContent || '').trim().slice(0, 60)) : null,
  view: fe ? fe.getAttribute('view') : null,
  open_panels: pops, sidebar_open: !!(w.SidebarController && w.SidebarController.isOpen),
  sidebar_current: w.SidebarController ? w.SidebarController.currentID : null,
  selected_url: w.gBrowser.selectedBrowser.currentURI.spec.replace(/moz-extension:\/\/[^/]+/, 'moz-extension://<id>')});
"""
# Read-only frame script: what has focus inside a remote extension document (popup / sidebar)?
INNER = """
const w = Services.wm.getMostRecentWindow('navigator:browser');
const done = arguments[arguments.length - 1];
let br = null;
if (arguments[0] === 'popup') {
  br = w.document.querySelector('.webextension-popup-browser');
} else {
  const sb = w.document.getElementById('sidebar');
  const d = sb && sb.contentDocument;
  br = d && d.getElementById('webext-panels-browser');
}
if (!br) { done({found: false}); return; }
const code = `(${function () {
  const d = content.document, e = d.activeElement;
  const cs = e ? content.getComputedStyle(e) : null;
  let fv = null; try { fv = e.matches(':focus-visible'); } catch (x) {}
  const acc = Cc['@mozilla.org/accessibilityService;1'].getService(Ci.nsIAccessibilityService);
  let role = null, name = null;
  try { const a = acc.getAccessibleFor(e); role = acc.getStringRole(a.role); name = a.name; } catch (x) {}
  sendAsyncMessage('ob-a11y-focus', {url: d.documentURI.replace(/moz-extension:\\/\\/[^/]+/, 'moz-extension://<id>'),
    tag: e ? e.localName : null, id: e ? e.id : null, role, name, focusVisible: fv, hasFocus: d.hasFocus(),
    outline: cs ? cs.outlineStyle + ' ' + cs.outlineWidth : null,
    status: (d.getElementById('status-text') || d.getElementById('status') || {}).textContent || null,
    notice: !!(d.getElementById('disabled-notice') && !d.getElementById('disabled-notice').hidden)});
}})()`;
const mm = br.messageManager;
const t = w.setTimeout(() => done({found: true, timeout: true}), 5000);
mm.addMessageListener('ob-a11y-focus', function l(m) { mm.removeMessageListener('ob-a11y-focus', l); w.clearTimeout(t); done({found: true, ...m.data}); });
mm.loadFrameScript('data:,' + encodeURIComponent(code), false);
"""
PROMPT_OPEN = """
const w = Services.wm.getMostRecentWindow('navigator:browser');
const panel = w.PopupNotifications.panel, n = panel.firstElementChild;
arguments[arguments.length - 1](panel.state === 'open' && n ? n.getAttribute('popupid') : null);
"""
R = {"steps": {}, "errors": {}}
s = Session(os.environ.get("OB_INSTALL", "/mnt/openbook"), "/mnt/home/profile-chrome", OUT).start()
def ck(*keys, settle=0.5):
    s._press(list(keys), context="chrome"); time.sleep(settle)
    f = s.chrome(CF); s.log.append({"step": "chrome", "key": "+".join(keys), "focus": f}); return f
try:
    h = s.find_tab("welcome.html", 45)
    if not h:
        s.open_tab(s.ext_url("proxy-manager@openbook.browser", "welcome.html")); time.sleep(1)
    s.key("Tab"); s._press(["Enter"]); time.sleep(3); s.switch(s.handles()[0])
    try:
        d = {"start": s.chrome(CF)}
        seq = [ck("Control", "l")]          # address bar: a known keyboard anchor in the toolbar
        target = None
        for _ in range(14):
            f = ck("Tab"); seq.append(f)
            if "proxy-manager" in (f.get("id") or ""):
                target = f; break
        d["toolbar_tab_sequence"] = seq; d["proxy_button_focused"] = target
        if target:
            d["after_enter"] = ck("Enter", settle=2.5)
            d["popup_inner_initial"] = s.chrome(INNER, ["popup"])
            inner = []
            for _ in range(11):
                ck("Tab", settle=0.3); inner.append(s.chrome(INNER, ["popup"]))
            d["popup_inner_tab_order"] = inner
            s.chrome_shot("40-toolbar-popup")
            d["after_escape"] = ck("Escape", settle=1.0)
        R["steps"]["toolbar-popup"] = d
    except Exception as e:
        R["errors"]["toolbar-popup"] = traceback.format_exc()[-1500:]
    try:
        d = {}
        d["toggle_launcher"] = ck("Control", "Alt", "z", settle=1.5)     # Firefox's "Show sidebar" shortcut
        seq = [ck("Control", "l")]
        hit = None
        for _ in range(6):                      # Tab to the sidebar launcher (first tool button)
            f = ck("Tab"); seq.append(f)
            if f.get("id") == "main-button":
                break
        for _ in range(10):                     # the launcher is one tab stop: arrows move between tools
            if "Assistant" in (f.get("label") or ""):
                hit = f; break
            f = ck("Down"); seq.append(f)
        d["sequence"] = seq; d["assistant_tool_focused"] = hit
        if hit:
            d["after_enter"] = ck("Enter", settle=3)
            d["sidebar_inner"] = s.chrome(INNER, ["sidebar"])
            inner = []
            for _ in range(4):
                f = ck("Tab", settle=0.5); inner.append({"chrome": {k: f.get(k) for k in ("el", "id", "label")}, "inner": s.chrome(INNER, ["sidebar"])})
            d["tab_sequence_after_open"] = inner
            d["enter_on_focused"] = None
            if inner and any((x["inner"] or {}).get("id") == "open-settings" for x in inner):
                # go back to it if we tabbed past, then press Enter: settings must open in a tab
                n0 = len(s.handles())
                while (s.chrome(INNER, ["sidebar"]) or {}).get("id") != "open-settings":
                    ck("Shift", "Tab", settle=0.4)
                    if len(s.log) > 400: break
                ck("Enter", settle=3)
                d["enter_on_focused"] = {"tabs_before": n0, "tabs_after": len(s.handles()), "chrome": s.chrome(CF)}
            s.chrome_shot("41-docked-sidebar")
            if (d.get("enter_on_focused") or {}).get("chrome", {}).get("selected_url", "").endswith("settings.html"):
                # Opt in from the settings tab (keyboard), with the docked sidebar still showing the
                # off notice whose button was the last thing focused in it. The sidebar swaps its
                # sections when the setting lands: focus must stay in the settings tab.
                sw = {}
                s.switch(s.handles()[0])
                s.tab_to("provider", step="settings"); s.key("Down", step="settings: provider")
                s.tab_to("model", step="settings"); s.type("mock-model", step="settings: model")
                s.tab_to("base-url", step="settings"); s.key("Control", "a", step="settings"); s.type("http://127.0.0.1:11434", step="settings: base URL")
                s.tab_to("ack-egress", step="settings"); s.key("Space", step="settings: acknowledge")
                s.tab_to("enabled", step="settings"); s.key("Space", step="settings: enable")
                opened = s.wait(lambda: "addon-webext-permissions" in json.dumps(s.chrome(PROMPT_OPEN)), 20)
                time.sleep(1.5)
                s._press(["Alt", "a"], context="chrome"); time.sleep(3)
                sw["prompt_seen"] = bool(opened)
                sw["settings_says"] = s.text("#active-line")
                sw["chrome_focus_after_on"] = s.chrome(CF)
                sw["settings_focus_after_on"] = {k: s.focus().get(k) for k in ("tag", "id", "focusVisible")}
                sw["sidebar_after_on"] = s.chrome(INNER, ["sidebar"])
                s.key("Space", step="settings: disable"); time.sleep(3)
                sw["chrome_focus_after_off"] = s.chrome(CF)
                sw["settings_focus_after_off"] = {k: s.focus().get(k) for k in ("tag", "id", "focusVisible")}
                sw["sidebar_after_off"] = s.chrome(INNER, ["sidebar"])
                d["docked_switch_over"] = sw
        R["steps"]["docked-sidebar"] = d
    except Exception as e:
        R["errors"]["docked-sidebar"] = traceback.format_exc()[-1500:]
finally:
    try: s.quit()
    finally:
        R["keylog"] = s.log; R["loaded_from_source"] = getattr(s, "loaded_from_source", [])
        (OUT / "chrome-run.json").write_text(json.dumps(R, indent=1, default=str))
        print(json.dumps({k: v for k, v in R.items() if k != "keylog"}, indent=0, default=str)[:9000])
