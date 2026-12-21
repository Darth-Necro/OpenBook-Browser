#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Keyboard-only driver for the built OpenBook candidate (Marionette).

Runs INSIDE a loopback-only network namespace (see run.sh). All input reaching
the pages is WebDriver key actions (Tab, Shift+Tab, Enter, Space, arrows,
Escape, typed characters). Reads (focus, role, name, styles) are script reads.
"""
import json, os, subprocess, sys, time, base64
from pathlib import Path

REPO = Path(os.environ.get("OB_REPO") or Path(__file__).resolve().parents[3])
sys.path.insert(0, str(REPO / "tests" / "acceptance"))
from marionette_probe import Marionette, MarionetteError  # noqa: E402

EK = "element-6066-11e4-a52e-4f735466cecf"
KEYS = {"Tab": "\ue004", "Enter": "\ue007", "Space": " ", "Escape": "\ue00c", "Shift": "\ue008",
        "Down": "\ue015", "Up": "\ue013", "Left": "\ue012", "Right": "\ue014", "F6": "\ue036",
        "Control": "\ue009", "Alt": "\ue00a", "Home": "\ue011", "End": "\ue010"}

FOCUS_JS = r"""
const e = document.activeElement;
if (!e) return null;
const cs = getComputedStyle(e);
let fv = null; try { fv = e.matches(':focus-visible'); } catch (x) {}
const lab = (e.labels && e.labels.length) ? Array.from(e.labels).map(l => l.textContent.replace(/\s+/g,' ').trim()).join(' | ') : null;
const r = e.getBoundingClientRect();
return {tag: e.tagName.toLowerCase(), id: e.id || null, type: e.getAttribute('type'),
  text: (e.tagName === 'BODY' || e.tagName === 'HTML') ? null : (e.textContent || '').replace(/\s+/g,' ').trim().slice(0, 80),
  label: lab, ariaLabel: e.getAttribute('aria-label'), ariaLabelledby: e.getAttribute('aria-labelledby'),
  ariaDescribedby: e.getAttribute('aria-describedby'), disabled: !!e.disabled,
  focusVisible: fv, outline: cs.outlineStyle + ' ' + cs.outlineWidth + ' ' + cs.outlineColor,
  outlineOffset: cs.outlineOffset, boxShadow: cs.boxShadow, bg: cs.backgroundColor, color: cs.color,
  inViewport: r.top >= 0 && r.bottom <= innerHeight + 1, url: document.documentURI.replace(/^moz-extension:\/\/[^/]+/, 'moz-extension://<id>')};
"""

CONTROLS_JS = r"""
const sel = 'a[href],button,input,select,textarea,summary,[tabindex],[role=button],[contenteditable]';
const out = [];
for (const e of document.querySelectorAll(sel)) {
  let hidden = false;
  for (let n = e; n && n.nodeType === 1; n = n.parentElement) { if (n.hidden) hidden = true; }
  const rendered = e.getClientRects().length > 0;
  out.push({tag: e.tagName.toLowerCase(), id: e.id || null, type: e.getAttribute('type'), hidden: hidden || !rendered,
            disabled: !!e.disabled, tabindex: e.getAttribute('tabindex')});
}
return out;
"""

LIVE_JS = r"""
const out = [];
for (const e of document.querySelectorAll('[aria-live],[role=status],[role=alert],[role=alertdialog],[role=log]')) {
  let hidden = false;
  for (let n = e; n && n.nodeType === 1; n = n.parentElement) { if (n.hidden) hidden = true; }
  out.push({id: e.id || null, role: e.getAttribute('role'), ariaLive: e.getAttribute('aria-live'),
            ariaAtomic: e.getAttribute('aria-atomic'), ariaBusy: e.getAttribute('aria-busy'), hidden,
            text: (e.textContent || '').replace(/\s+/g,' ').trim().slice(0, 300)});
}
return out;
"""


WATCH_JS = r"""
if (!window.__a11y) {
  const log = window.__a11y = [];
  const t0 = performance.now();
  const desc = e => e ? (e.tagName.toLowerCase() + (e.id ? '#' + e.id : '')) : null;
  const liveOf = n => { for (let e = n && (n.nodeType === 1 ? n : n.parentElement); e; e = e.parentElement) {
      if (e.hasAttribute('aria-live') || ['status','alert','log'].includes(e.getAttribute('role'))) return e; } return null; };
  new MutationObserver(recs => {
    const seen = new Set();
    for (const r of recs) {
      if (r.type === 'attributes') {
        log.push({t: Math.round(performance.now() - t0), kind: 'attr', el: desc(r.target), attr: r.attributeName,
                  value: r.target.getAttribute(r.attributeName)});
        continue;
      }
      const l = liveOf(r.target);
      if (l && !seen.has(l)) { seen.add(l);
        const own = recs.filter(x => x.type === 'childList' && x.target === l);
        const added = own.reduce((n, x) => n + x.addedNodes.length, 0), removed = own.reduce((n, x) => n + x.removedNodes.length, 0);
        const newText = own.flatMap(x => Array.from(x.addedNodes)).map(n => n.textContent).join('').slice(0, 80);
        let hidden = false; for (let n = l; n; n = n.parentElement) if (n.hidden) hidden = true;
        log.push({t: Math.round(performance.now() - t0), kind: 'live', el: desc(l), role: l.getAttribute('role'),
                  ariaLive: l.getAttribute('aria-live'), hidden, nodes_added: added, nodes_removed: removed, added_text: newText, text: l.textContent.replace(/\s+/g, ' ').trim().slice(0, 200)});
      }
    }
  }).observe(document.documentElement, {subtree: true, childList: true, characterData: true, attributes: true,
                                         attributeFilter: ['hidden', 'disabled', 'data-state', 'aria-busy', 'aria-invalid', 'open', 'class']});
  document.addEventListener('focusin', e => log.push({t: Math.round(performance.now() - t0), kind: 'focusin', el: desc(e.target)}), true);
  document.addEventListener('focusout', e => log.push({t: Math.round(performance.now() - t0), kind: 'focusout', el: desc(e.target), to: desc(e.relatedTarget)}), true);
}
return true;
"""


class Session:
    def __init__(self, install, profile, out, uid=65534):
        self.install, self.profile, self.out, self.uid = install, profile, Path(out), uid
        self.m = Marionette(timeout=120)
        self.proc = None
        self.log = []          # every key press and what focus it produced
        self.shots = 0

    def start(self, urls=("about:blank",)):
        os.makedirs(self.profile, exist_ok=True)
        with open(os.path.join(self.profile, "user.js"), "a") as f:
            f.write('user_pref("marionette.port", 2828);\nuser_pref("remote.prefs.recommended", false);\n')
        home = os.path.dirname(self.profile)
        subprocess.run(["chown", "-R", f"{self.uid}:{self.uid}", home], check=True)
        env = {"HOME": home, "PATH": "/usr/bin:/bin", "MOZ_MARIONETTE": "1", "MOZ_HEADLESS": "1",
               "MOZ_REMOTE_ALLOW_SYSTEM_ACCESS": "1", "MOZ_HEADLESS_WIDTH": "1280", "MOZ_HEADLESS_HEIGHT": "900",
               "TMPDIR": home, "LANG": "C.UTF-8"}
        self.logf = open(self.out / "browser.log", "ab")
        self.proc = subprocess.Popen(
            ["setpriv", f"--reuid={self.uid}", f"--regid={self.uid}", "--clear-groups", "--inh-caps=-all",
             f"{self.install}/openbook", "-marionette", "-headless", "-no-remote", "-profile", self.profile, *urls],
            env=env, cwd=home, stdout=self.logf, stderr=subprocess.STDOUT)
        self.m.connect(time.time() + 180, alive=lambda: self.proc.poll() is None)
        self.m.command("WebDriver:NewSession", {"capabilities": {}})
        self.m.command("WebDriver:SetTimeouts", {"script": 120000, "pageLoad": 15000, "implicit": 0})
        self.loaded_from_source = self.install_source_extensions()
        return self

    def install_source_extensions(self):
        """OB_EXT (optional): a directory holding built extension directories. Each is loaded
        as a TEMPORARY add-on in this throwaway profile, replacing the packaged copy with the
        same id for this run only (the developer path of about:debugging; nothing in the
        install root changes). Used to re-check a source fix against an existing binary."""
        root = os.environ.get("OB_EXT")
        done = []
        if not root:
            return done
        for name in sorted(os.listdir(root)):
            path = os.path.join(root, name)
            if os.path.isfile(os.path.join(path, "manifest.json")):
                r = self._v(self.m.command("Addon:Install", {"path": path, "temporary": True}))
                done.append({"dir": name, "id": r})
        time.sleep(3)
        return done

    def quit(self):
        try:
            self.m.command("Marionette:Quit", {"flags": ["eForceQuit"]})
        except Exception:
            pass
        try:
            self.m.close()
        except Exception:
            pass
        if self.proc:
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    # -- raw protocol ----------------------------------------------------
    @staticmethod
    def _v(res):
        return res["value"] if isinstance(res, dict) and "value" in res and len(res) == 1 else res

    def chrome(self, script, args=None, asynchronous=True):
        self.m.command("Marionette:SetContext", {"value": "chrome"})
        try:
            return self._v(self.m.command(
                "WebDriver:ExecuteAsyncScript" if asynchronous else "WebDriver:ExecuteScript",
                {"script": script, "args": args or [], "sandbox": "system"}))
        finally:
            self.m.command("Marionette:SetContext", {"value": "content"})

    def js(self, script, args=None, asynchronous=False):
        return self._v(self.m.command(
            "WebDriver:ExecuteAsyncScript" if asynchronous else "WebDriver:ExecuteScript",
            {"script": script, "args": args or []}))

    def handles(self):
        return list(self._v(self.m.command("WebDriver:GetWindowHandles")) or [])

    def switch(self, h):
        self.m.command("WebDriver:SwitchToWindow", {"handle": h, "focus": True})

    def url(self):
        try:
            return self.js("return document.documentURI")
        except MarionetteError:
            return ""

    def find_tab(self, needle, timeout=30):
        end = time.time() + timeout
        while time.time() < end:
            for h in self.handles():
                try:
                    self.switch(h)
                except MarionetteError:
                    continue
                if needle in (self.url() or ""):
                    return h
            time.sleep(0.5)
        return None

    def open_tab(self, url):
        before = set(self.handles())
        self.chrome("const w = Services.wm.getMostRecentWindow('navigator:browser');"
                    "const t = w.gBrowser.addTrustedTab(arguments[0]); w.gBrowser.selectedTab = t;"
                    "arguments[arguments.length - 1](true);", [url])
        end = time.time() + 30
        while time.time() < end:
            new = [h for h in self.handles() if h not in before]
            if new:
                self.switch(new[-1])
                self.wait(lambda: self.js("return document.readyState") == "complete", 30)
                return new[-1]
            time.sleep(0.3)
        raise RuntimeError("tab never appeared: " + url)

    def ext_url(self, addon, page):
        host = self.chrome("const p = WebExtensionPolicy.getByID(arguments[0]);"
                           "arguments[arguments.length - 1](p ? p.mozExtensionHostname : null);", [addon])
        return f"moz-extension://{host}/{page}"

    def wait(self, cond, timeout, interval=0.3):
        end = time.time() + timeout
        last = None
        while time.time() < end:
            try:
                last = cond()
                if last:
                    return last
            except MarionetteError as e:
                last = None
            time.sleep(interval)
        return last

    # -- keyboard ---------------------------------------------------------
    def _press(self, keys, context="content"):
        acts = []
        for k in keys:
            acts.append({"type": "keyDown", "value": KEYS.get(k, k)})
        for k in reversed(keys):
            acts.append({"type": "keyUp", "value": KEYS.get(k, k)})
        if context == "chrome":
            self.m.command("Marionette:SetContext", {"value": "chrome"})
        try:
            self.m.command("WebDriver:PerformActions", {"actions": [{"type": "key", "id": "kb", "actions": acts}]})
            self.m.command("WebDriver:ReleaseActions")
        finally:
            if context == "chrome":
                self.m.command("Marionette:SetContext", {"value": "content"})

    def focus(self):
        """Where focus is, with role and accessible name from the accessibility tree."""
        try:
            f = self.js(FOCUS_JS)
        except MarionetteError as e:
            return {"error": str(e)[:200]}
        if not f:
            return {"tag": None}
        try:
            el = self._v(self.m.command("WebDriver:GetActiveElement"))
            eid = el[EK] if isinstance(el, dict) else el
            f["role"] = self._v(self.m.command("WebDriver:GetComputedRole", {"id": eid}))
            f["name"] = self._v(self.m.command("WebDriver:GetComputedLabel", {"id": eid}))
        except MarionetteError as e:
            f["a11y_error"] = str(e)[:200]
        return f

    def key(self, *keys, step="", settle=0.25):
        """Press a key chord in the page, then record where focus landed."""
        self._press(keys)
        time.sleep(settle)
        f = self.focus()
        self.log.append({"step": step, "key": "+".join(keys), "focus": f})
        return f

    def type(self, text, step=""):
        """Type characters as key presses into whatever has focus."""
        acts = []
        for ch in text:
            acts += [{"type": "keyDown", "value": ch}, {"type": "keyUp", "value": ch}]
        self.m.command("WebDriver:PerformActions", {"actions": [{"type": "key", "id": "kb", "actions": acts}]})
        self.m.command("WebDriver:ReleaseActions")
        time.sleep(0.2)
        self.log.append({"step": step, "key": f"type {text!r}", "focus": self.focus()})

    def tab_to(self, target_id, step="", limit=40, back=False):
        """Tab (or Shift+Tab) until the element with this id has focus."""
        seq = []
        f = self.focus()
        if f.get("id") == target_id:
            return seq
        if not back:
            back = bool(self.js("const a = document.activeElement, t = document.getElementById(arguments[0]);"
                                "return !!(a && t && a !== document.body && (a.compareDocumentPosition(t) & Node.DOCUMENT_POSITION_PRECEDING));",
                                [target_id]))
        for _ in range(limit):
            f = self.key(*(("Shift", "Tab") if back else ("Tab",)), step=step)
            seq.append(f)
            if f.get("id") == target_id:
                return seq
        raise RuntimeError(f"could not reach #{target_id} by keyboard within {limit} presses; "
                           f"sequence: {[ (x.get('tag'), x.get('id')) for x in seq]}")

    def tab_cycle(self, step=""):
        """Tab once per visible, enabled control (never past the last one, so focus stays in
        the document); returns the order focus actually took."""
        ctl = [c for c in self.controls() if not c["hidden"] and not c["disabled"] and c.get("tabindex") != "-1"]
        n = len(ctl)
        start = self.focus()
        if start.get("tag") not in (None, "body", "html") and ctl and ctl[0].get("id"):
            # Focus is already inside the page (the page put it there): walk back to the
            # first control with Shift+Tab, then forward from it.
            self.tab_to(ctl[0]["id"], step=step + " (back to the first control)")
            return [self.focus()] + [self.key("Tab", step=step) for _ in range(n - 1)]
        return [self.key("Tab", step=step) for _ in range(n)]

    def watch(self):
        """Read-only observer: live-region text changes, hidden/disabled/data-state flips, focus moves."""
        return self.js(WATCH_JS)

    def drain(self):
        return self.js("const l = window.__a11y || []; return l.splice(0, l.length);")

    # -- reads ------------------------------------------------------------
    def controls(self):
        return self.js(CONTROLS_JS)

    def live(self):
        return self.js(LIVE_JS)

    def text(self, sel):
        return self.js("const e = document.querySelector(arguments[0]); return e ? e.textContent.replace(/\\s+/g,' ').trim() : null", [sel])

    def attr(self, sel, a):
        return self.js("const e = document.querySelector(arguments[0]); return e ? e.getAttribute(arguments[1]) : null", [sel, a])

    def prop(self, sel, p):
        return self.js("const e = document.querySelector(arguments[0]); return e ? e[arguments[1]] : null", [sel, p])

    def visible(self, sel):
        return bool(self.js(
            "const e = document.querySelector(arguments[0]); if (!e) return false;"
            "for (let n = e; n && n.nodeType === 1; n = n.parentElement) { if (n.hidden) return false; }"
            "return e.getClientRects().length > 0;", [sel]))

    def shot(self, name):
        try:
            r = self._v(self.m.command("WebDriver:TakeScreenshot", {"full": True}))
            self.shots += 1
            (self.out / f"{name}.png").write_bytes(base64.b64decode(r))
        except Exception as e:
            self.log.append({"step": "screenshot", "error": str(e)[:200]})

    def chrome_shot(self, name):
        self.m.command("Marionette:SetContext", {"value": "chrome"})
        try:
            r = self._v(self.m.command("WebDriver:TakeScreenshot", {"full": True}))
            (self.out / f"{name}.png").write_bytes(base64.b64decode(r))
        except Exception as e:
            self.log.append({"step": "screenshot", "error": str(e)[:200]})
        finally:
            self.m.command("Marionette:SetContext", {"value": "content"})
