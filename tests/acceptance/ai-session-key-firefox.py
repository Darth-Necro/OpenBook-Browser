#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""REAL-RUNTIME check of the AI sidebar's session-only API key (OB-KEY).

Drives an installed Firefox through geckodriver, loading extensions/ai-sidebar
as a temporary add-on and operating its REAL settings page. It answers the
questions a mock cannot: does `browser.storage.session` exist for this MV2
extension, is a session key absent from storage.local and from every file in
the profile, and what happens to it on page reopen, extension reload and
browser restart.

Run (needs a built extension: `cd extensions/ai-sidebar && npx tsc -p tsconfig.json`):

    FIREFOX_BIN=/path/to/firefox GECKODRIVER=/path/to/geckodriver \
        MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1 python3 tests/acceptance/ai-session-key-firefox.py

MOZ_REMOTE_ALLOW_SYSTEM_ACCESS is required: Marionette refuses to navigate to
moz-extension:// URLs, so the settings page is opened as a trusted tab from the
chrome context. Uses throwaway profiles under a temp dir and a disposable
fixture credential; never a real key. Optional-permission prompts are switched
off in the throwaway profile (extensions.webextOptionalPermissionPrompts) so
`permissions.request` is auto-granted; the user-gesture requirement still applies
(WebDriver clicks are user input).

Not a CI gate: it needs a Firefox binary. Record its output in the PR.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.firefox.options import Options
from selenium.webdriver.firefox.service import Service
from selenium.webdriver.support.ui import Select

ROOT = Path(__file__).resolve().parents[2]
EXT_SRC = ROOT / "extensions" / "ai-sidebar"
UUID = "11111111-2222-4333-8444-555555555555"
FIXTURE = "fixture-session-key-0001-not-real"
FIREFOX = os.environ["FIREFOX_BIN"]
GECKO = os.environ["GECKODRIVER"]

checks = 0
failures: list[str] = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    print(("  ok:   " if cond else "  FAIL: ") + msg)
    if not cond:
        failures.append(msg)


def observe(msg: str) -> None:
    print(f"  seen: {msg}")


def stage_extension(dest: Path) -> None:
    if not (EXT_SRC / "dist" / "settings.js").exists():
        sys.exit("build first: cd extensions/ai-sidebar && npx tsc -p tsconfig.json")
    dest.mkdir(parents=True)
    for f in ("manifest.json", "settings.html", "sidebar.html", "sidebar.css"):
        shutil.copy(EXT_SRC / f, dest / f)
    shutil.copytree(EXT_SRC / "dist", dest / "dist")


class Session:
    def __init__(self, profile: Path, ext: Path) -> None:
        profile.mkdir(exist_ok=True)
        (profile / "user.js").write_text(
            'user_pref("extensions.webextensions.uuids", %s);\n'
            'user_pref("extensions.webextOptionalPermissionPrompts", false);\n'
            'user_pref("datareporting.policy.dataSubmissionEnabled", false);\n'
            'user_pref("app.update.auto", false);\n' % json.dumps(json.dumps({"ai-sidebar@openbook.browser": UUID}))
        )
        o = Options()
        o.binary_location = FIREFOX
        o.add_argument("-headless")
        o.add_argument("-profile")
        o.add_argument(str(profile))
        self.ext = ext
        self.d = webdriver.Firefox(options=o, service=Service(GECKO, log_output=str(profile.parent / "gd.log")))
        self.d.install_addon(str(ext), temporary=True)

    def reload_extension(self) -> None:
        """Re-install the temporary add-on over itself: what about:debugging 'Reload' does."""
        self.d.install_addon(str(self.ext), temporary=True)

    def open_settings(self) -> None:
        d = self.d
        d.set_context("chrome")
        d.execute_script(
            "const w=Services.wm.getMostRecentWindow('navigator:browser');"
            "const t=w.gBrowser.addTrustedTab(arguments[0]); w.gBrowser.selectedTab=t;",
            f"moz-extension://{UUID}/settings.html",
        )
        d.set_context("content")
        time.sleep(1.5)
        d.switch_to.window(d.window_handles[-1])
        time.sleep(0.5)

    def text(self, i: str) -> str:
        return self.d.find_element(By.ID, i).text

    def value(self, i: str) -> str:
        return self.d.find_element(By.ID, i).get_attribute("value") or ""

    def api(self, js: str):
        return self.d.execute_async_script("const done=arguments[arguments.length-1];" + js)

    def local(self):
        return self.api("window.browser.storage.local.get('assistantSettings').then(done)")

    def session(self):
        return self.api("window.browser.storage.session.get(null).then(done)")

    def fill_byok(self, remember: bool, key: str = FIXTURE) -> None:
        d = self.d
        Select(d.find_element(By.ID, "provider")).select_by_value("byok")
        for i, v in (("model", "gpt-4o-mini"), ("base-url", "https://api.openai.com/v1")):
            e = d.find_element(By.ID, i); e.clear(); e.send_keys(v)
        e = d.find_element(By.ID, "api-key"); e.clear(); e.send_keys(key)
        d.find_element(By.ID, "key-storage-remember" if remember else "key-storage-session").click()
        # Acknowledge BEFORE ticking Enable: ticking Enable runs a save, and the
        # page (correctly) resets the checkbox if the acknowledgement is missing.
        if not d.find_element(By.ID, "ack-egress").is_selected():
            d.find_element(By.ID, "ack-egress").click()
        if not d.find_element(By.ID, "enabled").is_selected():
            d.find_element(By.ID, "enabled").click()
            time.sleep(1.0)

    def save(self) -> None:
        self.d.find_element(By.ID, "save").click()
        time.sleep(1.5)

    def disable_enable_extension(self) -> None:
        """Disable then re-enable the add-on the way about:addons does (chrome context)."""
        d = self.d
        d.set_context("chrome")
        d.execute_async_script(
            "const done=arguments[arguments.length-1];"
            "(async()=>{const {AddonManager}=ChromeUtils.importESModule('resource://gre/modules/AddonManager.sys.mjs');"
            "const a=await AddonManager.getAddonByID('ai-sidebar@openbook.browser'); await a.disable(); await a.enable(); done(true);})();"
        )
        d.set_context("content")
        time.sleep(1.5)

    def quit(self) -> None:
        self.d.quit()
        time.sleep(1)


def profile_contains(profile: Path, needle: str) -> list[str]:
    hits = []
    n = needle.encode()
    for p in profile.rglob("*"):
        if p.is_file():
            try:
                if n in p.read_bytes():
                    hits.append(str(p.relative_to(profile)))
            except OSError:
                pass
    return hits


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="ob-key-"))
    ext = tmp / "ext"
    stage_extension(ext)
    prof = tmp / "profile-session"
    try:
        print("== A. session-only key, fresh profile")
        s = Session(prof, ext)
        s.open_settings()
        check(s.api("done(typeof window.browser.storage.session)") == "object", "browser.storage.session exists for this MV2 extension")
        s.fill_byok(remember=False)
        s.save()
        check(s.text("status").startswith("Assistant enabled"), f"saved + enabled (status: {s.text('status')!r})")
        rec = s.local().get("assistantSettings", {})
        check(rec.get("keyStorage") == "session" and "apiKey" not in rec.get("provider", {}), "storage.local record says session and has NO apiKey")
        check(FIXTURE not in json.dumps(s.local()), "fixture key is not in storage.local")
        check(FIXTURE in json.dumps(s.session()), "fixture key IS in storage.session")

        print("== B. reopen the settings page (same session)")
        s.open_settings()
        check(s.value("api-key") == FIXTURE, "key still usable after reopening the page")
        check("held in memory right now" in s.text("key-state"), f"page states the key is held ({s.text('key-state')[:60]!r}...)")

        print("== C. extension reload (temporary add-on re-install)")
        s.reload_extension()
        s.open_settings()
        sess = s.session()
        observe(f"storage.session after reload: {'KEY STILL PRESENT' if FIXTURE in json.dumps(sess) else 'empty'}")
        observe(f"storage.local record after reload: {'present' if s.local().get('assistantSettings') else 'absent (add-on data was cleared by reinstall)'}")
        check(FIXTURE not in json.dumps(sess), "session key does not survive an extension reload")
        check(FIXTURE not in json.dumps(s.local()), "and it was never copied to storage.local")

        print("== C2. disable then enable the extension")
        s.fill_byok(remember=False)
        s.save()
        check(FIXTURE in json.dumps(s.session()), "key held before the disable")
        s.disable_enable_extension()
        s.open_settings()
        check(FIXTURE not in json.dumps(s.session()), "session key does not survive disable/enable of the extension")

        print("== D. re-enter the key, then quit and inspect the profile on disk")
        s.fill_byok(remember=False)
        s.save()
        check(s.text("status").startswith("Assistant enabled"), "re-enabled with session key")
        s.quit()
        hits = profile_contains(prof, FIXTURE)
        check(hits == [], f"fixture key appears in NO file of the profile after shutdown (hits: {hits})")

        print("== E. browser restart on the same profile")
        s = Session(prof, ext)
        s.open_settings()
        observe(f"storage.local record after restart: {'present' if s.local().get('assistantSettings') else 'absent'}")
        check(s.value("api-key") == "", "no key after restart")
        check(FIXTURE not in json.dumps(s.session()), "storage.session is empty after restart")
        observe(f"status: {s.text('status')!r}; active-line: {s.text('active-line')!r}")
        check(s.text("active-line").startswith("Status: OFF"), "assistant is OFF until the key is entered again")

        print("== F. remember mode survives a restart; switching to session-only removes the stored copy")
        s.fill_byok(remember=True)
        s.save()
        check(s.text("status").startswith("Assistant enabled"), "enabled with remembered key")
        check(FIXTURE in json.dumps(s.local()), "remembered key is in storage.local by choice")
        check(FIXTURE not in json.dumps(s.session()), "and not in storage.session")
        s.quit()
        s = Session(prof, ext)
        s.open_settings()
        check(s.value("api-key") == FIXTURE, "remembered key is back after a browser restart")
        d = s.d
        d.find_element(By.ID, "key-storage-session").click()
        s.save()
        check(FIXTURE not in json.dumps(s.local()), "after switching to session-only the key is no longer in storage.local")
        check(FIXTURE in json.dumps(s.session()), "it is held in storage.session instead")
        s.quit()
        residue = profile_contains(prof, FIXTURE)
        observe(f"profile files still containing the key after the switch (SQLite/IDB free pages, not erasure): {residue}")

        print("== G. Forget clears both")
        s = Session(prof, ext)
        s.open_settings()
        s.fill_byok(remember=False)
        s.save()
        s.d.find_element(By.ID, "forget").click()
        time.sleep(1.5)
        check(FIXTURE not in json.dumps(s.session()) and not s.local().get("assistantSettings"), "Forget removed the record and the session key")
        s.quit()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
