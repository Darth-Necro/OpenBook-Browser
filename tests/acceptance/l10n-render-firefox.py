#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""REAL-RENDER check of OpenBook's English and Spanish UI in Firefox.

Loads extensions/proxy-manager and extensions/ai-sidebar as temporary add-ons in
a throwaway profile and renders the first-run welcome page, the proxy popup and
the AI settings page in:
  * en  - stock en-US UI
  * es  - the es-ES language pack for the SAME Firefox version, with
          intl.locale.requested=es-ES. (Without a language pack Firefox stays
          en-US and the extensions correctly stay English; that is a deployment
          fact, see docs/L10N.md.)
For each page it checks: <html lang>, <title>, no raw message key visible, no
horizontal overflow at 360 px wide, and writes a PNG for human review.

    FIREFOX_BIN=... GECKODRIVER=... ES_LANGPACK=/path/es-ES.xpi \
    OUT_DIR=/path/to/screens MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1 \
        python3 tests/acceptance/l10n-render-firefox.py

(Build both extensions first: `npx tsc -p tsconfig.json` in each.) The language
pack must match the Firefox version (ftp.mozilla.org/pub/firefox/releases/<v>/
linux-x86_64/xpi/es-ES.xpi). Not a CI gate: it needs a Firefox binary.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path

from selenium import webdriver
from selenium.webdriver.firefox.options import Options
from selenium.webdriver.firefox.service import Service

ROOT = Path(__file__).resolve().parents[2]
FIREFOX, GECKO = os.environ["FIREFOX_BIN"], os.environ["GECKODRIVER"]
LANGPACK = os.environ["ES_LANGPACK"]
OUT = Path(os.environ.get("OUT_DIR", tempfile.mkdtemp(prefix="ob-l10n-")))
UUIDS = {
    "proxy-manager@openbook.browser": "aaaaaaaa-2222-4333-8444-555555555555",
    "ai-sidebar@openbook.browser": "bbbbbbbb-2222-4333-8444-555555555555",
}
KEYLIKE = re.compile(r"^[a-z][a-z0-9]*(_[a-z0-9]+)+$")
checks, failures = 0, []


def check(cond, msg):
    global checks
    checks += 1
    print(("  ok:   " if cond else "  FAIL: ") + msg)
    if not cond:
        failures.append(msg)


def stage(name: str, dest: Path) -> Path:
    src = ROOT / "extensions" / name
    if not (src / "dist").exists():
        sys.exit(f"build {name} first (npx tsc -p tsconfig.json)")
    dest.mkdir(parents=True)
    for p in src.iterdir():
        if p.name in ("node_modules", "src", "nodetests", "dist", "package.json", "package-lock.json", "tsconfig.json", "jest.config.js", "README.md"):
            continue
        (shutil.copytree if p.is_dir() else shutil.copy)(p, dest / p.name)
    shutil.copytree(src / "dist", dest / "dist", ignore=shutil.ignore_patterns("*.map"))
    return dest


def run(locale: str, tmp: Path) -> None:
    prof = tmp / f"profile-{locale}"
    prof.mkdir()
    prefs = {"extensions.webextensions.uuids": json.dumps(UUIDS), "app.update.auto": False}
    if locale == "es":
        prefs["intl.locale.requested"] = "es-ES"
    (prof / "user.js").write_text("".join(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n" for k, v in prefs.items()))
    o = Options()
    o.binary_location = FIREFOX
    o.add_argument("-headless")
    o.add_argument("-profile")
    o.add_argument(str(prof))
    d = webdriver.Firefox(options=o, service=Service(GECKO, log_output=str(tmp / f"gd-{locale}.log")))
    try:
        if locale == "es":
            d.install_addon(LANGPACK, temporary=True)
            time.sleep(2)
        for name in UUIDS:
            d.install_addon(str(tmp / name.split("@")[0]), temporary=True)
        d.set_window_size(1000, 1100)
        pages = [
            ("welcome", "proxy-manager@openbook.browser", "welcome.html", ""),
            ("popup", "proxy-manager@openbook.browser", "popup.html", ""),
            ("ai-sidebar", "ai-sidebar@openbook.browser", "sidebar.html", ""),
            ("ai-settings", "ai-sidebar@openbook.browser", "settings.html",
             "const p=document.getElementById('provider');p.value='byok';p.dispatchEvent(new Event('change'));"),
        ]
        for label, addon, page, prep in pages:
            d.set_context("chrome")
            d.execute_script(
                "const w=Services.wm.getMostRecentWindow('navigator:browser');"
                "const t=w.gBrowser.addTrustedTab(arguments[0]);w.gBrowser.selectedTab=t;",
                f"moz-extension://{UUIDS[addon]}/{page}",
            )
            d.set_context("content")
            time.sleep(2)
            d.switch_to.window(d.window_handles[-1])
            if prep:
                d.execute_script(prep)
            time.sleep(1)
            lang = d.execute_script("return document.documentElement.lang")
            title = d.title
            visible = d.execute_script(
                "return Array.from(document.querySelectorAll('h1,p,label,legend,button,option,summary,li,span,[role=status]'))"
                ".filter(e=>e.offsetParent!==null).map(e=>e.textContent.trim()).filter(Boolean)"
            )
            want = "es" if locale == "es" else "en"
            print(f"== {locale}/{label}: lang={lang!r} title={title!r}")
            check(lang.lower().startswith(want), f"{locale}/{label}: <html lang> is {lang}")
            check(not any(KEYLIKE.match(t) for t in visible), f"{locale}/{label}: no raw message key is visible")
            check(not KEYLIKE.match(title or ""), f"{locale}/{label}: <title> is not a raw key")
            if locale == "es" and label != "popup":
                check(any(re.search(r"[áéíóúñ¿¡]|\b(el|la|de|que)\b", t) for t in visible), f"{locale}/{label}: Spanish text is rendered")
            # Headless Firefox clamps the window to a minimum width, so a narrow
            # layout is forced by constraining <body> itself, then measuring whether
            # any descendant still sticks out of it.
            OUT.mkdir(parents=True, exist_ok=True)
            for width in (1000, 360):
                d.execute_script("document.body.style.width=arguments[0]+'px';document.body.style.boxSizing='border-box'", width)
                time.sleep(0.4)
                over = d.execute_script(
                    "const b=document.body.getBoundingClientRect();"
                    "return Math.max(0,...Array.from(document.body.querySelectorAll('*')).map(e=>e.getBoundingClientRect().right-b.right))"
                )
                check(over <= 1, f"{locale}/{label}@{width}px: nothing extends past the body (max overflow {over:.0f}px)")
                d.save_screenshot(str(OUT / f"{locale}-{label}-{width}.png"))
    finally:
        d.quit()


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="ob-l10n-run-"))
    try:
        for name in UUIDS:
            stage(name.split("@")[0], tmp / name.split("@")[0])
        for loc in ("en", "es"):
            run(loc, tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\n{checks} checks, {len(failures)} failures; screenshots in {OUT}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
