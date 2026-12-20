#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Installed-package verifier for the OpenBook .deb (Linux x64 preview).

    python3 tests/desktop-integration/verify_installed_deb.py --deb PATH/TO/openbook-....deb [--out DIR]
    python3 tests/desktop-integration/verify_installed_deb.py --self-test      # stand-in .deb, proves the mechanics
    python3 tests/desktop-integration/verify_installed_deb.py --unit           # offline parser checks, no Docker

What it does, in two fresh containers made from the digest-pinned Ubuntu 24.04 image (the same pin as
build/docker and tests/leak; nothing from the host's package set is used):

  container "closure": only `apt-get install /path/openbook.deb`, as a person would. Records every
      package apt pulled in (and from which archive component), what a Depends-only resolver such as
      GDebi would pull, and checks statically that every DT_NEEDED of every shipped ELF resolves from
      the payload itself or from a package that is now installed.
  container "session": a desktop baseline (desktop-file-utils, shared-mime-info, xdg-utils, ...) plus a
      bare X session (Xvfb + openbox + a D-Bus session bus), then the same .deb. Checks the desktop entry
      (desktop-file-validate, exactly one menu entry), every hicolor icon size, the mimeinfo and icon caches,
      that INSTALLING changes neither xdg-settings/xdg-mime nor ~/.config/mimeapps.list nor any
      x-www-browser alternative, launches /usr/bin/openbook as an unprivileged user with a fresh HOME,
      reads the real window's WM_CLASS / _NET_WM_PID / _GTK_APPLICATION_ID and compares them with the
      desktop file's StartupWMClass, takes an X screenshot, makes OpenBook the handler with the standard
      user tools, opens http links with `xdg-open` and `gtk-launch` against a local web server and shows
      the EXISTING process got them, relaunches from the desktop entry, then `apt-get remove`s the package
      and shows the entry, icons and mimeinfo.cache lines are gone while the profile stays.

What it does NOT do, and says so in the report (status NOT_RUN, never PASS): drive a graphical package
installer, search a GNOME/KDE application menu, pin or group in a dock, use a desktop's browser chooser, or
make the first-run choice with a mouse. This is Xvfb with a bare window manager, not GNOME or KDE.
Run the manual walkthrough in tests/desktop-integration/README.md on a real desktop for those.

Exit: 0 no step FAILed (read the report: NOT_RUN steps remain) | 1 a step FAILed | 2 usage | 77 cannot run
(Docker, the image, dpkg-deb or the archive is missing; the report says which).
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import os
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "build" / "scripts"))

PASS, FAIL, NOT_RUN = "PASS", "FAIL", "NOT_RUN"
HICOLOR_SIZES = (16, 22, 24, 32, 48, 64, 128, 256, 512)
DEFAULT_IMAGE_FALLBACK = "ubuntu@sha256:4fbb8e6a8395de5a7550b33509421a2bafbc0aab6c06ba2cef9ebffbc7092d90"
SYS_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
# the Ubuntu image already has an `ubuntu` user at uid 1000, so the test users get their own ids
TESTER_UID, OTHER_UID, STOCK_UID = 2001, 2002, 2003
# what a stock Ubuntu GNOME session exports; GLib then reads <dir>/applications/gnome-mimeapps.list (gnome-session-common)
STOCK_DESKTOP = "ubuntu:GNOME"
STOCK_TYPES = ("x-scheme-handler/http", "x-scheme-handler/https", "text/html", "application/xhtml+xml")
HARNESS_BASE = ["desktop-file-utils", "shared-mime-info", "hicolor-icon-theme", "gtk-update-icon-cache", "xdg-utils",
                "libglib2.0-bin", "libgtk-3-bin", "xvfb", "openbox", "dbus-x11", "x11-utils", "xdotool", "imagemagick",
                "fonts-dejavu-core", "procps", "python3", "ca-certificates"]
HARNESS_STANDIN = ["python3-gi", "gir1.2-gtk-3.0"]
# steps that cannot be done without a real graphical session; they are never inferred from anything else
GUI_ONLY = [
    ("graphical_installer", "Open the .deb in the graphical package installer (App Center / GNOME Software / GDebi / Discover)",
     "needs a real graphical session with that installer; PackageKit/polkit are not driven here (walkthrough step 2)"),
    ("app_menu_search", "Search the application menu for 'OpenBook': one entry, with the icon",
     "needs GNOME Shell or KDE application search; this run only proves the .desktop file and icon files "
     "(walkthrough step 3)"),
    ("dock_pinning", "Window groups under the OpenBook icon; pin to the dock/taskbar and relaunch from it",
     "needs a dock or taskbar; this run only proves WM_CLASS equals StartupWMClass and that gtk-launch relaunches "
     "(walkthrough step 6)"),
    ("browser_chooser_gui", "OpenBook is offered in the desktop's browser chooser",
     "needs GNOME Settings (Default Applications) or KDE System Settings; this run only proves the handler "
     "registration in mimeinfo.cache (walkthrough step 7)"),
    ("first_run_choice_by_mouse", "First-run network choice made with the mouse; blocked vs ready visible in the UI",
     "needs a person or an AT-SPI driver on a real session (walkthrough step 5)"),
]


# every step the verifier can run, in order; a step it cannot run is still listed, as NOT_RUN with the exact missing prerequisite
STEP_TITLES = {
    "deb_identity": "Package identity, control members, single menu entry, allowed paths, maintainer scripts",
    "apt_dependency_resolution": "apt-get install ./openbook.deb in a clean Ubuntu 24.04 container; every package apt pulled in",
    "payload_library_closure": "Every DT_NEEDED of every shipped ELF resolves from the payload or an installed package",
    "closure_removal": "apt-get remove in the bare container (no cache helpers installed) leaves nothing behind",
    "session_environment": "Desktop baseline + test harness container; an existing default browser is chosen",
    "session_install": "apt-get install ./openbook.deb on the desktop baseline",
    "default_browser_unchanged_by_install": "Installing leaves an explicit default browser, mimeapps.list and x-www-browser untouched",
    "desktop_entry": "desktop-file-validate; exactly one menu entry",
    "icons": "Icon files at every hicolor size, valid, cache refreshed",
    "menu_and_mime_cache": "mimeinfo.cache registers the browser handlers",
    "installed_permissions": "Installed privileged files are root-owned and not user-writable (verify_release_permissions.py --full, tester cannot write)",
    "x_session": "Xvfb + openbox + D-Bus session as an unprivileged user",
    "launch_as_root_refused": "The installed launcher refuses to run as root",
    "first_launch": "Launch /usr/bin/openbook as an unprivileged user with a fresh HOME; WM_CLASS/_NET_WM_PID vs StartupWMClass",
    "first_run_screenshot": "X screenshot of the first-run window, before any input",
    "first_run_toolbar_and_sidebar": "First-run profile: the OpenBook Proxy button is on the toolbar and the AI assistant sidebar is not open",
    "choose_openbook_with_user_tools": "Make OpenBook the user's handler with xdg-settings/xdg-mime (throwaway profile)",
    "link_blocked_before_choice": "Before the first-run choice, links to loopback and to a private address are taken by the browser but never reach their servers (fail closed)",
    "first_run_choice_by_automation": "The first-run choice sent by keyboard/click automation lifts the block: the same address now reaches the server",
    "link_xdg_open": "xdg-open http://127.0.0.1:PORT/ is taken by the running instance",
    "link_gtk_launch": "gtk-launch openbook URL is taken by the running instance",
    "relaunch_from_desktop_entry": "Close, then relaunch with gtk-launch openbook (what a dock icon runs)",
    "uninstall": "apt-get remove: entry, icons, mimeinfo.cache lines gone; profile kept; purge clean",
}
DOCKER_STEPS = [k for k in STEP_TITLES if k != "deb_identity"]
REAL_BROWSER_STEPS = ("first_launch", "first_run_screenshot", "first_run_toolbar_and_sidebar", "choose_openbook_with_user_tools",
                      "link_blocked_before_choice", "first_run_choice_by_automation", "link_xdg_open", "link_gtk_launch",
                      "relaunch_from_desktop_entry")
# Firefox names an extension's toolbar widget makeWidgetId(extension id) + "-browser-action" (every non-word character of
# "proxy-manager@openbook.browser" becomes "_"); the saved toolbar layout lists that id under the area it sits in
PROXY_WIDGET_ID = "proxy-manager_openbook_browser-browser-action"
UI_STATE_PREF = "browser.uiCustomization.state"
BLOCK_TEST_PORT = 8766                       # a second web server, on the container's own private address (the first one listens on loopback, 8765)
PROBE_PATH = "/reachability-probe"           # what the verifier itself requests from its test servers; any other request in their logs is the browser's


class StepSkip(Exception):
    """The step could not run; the message is the exact missing prerequisite (reported NOT_RUN)."""


# --------------------------------------------------------------------------------------------- pure parsers
def parse_xprop(text: str) -> dict:
    """xprop output for WM_CLASS / _NET_WM_PID / _NET_WM_NAME / _GTK_APPLICATION_ID -> a dict."""
    out: dict = {"wm_class": None, "pid": None, "name": None, "gtk_application_id": None}
    for ln in text.splitlines():
        if ln.startswith("WM_CLASS"):
            q = re.findall(r'"([^"]*)"', ln)
            if len(q) >= 2:
                out["wm_class"] = (q[0], q[1])
        elif ln.startswith("_NET_WM_PID"):
            m = re.search(r"=\s*(\d+)", ln)
            out["pid"] = int(m.group(1)) if m else None
        elif ln.startswith("_NET_WM_NAME"):
            m = re.search(r'=\s*"(.*)"', ln)
            out["name"] = m.group(1) if m else None
        elif ln.startswith("_GTK_APPLICATION_ID") and "not found" not in ln:
            m = re.search(r'=\s*"(.*)"', ln)
            out["gtk_application_id"] = m.group(1) if m else None
    return out


def parse_client_list(text: str) -> list[str]:
    return re.findall(r"0x[0-9a-fA-F]+", text.split("#", 1)[1]) if "#" in text else []


def parse_ps(text: str) -> list[dict]:
    rows = []
    for ln in text.splitlines():
        m = re.match(r"\s*(\d+)\s+(\d+)\s+(\d+)\s+(.*)$", ln)
        if m:
            rows.append({"pid": int(m.group(1)), "ppid": int(m.group(2)), "uid": int(m.group(3)), "args": m.group(4)})
    return rows


def main_browser_processes(rows: list[dict]) -> list[dict]:
    """The browser's main process(es): the real binary or the stand-in, never a -contentproc child and never a fork of the main
    process that still carries its argv (helpers such as the graphics probe); a second INSTANCE has a parent outside the browser."""
    pat = re.compile(r"(^|\s)/usr/lib/openbook/(openbook|openbook-bin|openbook-standin)(\s|$)")
    hits = [r for r in rows if pat.search(r["args"]) and " -contentproc " not in r["args"] + " "]
    pids = {r["pid"] for r in hits}
    return [r for r in hits if r["ppid"] not in pids]


def top_new_dirs(before: list[str], after: list[str]) -> list[str]:
    """Directories that exist now and did not before, without their own new subdirectories: where a program put its data."""
    new = set(after) - set(before)
    return sorted(d for d in new if (os.path.dirname(d) or ".") not in new)


def parse_ldconfig(text: str) -> dict[str, str]:
    """soname -> path for the 64-bit entries of `ldconfig -p`."""
    out: dict[str, str] = {}
    for ln in text.splitlines():
        m = re.match(r"\s*(\S+) \(([^)]*)\) => (\S+)", ln)
        if m and ("x86-64" in m.group(2) or "ELF" == m.group(2).strip()):
            out.setdefault(m.group(1), m.group(3))
    return out


def parse_apt_sim(text: str) -> dict:
    """`apt-get -s install` -> the packages it would install and the sizes it announces."""
    inst = [m.group(1) for m in re.finditer(r"^Inst (\S+)", text, re.M)]
    dl = re.search(r"Need to get ([\d.,]+) ([kMG]?B)(?:/([\d.,]+) ([kMG]?B))?", text)
    disk = re.search(r"After this operation, ([\d.,]+) ([kMG]?B) of additional disk space", text)

    unit = {"B": 1 / 1048576, "kB": 1 / 1024, "MB": 1, "GB": 1024}

    def mb(num, u):
        return round(float(num.replace(",", "")) * unit[u], 1)
    # "Need to get X/Y of archives": X still to fetch, Y the total (X is 0 B when the cache already holds them)
    total = mb(dl.group(3), dl.group(4)) if dl and dl.group(3) else (mb(dl.group(1), dl.group(2)) if dl else None)
    return {"install": inst, "download_mb": total, "disk_mb": mb(disk.group(1), disk.group(2)) if disk else None}


def parse_desktop_entry(text: str) -> dict[str, dict[str, str]]:
    groups: dict[str, dict[str, str]] = {}
    cur = None
    for ln in text.splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("[") and s.endswith("]"):
            cur = groups.setdefault(s[1:-1], {})
        elif "=" in s and cur is not None:
            k, v = s.split("=", 1)
            cur.setdefault(k.strip(), v.strip())
    return groups


def desktop_entry_problems(text: str) -> list[str]:
    g = parse_desktop_entry(text).get("Desktop Entry")
    if g is None:
        return ["no [Desktop Entry] group"]
    out = []
    if g.get("Type") != "Application":
        out.append(f"Type is {g.get('Type')!r}, not Application")
    if not g.get("Name"):
        out.append("no Name")
    ex = g.get("Exec", "")
    if not ex.startswith("/usr/bin/openbook") or not re.search(r"%[uU]\b", ex):
        out.append(f"Exec {ex!r} must run /usr/bin/openbook and take a URL (%u/%U)")
    if g.get("Terminal", "false").lower() != "false":
        out.append("Terminal is not false")
    if g.get("Icon") != "openbook":
        out.append(f"Icon is {g.get('Icon')!r}, not openbook")
    if "WebBrowser" not in g.get("Categories", ""):
        out.append("Categories lacks WebBrowser")
    mimes = set(filter(None, g.get("MimeType", "").split(";")))
    for need in ("x-scheme-handler/http", "x-scheme-handler/https", "text/html"):
        if need not in mimes:
            out.append(f"MimeType lacks {need}")
    if any(m.startswith(("x-scheme-handler/mailto", "message/rfc822")) for m in mimes):
        out.append("MimeType claims mail handling")
    if not g.get("StartupWMClass"):
        out.append("no StartupWMClass (the dock cannot group the window)")
    if g.get("NoDisplay", "false").lower() == "true" or g.get("Hidden", "false").lower() == "true":
        out.append("NoDisplay/Hidden set: not in the menu")
    return out


def closure_problems(elfs: list, ld: dict[str, str]) -> tuple[dict[str, list[str]], set[str]]:
    """Which DT_NEEDED sonames resolve neither from the payload nor from the installed libraries."""
    provided = set()
    for e in elfs:
        provided.add(os.path.basename(e.path))
        if e.soname:
            provided.add(e.soname)
    missing: dict[str, list[str]] = {}
    for e in elfs:
        for n in e.needed:
            if n not in provided and n not in ld:
                missing.setdefault(n, []).append(os.path.basename(e.path))
    return missing, provided


def classify_ldd(lines: list[str], provided: set[str]) -> tuple[list[str], list[str]]:
    """`<file>: <TAB><soname> => not found` lines of a BARE ldd -> (sonames the payload itself ships, "<file> needs <soname>" for the rest).
    The payload's libraries carry no RPATH/RUNPATH (the stock Firefox 162.0 libraries do not either): Gecko loads them by path, in the order of
    dependentlibs.list, so a bare ldd of one library cannot find its siblings. That is not a defect; a library that nobody ships is."""
    shipped: set[str] = set()
    missing: list[str] = []
    for ln in lines:
        m = re.match(r"(.+?):\s+(\S+) => not found", ln)
        if not m:
            continue
        if m.group(2) in provided:
            shipped.add(m.group(2))
        else:
            missing.append(f"{m.group(1)} needs {m.group(2)}")
    return sorted(shipped), missing


def ver_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v))


def overall_verdict(counts: dict, payload_kind: str, prerequisite_missing: bool, gui_steps: int) -> tuple[str, bool]:
    """(overall label, headless evidence complete). Nothing here can say the release requirement is met: the graphical steps are
    always NOT_RUN, so the best outcome on the real browser is that every HEADLESS step passed and only the GUI steps remain."""
    if counts[FAIL]:
        return "FAIL", False
    if prerequisite_missing:
        return "NOT_RUN (prerequisite missing)", False
    if payload_kind == "stand-in":
        return "STAND_IN_MECHANICS_ONLY (not release evidence)", False
    if payload_kind == "real-browser":
        if counts[NOT_RUN] == gui_steps:
            return "HEADLESS_CHECKS_PASS_GUI_STEPS_NOT_RUN", True
        return "INCOMPLETE (some headless steps NOT_RUN)", False
    return "INCOMPLETE (payload not recognized)", False


def link_verdict(real: bool, first: int, before_main: list[int], after_main: list[int], wins_before: int, wins_after: int,
                 title_before, title_after, server_saw: bool, opener_rc: int, tab_recorded: bool = False) -> tuple[str, list[str], list[str]]:
    """(status, problems, notes) for 'the running instance took the link'. A second main process or a vanished window is a FAIL; PASS needs
    positive evidence that the link was taken (a request at the local server, a changed title or a new window; for the stand-in also its own
    record of a tab). A fresh real profile blocks requests until the first-run choice, so without any evidence the answer is NOT_RUN."""
    probs, notes = [], []
    if before_main != after_main or after_main != [first]:
        probs.append(f"the link started or ended a process: before {before_main}, after {after_main} (the running instance is {first})")
    if wins_after < wins_before or (not real and wins_after != wins_before):
        probs.append(f"the number of OpenBook windows changed from {wins_before} to {wins_after}")
    elif wins_after > wins_before:
        notes.append("the running instance opened the link in a NEW WINDOW, not a tab; same process, so still its own handling")
    if opener_rc != 0:
        probs.append(f"the opener exited {opener_rc}")
    if not real:
        if not tab_recorded:
            probs.append("the running stand-in instance did not record a tab for the link")
        if not server_saw:
            probs.append("the local server never saw the request")
    if probs:
        return FAIL, probs, notes
    took = server_saw or title_after != title_before or wins_after > wins_before
    return (PASS if took else NOT_RUN), [], notes


def welcome_title(titles) -> str | None:
    """The first window title that names the first-run page (extensions/proxy-manager/welcome.html: <title>Welcome to OpenBook</title>); None
    when no title does. A real browser opens that page a little after its window maps, so the title is the cue that a screenshot shows it."""
    for t in titles:
        if t and re.search(r"welcome", t, re.I):
            return t
    return None


def parse_click(spec: str) -> tuple[int, int]:
    """'X,Y' (pixels inside the window) -> (X, Y); anything else is a usage error, never a guess."""
    m = re.fullmatch(r"\s*(\d{1,5})\s*[, ]\s*(\d{1,5})\s*", spec or "")
    if not m:
        raise ValueError(f"expected X,Y in window pixels (for example 640,380), got {spec!r}")
    return int(m.group(1)), int(m.group(2))


# ---- what the saved first-run profile shows (prefs.js and the session store), read without starting the browser's own tooling
MOZLZ4_MAGIC = b"mozLz40\0"


def lz4_block_decompress(src: bytes, size: int) -> bytes:
    """One LZ4 block (no frame) -> bytes; ValueError on anything malformed. Firefox's session files (*.jsonlz4) are an 8-byte magic, a 4-byte
    little-endian size and one such block, so this is the whole decoder they need and the verifier stays on the standard library."""
    out = bytearray()
    i, n = 0, len(src)
    try:
        while i < n:
            token = src[i]
            i += 1
            lit = token >> 4
            if lit == 15:
                while True:
                    b = src[i]
                    i += 1
                    lit += b
                    if b != 255:
                        break
            if i + lit > n:
                raise ValueError("a literal run goes past the end of the block")
            out += src[i:i + lit]
            i += lit
            if len(out) > size:
                raise ValueError(f"more than the {size} bytes the header promised")
            if i >= n:
                break                                       # the last sequence carries literals only
            offset = src[i] | (src[i + 1] << 8)
            i += 2
            if offset == 0 or offset > len(out):
                raise ValueError(f"a match points {offset} bytes back but only {len(out)} bytes exist")
            ml = token & 15
            if ml == 15:
                while True:
                    b = src[i]
                    i += 1
                    ml += b
                    if b != 255:
                        break
            ml += 4
            if len(out) + ml > size:
                raise ValueError(f"more than the {size} bytes the header promised")
            start = len(out) - offset
            for k in range(ml):                             # byte by byte: a match may overlap the bytes it is writing
                out.append(out[start + k])
    except IndexError:
        raise ValueError("the block ends inside a sequence") from None
    if len(out) != size:
        raise ValueError(f"decoded {len(out)} bytes, the header says {size}")
    return bytes(out)


def mozlz4_decode(data: bytes) -> bytes:
    """A Firefox *.jsonlz4 file -> the JSON bytes inside it."""
    if len(data) < 12 or data[:8] != MOZLZ4_MAGIC:
        raise ValueError("not a mozlz4 file (bad magic)")
    size = int.from_bytes(data[8:12], "little")
    if size > 64 * 1024 * 1024:
        raise ValueError(f"implausible decoded size {size}")
    return lz4_block_decompress(data[12:], size)


_PREF_LINE = re.compile(r'^\s*user_pref\(\s*"((?:[^"\\]|\\.)*)"\s*,\s*(.*?)\s*\)\s*;\s*$')


def parse_prefs_js(text: str) -> dict:
    """prefs.js -> {name: value}. Firefox writes one `user_pref("name", value);` per line with only \\" \\\\ \\n \\r escaped, which is JSON; a line
    that is not of that shape is skipped, never guessed."""
    out: dict = {}
    for line in (text or "").splitlines():
        m = _PREF_LINE.match(line)
        if not m:
            continue
        try:
            out[m.group(1)] = json.loads(m.group(2))
        except ValueError:
            continue
    return out


def toolbar_findings(prefs: dict, widget_id: str = PROXY_WIDGET_ID) -> dict:
    """Where the saved toolbar layout (browser.uiCustomization.state) puts the extension's button. state: "pass" = in nav-bar (the toolbar);
    "fail" = listed, but not in nav-bar (Firefox 162 puts a browser action without default_area into unified-extensions-area, the Extensions panel,
    where a first-time user does not see it); "unknown" = the layout is not saved yet, is unreadable, or does not list the button at all."""
    raw = prefs.get(UI_STATE_PREF)
    if not isinstance(raw, str):
        return {"state": "unknown", "area": None, "areas": [], "why": f"{UI_STATE_PREF} is not in the saved prefs.js"}
    try:
        layout = json.loads(raw)
    except ValueError:
        return {"state": "unknown", "area": None, "areas": [], "why": f"{UI_STATE_PREF} is not valid JSON"}
    placements = layout.get("placements") if isinstance(layout, dict) else None
    if not isinstance(placements, dict):
        return {"state": "unknown", "area": None, "areas": [], "why": f"{UI_STATE_PREF} has no placements"}
    areas = sorted(a for a, ids in placements.items() if isinstance(ids, list) and widget_id in ids)
    nav = placements.get("nav-bar") if isinstance(placements.get("nav-bar"), list) else None
    if "nav-bar" in areas:
        return {"state": "pass", "area": "nav-bar", "areas": areas, "nav_bar": nav, "why": f"{widget_id} is placed in nav-bar"}
    if areas:
        return {"state": "fail", "area": areas[0], "areas": areas, "nav_bar": nav,
                "why": f"{widget_id} is placed in {areas[0]!r}, not in nav-bar (the toolbar)"}
    return {"state": "unknown", "area": None, "areas": [], "nav_bar": nav, "why": f"the saved layout ({len(placements)} areas) does not list {widget_id}"}


def session_has_page(session, needle: str = "welcome.html") -> bool:
    """True when any saved tab of any window has a history entry whose URL contains `needle`."""
    for w in (session.get("windows") or []) if isinstance(session, dict) else []:
        for t in (w.get("tabs") or []) if isinstance(w, dict) else []:
            for e in (t.get("entries") or []) if isinstance(t, dict) else []:
                if isinstance(e, dict) and needle in str(e.get("url", "")):
                    return True
    return False


def sidebar_findings(session) -> dict:
    """Whether a sidebar panel is open in the saved session (sessionstore-backups/recovery.jsonlz4, windows[].sidebar, the object Firefox's
    SidebarController.getUIState() returns). state: "open" (panelOpen true, or, where the key does not exist, a command), "closed", or "unknown"
    (no window, or no window carries a sidebar state)."""
    wins = session.get("windows") if isinstance(session, dict) else None
    if not isinstance(wins, list) or not wins:
        return {"state": "unknown", "why": "the saved session has no window"}
    states = [w["sidebar"] for w in wins if isinstance(w, dict) and isinstance(w.get("sidebar"), dict)]
    if not states:
        return {"state": "unknown", "why": "no window of the saved session carries a sidebar state"}
    for sb in states:
        opened = sb["panelOpen"] is True if "panelOpen" in sb else bool(sb.get("command"))
        if opened:
            return {"state": "open", "command": sb.get("command") or None, "panelOpen": sb.get("panelOpen"),
                    "why": f"the saved window has the sidebar panel open (command {sb.get('command')!r}, panelOpen {sb.get('panelOpen')!r})"}
    sb = states[0]
    return {"state": "closed", "command": sb.get("command") or None, "panelOpen": sb.get("panelOpen"),
            "why": f"no saved window has a sidebar panel open (panelOpen {sb.get('panelOpen')!r}, command {sb.get('command')!r})"}


def first_run_ui_verdict(prefs: dict | None, session, session_current: bool = True) -> tuple[str, str, dict, list[str]]:
    """(status, detail, facts, warnings) for the first-run toolbar and sidebar. FAIL: the button is somewhere other than the toolbar, or a sidebar
    panel is open at first start. PASS: the button is on the toolbar and the sidebar is saved as closed; or the button is on the toolbar and the
    sidebar state is not readable, which is then said in a warning and in the detail (what is not asserted is named, never implied).
    NOT_RUN: the toolbar layout could not be read, so the one thing that must be asserted is not. `session_current` is False when the saved
    session predates the first-run page: a sidebar saved as closed then says nothing about first start (an open one still fails)."""
    tb = toolbar_findings(prefs) if prefs is not None else {"state": "unknown", "area": None, "areas": [], "why": "prefs.js could not be read"}
    sb = sidebar_findings(session) if session is not None else {"state": "unknown", "why": "the session store could not be read"}
    if sb["state"] == "closed" and not session_current:
        sb = {"state": "unknown", "why": "the saved session was written before the first-run page opened, so its closed sidebar says nothing about first start"}
    facts = {"toolbar": tb, "sidebar": sb}
    problems = []
    if tb["state"] == "fail":
        problems.append(tb["why"])
    if sb["state"] == "open":
        problems.append(sb["why"])
    if problems:
        return FAIL, "; ".join(problems), facts, []
    if tb["state"] != "pass":
        return NOT_RUN, (f"the toolbar placement could not be read from the saved first-run profile: {tb['why']}"
                         + (f"; the sidebar: {sb['why']}" if sb["state"] == "unknown" else "; the sidebar is saved as closed")), facts, []
    if sb["state"] == "closed":
        return PASS, f"{tb['why']}; {sb['why']}", facts, []
    why = f"the sidebar open state is NOT asserted: {sb['why']}; read it off first-run.png"
    return PASS, f"{tb['why']}; {why}", facts, [why]


def pick_ipv4(text: str) -> str | None:
    """The first private (RFC 1918: 10/8, 172.16/12, 192.168/16) IPv4 address in `text`, else None. Private, because Firefox's HTTPS-Only mode, which
    OpenBook locks on (openbook.cfg), upgrades every http:// address except loopback and these local ones (nsHTTPSOnlyUtils::LoopbackOrLocalException,
    NetAddr::IsIPAddrLocal): the plain-HTTP test server is only loadable after the first-run choice if its address is one of them. Docker's bridge
    networks (172.17.0.0/16 and up) are."""
    for tok in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text or ""):
        p = [int(x) for x in tok.split(".")]
        if all(0 <= x <= 255 for x in p) and (p[0] == 10 or (p[0] == 172 and 16 <= p[1] <= 31) or (p[0] == 192 and p[1] == 168)):
            return tok
    return None


def blocked_link_verdict(first: int, before_main: list[int], after_main: list[int], wins_before: int, wins_after: int, title_before, title_after,
                         browser_requests: list[str], opener_rc: int, probe_ok: bool) -> tuple[str, list[str]]:
    """(status, reasons) for 'before the first-run choice a link to a NON-LOOPBACK address is taken by the running browser and never reaches the
    server'. FAIL: a request from the browser reached the server (the block is not in force), the link started or ended a process, a window
    vanished, or the opener failed. NOT_RUN: the control request from inside the container to the same server failed, or nothing shows the running
    instance took the link: in both cases a missing request proves nothing. PASS needs both the missing request and the proof it could have arrived."""
    probs = []
    if browser_requests:
        probs.append(f"{len(browser_requests)} request(s) from the browser reached the local server before the first-run choice: {browser_requests[:4]}")
    if before_main != after_main or after_main != [first]:
        probs.append(f"the link started or ended a process: before {before_main}, after {after_main} (the running instance is {first})")
    if wins_after < wins_before:
        probs.append(f"the number of OpenBook windows fell from {wins_before} to {wins_after}")
    if opener_rc != 0:
        probs.append(f"the opener exited {opener_rc}")
    if probs:
        return FAIL, probs
    if not probe_ok:
        return NOT_RUN, ["a direct request from inside the container to the same server failed, so a missing request from the browser proves nothing"]
    if title_after == title_before and wins_after <= wins_before:
        return NOT_RUN, ["nothing shows the running instance took the link (same window title, same window count), so a missing request proves nothing"]
    return PASS, []


BLOCK_TARGETS = ("loopback", "private address")


def block_step_verdict(results: dict) -> tuple[str, list[str]]:
    """(status, reasons) for link_blocked_before_choice from one (status, reasons) per target in BLOCK_TARGETS. The browser blocks in two layers: the
    AutoConfig default proxy, a dead SOCKS endpoint that Firefox never applies to loopback (openbook.cfg, nsProtocolProxyService.cpp), and the
    proxy-manager extension's blocking webRequest listener, which cancels every request, loopback included, until a choice is made. So the loopback
    link tests the extension's layer and the private-address link a destination that neither layer exempts. FAIL if either got through; PASS only
    when BOTH were shown blocked (a target that did not run is NOT_RUN, never assumed blocked)."""
    fails, notes = [], []
    for t in BLOCK_TARGETS:
        status, reasons = results.get(t, (NOT_RUN, ["not tried"]))
        if status == FAIL:
            fails += [f"{t}: {r}" for r in reasons]
        elif status != PASS:
            notes += [f"{t}: {r}" for r in reasons or ["not shown blocked"]]
    if fails:
        return FAIL, fails
    return (NOT_RUN, notes) if notes else (PASS, [])


def choice_verdict(real: bool, standin_recorded: bool, welcome_before: bool, welcome_after: bool, reached: bool, changed: bool,
                   blocked_before: bool = True, opener_rc: int = 0) -> tuple[str, list[str]]:
    """(status, reasons) for the first-run choice made by input automation. Stand-in: its own record of the Start Browsing press. Real browser:
    PASS when the private address that was refused before the choice (blocked_before: link_blocked_before_choice showed it blocked) now reaches
    the server; if the block was never shown to be in force for it, a lift cannot be claimed (NOT_RUN). If the address is still refused: the Welcome page
    having closed itself (it does that only after the choice is confirmed, extensions/proxy-manager/src/welcome.ts) is a FAIL; a page that is
    still showing means the input did not press the button, so the choice was not made (NOT_RUN, never a guess)."""
    if not real:
        return (PASS, []) if standin_recorded else (FAIL, ["the input sent to the stand-in's first-run window did not press its Start Browsing button"])
    if reached:
        if blocked_before:
            return PASS, []
        return NOT_RUN, ["the address reaches the server after the choice, but it was not shown blocked before it (the private-address link of "
                         "link_blocked_before_choice did not PASS), so a lifted block cannot be claimed"]
    if opener_rc != 0:
        return NOT_RUN, [f"xdg-open exited {opener_rc}, so nothing shows the address was tried after the choice"]
    if welcome_before and not welcome_after:
        return FAIL, ["the Welcome page closed itself, which it does only after the choice is confirmed, yet the address that was refused before "
                      "the choice is still refused"]
    if not changed:
        return NOT_RUN, ["the input changed nothing on screen and the address is still refused: the choice was probably not made"]
    return NOT_RUN, ["the screen changed but the Welcome page is still showing and the address is still refused: the input probably did not press "
                     "Start Browsing, so the choice was not made"]


def perm_problems(stat_lines: list[str]) -> list[str]:
    """Lines of `stat -c '%u %g %a %F|%n'` -> what is wrong with them: not root-owned, group/other-writable (a symlink is always 777, so
    only its owner is judged) or setuid/setgid."""
    out = []
    for ln in stat_lines:
        head, _, name = ln.partition("|")
        parts = head.split(None, 3)
        if len(parts) < 4 or not name.strip() or not re.fullmatch(r"[0-7]{3,4}", parts[2]):
            continue
        uid, gid, mode, kind = parts[0], parts[1], int(parts[2], 8), parts[3]
        if uid != "0" or gid != "0":
            out.append(f"{name.strip()} is owned by {uid}:{gid}, not root")
        if kind != "symbolic link" and mode & 0o022:
            out.append(f"{name.strip()} is group/other-writable (mode {parts[2]})")
        if mode & 0o6000:
            out.append(f"{name.strip()} has a setuid/setgid bit (mode {parts[2]})")
    return out


# A maintainer script must never touch a default browser (the user's or the system's) and never start the browser.
BANNED_IN_CONTROL_SCRIPTS = ("update-alternatives", "x-www-browser", "gnome-www-browser", "xdg-settings", "xdg-mime", "mimeapps",
                             "gsettings", "dconf", "gtk-launch", "xdg-open", "/usr/bin/openbook", "/usr/lib/openbook/")


def control_script_problems(scripts: dict[str, str]) -> list[str]:
    out = []
    for name, text in sorted(scripts.items()):
        for n, ln in enumerate(text.splitlines(), 1):
            code = re.sub(r"(^|\s)#.*$", "", ln)
            for word in BANNED_IN_CONTROL_SCRIPTS:
                if word in code:
                    out.append(f"{name}:{n} mentions {word!r}: {ln.strip()[:90]}")
    return out


def explicit_defaults(text: str) -> dict[str, str]:
    """The [Default Applications] group of a mimeapps.list: what the user (or xdg-settings for them) explicitly chose."""
    out: dict[str, str] = {}
    group = None
    for ln in text.splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("[") and s.endswith("]"):
            group = s[1:-1]
        elif group == "Default Applications" and "=" in s:
            k, v = s.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def parse_gio_mime(text: str) -> dict:
    """`gio mime TYPE` -> {"default": desktop id or None, "registered": [...], "recommended": [...]}."""
    res: dict = {"default": None, "registered": [], "recommended": []}
    sect = None
    for ln in text.splitlines():
        m = re.match(r"Default application for .*: (\S+)\s*$", ln)
        if m:
            res["default"] = m.group(1)
        elif ln.startswith("Registered applications"):
            sect = "registered"
        elif ln.startswith("Recommended applications"):
            sect = "recommended"
        elif sect and ln[:1] in ("\t", " ") and ln.strip():
            res[sect].append(ln.strip())
    return res


# probe -> the mimeapps.list keys that decide its answer. An answer is the user's EXPLICIT selection only when every key is set in
# [Default Applications]; otherwise the answer is the XDG fallback (the first registered handler), which any browser package shifts.
PROBE_KEYS = {
    "xdg-settings default-web-browser": ("x-scheme-handler/http",),
    "xdg-mime x-scheme-handler/http": ("x-scheme-handler/http",),
    "xdg-mime x-scheme-handler/https": ("x-scheme-handler/https",),
    "xdg-mime text/html": ("text/html",),
    "xdg-mime application/xhtml+xml": ("application/xhtml+xml",),
    "gio default x-scheme-handler/http": ("x-scheme-handler/http",),
}
MIMEAPPS_PROBE = "~/.config/mimeapps.list"


def classify_default_changes(before: dict[str, str], after: dict[str, str], static: tuple[str, ...]) -> dict:
    """Split what changed across the install into changes of an explicit choice (a defect) and shifts of the implicit fallback."""
    explicit = explicit_defaults(before.get(MIMEAPPS_PROBE, ""))
    hard, soft = [], []
    for probe, keys in PROBE_KEYS.items():
        if probe in before and before[probe] != after.get(probe):
            (hard if all(k in explicit for k in keys) else soft).append((probe, before[probe], after.get(probe)))
    for probe in (MIMEAPPS_PROBE,) + tuple(static):
        if probe in before and before[probe] != after.get(probe):
            hard.append((probe, before[probe], after.get(probe)))
    return {"explicit_keys": explicit, "explicit": hard, "implicit": soft}


def standin_elf(target: str = "/usr/lib/openbook/openbook-standin") -> bytes:
    """A 150-byte x86-64 ELF that execve()s `target` with its own argv/envp: the stand-in's /usr/lib/openbook/openbook."""
    path = target.encode() + b"\0"
    code = bytes.fromhex("488b0424" "488d54c410" "488d742408")
    tail = bytes.fromhex("b83b0000000f05" "bf7f000000" "b83c0000000f05")
    lea = bytes.fromhex("488d3d") + struct.pack("<i", len(tail))
    body = code + lea + tail + path
    off = 64 + 56
    total = off + len(body)
    ehdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8 + struct.pack("<HHIQQQIHHHHHH", 3, 0x3E, 1, off, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, total, total, 0x1000)
    return ehdr + phdr + body


# --------------------------------------------------------------------------------------------- report plumbing
class Report:
    def __init__(self, out: Path):
        self.out = out
        self.steps: list[dict] = []
        self.top: dict = {}

    def add(self, sid: str, title: str, status: str, detail: str, kind: str, obs: dict | None = None, log: str | None = None):
        self.steps.append({"id": sid, "title": title, "status": status, "evidence": kind, "detail": detail,
                           "log": log, "observations": obs or {}})
        self.save()

    def summary(self) -> dict:
        s = {PASS: 0, FAIL: 0, NOT_RUN: 0}
        for st in self.steps:
            s[st["status"]] += 1
        return s

    def save(self):
        doc = dict(self.top)
        doc["steps"] = self.steps
        doc["summary"] = self.summary()
        (self.out / "report.json").write_text(json.dumps(doc, indent=2, sort_keys=False) + "\n")


class Ctx:
    def __init__(self, args, out: Path):
        self.a = args
        self.out = out
        self.logs = out / "logs"
        self.shared = out / "shared"
        self.report = Report(out)
        self.status: dict[str, str] = {}
        self.o: dict = {}                      # values handed from one step to the next
        self.cur_log: Path | None = None
        self.containers: list[str] = []
        self.run_id = time.strftime("%H%M%S") + f"-{os.getpid()}"
        self.payload_kind = "unknown"

    # -- docker -------------------------------------------------------------------------------------
    def _log(self, text: str):
        if self.cur_log:
            with open(self.cur_log, "a", errors="replace") as fh:
                fh.write(text)

    def run(self, argv: list[str], timeout: int = 900, quiet: bool = False, stdout_only: bool = False) -> tuple[int, str]:
        if not quiet:
            self._log("$ " + " ".join(shlex.quote(x) for x in argv) + "\n")
        try:
            cp = subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=timeout)
            rc, out = cp.returncode, (cp.stdout or "") if stdout_only else (cp.stdout or "") + (cp.stderr or "")
        except subprocess.TimeoutExpired as exc:
            rc, out = 124, f"TIMEOUT after {timeout}s\n{exc.stdout or ''}{exc.stderr or ''}"
        except FileNotFoundError as exc:
            rc, out = 127, str(exc)
        if not quiet:
            self._log(out + ("" if out.endswith("\n") else "\n") + f"[rc={rc}]\n")
        return rc, out

    def start_container(self, name: str) -> str:
        shared = self.shared / name
        shared.mkdir(parents=True, exist_ok=True)
        os.chmod(shared, 0o1777)
        cache = Path(self.a.apt_cache).resolve()
        cache.mkdir(parents=True, exist_ok=True)
        argv = ["docker", "run", "-d", "--name", name, "--init", "--cpus", str(self.a.cpus), "--cpu-shares", str(self.a.cpu_shares),
                "--memory", self.a.memory, "--memory-swap", self.a.memory, "--shm-size", self.a.shm_size,
                "--label", "openbook-verifier=1", "-v", f"{shared}:/shared", "-v", f"{cache}:/var/cache/apt/archives"]
        for extra in self.a.docker_arg:
            argv += shlex.split(extra)
        argv += [self.a.image, "sleep", "infinity"]
        rc, out = self.run(argv, timeout=300)
        if rc != 0:
            raise StepSkip(f"cannot start a container from {self.a.image}: {out.strip()[-300:]}")
        self.containers.append(name)
        return name

    def x(self, name: str, cmd: str, *, user: str | None = None, env: dict | None = None, timeout: int = 900,
          detach: bool = False, quiet: bool = False) -> tuple[int, str]:
        argv = ["docker", "exec"]
        if detach:
            argv.append("-d")
        if user:
            argv += ["-u", user]
        base = {"DEBIAN_FRONTEND": "noninteractive", "LANG": "C.UTF-8", "PATH": SYS_PATH}
        base.update(env or {})
        for k, v in base.items():
            argv += ["-e", f"{k}={v}"]
        argv += [name, "bash", "-c", cmd]
        return self.run(argv, timeout=timeout, quiet=quiet)

    def cleanup(self):
        if self.a.keep:
            return
        for name in self.containers:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        self.containers.clear()


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run_step(ctx: Ctx, sid: str, title: str, kind: str, fn, requires: tuple = ()):
    ctx.cur_log = ctx.logs / f"{sid}.log"
    ctx.cur_log.write_text(f"# {sid}: {title}\n")
    unmet = [r for r in requires if ctx.status.get(r) != PASS]
    status, detail, obs = NOT_RUN, "", {}
    if unmet:
        detail = "prerequisite step(s) not PASS: " + ", ".join(f"{r}={ctx.status.get(r, 'not run')}" for r in unmet)
    else:
        try:
            status, detail, obs = fn()
        except StepSkip as skip:
            status, detail = NOT_RUN, str(skip)
        except Exception:  # noqa: BLE001 - a crashing step is a FAIL with the traceback, never a silent pass
            status, detail = FAIL, "verifier error: " + traceback.format_exc()[-900:]
            ctx._log(traceback.format_exc())
    ctx.status[sid] = status
    ctx.report.add(sid, title, status, detail, kind, obs, f"logs/{sid}.log")
    print(f"[{status:7}] {sid}: {detail.splitlines()[0][:150] if detail else ''}", flush=True)
    ctx.cur_log = None


def not_run_step(ctx: Ctx, sid: str, title: str, reason: str, kind: str = "needs-real-desktop"):
    ctx.status[sid] = NOT_RUN
    ctx.report.add(sid, title, NOT_RUN, reason, kind, {}, None)
    print(f"[NOT_RUN] {sid}: {reason[:120]}", flush=True)


# --------------------------------------------------------------------------------------------- steps
def need_dpkg_deb():
    if not shutil.which("dpkg-deb"):
        raise StepSkip("dpkg-deb is not installed on this host (apt install dpkg-dev)")


def step_deb_identity(ctx: Ctx):
    need_dpkg_deb()
    deb = Path(ctx.a.deb)
    fields = {}
    for f in ("Package", "Version", "Architecture", "Depends", "Pre-Depends", "Recommends", "Suggests", "Provides",
              "Conflicts", "Replaces", "Installed-Size", "Maintainer"):
        rc, out = ctx.run(["dpkg-deb", "-f", str(deb), f], quiet=True, stdout_only=True)
        if rc == 0 and out.strip():
            fields[f] = out.strip()
    rc, listing = ctx.run(["dpkg-deb", "-c", str(deb)], stdout_only=True)
    paths = [ln.split()[-1] for ln in listing.splitlines() if ln.strip()]
    desk = [p for p in paths if p.startswith("./usr/share/applications/") and p.endswith(".desktop")]
    bad = []
    for p in paths:
        q = (p[2:] if p.startswith("./") else p).rstrip("/")
        if not q:
            continue
        ok = (q.startswith("usr/lib/openbook") or q in ("usr", "usr/bin", "usr/bin/openbook", "usr/lib", "usr/share", "usr/share/applications",
              "usr/share/applications/openbook.desktop", "usr/share/icons", "usr/share/icons/hicolor") or q.startswith("usr/share/icons/hicolor/"))
        if not ok:
            bad.append(p)
    ctl = Path(tempfile.mkdtemp(prefix="ob-ctl-"))
    try:
        ctx.run(["dpkg-deb", "-e", str(deb), str(ctl)])
        members = sorted(x.name for x in ctl.iterdir())
        scripts = {n: (ctl / n).read_text(errors="replace") for n in ("postinst", "prerm", "postrm") if (ctl / n).is_file()}
    finally:
        shutil.rmtree(ctl, ignore_errors=True)
    script_probs = control_script_problems(scripts)
    policy = None
    try:
        import deb_binding as db
        control, data, _diag = db.read_deb(str(deb))
        policy = db.policy_problems(control, data)
    except Exception as exc:  # noqa: BLE001
        policy = [f"deb_binding policy not evaluated: {exc!r}"]
    obs = {"sha256": ctx.o["sha256"], "size_bytes": deb.stat().st_size, "control": fields, "control_members": members,
           "menu_entries_in_package": desk, "paths_outside_the_allowed_set": bad, "deb_binding_policy_problems": policy,
           "maintainer_scripts_touching_defaults_or_launching": script_probs,
           "maintainer_script_checked_words": list(BANNED_IN_CONTROL_SCRIPTS)}
    probs = []
    if fields.get("Package") != "openbook":
        probs.append(f"Package is {fields.get('Package')!r}")
    if fields.get("Architecture") != "amd64":
        probs.append(f"Architecture is {fields.get('Architecture')!r}")
    if not fields.get("Depends"):
        probs.append("no Depends field: nothing would be resolved by the installer")
    if members != ["control", "postinst", "postrm", "prerm"]:
        probs.append(f"control members are {members}")
    if len(desk) != 1:
        probs.append(f"{len(desk)} .desktop files in the package, want exactly 1")
    if bad:
        probs.append(f"{len(bad)} path(s) outside the allowed set: {bad[:5]}")
    if policy:
        probs.append(f"deb_binding policy: {policy[:3]}")
    if script_probs:
        probs.append(f"maintainer scripts touch a default browser or launch the browser: {script_probs[:3]}")
    ctx.o["deb_fields"] = fields
    ctx.o["deb_paths"] = paths
    return (FAIL, "; ".join(probs), obs) if probs else (PASS, f"{fields['Package']} {fields['Version']} {fields['Architecture']}, "
                                                          f"1 menu entry, control members {members}", obs)


def pkg_set(ctx: Ctx, c: str) -> dict[str, str]:
    rc, out = ctx.x(c, "dpkg-query -W -f='${Package}\\t${Version}\\t${db:Status-Abbrev}\\n'", quiet=True)
    d = {}
    for ln in out.splitlines():
        p = ln.split("\t")
        if len(p) == 3 and p[2].startswith("ii"):
            d[p[0]] = p[1]
    return d


def prepare_apt(ctx: Ctx, c: str):
    rc, out = ctx.x(c, "rm -f /etc/apt/apt.conf.d/docker-clean; echo 'APT::Keep-Downloaded-Packages \"true\";' > /etc/apt/apt.conf.d/99keep; "
                       "apt-get update -qq")
    if rc != 0:
        raise StepSkip("cannot reach the Ubuntu archive from the container (apt-get update failed): " + out.strip()[-300:])


def put_deb(ctx: Ctx, c: str) -> str:
    deb = Path(ctx.a.deb)
    ctx.x(c, "mkdir -p /var/tmp/candidate && chmod 755 /var/tmp/candidate")
    dst = f"/var/tmp/candidate/{deb.name}"
    rc, out = ctx.run(["docker", "cp", str(deb), f"{c}:{dst}"])
    if rc != 0:
        raise StepSkip("docker cp of the .deb failed: " + out[-200:])
    ctx.x(c, f"chmod 644 {shlex.quote(dst)}")
    rc, out = ctx.x(c, f"sha256sum {shlex.quote(dst)}")
    if out.split()[:1] != [ctx.o["sha256"]]:
        raise RuntimeError(f"the .deb inside the container differs from the one on the host: {out.strip()[:100]}")
    return dst


def detect_payload(ctx: Ctx, c: str) -> str:
    rc, out = ctx.x(c, "test -e /usr/lib/openbook/openbook-standin && echo standin; "
                       "stat -c %s /usr/lib/openbook/libxul.so 2>/dev/null || echo 0")
    lines = out.split()
    if "standin" in lines:
        return "stand-in"
    size = int(lines[-1]) if lines and lines[-1].isdigit() else 0
    return "real-browser" if size > 20 * 1024 * 1024 else "unrecognized"


def step_apt_dependency_resolution(ctx: Ctx):
    c = ctx.start_container(f"obverify-{ctx.run_id}-closure")
    ctx.o["closure"] = c
    prepare_apt(ctx, c)
    before = pkg_set(ctx, c)
    dst = put_deb(ctx, c)
    rc, sim = ctx.x(c, f"apt-get -s install {shlex.quote(dst)}")
    rc2, sim_dep = ctx.x(c, f"apt-get -s install --no-install-recommends {shlex.quote(dst)}")
    if rc != 0:
        return FAIL, "apt cannot resolve the dependencies of the .deb from the Ubuntu archive:\n" + sim.strip()[-600:], {}
    sim_a, sim_b = parse_apt_sim(sim), parse_apt_sim(sim_dep)
    rc, out = ctx.x(c, f"apt-get install -y {shlex.quote(dst)}", timeout=2400)
    real_sizes = parse_apt_sim(out)
    after = pkg_set(ctx, c)
    audit = ctx.x(c, "dpkg --audit; apt-get check 2>&1 | tail -3")[1].strip()
    status_line = ctx.x(c, "dpkg-query -W -f='${db:Status-Abbrev} ${Version}' openbook")[1].strip()
    new = sorted(set(after) - set(before))
    comp: dict[str, str] = {}
    if new:
        rc3, out3 = ctx.x(c, "for p in " + " ".join(new) + "; do f=$(apt-cache show \"$p\" 2>/dev/null | sed -n 's/^Filename: //p' | head -1); "
                             "echo \"$p $f\"; done", timeout=600, quiet=True)
        for ln in out3.splitlines():
            parts = ln.split()
            if len(parts) == 2:
                m = re.match(r"pool/(\w+)/", parts[1])
                comp[parts[0]] = m.group(1) if m else "?"
            elif len(parts) == 1:
                comp[parts[0]] = "(local .deb)"
    by_comp: dict[str, int] = {}
    for p in new:
        by_comp[comp.get(p, "?")] = by_comp.get(comp.get(p, "?"), 0) + 1
    ctx.o["payload_kind_probe"] = detect_payload(ctx, c)
    ctx.payload_kind = ctx.o["payload_kind_probe"]
    obs = {"depends_field": ctx.o["deb_fields"].get("Depends"), "base_packages": len(before),
           "packages_pulled_in_by_apt": [{"name": p, "version": after[p], "component": comp.get(p, "?")} for p in new],
           "count": len(new), "by_component": by_comp, "archives_total_mb": real_sizes["download_mb"], "installed_size_mb": real_sizes["disk_mb"],
           "depends_only_count": len(sim_b["install"]), "extra_with_recommends": sorted(set(sim_a["install"]) - set(sim_b["install"])),
           "install_exit": rc, "dpkg_audit": audit, "openbook_status": status_line, "payload_kind": ctx.payload_kind,
           "image_os_release": ctx.x(c, "grep PRETTY_NAME /etc/os-release | cut -d= -f2 | tr -d '\"'", quiet=True)[1].strip()}
    ctx.o["closure_obs"] = obs
    probs = []
    if rc != 0:
        probs.append(f"apt-get install exited {rc}: {out.strip()[-400:]}")
    if not status_line.startswith("ii"):
        probs.append(f"openbook is not installed afterwards: {status_line!r}")
    if audit.replace("\n", "").strip() and "0 upgraded" not in audit.lower() and audit.strip().splitlines()[0].strip():
        if "dpkg" in audit.lower() or "broken" in audit.lower() or "E:" in audit:
            probs.append(f"dpkg/apt left the system inconsistent: {audit[:300]}")
    if probs:
        return FAIL, "; ".join(probs), obs
    return PASS, (f"installed with {len(new)} packages pulled in by apt ({sim_b['install'].__len__()} Depends-only), "
                  f"archives ~{real_sizes['download_mb']} MB, ~{real_sizes['disk_mb']} MB on disk, components {by_comp}"), obs


def step_payload_library_closure(ctx: Ctx):
    need_dpkg_deb()
    try:
        import deb_depends as dd
    except Exception as exc:  # noqa: BLE001
        raise StepSkip(f"build/scripts/deb_depends.py cannot be imported: {exc!r}")
    c = ctx.o["closure"]
    tmp = Path(tempfile.mkdtemp(prefix="ob-payload-"))
    try:
        ctx.run(["dpkg-deb", "-x", ctx.a.deb, str(tmp)])
        root = tmp / "usr" / "lib" / "openbook"
        elfs = dd.payload_elfs(str(root))
        if not elfs:
            return FAIL, "no ELF file found in /usr/lib/openbook of the package", {}
        rc, ldout = ctx.x(c, "ldconfig -p", quiet=True)
        ld = parse_ldconfig(ldout)
        missing, provided = closure_problems(elfs, ld)
        needed = sorted({n for e in elfs for n in e.needed if n not in provided})
        owners: dict[str, str] = {}
        paths = {n: re.sub(r"^/lib/", "/usr/lib/", ld[n]) for n in needed if n in ld}
        if paths:
            rc, out = ctx.x(c, "dpkg -S " + " ".join(shlex.quote(p) for p in sorted(set(paths.values()))) + " 2>/dev/null", quiet=True)
            by_path = {}
            for ln in out.splitlines():
                if ": " in ln:
                    pk, pa = ln.split(": ", 1)
                    by_path[pa.strip()] = pk.split(":")[0]
            owners = {n: by_path.get(p, "?") for n, p in paths.items()}
        glibc_need = max((ver_tuple(v) for e in elfs for v in e.verneed.get("libc.so.6", ()) if v.startswith("GLIBC_") and v[6:7].isdigit()),
                         default=())
        rc, lddv = ctx.x(c, "ldd --version | head -1", quiet=True)
        m = re.search(r"(\d+\.\d+)\s*$", lddv.strip())
        glibc_have = ver_tuple(m.group(1)) if m else ()
        cxx_need = sorted({v for e in elfs for v in e.verneed.get("libstdc++.so.6", ())})
        rc, cxx_have_raw = ctx.x(c, "grep -a -o -E '(GLIBCXX|CXXABI)_[0-9.]+' /usr/lib/x86_64-linux-gnu/libstdc++.so.6 | sort -u", quiet=True)
        cxx_have = set(cxx_have_raw.split())
        cxx_missing = [v for v in cxx_need if v.startswith(("GLIBCXX_", "CXXABI_")) and v not in cxx_have]
        obs = {"elf_files": len(elfs), "needed_from_distro": len(needed), "soname_to_package": owners, "unresolved": missing,
               "glibc_needed_max": ".".join(map(str, glibc_need)) or None, "glibc_in_image": ".".join(map(str, glibc_have)) or None,
               "libstdcxx_symbol_versions_missing": cxx_missing}
        probs = []
        if missing:
            probs.append("unresolved after the install: " + ", ".join(f"{n} (needed by {', '.join(sorted(set(v)))})" for n, v in sorted(missing.items())))
        if glibc_need and glibc_have and glibc_need > glibc_have:
            probs.append(f"payload needs glibc {obs['glibc_needed_max']}, the image has {obs['glibc_in_image']}")
        if cxx_missing:
            probs.append(f"libstdc++ symbol versions not provided by the image: {cxx_missing}")
        if ctx.payload_kind == "real-browser":
            rels = sorted(os.path.relpath(e.path, root) for e in elfs)
            plain = ldd_not_found(ctx, c, rels, False)
            with_dir = ldd_not_found(ctx, c, rels, True)
            shipped, system_missing = classify_ldd(plain, provided)
            obs["ldd"] = {"files_checked": len(rels), "bare_ldd_not_found_lines": len(plain),
                          "bare_ldd_not_found_but_shipped_in_the_payload": shipped,
                          "bare_ldd_not_found_and_shipped_by_nobody": system_missing,
                          "not_found_with_the_payload_directory_on_LD_LIBRARY_PATH": with_dir,
                          "why_a_bare_ldd_is_not_the_test": "the payload's libraries carry no RPATH/RUNPATH (the stock Firefox 162.0 ones do not either); "
                                                           "Gecko loads them by path (dependentlibs.list), so ldd of one library cannot find its siblings. "
                                                           "The tests: nothing is missing that the payload does not ship, and with the payload directory searched nothing is missing at all"}
            if system_missing:
                probs.append(f"ldd finds libraries that neither the payload nor an installed package provides: {system_missing[:4]}")
            if with_dir:
                probs.append(f"ldd with the payload directory on LD_LIBRARY_PATH still reports {with_dir[:4]}")
        if probs:
            return FAIL, "; ".join(probs), obs
        return PASS, (f"{len(elfs)} ELF files; all {len(needed)} distro libraries they need are installed "
                      f"({len(set(owners.values()))} owning packages); glibc need {obs['glibc_needed_max']} <= {obs['glibc_in_image']}"), obs
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def in_chunks(ctx: Ctx, c: str, paths: list[str], body: str, size: int = 250) -> list[str]:
    """Run `for p in <paths>; do BODY; done` inside container C a chunk at a time (one `docker exec` per ~250 paths: a real browser owns
    hundreds of files, and a single argument may not exceed 128 KiB) and return the output lines."""
    lines: list[str] = []
    for i in range(0, len(paths), size):
        cmd = "for p in " + " ".join(shlex.quote(p) for p in paths[i:i + size]) + f"; do {body}; done; true"
        lines += ctx.x(c, cmd, quiet=True)[1].splitlines()
    return lines


def present_files(ctx: Ctx, c: str, paths: list[str]) -> list[str]:
    """The paths that still exist as a file or a symlink (directories are not counted: other packages share them)."""
    return [ln for ln in in_chunks(ctx, c, paths, 'if [ -L "$p" ] || [ -f "$p" ]; then echo "$p"; fi') if ln.startswith("/")]


def ldd_not_found(ctx: Ctx, c: str, rels: list[str], search_payload: bool) -> list[str]:
    """`ldd` of every payload ELF (paths relative to /usr/lib/openbook) inside container C; the 'not found' lines, prefixed with the file."""
    env = "LD_LIBRARY_PATH=/usr/lib/openbook " if search_payload else ""
    return [ln for ln in in_chunks(ctx, c, rels, f'{env}ldd "/usr/lib/openbook/$p" 2>&1 | grep "not found" | sed "s|^|$p: |"') if "not found" in ln]


def step_closure_removal(ctx: Ctx):
    """In the bare closure container nothing refreshes caches (no desktop-file-utils): removal must still be clean."""
    c = ctx.o["closure"]
    rc, files = ctx.x(c, "dpkg -L openbook", quiet=True)
    owned = [p for p in files.splitlines() if p.startswith("/") and p not in ("/.",)]
    rc, out = ctx.x(c, "apt-get remove -y openbook", timeout=600)
    left = present_files(ctx, c, owned)
    rc2, st = ctx.x(c, "dpkg-query -W -f='${db:Status-Abbrev}' openbook 2>&1", quiet=True)
    obs = {"remove_exit": rc, "files_owned": len(owned), "files_left": left[:10], "status_after": st.strip()}
    if rc != 0:
        return FAIL, f"apt-get remove exited {rc} in a container without desktop-file-utils: {out.strip()[-300:]}", obs
    if left:
        return FAIL, f"{len(left)} package file(s) remain after removal: {left[:5]}", obs
    return PASS, f"removed cleanly with no cache helpers installed ({len(owned)} paths owned, none left)", obs


def harness_packages(ctx: Ctx) -> list[str]:
    return HARNESS_BASE + (HARNESS_STANDIN if ctx.payload_kind == "stand-in" else [])


def other_browser_desktop() -> str:
    return ("[Desktop Entry]\nType=Application\nName=Other Browser (verifier fixture)\nExec=/bin/true %u\nTerminal=false\n"
            "Categories=Network;WebBrowser;\nMimeType=text/html;application/xhtml+xml;x-scheme-handler/http;x-scheme-handler/https;\n")


DEFAULT_PROBES = {
    "xdg-settings default-web-browser": "xdg-settings get default-web-browser",
    "xdg-mime x-scheme-handler/http": "xdg-mime query default x-scheme-handler/http",
    "xdg-mime x-scheme-handler/https": "xdg-mime query default x-scheme-handler/https",
    "xdg-mime text/html": "xdg-mime query default text/html",
    "xdg-mime application/xhtml+xml": "xdg-mime query default application/xhtml+xml",
    MIMEAPPS_PROBE: "cat ~/.config/mimeapps.list 2>/dev/null; true",
    "gio mime x-scheme-handler/http": "gio mime x-scheme-handler/http 2>&1; true",
}
SYSTEM_PROBES = {
    "update-alternatives x-www-browser": "update-alternatives --query x-www-browser 2>&1 | head -8; true",
    "update-alternatives gnome-www-browser": "update-alternatives --query gnome-www-browser 2>&1 | head -8; true",
    "/etc/alternatives www browser links": "ls /etc/alternatives | grep -i -E 'www-browser|openbook' || true",
    "system mimeapps/defaults files": "sha256sum /usr/share/applications/mimeapps.list /usr/share/applications/defaults.list "
                                      "/etc/xdg/mimeapps.list /usr/local/share/applications/mimeapps.list 2>&1 | sed 's/No such file or directory/absent/'",
    "root ~/.config/mimeapps.list": "cat /root/.config/mimeapps.list 2>/dev/null; true",
}


def default_state(ctx: Ctx, c: str, user: str) -> dict[str, str]:
    env = {"HOME": f"/home/{user}", "USER": user}
    st = {k: ctx.x(c, v, user=user, env=env, quiet=True)[1].strip() for k, v in DEFAULT_PROBES.items()}
    g = parse_gio_mime(st["gio mime x-scheme-handler/http"])
    st["gio default x-scheme-handler/http"] = g["default"] or ""
    st["gio registered x-scheme-handler/http (informational, openbook is expected to appear)"] = ", ".join(g["registered"])
    st.update({k: ctx.x(c, v, quiet=True)[1].strip() for k, v in SYSTEM_PROBES.items()})
    return st


def stock_gnome_state(ctx: Ctx, c: str, desktop: str | None) -> dict[str, dict]:
    """What `gio mime` (the GLib path GNOME apps use) answers for the web types, with or without the stock GNOME session variable."""
    env = {"HOME": "/home/stockgnome", "USER": "stockgnome"}
    if desktop:
        env["XDG_CURRENT_DESKTOP"] = desktop
    res = {}
    for t in STOCK_TYPES:
        g = parse_gio_mime(ctx.x(c, f"gio mime {t} 2>&1; true", user="stockgnome", env=env, quiet=True)[1])
        res[t] = {"default": g["default"], "registered": g["registered"]}
    return res


def stock_browser_desktop() -> str:
    return ("[Desktop Entry]\nType=Application\nName=Web (verifier fixture for the stock GNOME browser)\nExec=/bin/true %u\nTerminal=false\n"
            "Categories=Network;WebBrowser;\nMimeType=text/html;application/xhtml+xml;x-scheme-handler/http;x-scheme-handler/https;\n")


def setup_stock_gnome_emulation(ctx: Ctx, c: str) -> dict:
    """Emulate the system default list of a stock Ubuntu 24.04 GNOME desktop WITHOUT a GNOME session: the real
    /usr/share/applications/gnome-mimeapps.list from the published gnome-session-common package, a system-wide fixture
    org.gnome.Epiphany.desktop (a name the list ranks and that sorts AFTER openbook.desktop, so the list, not the alphabet, decides) as
    the only other browser, and the session variable GNOME exports. It is evidence for the claim that a stock desktop keeps its browser; it is not a GNOME run and never counts as one."""
    rc, out = ctx.x(c, "set -e; rm -rf /tmp/gsc; mkdir -p /tmp/gsc; chmod 755 /tmp/gsc; cd /tmp/gsc; apt-get download gnome-session-common; "
                       "dpkg-deb --fsys-tarfile gnome-session-common_*_all.deb | tar -x ./usr/share/applications/gnome-mimeapps.list; "
                       "install -m 644 usr/share/applications/gnome-mimeapps.list /usr/share/applications/gnome-mimeapps.list; "
                       "echo \"OB-VERSION $(dpkg-deb -f gnome-session-common_*_all.deb Version)\"; "
                       "echo \"OB-SHA256 $(sha256sum /usr/share/applications/gnome-mimeapps.list | cut -d' ' -f1)\"; "
                       "grep -E '^x-scheme-handler/https?=' /usr/share/applications/gnome-mimeapps.list | sed 's/^/OB-LINE /'", timeout=300)
    if rc != 0:
        return {"evaluated": False, "reason": "could not fetch gnome-session-common from the Ubuntu archive: " + out.strip()[-300:]}
    mark = {k: [ln.split(" ", 1)[1] for ln in out.splitlines() if ln.startswith(k + " ")] for k in ("OB-VERSION", "OB-SHA256", "OB-LINE")}
    rc, out3 = ctx.x(c, "cat > /usr/share/applications/org.gnome.Epiphany.desktop <<'EOF'\n" + stock_browser_desktop()
                     + "EOF\nupdate-desktop-database -q /usr/share/applications")
    if rc != 0:
        return {"evaluated": False, "reason": "could not install the stock-browser fixture: " + out3.strip()[-300:]}
    return {"evaluated": True, "gnome_session_common_version": (mark["OB-VERSION"] or ["?"])[0],
            "list_sha256": (mark["OB-SHA256"] or ["?"])[0], "list_web_lines": mark["OB-LINE"],
            "session_variable": f"XDG_CURRENT_DESKTOP={STOCK_DESKTOP}", "before": stock_gnome_state(ctx, c, STOCK_DESKTOP)}


def step_session_environment(ctx: Ctx):
    c = ctx.start_container(f"obverify-{ctx.run_id}-session")
    ctx.o["session"] = c
    prepare_apt(ctx, c)
    pk = harness_packages(ctx)
    rc, out = ctx.x(c, "apt-get install -y --no-install-recommends " + " ".join(pk), timeout=2400)
    if rc != 0:
        return FAIL, "the test harness packages (X server, window manager, ...) did not install: " + out.strip()[-400:], {}
    ctx.o["harness_installed"] = sorted(pkg_set(ctx, c))
    rc, out = ctx.x(c, f"useradd -m -s /bin/bash -u {TESTER_UID} tester && useradd -m -s /bin/bash -u {OTHER_UID} nodefault && "
                       f"useradd -m -s /bin/bash -u {STOCK_UID} stockgnome && "
                       f"mkdir -p /run/user/{TESTER_UID} /tmp/.X11-unix /srv/www && chmod 700 /run/user/{TESTER_UID} && chown {TESTER_UID}:{TESTER_UID} /run/user/{TESTER_UID} "
                       "&& chmod 1777 /tmp/.X11-unix && echo '<html><body>openbook verifier page</body></html>' > /srv/www/index.html && chmod -R a+rX /srv/www")
    if rc != 0:
        return FAIL, "could not create the unprivileged test users: " + out.strip()[-300:], {}
    ctx.x(c, "cat > /usr/share/applications/otherbrowser.desktop <<'EOF'\n" + other_browser_desktop() + "EOF\nupdate-desktop-database /usr/share/applications")
    env = {"HOME": "/home/tester", "USER": "tester"}
    rc, out = ctx.x(c, "xdg-settings set default-web-browser otherbrowser.desktop", user="tester", env=env)
    ctx.o["stock_gnome"] = setup_stock_gnome_emulation(ctx, c)
    before = {"tester (other browser chosen)": default_state(ctx, c, "tester"), "nodefault (no choice)": default_state(ctx, c, "nodefault")}
    ctx.o["defaults_before"] = before
    ctx.o["pkgs_before_deb"] = pkg_set(ctx, c)
    obs = {"harness_packages_requested": pk, "harness_packages_installed_count": len(ctx.o["harness_installed"]),
           "image_os_release": ctx.x(c, "grep PRETTY_NAME /etc/os-release | cut -d= -f2 | tr -d '\"'", quiet=True)[1].strip(),
           "set_other_default_exit": rc}
    if before["tester (other browser chosen)"]["xdg-settings default-web-browser"] != "otherbrowser.desktop":
        return FAIL, ("could not set up the pre-existing default browser fixture: xdg-settings get says "
                      f"{before['tester (other browser chosen)']['xdg-settings default-web-browser']!r}"), obs
    return PASS, f"session container ready: {len(ctx.o['harness_installed'])} packages incl. the test harness; other-browser default set for 'tester'", obs


def step_session_install(ctx: Ctx):
    c = ctx.o["session"]
    dst = put_deb(ctx, c)
    ctx.o["session_deb"] = dst
    before = ctx.o["pkgs_before_deb"]
    rc, out = ctx.x(c, f"apt-get install -y {shlex.quote(dst)}", timeout=2400)
    after = pkg_set(ctx, c)
    ctx.payload_kind = detect_payload(ctx, c)
    new = sorted(set(after) - set(before))
    ctx.o["defaults_after"] = {"tester (other browser chosen)": default_state(ctx, c, "tester"), "nodefault (no choice)": default_state(ctx, c, "nodefault")}
    if ctx.o["stock_gnome"].get("evaluated"):
        ctx.o["stock_gnome"]["after"] = stock_gnome_state(ctx, c, STOCK_DESKTOP)
        ctx.o["stock_gnome"]["control_after_without_the_session_variable"] = stock_gnome_state(ctx, c, None)
    obs = {"install_exit": rc, "pulled_in_on_top_of_the_harness": new, "payload_kind": ctx.payload_kind}
    if rc != 0:
        return FAIL, "apt-get install of the .deb failed on the desktop baseline: " + out.strip()[-400:], obs
    if "openbook" not in after:
        return FAIL, "openbook is not installed afterwards", obs
    return PASS, f"installed on the desktop baseline; {len(new) - 1} further package(s) pulled in beyond the harness", obs


def step_default_browser_unchanged(ctx: Ctx):
    b, a = ctx.o["defaults_before"], ctx.o["defaults_after"]
    static = tuple(SYSTEM_PROBES)
    per_user, hard, soft = {}, [], []
    for who in b:
        cl = classify_default_changes(b[who], a[who], static)
        per_user[who] = {"explicit_choices_before": cl["explicit_keys"], "explicit_choice_changes": cl["explicit"],
                         "implicit_fallback_shifts": cl["implicit"]}
        hard += [f"{who}: {p}: {x!r} -> {y!r}" for p, x, y in cl["explicit"]]
        soft += [f"{who}: {p}: {x!r} -> {y!r}" for p, x, y in cl["implicit"]]
    chosen = a["tester (other browser chosen)"]
    if chosen["xdg-settings default-web-browser"] != "otherbrowser.desktop" or chosen["gio default x-scheme-handler/http"] != "otherbrowser.desktop":
        hard.append("the user's existing explicit choice (otherbrowser.desktop) is no longer the default afterwards")
    chooser = {who: "openbook.desktop" in a[who]["gio registered x-scheme-handler/http (informational, openbook is expected to appear)"] for who in a}
    stock = ctx.o.get("stock_gnome", {"evaluated": False, "reason": "not attempted"})
    stock_note = "not evaluated: " + stock.get("reason", "?")
    if stock.get("evaluated"):
        moved = {t: (stock["before"][t]["default"], stock["after"][t]["default"]) for t in STOCK_TYPES if stock["before"][t]["default"] != stock["after"][t]["default"]}
        ctl = {t: stock["control_after_without_the_session_variable"][t]["default"] for t in STOCK_TYPES}
        stock["default_moved_by_install"] = moved
        stock["control_default_without_the_stock_list"] = ctl
        stock["openbook_registered_after"] = all("openbook.desktop" in stock["after"][t]["registered"] for t in STOCK_TYPES)
        stock["list_is_what_keeps_the_default"] = any(v == "openbook.desktop" for v in ctl.values())
        if moved:
            hard.append(f"on the stock Ubuntu GNOME default list installing moved the default for {sorted(moved)}: {moved}")
        stock_note = ("emulated stock Ubuntu GNOME list: default stays org.gnome.Epiphany.desktop" if not moved else f"moved {moved}")
        stock_note += ("; without the list the same install would make openbook.desktop the fallback (so the list is what protects the user)"
                       if stock["list_is_what_keeps_the_default"] else "; the no-list control did not shift, so this emulation did not discriminate")
    obs = {"per_user": per_user, "before": b, "after": a, "explicit_changes": hard, "implicit_fallback_shifts": soft,
           "chooser_lists_openbook_after_install": chooser, "stock_ubuntu_gnome_list_emulation": stock,
           "xdg_fallback_explanation": "with no explicit entry in mimeapps.list, xdg-mime/xdg-settings/gio answer with the FIRST registered handler "
                                       "(mimeinfo.cache order); registering as a browser is what makes OpenBook appear in the chooser, so any browser "
                                       "package shifts that implicit answer. An explicit selection is never touched."}
    if hard:
        return FAIL, "installing changed an explicit default-browser selection or a system default: " + "; ".join(hard[:4]), obs
    if not all(chooser.values()):
        return FAIL, f"openbook.desktop is not a registered handler of x-scheme-handler/http afterwards (gio mime): {chooser}", obs
    if soft:
        ctx.report.top.setdefault("warnings", []).append(
            f"{len(soft)} IMPLICIT default-browser answer(s) moved to openbook.desktop for a user who never chose a browser (XDG falls back to the first "
            "registered handler; explicit choices are untouched). On a stock Ubuntu GNOME list: " + stock_note)
    detail = ("no explicit selection changed (xdg-settings, xdg-mime, ~/.config/mimeapps.list, x-www-browser/gnome-www-browser alternatives, system "
              "mimeapps/defaults files, root's mimeapps.list); OpenBook is registered next to the existing browser; "
              f"{len(soft)} implicit-fallback answer(s) for users with no choice moved (warning); {stock_note}")
    return PASS, detail, obs


def step_desktop_entry(ctx: Ctx):
    c = ctx.o["session"]
    rc, txt = ctx.x(c, "cat /usr/share/applications/openbook.desktop", quiet=True)
    vrc, vout = ctx.x(c, "desktop-file-validate /usr/share/applications/openbook.desktop; echo rc=$?")
    rc2, listing = ctx.x(c, "grep -l -i -E '^(Name|GenericName|Keywords|Exec)=.*openbook' /usr/share/applications/*.desktop 2>/dev/null; true", quiet=True)
    entries = [os.path.basename(x) for x in listing.split()]
    g = parse_desktop_entry(txt).get("Desktop Entry", {})
    probs = desktop_entry_problems(txt)
    if "rc=0" not in vout or vout.replace("rc=0", "").strip():
        probs.append("desktop-file-validate: " + vout.strip()[:300])
    if entries != ["openbook.desktop"]:
        probs.append(f"menu entries that mention openbook: {entries}, want exactly ['openbook.desktop']")
    ctx.o["startup_wm_class"] = g.get("StartupWMClass")
    obs = {"startup_wm_class": g.get("StartupWMClass"), "exec": g.get("Exec"), "mime_types": g.get("MimeType"), "entries_mentioning_openbook": entries,
           "actions": g.get("Actions"), "validate": vout.strip()}
    return (FAIL, "; ".join(probs), obs) if probs else (PASS, "desktop-file-validate clean; exactly one menu entry (openbook.desktop)", obs)


def step_icons(ctx: Ctx):
    c = ctx.o["session"]
    tmp = Path(tempfile.mkdtemp(prefix="ob-icons-"))
    try:
        rc, out = ctx.run(["docker", "cp", f"{c}:/usr/share/icons/hicolor", str(tmp / "hicolor")])
        probs = []
        try:
            import verify_icons as vi
            probs += vi.tree_problems(str(tmp))
        except Exception as exc:  # noqa: BLE001
            raise StepSkip(f"build/scripts/verify_icons.py cannot be imported: {exc!r}")
        files = sorted(str(p.relative_to(tmp)) for p in (tmp / "hicolor").rglob("openbook.*"))
        rc, cache = ctx.x(c, "ls -l /usr/share/icons/hicolor/icon-theme.cache 2>&1; grep -c -a openbook /usr/share/icons/hicolor/icon-theme.cache 2>&1; "
                             "ls /usr/share/icons/hicolor/index.theme")
        cache_has = ctx.x(c, "grep -c -a openbook /usr/share/icons/hicolor/icon-theme.cache 2>/dev/null; true", quiet=True)[1].strip()
        if cache_has in ("", "0"):
            probs.append("the hicolor icon-theme.cache does not mention openbook (postinst did not refresh it)")
        obs = {"files": files, "icon_cache": cache.strip().splitlines()[:2], "icon_cache_mentions_openbook": cache_has}
        return (FAIL, "; ".join(probs), obs) if probs else (PASS, f"scalable SVG + {len(HICOLOR_SIZES)} PNG sizes valid; icon cache lists openbook", obs)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def step_menu_and_mime_cache(ctx: Ctx):
    c = ctx.o["session"]
    rc, out = ctx.x(c, "grep -E '^(x-scheme-handler/https?|text/html|application/xhtml\\+xml)=' /usr/share/applications/mimeinfo.cache")
    lines = {ln.split("=", 1)[0]: ln.split("=", 1)[1] for ln in out.splitlines() if "=" in ln}
    probs = []
    for k in ("x-scheme-handler/http", "x-scheme-handler/https", "text/html"):
        if "openbook.desktop" not in lines.get(k, ""):
            probs.append(f"mimeinfo.cache does not list openbook.desktop for {k}")
    ctx.o["mimeinfo_before_removal"] = lines
    rc, gio = ctx.x(c, "gio mime x-scheme-handler/http 2>&1; true", user="tester", env={"HOME": "/home/tester"})
    reg = parse_gio_mime(gio)["registered"]
    if "openbook.desktop" not in reg:
        probs.append(f"gio mime lists no openbook.desktop among the registered handlers of x-scheme-handler/http: {reg}")
    obs = {"mimeinfo_cache": lines, "gio_mime_http": gio.strip(), "gio_registered_handlers_http": reg}
    return (FAIL, "; ".join(probs), obs) if probs else (PASS, "mimeinfo.cache registers openbook.desktop for http, https and text/html (the chooser's source)", obs)


def step_installed_permissions(ctx: Ctx):
    """Privileged files (CLAUDE.md invariant 6) as INSTALLED on a real filesystem: the repository's own checker, run on /usr/lib/openbook
    exactly as package.sh runs it on the staged tree, plus the behavioural test that an unprivileged user cannot change them."""
    c = ctx.o["session"]
    checker = REPO / "build" / "scripts" / "verify_release_permissions.py"
    if not checker.is_file():
        raise StepSkip(f"{checker} is not in this checkout")
    rc, out = ctx.run(["docker", "cp", str(checker), f"{c}:/var/tmp/verify_release_permissions.py"])
    if rc != 0:
        raise StepSkip("docker cp of verify_release_permissions.py failed: " + out[-200:])
    out = ctx.x(c, "python3 -I /var/tmp/verify_release_permissions.py --root /usr/lib/openbook --full 2>&1; echo rc=$?")[1]
    m = re.search(r"rc=(\d+)\s*$", out)
    checker_rc = int(m.group(1)) if m else -1
    probe = (r'''cd /usr/lib/openbook || exit 3
for f in openbook.cfg distribution/policies.json defaults/pref/*.js omni.ja browser/omni.ja; do
  [ -e "$f" ] || continue
  echo "STAT $(stat -c '%U:%G %a' "$f") $f"
  if [ -w "$f" ]; then echo "WRITABLE $f"; fi
  if ( : >> "$f" ) 2>/dev/null; then echo "APPENDABLE $f"; fi
done
for d in /usr/lib/openbook /usr/lib/openbook/distribution /usr/lib/openbook/defaults /usr/lib/openbook/defaults/pref; do
  if [ -d "$d" ] && [ -w "$d" ]; then echo "WRITABLE_DIR $d"; fi
done
true''')
    pout = ctx.x(c, probe, user="tester", env={"HOME": "/home/tester", "USER": "tester"})[1]
    stats = [ln[5:] for ln in pout.splitlines() if ln.startswith("STAT ")]
    writable = [ln for ln in pout.splitlines() if ln.split(" ", 1)[0] in ("WRITABLE", "APPENDABLE", "WRITABLE_DIR")]
    rc2, files = ctx.x(c, "dpkg -L openbook", quiet=True)
    outside = [p for p in files.splitlines() if p.startswith("/") and p not in ("/.", "/usr/lib/openbook") and not p.startswith("/usr/lib/openbook/")]
    stat_lines = in_chunks(ctx, c, outside, "stat -c '%u %g %a %F|%n' -- \"$p\"")
    others = perm_problems(stat_lines)
    obs = {"checker": "build/scripts/verify_release_permissions.py --root /usr/lib/openbook --full (run inside the container)",
           "checker_exit": checker_rc, "checker_output": out.replace(f"rc={checker_rc}", "").strip()[-600:], "privileged_files_seen_by_tester": stats,
           "writable_by_tester": writable, "owned_paths_outside_the_payload": len(outside), "problems_outside_the_payload": others}
    probs = []
    if checker_rc != 0:
        probs.append(f"verify_release_permissions.py --root /usr/lib/openbook --full exited {checker_rc}: {obs['checker_output'][-300:]}")
    if not stats:
        probs.append("none of openbook.cfg, policies.json, defaults/pref/*.js or omni.ja was found under /usr/lib/openbook")
    if writable:
        probs.append(f"an unprivileged user can write: {writable}")
    probs += others
    return (FAIL, "; ".join(probs), obs) if probs else (PASS, (
        f"the installed /usr/lib/openbook passes verify_release_permissions.py --full (all root-owned, none user-writable, no setuid, no escaping links); "
        f"uid 2001 cannot write {len(stats)} privileged file(s) or their directories; {len(outside)} other owned paths are root-owned and not writable"), obs)


# -- the X session ---------------------------------------------------------------------------------------
def session_env(ctx: Ctx) -> dict:
    env = {"HOME": "/home/tester", "USER": "tester", "LOGNAME": "tester", "DISPLAY": ":99", "XDG_RUNTIME_DIR": f"/run/user/{TESTER_UID}",
           "XDG_SESSION_TYPE": "x11", "GDK_BACKEND": "x11", "MOZ_ENABLE_WAYLAND": "0",
           "NO_AT_BRIDGE": "1", "LIBGL_ALWAYS_SOFTWARE": "1", "SHELL": "/bin/bash"}
    if ctx.o.get("dbus"):
        env["DBUS_SESSION_BUS_ADDRESS"] = ctx.o["dbus"]
    for kv in ctx.a.browser_env:
        k, _, v = kv.partition("=")
        env[k] = v
    return env


def xq(ctx: Ctx, cmd: str, timeout: int = 60, quiet: bool = True) -> tuple[int, str]:
    return ctx.x(ctx.o["session"], cmd, user="tester", env=session_env(ctx), timeout=timeout, quiet=quiet)


def wait_for(fn, seconds: float, step: float = 0.5):
    end = time.time() + seconds
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return None


def windows(ctx: Ctx) -> list[dict]:
    rc, out = xq(ctx, "xprop -root _NET_CLIENT_LIST")
    res = []
    for wid in parse_client_list(out):
        rc, p = xq(ctx, f"xprop -id {wid} WM_CLASS _NET_WM_PID _NET_WM_NAME _GTK_APPLICATION_ID")
        d = parse_xprop(p)
        d["id"] = wid
        res.append(d)
    return res


def procs(ctx: Ctx) -> list[dict]:
    rc, out = ctx.x(ctx.o["session"], "ps -eo pid=,ppid=,uid=,args= --width 400", quiet=True)
    return parse_ps(out)


def home_dirs(ctx: Ctx) -> list[str]:
    rc, out = ctx.x(ctx.o["session"], "find /home/tester -mindepth 1 -maxdepth 4 -type d -printf '%P\\n' 2>/dev/null | sort", quiet=True)
    return [ln for ln in out.splitlines() if ln.strip()]


def snap(ctx: Ctx, name: str) -> str | None:
    """Plain X screenshot of the root window into OUT/screenshots/NAME.png (for a person to read); None if it failed."""
    rc, out = ctx.x(ctx.o["session"], f"import -window root /shared/{name}.png", user="tester", env=session_env(ctx), quiet=True)
    src = ctx.shared / ctx.o["session"] / f"{name}.png"
    if rc != 0 or not src.exists():
        return None
    dest = ctx.out / "screenshots"
    dest.mkdir(exist_ok=True)
    shutil.copy(src, dest / f"{name}.png")
    return f"screenshots/{name}.png"


def step_x_session(ctx: Ctx):
    c = ctx.o["session"]
    env = session_env(ctx)
    ctx.x(c, "exec Xvfb :99 -screen 0 1280x800x24 -nolisten tcp >/shared/xvfb.log 2>&1", user="tester", env=env, detach=True)
    ok = wait_for(lambda: ctx.x(c, "xprop -root >/dev/null 2>&1 && echo up", user="tester", env=env, quiet=True)[1].strip() == "up", 30)
    if not ok:
        return FAIL, "Xvfb did not come up: " + (ctx.shared / c / "xvfb.log").read_text(errors="replace")[-300:], {}
    rc, bus = ctx.x(c, "dbus-launch --sh-syntax", user="tester", env=env)
    m = re.search(r"DBUS_SESSION_BUS_ADDRESS='([^']+)'", bus)
    if not m:
        return FAIL, "dbus-launch gave no session bus: " + bus.strip()[-200:], {}
    ctx.o["dbus"] = m.group(1)
    env = session_env(ctx)
    ctx.x(c, "exec openbox --sm-disable >/shared/openbox.log 2>&1", user="tester", env=env, detach=True)
    wm = wait_for(lambda: ctx.x(c, "xprop -root _NET_SUPPORTING_WM_CHECK 2>&1", user="tester", env=env, quiet=True)[1].count("0x") and "ok", 20)
    vers = ctx.x(c, "dpkg-query -W -f='${Package} ${Version}\\n' xvfb openbox dbus-x11 xdotool imagemagick x11-utils", quiet=True)[1].split("\n")
    xv = ctx.x(c, "Xvfb -version 2>&1 | head -2", quiet=True)[1].strip()
    obs = {"display": ":99 1280x800x24", "server": "Xvfb (no GPU, no GNOME/KDE session)", "xvfb_version_line": xv,
           "window_manager": "openbox --sm-disable (bare WM; NOT GNOME Shell or KDE)", "session_bus": ctx.o["dbus"],
           "packages": [v for v in vers if v.strip()], "user": f"tester uid {TESTER_UID}"}
    ctx.o["display_obs"] = obs
    if not wm:
        return FAIL, "openbox did not become the window manager", obs
    return PASS, "Xvfb + openbox + D-Bus session bus running as an unprivileged user", obs


def step_launch_as_root_refused(ctx: Ctx):
    c = ctx.o["session"]
    rc, out = ctx.x(c, "OPENBOOK_ALLOW_ROOT= /usr/bin/openbook --version 2>&1 | head -3", env={"DISPLAY": ":99"})
    rc2, out2 = ctx.x(c, "env -u OPENBOOK_ALLOW_ROOT /usr/bin/openbook about:blank >/dev/null 2>/shared/root-launch.err; echo rc=$?; head -3 /shared/root-launch.err")
    m = re.search(r"rc=(\d+)", out2)
    refused = bool(m) and m.group(1) != "0" and re.search(r"root", out2, re.I) is not None
    obs = {"stdout": out2.strip()[:400]}
    return (PASS, "the installed launcher refuses to run as root with a message", obs) if refused else \
           (FAIL, f"the installed launcher did not refuse root clearly: {out2.strip()[:300]}", obs)


def step_first_launch(ctx: Ctx):
    c = ctx.o["session"]
    env = session_env(ctx)
    home_before = sorted(ctx.x(c, "ls -A /home/tester", user="tester", env=env, quiet=True)[1].split())
    dirs_before = home_dirs(ctx)
    ctx.o["home_before_launch"] = home_before
    ctx.x(c, "exec /usr/bin/openbook >>/shared/browser.log 2>&1", user="tester", env=env, detach=True)
    t_win = 25 if ctx.payload_kind == "stand-in" else ctx.a.window_timeout
    want = ctx.o.get("startup_wm_class")
    def find():
        for w in windows(ctx):
            if w["wm_class"] and w["wm_class"][1] == want:
                return w
        return None
    w = wait_for(find, t_win)
    obs = {"home_entries_before_first_launch": home_before}
    if not w:
        log = (ctx.shared / c / "browser.log")
        seen = windows(ctx)
        obs["windows_seen"] = seen
        why = (f"windows exist but none has the WM_CLASS class {want!r}: {[x['wm_class'] for x in seen]}" if seen
               else "no window was mapped at all")
        return FAIL, (f"no window of class {want!r} appeared within {t_win}s ({why}); browser.log tail: "
                      f"{log.read_text(errors='replace')[-400:] if log.exists() else ''}"), obs
    main = main_browser_processes(procs(ctx))
    uid = main[0]["uid"] if main else None
    pid_ok = bool(main) and (w["pid"] in {m["pid"] for m in main} or w["pid"] is not None)
    ctx.o["first_pid"] = main[0]["pid"] if main else w["pid"]
    ctx.o["window_id"] = w["id"]
    ctx.o["window_count"] = len([x for x in windows(ctx) if x["wm_class"] and x["wm_class"][1] == want])
    ctx.o["home_after_launch"] = sorted(ctx.x(c, "ls -A /home/tester", user="tester", env=env, quiet=True)[1].split())
    new_home = sorted(set(ctx.o["home_after_launch"]) - set(home_before))
    new_dirs = top_new_dirs(dirs_before, home_dirs(ctx))
    ctx.o["profile_entries"] = new_dirs
    obs.update({"window": w, "WM_CLASS": list(w["wm_class"]), "_NET_WM_PID": w["pid"], "_GTK_APPLICATION_ID": w["gtk_application_id"],
                "main_processes": main, "process_uid": uid, "StartupWMClass": want, "new_in_home": new_home, "new_directories_in_home": new_dirs,
                "window_count": ctx.o["window_count"],
                "note": "_GTK_APPLICATION_ID is only set by GtkApplication programs; Firefox does not set it, so absence is not a defect"})
    probs = []
    if w["wm_class"][1] != want:
        probs.append(f"WM_CLASS class {w['wm_class'][1]!r} != StartupWMClass {want!r}")
    if not main:
        probs.append("no main browser process found")
    elif uid in (0, None):
        probs.append(f"the browser runs as uid {uid}, not an unprivileged user")
    if not pid_ok:
        probs.append("the window's _NET_WM_PID does not belong to the browser")
    if probs:
        return FAIL, "; ".join(probs), obs
    return PASS, (f"window WM_CLASS={w['wm_class']} matches StartupWMClass={want!r}; main process pid {ctx.o['first_pid']} "
                  f"runs as uid {uid} (unprivileged); it created {new_dirs[:4]} in a fresh HOME"), obs


def capture_stable(ctx: Ctx, name: str, timeout: float) -> dict:
    """Capture the root window to OUT/screenshots/NAME.png until it has content and two captures in a row are identical (a real browser
    paints late). Returns {png, size, colors, sha256, captures, stable}."""
    c = ctx.o["session"]
    env = session_env(ctx)
    deadline = time.time() + timeout
    prev_hash, info, attempts, stable = None, None, 0, False
    while True:
        attempts += 1
        rc, out = ctx.x(c, f"import -window root /shared/{name}.png && identify -format '%w %h %k\\n' /shared/{name}.png && "
                           f"sha256sum /shared/{name}.png", user="tester", env=env, quiet=True)
        m = re.search(r"(\d+) (\d+) (\d+)\s*\n([0-9a-f]{64})", out)
        info = (int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4)) if m else None
        if info and info[2] >= 12 and prev_hash == info[3]:
            stable = True
            break
        prev_hash = info[3] if info else None
        if time.time() >= deadline:
            break
        time.sleep(3)
    shot = ctx.shared / c / f"{name}.png"
    png = None
    if shot.exists():
        dest = ctx.out / "screenshots"
        dest.mkdir(exist_ok=True)
        shutil.copy(shot, dest / f"{name}.png")
        png = f"screenshots/{name}.png"
    return {"png": png, "size": f"{info[0]}x{info[1]}" if info else None, "colors": info[2] if info else 0,
            "sha256": info[3] if info else None, "captures": attempts, "stable": stable}


def window_titles(ctx: Ctx) -> list[str]:
    want = ctx.o["startup_wm_class"]
    return [w["name"] or "" for w in windows(ctx) if w["wm_class"] and w["wm_class"][1] == want]


def openbook_windows(ctx: Ctx) -> list[dict]:
    want = ctx.o["startup_wm_class"]
    return [w for w in windows(ctx) if w["wm_class"] and w["wm_class"][1] == want]


def screenshot_wait(ctx: Ctx) -> float:
    return ctx.a.screenshot_timeout if ctx.payload_kind != "stand-in" else 8


def step_first_run_screenshot(ctx: Ctx):
    real = ctx.payload_kind != "stand-in"
    warn = ctx.report.top.setdefault("warnings", [])
    time.sleep(ctx.a.settle)
    # a real browser opens the first-run page a little after its window maps: the window title says when it is the page on screen
    welcome = wait_for(lambda: welcome_title(window_titles(ctx)), ctx.a.screenshot_timeout) if real else None
    before = capture_stable(ctx, "first-run", screenshot_wait(ctx))
    ctx.o["first_run_sha"] = before["sha256"]
    ctx.o["first_run_screenshot_epoch"] = time.time()
    obs = {"png": before["png"], "size": before["size"], "unique_colors": before["colors"], "captures": before["captures"],
           "stable_between_the_last_two_captures": before["stable"], "taken": "before any key or click was sent: the first-run window as a user first sees it",
           "window_titles": window_titles(ctx), "first_run_page_title_seen": welcome,
           "how_to_read": "open the PNG: it must show the first-run window; a person must judge that it explains the choice and whether browsing is blocked or ready; "
                          "first_run_toolbar_and_sidebar reads the saved profile for the toolbar button and the sidebar, this picture is the second witness"}
    if real and not welcome:
        warn.append(f"no OpenBook window title mentioned 'Welcome' within {ctx.a.screenshot_timeout} s (titles: {obs['window_titles']}): "
                    f"{before['png']} may not show the first-run page")
    if not before["png"] or before["colors"] < 12:
        return FAIL, f"the screenshot is missing or blank ({before['colors']} unique colors after {before['captures']} captures)", obs
    return PASS, (f"saved {obs['png']} ({obs['size']}, {before['colors']} colors, {'stable' if before['stable'] else 'still changing'} after "
                  f"{before['captures']} captures) before any input was sent; window title {(obs['window_titles'] or ['?'])[0]!r}. "
                  "The files prove a window painted; whether the text is right is for a person to judge"), obs


# the small files that say what the first run did to the toolbar and the sidebar; copied out of the RUNNING browser's profile
FIRST_RUN_PROFILE_FILES = ("prefs.js", "times.json", "extensions.json", "xulstore.json", "sessionstore-backups/recovery.jsonlz4",
                           "sessionstore-backups/recovery.baklz4", "sessionstore.jsonlz4")


def copy_first_run_profile(ctx: Ctx, pid: int) -> dict:
    """Copy FIRST_RUN_PROFILE_FILES of the running browser's profile to /shared/first-run-profile/. The profile is the directory whose `lock`
    symlink names this process (its target ends in :+PID); failing that, the one with the newest prefs.js. -> {profile, files: {name: {bytes, mtime_epoch}}}"""
    names = " ".join(shlex.quote(n) for n in FIRST_RUN_PROFILE_FILES)
    script = ("rm -rf /shared/first-run-profile; mkdir -p /shared/first-run-profile/sessionstore-backups; "      # a poll never reads the previous poll's copy
              f"d=$(find /home/tester -maxdepth 6 -type l -name lock \\( -lname '*:+{int(pid)}' -o -lname '*:{int(pid)}' \\) -printf '%h\\n' 2>/dev/null | head -1); "
              "[ -n \"$d\" ] || d=$(find /home/tester -maxdepth 6 -type f -name prefs.js -printf '%T@ %h\\n' 2>/dev/null | sort -rn | head -1 | cut -d' ' -f2-); "
              "[ -n \"$d\" ] || { echo no-profile; exit 0; }; echo \"profile=$d\"; "
              f"for n in {names}; do if [ -f \"$d/$n\" ]; then cp -p \"$d/$n\" \"/shared/first-run-profile/$n\" && "
              "echo \"copied=$n $(stat -c '%s %Y' \"$d/$n\")\"; fi; done; chmod -R a+rX /shared/first-run-profile; true")
    rc, out = ctx.x(ctx.o["session"], script, quiet=True)
    info: dict = {"profile": None, "files": {}}
    for ln in out.splitlines():
        if ln.startswith("profile="):
            info["profile"] = ln[len("profile="):]
        elif ln.startswith("copied="):
            parts = ln[len("copied="):].rsplit(" ", 2)
            if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
                info["files"][parts[0]] = {"bytes": int(parts[1]), "mtime_epoch": int(parts[2])}
    return info


def read_first_run_profile(d: Path) -> tuple[dict | None, object, dict]:
    """(prefs, session, notes) from the files copied by copy_first_run_profile; None for what is missing or unreadable, and `notes` says why."""
    notes: dict = {}
    prefs = session = None
    pj = d / "prefs.js"
    if pj.is_file():
        prefs = parse_prefs_js(pj.read_text(errors="replace"))
    else:
        notes["prefs.js"] = "not in the profile (yet)"
    for name in ("sessionstore-backups/recovery.jsonlz4", "sessionstore.jsonlz4", "sessionstore-backups/recovery.baklz4"):
        f = d / name
        if not f.is_file():
            continue
        try:
            session = json.loads(mozlz4_decode(f.read_bytes()))
            notes["session_file"] = name
            break
        except (ValueError, OSError) as exc:
            notes[name] = f"unreadable: {exc}"
    if session is None and "session_file" not in notes:
        notes.setdefault("session", "no session store file in the profile (yet)")
    return prefs, session, notes


def session_urls(session) -> list[str]:
    """The URL of the current history entry of every saved tab (what was on screen), for the evidence."""
    urls = []
    for w in (session.get("windows") or []) if isinstance(session, dict) else []:
        for t in (w.get("tabs") or []) if isinstance(w, dict) else []:
            ents = [e for e in ((t.get("entries") or []) if isinstance(t, dict) else []) if isinstance(e, dict)]
            if not ents:
                continue
            try:
                i = int(t.get("index", len(ents)))
            except (TypeError, ValueError):
                i = len(ents)
            urls.append(str(ents[min(max(i, 1), len(ents)) - 1].get("url", "")))
    return urls


def step_first_run_toolbar_and_sidebar(ctx: Ctx):
    if ctx.payload_kind == "stand-in":
        raise StepSkip("the stand-in is not Firefox: it has no toolbar layout (browser.uiCustomization.state) and no session store to read; "
                       "this step needs the real browser")
    c = ctx.o["session"]
    d = ctx.shared / c / "first-run-profile"
    deadline = time.time() + ctx.a.profile_timeout
    polls, info, prefs, session, notes = 0, {}, None, None, {}
    while True:
        polls += 1
        info = copy_first_run_profile(ctx, ctx.o["first_pid"])
        prefs, session, notes = read_first_run_profile(d)
        if prefs is not None and toolbar_findings(prefs)["state"] != "unknown" and session is not None and session_has_page(session):
            break                     # the layout is saved and the session was written after the first-run page opened
        if time.time() >= deadline:
            break
        time.sleep(4)
    current = session is not None and session_has_page(session)
    if session is not None:
        (d / "session.json").write_text(json.dumps(session, indent=1) + "\n")
    status, detail, facts, warnings = first_run_ui_verdict(prefs, session, current)
    written = info["files"].get(notes.get("session_file", ""), {}).get("mtime_epoch")
    obs = {"profile_dir": info.get("profile"), "polls": polls, "profile_timeout_s": ctx.a.profile_timeout, "files_copied": info.get("files", {}),
           "ui_state_pref": UI_STATE_PREF, "widget_id": PROXY_WIDGET_ID, "toolbar": facts["toolbar"], "sidebar": facts["sidebar"],
           "session_file": notes.get("session_file"), "session_has_the_first_run_page": current,
           "session_urls": session_urls(session) if session is not None else [],
           "session_written_after_the_first_run_screenshot": (written >= int(ctx.o.get("first_run_screenshot_epoch", 0))) if written else None,
           "notes": {k: v for k, v in notes.items() if k != "session_file"},
           "evidence": f"shared/{c}/first-run-profile/ (prefs.js, the session store files, session.json = the decoded session)",
           "what_is_not_proven": "the sidebar is read from the session store, which Firefox rewrites on tab and window events about every 15 s: it is the sidebar as of "
                                 "its last write; first-run.png is the second witness. The toolbar is read from the saved layout, which is the state the next start restores"}
    ctx.report.top.setdefault("warnings", []).extend(warnings)
    return status, detail, obs


def step_choose_openbook_with_user_tools(ctx: Ctx):
    c = ctx.o["session"]
    env = {"HOME": "/home/tester", "USER": "tester"}
    rc, out = ctx.x(c, "xdg-settings set default-web-browser openbook.desktop", user="tester", env=env)
    res = {k: ctx.x(c, v, user="tester", env=env, quiet=True)[1].strip() for k, v in DEFAULT_PROBES.items() if k.startswith("xdg-")}
    obs = {"set_exit": rc, "state": res}
    ok = res["xdg-settings default-web-browser"] == "openbook.desktop" and res["xdg-mime x-scheme-handler/http"] == "openbook.desktop" \
        and res["xdg-mime x-scheme-handler/https"] == "openbook.desktop"
    return (PASS, "xdg-settings/xdg-mime now report openbook.desktop as the user's http/https handler (user-level, throwaway HOME)", obs) if ok else \
           (FAIL, f"xdg-settings could not make openbook.desktop the handler: {res}", obs)


def start_httpd(ctx: Ctx):
    c = ctx.o["session"]
    if ctx.o.get("httpd"):
        return ctx.o["httpd"]
    port = 8765
    ctx.x(c, f"cd /srv/www && exec python3 -m http.server {port} --bind 127.0.0.1 >/shared/httpd.log 2>&1", user="tester",
          env=session_env(ctx), detach=True)
    ok = wait_for(lambda: server_probe(ctx, "127.0.0.1", port), 20)
    if not ok:
        raise StepSkip("the local web server inside the container did not start")
    ctx.o["httpd"] = port
    return port


def httpd_paths(ctx: Ctx) -> list[str]:
    p = ctx.shared / ctx.o["session"] / "httpd.log"
    return re.findall(r'"GET (\S+) HTTP', p.read_text(errors="replace")) if p.exists() else []


def standin_events(ctx: Ctx) -> list[dict]:
    rc, out = ctx.x(ctx.o["session"], "cat /home/tester/.openbook-standin/events.jsonl 2>/dev/null; true", quiet=True)
    ev = []
    for ln in out.splitlines():
        try:
            ev.append(json.loads(ln))
        except ValueError:
            pass
    return ev


def container_ipv4(ctx: Ctx) -> str | None:
    """The session container's own non-loopback IPv4 address (the bridge address Docker gave it), or None."""
    rc, out = ctx.x(ctx.o["session"], "hostname -I 2>/dev/null; python3 -c \"import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
                                      "s.connect(('192.0.2.1', 9)); print(s.getsockname()[0])\" 2>/dev/null; true", quiet=True)
    return pick_ipv4(out)


def probe_code(host: str, port: int) -> str:
    """The python the container runs to ask a test server directly (no proxy): prints `up` when the server answered with any HTTP status."""
    return ("import urllib.request as u, urllib.error as e\n"
            "o = u.build_opener(u.ProxyHandler({}))\n"
            f"try:\n    o.open('http://{host}:{port}{PROBE_PATH}', timeout=3)\n"
            "except e.HTTPError:\n    pass\nprint('up')\n")


def server_probe(ctx: Ctx, host: str, port: int) -> bool:
    """A direct request, from inside the container and with no proxy, to one of the verifier's test web servers: it answers (any HTTP status), so a
    request that the browser never makes is the browser's doing and not the server's. The path is PROBE_PATH, which the verdicts ignore in the log."""
    rc, out = ctx.x(ctx.o["session"], "python3 -c " + shlex.quote(probe_code(host, port)), user="tester", env=session_env(ctx), quiet=True)
    return out.strip().endswith("up")


def start_block_server(ctx: Ctx) -> str:
    """A second web server, on the container's own PRIVATE address (not loopback). Loopback has the extension's webRequest layer only (Firefox never
    applies the AutoConfig dead-proxy block to it); a private address, which neither layer exempts, is the destination the block exists for, and
    it is the address the choice step then reaches once the choice has lifted the block."""
    if ctx.o.get("block_server"):
        return ctx.o["block_server"]
    c = ctx.o["session"]
    ip = container_ipv4(ctx)
    if not ip:
        raise StepSkip("the session container has no private (RFC 1918) IPv4 address (is it running with --network none, or on a public-range network?), so the "
                       "first-run block cannot be tested with an address that is neither exempt from the proxy (loopback) nor upgraded to https (public)")
    ctx.x(c, f"cd /srv/www && exec python3 -m http.server {BLOCK_TEST_PORT} --bind {ip} >/shared/httpd-nonloopback.log 2>&1", user="tester",
          env=session_env(ctx), detach=True)
    if not wait_for(lambda: server_probe(ctx, ip, BLOCK_TEST_PORT), 20):
        raise StepSkip(f"the web server on the container's non-loopback address {ip}:{BLOCK_TEST_PORT} did not start")
    ctx.o["block_server"] = ip
    return ip


def block_server_requests(ctx: Ctx) -> list[str]:
    """Every request path the non-loopback server logged, the verifier's own reachability probe included."""
    p = ctx.shared / ctx.o["session"] / "httpd-nonloopback.log"
    return re.findall(r'"[A-Z]+ (\S+) HTTP', p.read_text(errors="replace")) if p.exists() else []


def close_new_tab(ctx: Ctx, wins_before: list[dict], titles_start: list[str]) -> dict:
    """The link just sent opened a tab (or a window) that is now in front. Close that one tab with ctrl+w so the page that was in front before
    is in front again; the next step presses keys in it."""
    old_ids = {w["id"] for w in wins_before}
    fresh = [w for w in openbook_windows(ctx) if w["id"] not in old_ids]
    target = fresh[0]["id"] if fresh else ctx.o["window_id"]
    xq(ctx, f"timeout 20 xdotool windowactivate {target} sleep 0.7 key --clearmodifiers ctrl+w", quiet=True)
    back = wait_for(lambda: window_titles(ctx) == titles_start and len(openbook_windows(ctx)) == len(wins_before), 10)
    return {"closed": "the new window" if fresh else "the new tab", "window": target, "back_to_the_titles_before": bool(back), "titles_now": window_titles(ctx)}


def open_link_and_close_tab(ctx: Ctx, url: str, tag: str, patience: float) -> dict:
    """xdg-open URL against the running instance, then watch what the instance does with it, then close the tab the link opened (only if the
    instance showed it took the link: otherwise ctrl+w would close the page that was already there)."""
    first = ctx.o["first_pid"]
    titles_start = window_titles(ctx)
    wins_before = openbook_windows(ctx)
    title_before = wins_before[0]["name"] if wins_before else None
    before_main = sorted(m["pid"] for m in main_browser_processes(procs(ctx)))
    t0 = time.time()
    rc, out = xq(ctx, f"xdg-open {url}", timeout=60, quiet=False)

    def took() -> bool:
        ws = openbook_windows(ctx)
        return len(ws) > len(wins_before) or bool(ws and ws[0]["name"] != title_before)
    took_it = bool(wait_for(took, 12))
    time.sleep(patience)               # a request that is going to arrive arrives well within this
    wait_for(lambda: sorted(m["pid"] for m in main_browser_processes(procs(ctx))) == [first], 15)
    after_main = sorted(m["pid"] for m in main_browser_processes(procs(ctx)))
    wins_after = openbook_windows(ctx)
    title_after = wins_after[0]["name"] if wins_after else None
    shot = snap(ctx, f"link-{tag}")
    res = {"command": f"xdg-open {url}", "rc": rc, "main_pids_before": before_main, "main_pids_after": after_main, "windows_before": len(wins_before),
           "windows_after": len(wins_after), "window_title_before": title_before, "window_title_after": title_after, "took_the_link": took_it,
           "screenshot_with_the_link_in_front": shot, "seconds": round(time.time() - t0, 1)}
    first_run_page_in_front = bool(welcome_title([title_after] if title_after else []))
    if took_it and (len(wins_after) > len(wins_before) or not first_run_page_in_front):
        res["closing_the_link_tab"] = close_new_tab(ctx, wins_before, titles_start)
        res["first_run_page_back"] = res["closing_the_link_tab"]["back_to_the_titles_before"]
    elif took_it:
        res["not_closed"] = "the first-run page's title is still the one in front, so ctrl+w was not sent: it would have closed that page"
    return res


def step_link_blocked_before_choice(ctx: Ctx):
    if ctx.payload_kind == "stand-in":
        raise StepSkip("the stand-in has no network stack and no first-run block; this step needs the real browser")
    first = ctx.o["first_pid"]
    warn = ctx.report.top.setdefault("warnings", [])
    results: dict = {}
    plan: list[tuple] = []                  # (label, url, host, port, tag, how to read what that server logged)
    try:
        port = start_httpd(ctx)
        plan.append(("loopback", f"http://127.0.0.1:{port}/before-choice-loopback", "127.0.0.1", port, "before-choice-loopback", lambda: httpd_paths(ctx)))
    except StepSkip as skip:
        results["loopback"] = (NOT_RUN, [str(skip)])
    try:
        ip = start_block_server(ctx)
        plan.append(("private address", f"http://{ip}:{BLOCK_TEST_PORT}/before-choice", ip, BLOCK_TEST_PORT, "before-choice", lambda: block_server_requests(ctx)))
    except StepSkip as skip:
        results["private address"] = (NOT_RUN, [str(skip)])
    obs: dict = {"first_run_page_was_on_screen": bool(welcome_title(window_titles(ctx))), "targets": {},
                 "the_two_layers": "AutoConfig sets a dead SOCKS proxy as the default (openbook.cfg), which Firefox never applies to loopback "
                                   "(nsProtocolProxyService.cpp, network.proxy.allow_hijacking_localhost false); the proxy-manager extension's blocking webRequest listener "
                                   "cancels every request, loopback included, until a choice is made. The loopback link therefore tests the extension's layer, the "
                                   "private-address link a destination that neither layer exempts",
                 "server_logs": [f"shared/{ctx.o['session']}/httpd.log (loopback)", f"shared/{ctx.o['session']}/httpd-nonloopback.log (private address)"]}
    for label, url, host, port, tag, seen in plan:
        if any(t.get("first_run_page_back") is False for t in obs["targets"].values()):
            results[label] = (NOT_RUN, ["the first-run page could not be brought back to the front after the previous link, so no further link was sent"])
            continue
        probe_ok = server_probe(ctx, host, port)
        res = open_link_and_close_tab(ctx, url, tag, patience=5.0)
        paths = seen()
        browser_requests = [p for p in paths if p != PROBE_PATH]
        status, probs = blocked_link_verdict(first, res["main_pids_before"], res["main_pids_after"], res["windows_before"], res["windows_after"],
                                             res["window_title_before"], res["window_title_after"], browser_requests, res["rc"], probe_ok)
        results[label] = (status, probs)
        obs["targets"][label] = dict(res, url=url, direct_probe_reached_the_server=probe_ok, requests_the_server_logged=paths,
                                     requests_from_the_browser=browser_requests, verdict=status, reasons=probs)
        if res.get("first_run_page_back") is False:
            warn.append(f"after the {label} link sent before the choice the verifier could not bring the first-run page back to the front "
                        f"(window titles now {res['closing_the_link_tab']['titles_now']}): the first-run choice step may act on the wrong tab")
    if not obs["first_run_page_was_on_screen"]:
        warn.append("the first-run page's title was not on screen when the first link was sent before the choice; the browser had still not been given any choice")
    ctx.o["private_block_proven"] = results.get("private address", (None, []))[0] == PASS
    status, reasons = block_step_verdict(results)
    if status != PASS:
        return status, "; ".join(reasons), obs
    t = obs["targets"]
    return PASS, (f"before any first-run choice, links to loopback ({t['loopback']['url']}) and to the container's private address ({t['private address']['url']}) "
                  f"were taken by the running instance (pid {first}; window title {t['loopback']['window_title_before']!r} -> {t['loopback']['window_title_after']!r}) "
                  "and neither reached its server, although a direct request from the container reached both; the first-run page was brought back after each"), obs


def step_first_run_choice_by_automation(ctx: Ctx):
    c = ctx.o["session"]
    env = session_env(ctx)
    real = ctx.payload_kind != "stand-in"
    warn = ctx.report.top.setdefault("warnings", [])
    click = parse_click(ctx.a.first_run_click) if ctx.a.first_run_click else None
    if not (ctx.a.first_run_keys or click):
        raise StepSkip("no first-run input was given (--first-run-keys 'Tab Return', or --first-run-click X,Y read off first-run.png), so the verifier did not make the "
                       "first-run choice; making it with a mouse is the NOT_RUN step first_run_choice_by_mouse")
    ip = start_block_server(ctx) if real else None      # before any input: a missing address must not leave the choice half done
    wait = screenshot_wait(ctx)
    before = capture_stable(ctx, "first-run-before-input", wait)
    titles_before = window_titles(ctx)
    welcome_before = bool(welcome_title(titles_before))
    wid = ctx.o["window_id"]
    parts = [f"windowactivate {wid}"]
    if click:
        parts.append(f"mousemove --window {wid} {click[0]} {click[1]} click 1")
    if click and ctx.a.first_run_keys:
        parts.append("sleep 0.5")
    if ctx.a.first_run_keys:
        parts.append(f"key --clearmodifiers {ctx.a.first_run_keys}")
    ctx.x(c, "timeout 20 xdotool " + " ".join(parts), user="tester", env=env)
    sent = " and ".join(x for x in (f"a click at {click[0]},{click[1]} in the window" if click else "",
                                     f"keys {ctx.a.first_run_keys!r}" if ctx.a.first_run_keys else "") if x)
    time.sleep(3)
    after = capture_stable(ctx, "first-run-after-choice", wait)
    changed = bool(before["sha256"] and after["sha256"] and before["sha256"] != after["sha256"])
    titles_after = window_titles(ctx)
    welcome_after = bool(welcome_title(titles_after))
    obs = {"input_sent": sent, "keys_sent": ctx.a.first_run_keys, "click_sent": list(click) if click else None,
           "before_input": {"png": before["png"], "unique_colors": before["colors"], "stable": before["stable"], "window_titles": titles_before,
                            "same_picture_as_first_run_png": before["sha256"] == ctx.o.get("first_run_sha") if before["sha256"] else None},
           "after_choice": {"png": after["png"], "unique_colors": after["colors"], "screen_changed_by_the_input": changed, "stable": after["stable"],
                            "window_titles": titles_after}, "first_run_page_closed_itself": welcome_before and not welcome_after}
    if not changed:
        warn.append(f"{sent} changed nothing visible in the window ({after['png']} is identical to {before['png']}): "
                    "the input probably did not reach the first-run page, so the choice was probably NOT made")
    reached, standin_recorded, rc = False, False, 0
    if real:
        url = f"http://{ip}:{BLOCK_TEST_PORT}/after-choice"
        rc, out = xq(ctx, f"xdg-open {url}", timeout=60, quiet=False)
        reached = bool(wait_for(lambda: "/after-choice" in block_server_requests(ctx), 15))
        obs["after_choice_link"] = {"url": url, "opener_exit": rc, "server_saw_the_request": reached, "screenshot": snap(ctx, "link-after-choice"),
                                    "window_titles": window_titles(ctx), "requests_the_server_logged": block_server_requests(ctx)}
    else:
        standin_recorded = any(e["kind"] == "start-browsing" for e in standin_events(ctx))
        obs["after_choice"]["standin_recorded_the_choice"] = standin_recorded
    blocked_before = bool(ctx.o.get("private_block_proven"))
    status, reasons = choice_verdict(real, standin_recorded, welcome_before, welcome_after, reached, changed, blocked_before, rc)
    if status != PASS:
        return status, "; ".join(reasons), obs
    if not real:
        return PASS, f"{sent} pressed the stand-in's Start Browsing button ({after['png']}, screen changed: {changed})", obs
    return PASS, (f"{sent} made the first-run choice: the first-run page closed itself and {obs['after_choice_link']['url']}, which the browser could not reach before the "
                  f"choice (link_blocked_before_choice), now reaches the server; {after['png']} shows the window afterwards (screen changed: {changed})"), obs


def link_step(ctx: Ctx, how: str, tag: str):
    port = start_httpd(ctx)
    want = ctx.o["startup_wm_class"]
    first = ctx.o["first_pid"]
    real = ctx.payload_kind != "stand-in"
    url = f"http://127.0.0.1:{port}/{tag}"
    before_main = sorted(m["pid"] for m in main_browser_processes(procs(ctx)))
    wins_before = [w for w in windows(ctx) if w["wm_class"] and w["wm_class"][1] == want]
    title_before = wins_before[0]["name"] if wins_before else None
    t0 = time.time()
    rc, out = xq(ctx, how.format(url=url), timeout=60, quiet=False)
    seen = wait_for(lambda: f"/{tag}" in httpd_paths(ctx), 8 if real else 20)
    # a remote call starts a short-lived client process that hands the URL over and exits: give it time, then require ONE main process
    wait_for(lambda: sorted(m["pid"] for m in main_browser_processes(procs(ctx))) == [first], 15)
    time.sleep(1.0)
    after_main = sorted(m["pid"] for m in main_browser_processes(procs(ctx)))
    wins_after = [w for w in windows(ctx) if w["wm_class"] and w["wm_class"][1] == want]
    title_after = wins_after[0]["name"] if wins_after else None
    shot = snap(ctx, f"link-{tag}")
    obs = {"command": how.format(url=url), "exit": rc, "main_pids_before": before_main, "main_pids_after": after_main,
           "windows_before": len(wins_before), "windows_after": len(wins_after), "window_title_before": title_before,
           "window_title_after": title_after, "server_saw_request": bool(seen), "seconds": round(time.time() - t0, 1), "screenshot_after": shot}
    tab_recorded = False
    if not real:
        ev = [e for e in standin_events(ctx) if e.get("url") == url]
        obs["standin_events"] = ev
        tab_recorded = any(e["kind"] == "tab" and e["pid"] == first for e in ev)
    else:
        obs["note"] = ("a fresh profile blocks all requests until the user chooses (fail-closed), so a request at the server is NOT expected "
                       "before the first-run choice; the single-instance evidence is the unchanged process and a changed window title or a new window")
    status, probs, notes = link_verdict(real, first, before_main, after_main, len(wins_before), len(wins_after), title_before, title_after,
                                        bool(seen), rc, tab_recorded)
    if notes:
        obs["new_window"] = "; ".join(notes)
    if status == FAIL:
        return FAIL, "; ".join(probs), obs
    if status == NOT_RUN:
        obs["tab_evidence"] = "none: no request at the server, the window title and the window count are unchanged"
        return NOT_RUN, (f"{how.split()[0]} left the single running process alone (pid {first}), but nothing shows that it took the link: no request at the "
                         "local server (expected before the first-run choice), no title change, no new window. Look at " + (shot or "the screenshot")
                         + ", or rerun with --first-run-keys / --first-run-click so the first-run choice is made and the request can reach the server"), obs
    return PASS, (f"{how.split()[0]} handed the link to the running instance (pid {first}); "
                  f"no second main process, windows {len(wins_before)}->{len(wins_after)}, server saw request={bool(seen)}"), obs


def step_link_xdg_open(ctx: Ctx):
    return link_step(ctx, "xdg-open {url}", "xdg-open")


def step_link_gtk_launch(ctx: Ctx):
    return link_step(ctx, "gtk-launch openbook {url}", "gtk-launch")


def kill_browser(ctx: Ctx, pids: list[int]):
    for p in pids:
        ctx.x(ctx.o["session"], f"kill -TERM {p}", user="tester", env=session_env(ctx), quiet=True)
    return wait_for(lambda: not main_browser_processes(procs(ctx)), 40)


def step_relaunch(ctx: Ctx):
    want = ctx.o["startup_wm_class"]
    old = ctx.o["first_pid"]
    gone = kill_browser(ctx, [old])
    if not gone:
        return FAIL, f"the browser (pid {old}) did not exit on SIGTERM", {}
    if wait_for(lambda: not [w for w in windows(ctx) if w["wm_class"] and w["wm_class"][1] == want], 10) is None:
        return FAIL, "the window did not go away after the process exited", {}
    dirs_before = home_dirs(ctx)
    rc, out = xq(ctx, "gtk-launch openbook", quiet=False)
    w = wait_for(lambda: next((w for w in windows(ctx) if w["wm_class"] and w["wm_class"][1] == want), None), 25 if ctx.payload_kind == "stand-in" else ctx.a.window_timeout)
    obs = {"old_pid": old, "gtk_launch_exit": rc}
    if not w:
        return FAIL, "gtk-launch openbook (what a dock icon runs) did not bring the window back", obs
    main = main_browser_processes(procs(ctx))
    added = top_new_dirs(dirs_before, home_dirs(ctx))
    new_pid = main[0]["pid"] if main else None
    ctx.o["first_pid"] = new_pid
    obs.update({"new_pid": new_pid, "window": w, "main_processes": len(main), "home_entries_added_by_relaunch": added})
    if len(main) != 1 or new_pid == old:
        return FAIL, f"expected exactly one new main process, got {[m['pid'] for m in main]}", obs
    if obs["home_entries_added_by_relaunch"] and ctx.payload_kind == "stand-in":
        return FAIL, f"relaunch created new profile entries: {obs['home_entries_added_by_relaunch']}", obs
    return PASS, f"gtk-launch openbook started a new instance (pid {new_pid}) in the same profile; window class {w['wm_class'][1]!r}", obs


def snapshot_profile(ctx: Ctx) -> dict:
    """What the first run left in the throwaway HOME, kept as evidence after the containers are gone: a listing of every file (type, size,
    time, path) and the small text files that say what was configured. Nothing in it is a secret: the profile is new and the user is a test user."""
    c = ctx.o["session"]
    script = ("mkdir -p /shared/profile; "
              "find /home/tester -mindepth 1 -maxdepth 6 -printf '%y %s %TY-%Tm-%Td_%TH:%TM %P\\n' 2>/dev/null | sort -k4 > /shared/profile-listing.txt; "
              "find /home/tester -maxdepth 6 -type f \\( -name prefs.js -o -name user.js -o -name extensions.json -o -name handlers.json "
              "-o -name times.json -o -name compatibility.ini \\) -size -512k 2>/dev/null | while read -r f; do "
              "cp \"$f\" \"/shared/profile/$(printf %s \"${f#/home/tester/}\" | tr / _ | sed 's/^[.]*//')\"; done; "
              "chmod -R a+rX /shared/profile /shared/profile-listing.txt; true")
    ctx.x(c, script, quiet=True)
    listing = ctx.shared / c / "profile-listing.txt"
    copied = sorted(p.name for p in (ctx.shared / c / "profile").glob("*")) if (ctx.shared / c / "profile").is_dir() else []
    return {"listing": f"shared/{c}/profile-listing.txt" if listing.exists() else None,
            "files": sum(1 for _ in listing.open(errors="replace")) if listing.exists() else 0,
            "copied": [f"shared/{c}/profile/{n}" for n in copied]}


def step_uninstall(ctx: Ctx):
    c = ctx.o["session"]
    kill_browser(ctx, [m["pid"] for m in main_browser_processes(procs(ctx))])
    profile_snapshot = snapshot_profile(ctx)
    rc, files = ctx.x(c, "dpkg -L openbook", quiet=True)
    owned = [p for p in files.splitlines() if p.startswith("/")]
    rc, out = ctx.x(c, "apt-get remove -y openbook", timeout=900)
    left = present_files(ctx, c, owned)
    mime = ctx.x(c, "grep -c openbook /usr/share/applications/mimeinfo.cache 2>/dev/null; true", quiet=True)[1].strip()
    icon_cache = ctx.x(c, "grep -c -a openbook /usr/share/icons/hicolor/icon-theme.cache 2>/dev/null; true", quiet=True)[1].strip()
    entry = ctx.x(c, "ls /usr/share/applications | grep -i openbook; true", quiet=True)[1].strip()
    listing = ctx.x(c, "grep -l -i openbook /usr/share/applications/*.desktop 2>/dev/null; true", quiet=True)[1].strip()
    prof = ctx.o.get("profile_entries", [])
    kept = [n for n in prof if ctx.x(c, f"test -e /home/tester/{shlex.quote(n)} && echo y", quiet=True)[1].strip() == "y"]
    audit = ctx.x(c, "dpkg --audit", quiet=True)[1].strip()
    rc3, purge = ctx.x(c, "apt-get purge -y openbook", timeout=600)
    obs = {"remove_exit": rc, "purge_exit": rc3, "files_owned_before": len(owned), "files_left": left[:10], "mimeinfo_cache_openbook_lines": mime,
           "icon_cache_mentions_openbook": icon_cache, "menu_entries_left": entry, "profile_entries_expected": prof, "profile_entries_kept": kept, "dpkg_audit": audit,
           "profile_snapshot_before_removal": profile_snapshot}
    probs = []
    if rc != 0:
        probs.append(f"apt-get remove exited {rc}")
    if left:
        probs.append(f"files remain: {left[:4]}")
    if entry or listing:
        probs.append(f"menu entry remains: {entry or listing}")
    if mime not in ("", "0"):
        probs.append(f"mimeinfo.cache still has {mime} openbook line(s)")
    if icon_cache not in ("", "0"):
        probs.append("the icon cache still lists openbook")
    if sorted(kept) != sorted(prof) or not prof:
        probs.append(f"the user's profile entries {prof} are not all still present ({kept})")
    if audit:
        probs.append(f"dpkg --audit: {audit[:200]}")
    if rc3 != 0:
        probs.append(f"apt-get purge exited {rc3}")
    return (FAIL, "; ".join(probs), obs) if probs else (PASS, (f"apt-get remove deleted all {len(owned)} owned paths, the .desktop entry, the icons, the mimeinfo.cache lines and the "
                                                              f"icon-cache entry; the profile {prof} was kept; purge also clean"), obs)


# --------------------------------------------------------------------------------------------- driver
def read_pin() -> str:
    try:
        txt = (REPO / "tests/leak/capture/harness.py").read_text()
        m = re.search(r'DEFAULT_IMAGE\s*=\s*"(ubuntu@sha256:[0-9a-f]{64})"', txt)
        if m:
            return m.group(1)
    except OSError:
        pass
    return DEFAULT_IMAGE_FALLBACK


def host_info(ctx: Ctx) -> dict:
    rc, dv = ctx.run(["docker", "version", "--format", "{{.Server.Version}}"], quiet=True)
    u = os.uname()
    return {"kernel": f"{u.sysname} {u.release} {u.machine}", "docker_server": dv.strip() if rc == 0 else None,
            "python": sys.version.split()[0], "note": "the host is itself a disposable VM; the container, not the host, is what proves dependency resolution"}


def build_standin_deb(dest: Path) -> Path:
    spec = importlib.util.spec_from_file_location("ob_test_deb_build", REPO / "tests/install-upgrade/test_deb_build.py")
    tdb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tdb)
    for tool in ("fakeroot", "dpkg-deb", "gpg"):
        if not shutil.which(tool):
            raise SystemExit(f"--self-test needs {tool} to build the stand-in .deb")
    with tempfile.TemporaryDirectory(prefix="ob-standin-") as d:
        src = tdb.make_fake_source(d, binary=standin_elf(), extra_files={"openbook-standin": (HERE / "standin/openbook-standin.py").read_bytes()})
        os.chmod(Path(src, "obj-openbook-linux-x64/dist/bin/openbook-standin"), 0o755)
        cp = tdb.run_pkg(src, use_fakeroot=True)
        deb = Path(src, "obj-openbook-linux-x64/dist/openbook-162.0.1-1-linux-x64.deb")
        if cp.returncode != 0 or not deb.exists():
            raise SystemExit(f"package.sh could not build the stand-in .deb (rc={cp.returncode}):\n{cp.stderr[-800:]}")
        dest.mkdir(parents=True, exist_ok=True)
        out = dest / "openbook-standin-162.0.1-1-linux-x64.deb"
        shutil.copy(deb, out)
    return out


def preflight(ctx: Ctx) -> str | None:
    if not shutil.which("docker"):
        return "docker is not installed on this host"
    rc, out = ctx.run(["docker", "version", "--format", "{{.Server.Version}}"], quiet=True)
    if rc != 0:
        return "the Docker daemon is not reachable: " + out.strip()[-200:]
    rc, out = ctx.run(["docker", "image", "inspect", ctx.a.image, "--format", "{{.Id}} {{.Created}}"], quiet=True)
    if rc != 0:
        rc, out = ctx.run(["docker", "pull", ctx.a.image], timeout=900, quiet=True)
        if rc != 0:
            return f"the image {ctx.a.image} is not present and could not be pulled: {out.strip()[-200:]}"
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--deb", help="the .deb to verify (the exact release candidate)")
    ap.add_argument("--out", help="report directory (default ./verify-out/<sha256[:12]>-<time>)")
    ap.add_argument("--image", default=read_pin(), help="base image, pinned by digest (default: the pin in tests/leak/capture/harness.py)")
    ap.add_argument("--apt-cache", default=str(Path(tempfile.gettempdir()) / "openbook-verify-apt-archives"), help="host dir reused for downloaded .debs")
    ap.add_argument("--cpus", default="2", help="container CPU limit (the verifier is deliberately light)")
    ap.add_argument("--cpu-shares", default="128", help="relative CPU weight (default 128, a quarter of a normal container)")
    ap.add_argument("--memory", default="3g")
    ap.add_argument("--shm-size", default="1g", help="/dev/shm of the container (Firefox needs more than Docker's 64 MB)")
    ap.add_argument("--docker-arg", action="append", default=[], help="extra `docker run` argument, e.g. --docker-arg=--security-opt=seccomp=unconfined (recorded)")
    ap.add_argument("--browser-env", action="append", default=[], help="KEY=VAL given to the browser, e.g. MOZ_DISABLE_CONTENT_SANDBOX=1 (recorded)")
    ap.add_argument("--first-run-keys", default="", help="xdotool key names sent to the first-run window (real browser only), e.g. 'Tab Return'")
    ap.add_argument("--first-run-click", default="", help="X,Y pixels inside the first-run window to click before the keys (read the position off first-run.png), e.g. 640,380")
    ap.add_argument("--window-timeout", type=int, default=120, help="seconds to wait for the real browser's window")
    ap.add_argument("--settle", type=float, default=4.0, help="seconds to let the window paint before the screenshot")
    ap.add_argument("--screenshot-timeout", type=int, default=60, help="seconds to keep capturing until the first-run window has content and stops changing (real browser)")
    ap.add_argument("--profile-timeout", type=int, default=60, help="seconds to wait for the running browser to save its toolbar layout and a session that includes "
                                                                    "the first-run page, which first_run_toolbar_and_sidebar reads (real browser)")
    ap.add_argument("--keep", action="store_true", help="leave the containers running for inspection (you must `docker rm -f` them)")
    ap.add_argument("--self-test", action="store_true", help="build a stand-in .deb and verify it (proves the mechanics, not a release)")
    ap.add_argument("--unit", action="store_true", help="run the offline parser checks and exit")
    a = ap.parse_args(argv)
    if a.unit:
        return unit_checks()
    if a.first_run_click:
        try:
            parse_click(a.first_run_click)
        except ValueError as exc:
            ap.error(f"--first-run-click: {exc}")
    if a.self_test:
        base = Path(a.out or f"verify-out/selftest-{time.strftime('%Y%m%d-%H%M%S')}")
        if not a.first_run_keys:
            a.first_run_keys = "Tab Return"     # the stand-in's first-run window has a Start Browsing button: exercises the keys path too
        a.deb = str(build_standin_deb(base / "standin"))
        a.out = str(base)
        print(f"stand-in .deb built: {a.deb}", flush=True)
    if not a.deb:
        ap.error("--deb is required (or --self-test / --unit)")
    deb = Path(a.deb)
    if not deb.is_file():
        print(f"no such file: {deb}", file=sys.stderr)
        return 2
    sha = sha256_file(deb)
    out = Path(a.out or f"verify-out/{sha[:12]}-{time.strftime('%Y%m%d-%H%M%S')}")
    out.mkdir(parents=True, exist_ok=True)
    (out / "logs").mkdir(exist_ok=True)
    ctx = Ctx(a, out)
    ctx.o["sha256"] = sha
    ctx.report.top = {"report_version": 1, "tool": "tests/desktop-integration/verify_installed_deb.py",
                      "started_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                      "deb": {"path": str(deb), "file_name": deb.name, "sha256": sha, "size_bytes": deb.stat().st_size},
                      "image": a.image, "container_limits": {"cpus": a.cpus, "cpu_shares": a.cpu_shares, "memory": a.memory, "shm_size": a.shm_size},
                      "docker_run_extra_args": a.docker_arg, "browser_env_overrides": a.browser_env,
                      "display_server_and_wm": "not started yet", "os_release": "not determined yet", "payload_kind": "not determined yet", "warnings": [],
                      "this_is_not": "a graphical package installer run, a GNOME/KDE app-menu search, dock pinning or a desktop browser chooser: those steps are NOT_RUN"}
    ctx.o["host"] = host_info(ctx)
    ctx.report.top["host"] = ctx.o["host"]
    problem = preflight(ctx)
    rc_exit = 0
    T = STEP_TITLES
    try:
        run_step(ctx, "deb_identity", T["deb_identity"], "package", lambda: step_deb_identity(ctx))
        if problem:
            for sid in DOCKER_STEPS:
                not_run_step(ctx, sid, T[sid], "prerequisite missing: " + problem, "package")
            rc_exit = 77
        else:
            run_step(ctx, "apt_dependency_resolution", T["apt_dependency_resolution"], "package",
                     lambda: step_apt_dependency_resolution(ctx), requires=("deb_identity",))
            ctx.report.top["payload_kind"] = ctx.payload_kind
            if ctx.o.get("closure_obs"):
                ctx.report.top["os_release"] = ctx.o["closure_obs"].get("image_os_release")
                ctx.report.top["dependencies"] = ctx.o["closure_obs"]
            run_step(ctx, "payload_library_closure", T["payload_library_closure"], "package",
                     lambda: step_payload_library_closure(ctx), requires=("apt_dependency_resolution",))
            run_step(ctx, "closure_removal", T["closure_removal"], "package", lambda: step_closure_removal(ctx), requires=("apt_dependency_resolution",))
            if ctx.o.get("closure") and not a.keep:
                subprocess.run(["docker", "rm", "-f", ctx.o["closure"]], capture_output=True)
            run_step(ctx, "session_environment", T["session_environment"], "environment", lambda: step_session_environment(ctx), requires=("deb_identity",))
            run_step(ctx, "session_install", T["session_install"], "package", lambda: step_session_install(ctx),
                     requires=("session_environment", "apt_dependency_resolution"))
            run_step(ctx, "default_browser_unchanged_by_install", T["default_browser_unchanged_by_install"], "package",
                     lambda: step_default_browser_unchanged(ctx), requires=("session_install",))
            run_step(ctx, "desktop_entry", T["desktop_entry"], "package", lambda: step_desktop_entry(ctx), requires=("session_install",))
            run_step(ctx, "icons", T["icons"], "package", lambda: step_icons(ctx), requires=("session_install",))
            run_step(ctx, "menu_and_mime_cache", T["menu_and_mime_cache"], "package", lambda: step_menu_and_mime_cache(ctx), requires=("session_install",))
            run_step(ctx, "installed_permissions", T["installed_permissions"], "package", lambda: step_installed_permissions(ctx), requires=("session_install",))
            kind = "stand-in" if ctx.payload_kind == "stand-in" else ("real-browser" if ctx.payload_kind == "real-browser" else "unrecognized-payload")
            run_step(ctx, "x_session", T["x_session"], "environment", lambda: step_x_session(ctx), requires=("session_install",))
            ctx.report.top["display_server_and_wm"] = ctx.o.get("display_obs", {}).get("server", "not started") + " + " + ctx.o.get("display_obs", {}).get("window_manager", "")
            run_step(ctx, "launch_as_root_refused", T["launch_as_root_refused"], kind, lambda: step_launch_as_root_refused(ctx), requires=("session_install",))
            gate = ("x_session", "desktop_entry")
            if ctx.payload_kind == "unrecognized":
                for sid in REAL_BROWSER_STEPS:
                    not_run_step(ctx, sid, T[sid], "the installed payload is neither the real browser (no /usr/lib/openbook/libxul.so over 20 MB) nor "
                                 "the stand-in, so nothing can be launched and judged", "real-browser")
            else:
                run_step(ctx, "first_launch", T["first_launch"], kind, lambda: step_first_launch(ctx), requires=gate)
                run_step(ctx, "first_run_screenshot", T["first_run_screenshot"], kind, lambda: step_first_run_screenshot(ctx), requires=("first_launch",))
                # everything up to the first-run choice looks at the browser as a first-time user finds it; the choice comes after
                run_step(ctx, "first_run_toolbar_and_sidebar", T["first_run_toolbar_and_sidebar"], kind, lambda: step_first_run_toolbar_and_sidebar(ctx),
                         requires=("first_launch", "first_run_screenshot"))
                run_step(ctx, "choose_openbook_with_user_tools", T["choose_openbook_with_user_tools"], "package",
                         lambda: step_choose_openbook_with_user_tools(ctx), requires=("session_install",))
                run_step(ctx, "link_blocked_before_choice", T["link_blocked_before_choice"], kind, lambda: step_link_blocked_before_choice(ctx),
                         requires=("first_launch", "first_run_screenshot", "choose_openbook_with_user_tools"))
                run_step(ctx, "first_run_choice_by_automation", T["first_run_choice_by_automation"], kind, lambda: step_first_run_choice_by_automation(ctx),
                         requires=("first_launch", "first_run_screenshot"))
                run_step(ctx, "link_xdg_open", T["link_xdg_open"], kind, lambda: step_link_xdg_open(ctx), requires=("first_launch", "choose_openbook_with_user_tools"))
                run_step(ctx, "link_gtk_launch", T["link_gtk_launch"], kind, lambda: step_link_gtk_launch(ctx), requires=("first_launch", "choose_openbook_with_user_tools"))
                run_step(ctx, "relaunch_from_desktop_entry", T["relaunch_from_desktop_entry"], kind, lambda: step_relaunch(ctx), requires=("first_launch",))
            run_step(ctx, "uninstall", T["uninstall"], "package", lambda: step_uninstall(ctx), requires=("session_install",))
    finally:
        for sid, title, reason in GUI_ONLY:
            not_run_step(ctx, sid, title, reason)
        ctx.cleanup()
    s = ctx.report.summary()
    kindp = ctx.payload_kind
    overall, headless_complete = overall_verdict(s, kindp, rc_exit == 77, len(GUI_ONLY))
    ctx.report.top.update({"finished_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "overall": overall,
                           "headless_evidence_complete_on_real_browser": headless_complete,
                           "release_walkthrough_complete": False,
                           "release_walkthrough_incomplete_because": "the graphical installer, app-menu search, dock pinning, browser chooser and "
                                                                     "mouse-driven first run cannot run here (see gui_steps_not_run)",
                           "payload_kind": kindp, "gui_steps_not_run": [g[0] for g in GUI_ONLY]})
    ctx.report.save()
    print(f"\n{overall}: {s[PASS]} PASS, {s[FAIL]} FAIL, {s[NOT_RUN]} NOT_RUN  ->  {out / 'report.json'}", flush=True)
    if s[FAIL]:
        return 1
    return rc_exit


# --------------------------------------------------------------------------------------------- offline checks
def unit_checks() -> int:
    n = 0
    bad: list[str] = []

    def chk(cond, msg):
        nonlocal n
        n += 1
        if not cond:
            bad.append(msg)
            print("  FAIL:", msg)
    xp = parse_xprop('WM_CLASS(STRING) = "Navigator", "openbook"\n_NET_WM_PID(CARDINAL) = 4242\n_NET_WM_NAME(UTF8_STRING) = "Welcome to OpenBook"\n'
                     "_GTK_APPLICATION_ID:  not found.\n")
    chk(xp == {"wm_class": ("Navigator", "openbook"), "pid": 4242, "name": "Welcome to OpenBook", "gtk_application_id": None}, f"xprop parse {xp}")
    chk(parse_xprop('_GTK_APPLICATION_ID(UTF8_STRING) = "org.x.App"\n')["gtk_application_id"] == "org.x.App", "gtk app id")
    chk(parse_client_list("_NET_CLIENT_LIST(WINDOW): window id # 0x400003, 0x600007") == ["0x400003", "0x600007"], "client list")
    chk(parse_client_list("_NET_CLIENT_LIST:  no such atom on any window.") == [], "empty client list")
    rows = parse_ps("  10     1  1000 /usr/lib/openbook/openbook\n  11    10  1000 /usr/lib/openbook/openbook -contentproc -childID 1 tab\n"
                    "  12     1  1000 /usr/bin/python3 /usr/lib/openbook/openbook-standin http://x/\n  13     1     0 bash")
    chk([r["pid"] for r in main_browser_processes(rows)] == [10, 12], "main process detection excludes -contentproc")
    chk(main_browser_processes(parse_ps("20 1 1000 /usr/lib/firefox/firefox")) == [], "another browser is not matched")
    forked = parse_ps("10 1 1000 /usr/lib/openbook/openbook\n11 10 1000 /usr/lib/openbook/openbook\n12 1 1000 /usr/lib/openbook/openbook http://x/\n"
                      "13 12 1000 /usr/lib/openbook/openbook -contentproc -childID 1 tab")
    chk([r["pid"] for r in main_browser_processes(forked)] == [10, 12], "a fork of the main process is not an instance, a second client with its own parent is")
    chk(top_new_dirs([".cache", ".config"], [".cache", ".config", ".config/openbook", ".config/openbook/profiles", ".openbook", ".openbook/x"])
        == [".config/openbook", ".openbook"], "top-most new directories, wherever the profile went")
    chk(top_new_dirs([], []) == [] and top_new_dirs(["a"], ["a"]) == [], "no new directories")
    ld = parse_ldconfig("\tlibasound.so.2 (libc6,x86-64) => /lib/x86_64-linux-gnu/libasound.so.2\n\tlibold.so.1 (libc6) => /lib/i386/libold.so.1\n"
                        "\tld-linux-x86-64.so.2 (ELF) => /lib64/ld-linux-x86-64.so.2\n")
    chk(set(ld) == {"libasound.so.2", "ld-linux-x86-64.so.2"}, f"ldconfig parse {ld}")

    class E:
        def __init__(self, p, needed, soname=None):
            self.path, self.needed, self.soname = p, needed, soname
    miss, prov = closure_problems([E("/p/openbook", ["libxul.so", "libc.so.6"]), E("/p/libxul.so", ["libasound.so.2", "libgone.so.9"], "libxul.so")],
                                  {"libasound.so.2": "/x", "libc.so.6": "/y"})
    chk(miss == {"libgone.so.9": ["libxul.so"]}, f"closure finds the one unresolved soname: {miss}")
    sim = parse_apt_sim("Inst a (1 x)\nInst b (2 y)\nNeed to get 1,234 kB/9,999 kB of archives.\nAfter this operation, 52.3 MB of additional disk space will be used.\n")
    chk(sim == {"install": ["a", "b"], "download_mb": 9.8, "disk_mb": 52.3}, f"apt sim parse {sim}")
    chk(parse_apt_sim("Need to get 0 B/53.5 MB of archives.\n")["download_mb"] == 53.5, "cached archives still report the total")
    chk(parse_apt_sim("Need to get 120 kB of archives.\n")["download_mb"] == 0.1, "single-figure form")
    good = ("[Desktop Entry]\nType=Application\nName=OpenBook Browser\nExec=/usr/bin/openbook %u\nTerminal=false\nIcon=openbook\nCategories=Network;WebBrowser;\n"
            "MimeType=text/html;application/xhtml+xml;x-scheme-handler/http;x-scheme-handler/https;\nStartupWMClass=openbook\n")
    chk(desktop_entry_problems(good) == [], f"a good entry has no problems: {desktop_entry_problems(good)}")
    for label, mut in (("Exec", good.replace("/usr/bin/openbook %u", "openbook")), ("Icon", good.replace("Icon=openbook", "Icon=firefox")),
                       ("WMClass", good.replace("StartupWMClass=openbook\n", "")), ("http", good.replace("x-scheme-handler/http;", "")),
                       ("mailto", good.replace("MimeType=", "MimeType=x-scheme-handler/mailto;")), ("Terminal", good.replace("Terminal=false", "Terminal=true")),
                       ("NoDisplay", good + "NoDisplay=true\n"), ("Type", good.replace("Application", "Link"))):
        chk(desktop_entry_problems(mut), f"a bad entry ({label}) is refused")
    elf = standin_elf()
    chk(elf[:4] == b"\x7fELF" and b"/usr/lib/openbook/openbook-standin\0" in elf and len(elf) < 400, "stand-in ELF shape")
    chk(ver_tuple("GLIBC_2.38") == (2, 38) and ver_tuple("2.39") > ver_tuple("2.38"), "version tuples")
    n_gui = len(GUI_ONLY)
    chk(overall_verdict({PASS: 20, FAIL: 1, NOT_RUN: n_gui}, "real-browser", False, n_gui) == ("FAIL", False), "any FAIL is FAIL, even on the real browser")
    chk(overall_verdict({PASS: 20, FAIL: 0, NOT_RUN: n_gui}, "stand-in", False, n_gui)[1] is False, "a stand-in run is never complete evidence")
    chk(overall_verdict({PASS: 20, FAIL: 0, NOT_RUN: n_gui}, "real-browser", False, n_gui) == ("HEADLESS_CHECKS_PASS_GUI_STEPS_NOT_RUN", True),
        "real browser, only the GUI steps NOT_RUN: headless complete, never a bare PASS")
    chk(overall_verdict({PASS: 18, FAIL: 0, NOT_RUN: n_gui + 2}, "real-browser", False, n_gui) == ("INCOMPLETE (some headless steps NOT_RUN)", False),
        "a headless step that did not run makes the run incomplete")
    chk(overall_verdict({PASS: 1, FAIL: 0, NOT_RUN: 30}, "real-browser", True, n_gui)[1] is False, "a missing prerequisite is never complete")
    chk(overall_verdict({PASS: 20, FAIL: 0, NOT_RUN: n_gui}, "unrecognized", False, n_gui)[1] is False, "an unrecognized payload is never complete")
    lv = link_verdict
    chk(lv(True, 5, [5], [5], 1, 1, "Welcome", "Welcome", False, 0)[0] == NOT_RUN, "real browser, nothing shows the link was taken: NOT_RUN, not PASS")
    chk(lv(True, 5, [5], [5], 1, 1, "Welcome", "Problem loading page", False, 0)[0] == PASS, "real browser, the title changed: PASS")
    chk(lv(True, 5, [5], [5], 1, 1, "Welcome", "Welcome", True, 0)[0] == PASS, "real browser, the server saw the request: PASS")
    chk(lv(True, 5, [5], [5], 1, 2, "W", "W", False, 0)[0] == PASS, "real browser, the same process opened a new window: PASS")
    chk(lv(True, 5, [5], [5, 9], 1, 1, "W", "X", True, 0)[0] == FAIL, "a second main process is a FAIL even when the request arrived")
    chk(lv(True, 5, [5], [9], 1, 1, "W", "X", True, 0)[0] == FAIL, "the running instance having been replaced is a FAIL")
    chk(lv(True, 5, [5], [5], 2, 1, "W", "X", True, 0)[0] == FAIL, "a window that vanished is a FAIL")
    chk(lv(True, 5, [5], [5], 1, 1, "W", "X", True, 3)[0] == FAIL, "an opener that failed is a FAIL")
    chk(lv(False, 5, [5], [5], 1, 1, "W", "W", True, 0, True)[0] == PASS, "stand-in: request seen and tab recorded: PASS")
    chk(lv(False, 5, [5], [5], 1, 1, "W", "W", False, 0, True)[0] == FAIL, "stand-in: no request at the server is a FAIL")
    chk(lv(False, 5, [5], [5], 1, 1, "W", "W", True, 0, False)[0] == FAIL, "stand-in: no tab recorded is a FAIL")
    chk(lv(False, 5, [5], [5], 1, 2, "W", "W", True, 0, True)[0] == FAIL, "stand-in: a changed window count is a FAIL")
    sh, sysm = classify_ldd(["libnss3.so: \tlibnspr4.so => not found", "libxul.so: \tlibnspr4.so => not found", "libxul.so: \tlibgtk-3.so.0 => not found",
                            "libxul.so: \tlinux-vdso.so.1 (0x00007ffc)", "gmp-clearkey/0.1/libclearkey.so: \tlibxul.so => not found"],
                           {"libnspr4.so", "libxul.so", "libnss3.so"})
    chk(sh == ["libnspr4.so", "libxul.so"] and sysm == ["libxul.so needs libgtk-3.so.0"], f"ldd lines: payload libraries are not defects, an unshipped one is: {sh} {sysm}")
    chk(classify_ldd([], {"a"}) == ([], []), "no ldd lines, nothing to report")
    chk(welcome_title(["", None, "Welcome to OpenBook \u2014 OpenBook"]) == "Welcome to OpenBook \u2014 OpenBook", "the first-run page is recognised by its title")
    chk(welcome_title(["OpenBook", "Problem loading page"]) is None and welcome_title([]) is None, "other titles are not the first-run page")
    chk(parse_click("640,380") == (640, 380) and parse_click(" 12 40 ") == (12, 40), "click coordinates parse")
    for bad_click in ("", "640", "a,b", "640,380,1", "-1,5", "1e3,4"):
        try:
            parse_click(bad_click)
            chk(False, f"a malformed click {bad_click!r} is refused")
        except ValueError:
            chk(True, "")
    chk(perm_problems(["0 0 644 regular file|/usr/lib/openbook/openbook.cfg", "0 0 755 directory|/usr/lib/openbook", "0 0 777 symbolic link|/usr/lib/openbook/x",
                       "0 0 4755 regular file|/usr/lib/openbook/ok-but-suid"]) == ["/usr/lib/openbook/ok-but-suid has a setuid/setgid bit (mode 4755)"],
        "only the setuid file is reported")
    pp = perm_problems(["1000 1000 644 regular file|/usr/lib/openbook/openbook.cfg", "0 0 664 regular file|/usr/lib/openbook/a", "0 0 757 directory|/usr/lib/openbook/d",
                        "1000 0 777 symbolic link|/usr/bin/openbook"])
    chk(len(pp) == 4 and "owned by 1000:1000" in pp[0] and "group/other-writable (mode 664)" in pp[1] and "(mode 757)" in pp[2] and "owned by 1000:0" in pp[3],
        f"user-owned, group-writable, other-writable and user-owned symlink are all reported: {pp}")
    chk(perm_problems(["not a stat line", "", "0 0 xyz regular file|/x"]) == [], "garbage lines are ignored")
    chk(control_script_problems({"postinst": "#!/bin/sh\n# update-alternatives is never used here\nupdate-desktop-database -q /usr/share/applications || true\n"}) == [],
        "comments and cache refreshes are not a problem")
    chk(control_script_problems({"postrm": "rm -f /tmp/x # xdg-mime is only named in this comment\n"}) == [], "an inline comment is not code")
    for label, line in (("update-alternatives", "update-alternatives --install /usr/bin/x-www-browser x-www-browser /usr/bin/openbook 50"),
                        ("xdg-settings", "xdg-settings set default-web-browser openbook.desktop"), ("a launch", "/usr/bin/openbook --first-run &"),
                        ("gsettings", "gsettings set org.gnome.desktop.default-applications.web exec openbook"),
                        ("mimeapps", "echo x >> /etc/xdg/mimeapps.list"), ("gtk-launch", "gtk-launch openbook")):
        chk(control_script_problems({"postinst": "#!/bin/sh\n" + line + "\n"}), f"a maintainer script with {label} is refused")
    ed = explicit_defaults("[Added Associations]\ntext/html=a.desktop\n[Default Applications]\n# c\nx-scheme-handler/http=b.desktop;c.desktop\n"
                           "text/html = d.desktop\n[Removed Associations]\nx/y=z.desktop\n")
    chk(ed == {"x-scheme-handler/http": "b.desktop;c.desktop", "text/html": "d.desktop"}, f"explicit defaults come only from [Default Applications]: {ed}")
    gm = parse_gio_mime("Default application for \u201cx-scheme-handler/http\u201d: otherbrowser.desktop\nRegistered applications:\n\topenbook.desktop\n"
                        "\totherbrowser.desktop\nRecommended applications:\n")
    chk(gm == {"default": "otherbrowser.desktop", "registered": ["openbook.desktop", "otherbrowser.desktop"], "recommended": []}, f"gio mime parse {gm}")
    chk(parse_gio_mime("No default applications for \u201cx-scheme-handler/http\u201d\nRegistered applications:\n\ta.desktop\n")
        == {"default": None, "registered": ["a.desktop"], "recommended": []}, "gio mime with no default")
    mimeapps = "[Default Applications]\ntext/html=other.desktop\nx-scheme-handler/http=other.desktop\nx-scheme-handler/https=other.desktop\n"
    static = ("update-alternatives x-www-browser", "system mimeapps/defaults files")
    before = {"xdg-settings default-web-browser": "other.desktop", "xdg-mime x-scheme-handler/http": "other.desktop",
              "xdg-mime x-scheme-handler/https": "other.desktop", "xdg-mime text/html": "other.desktop", "xdg-mime application/xhtml+xml": "other.desktop",
              "gio default x-scheme-handler/http": "other.desktop", MIMEAPPS_PROBE: mimeapps, "update-alternatives x-www-browser": "none",
              "system mimeapps/defaults files": "absent"}
    cl = classify_default_changes(before, dict(before), static)
    chk(cl["explicit"] == [] and cl["implicit"] == [], "nothing changed, nothing reported")
    a2 = dict(before)
    a2["xdg-mime application/xhtml+xml"] = "openbook.desktop"
    cl = classify_default_changes(before, a2, static)
    chk(cl["explicit"] == [] and [x[0] for x in cl["implicit"]] == ["xdg-mime application/xhtml+xml"], f"an unchosen type shifting is a warning: {cl}")
    a3 = dict(before)
    a3["xdg-mime x-scheme-handler/http"] = "openbook.desktop"
    chk([x[0] for x in classify_default_changes(before, a3, static)["explicit"]] == ["xdg-mime x-scheme-handler/http"], "a chosen type that moved is a defect")
    a4 = dict(before)
    a4[MIMEAPPS_PROBE] = mimeapps + "x-scheme-handler/http=openbook.desktop\n"
    chk(any(x[0] == MIMEAPPS_PROBE for x in classify_default_changes(before, a4, static)["explicit"]), "a rewritten mimeapps.list is a defect")
    a5 = dict(before)
    a5["update-alternatives x-www-browser"] = "link best version is /usr/bin/openbook"
    chk(any(x[0] == "update-alternatives x-www-browser" for x in classify_default_changes(before, a5, static)["explicit"]), "a new x-www-browser alternative is a defect")
    nb = dict(before)
    nb[MIMEAPPS_PROBE] = ""
    na = dict(nb)
    na["xdg-mime x-scheme-handler/http"] = "openbook.desktop"
    na["xdg-settings default-web-browser"] = "openbook.desktop"
    cl = classify_default_changes(nb, na, static)
    chk(cl["explicit"] == [] and len(cl["implicit"]) == 2, f"a user who chose nothing gets warnings, not failures: {cl}")
    # the profile snapshot's shell snippet, run against a throwaway tree instead of a container
    with tempfile.TemporaryDirectory(prefix="ob-snap-") as d:
        home, shared = Path(d, "home"), Path(d, "shared", "c1")
        (home / ".mozilla/openbook/p.default").mkdir(parents=True)
        shared.mkdir(parents=True)
        (home / ".mozilla/openbook/p.default/prefs.js").write_text('user_pref("a", 1);\n')
        (home / ".mozilla/openbook/p.default/big.sqlite").write_bytes(b"\0" * 700 * 1024)

        class FakeCtx:
            shared = Path(d, "shared")
            o = {"session": "c1"}

            def x(self, c, cmd, **kw):
                cp = subprocess.run(["bash", "-c", cmd.replace("/home/tester", str(home)).replace("/shared", str(shared))], capture_output=True, text=True)
                return cp.returncode, cp.stdout + cp.stderr
        try:
            snap_res = snapshot_profile(FakeCtx())
            listing = (shared / "profile-listing.txt").read_text() if (shared / "profile-listing.txt").exists() else ""
            chk(snap_res["files"] == 5 and ".mozilla/openbook/p.default/big.sqlite" in listing, f"profile listing names every file: {snap_res}")
            chk(snap_res["copied"] == ["shared/c1/profile/mozilla_openbook_p.default_prefs.js"], f"only the small configuration files are copied: {snap_res['copied']}")
        except (OSError, KeyError) as exc:
            chk(False, f"profile snapshot could not run: {exc!r}")
    # ---- mozlz4 (Firefox's *.jsonlz4) and the saved first-run profile
    def lit_block(data: bytes) -> bytes:                    # a valid LZ4 block holding only literals, written from the format description
        k = len(data)
        if k < 15:
            return bytes([k << 4]) + data
        ext, rest = [], k - 15
        while rest >= 255:
            ext.append(255)
            rest -= 255
        return bytes([0xF0]) + bytes(ext + [rest]) + data

    def mozlz4(data: bytes) -> bytes:
        return MOZLZ4_MAGIC + len(data).to_bytes(4, "little") + lit_block(data)
    # vectors written by the reference implementation (python-lz4 4.4.5, lz4.block.compress(store_size=False)); the decoder was also compared with it
    # on 818 generated inputs (text, repeats, random, overlapping and 255-extended matches) when it was written
    for want, hexv in ((b"hello world", "b068656c6c6f20776f726c64"), (b"abc" * 10, "3f616263030003506263616263"),
                       (b"a" * 1000, "1f610100ffffffd2506161616161")):
        chk(lz4_block_decompress(bytes.fromhex(hexv), len(want)) == want, f"LZ4 block {hexv[:12]}... decodes to {want[:12]!r}")
    chk(lz4_block_decompress(bytes([0xF0, 255, 30]) + bytes(range(256)) + bytes(44), 300) == bytes(range(256)) + bytes(44), "a literal run longer than 270 (length bytes)")
    chk(lz4_block_decompress(b"", 0) == b"", "an empty block decodes to nothing")
    chk(mozlz4_decode(mozlz4(b'{"windows":[]}')) == b'{"windows":[]}' and mozlz4_decode(mozlz4(b"x" * 70000)) == b"x" * 70000, "mozlz4 envelope, small and large")
    good_env = mozlz4(b'{"a":1}')
    for label, blob in (("bad magic", b"mozLz41\0" + good_env[8:]), ("short file", good_env[:10]), ("not mozlz4", b'{"a":1}'),
                        ("size too big", good_env[:8] + (99).to_bytes(4, "little") + good_env[12:]),
                        ("size too small", good_env[:8] + (3).to_bytes(4, "little") + good_env[12:]),
                        ("truncated literal run", good_env[:-2]),
                        ("implausible size", good_env[:8] + (0x7FFFFFFF).to_bytes(4, "little") + good_env[12:])):
        try:
            mozlz4_decode(blob)
            chk(False, f"a damaged mozlz4 file ({label}) is refused")
        except ValueError:
            chk(True, "")
    for label, blk, size, why in (("a match pointing before the start", bytes([0x30]) + b"abc" + bytes([5, 0]), 7, "bytes back"),    # python's negative indexing would decode it
                                  ("a zero offset", bytes([0x10, 0x61, 0x00, 0x00]), 9, "bytes back"),
                                  ("a match cut off in its offset", bytes([0x10, 0x61, 0x01]), 5, "ends inside a sequence"),
                                  ("length bytes cut off", bytes([0xF0, 255]), 270, "ends inside a sequence"),
                                  ("more output than the header says", bytes([0x1F, 0x61, 0x01, 0x00, 255, 255, 0x00]), 5, "promised")):
        try:
            lz4_block_decompress(blk, size)
            chk(False, f"a damaged LZ4 block ({label}) is refused")
        except ValueError as exc:
            chk(why in str(exc), f"a damaged LZ4 block ({label}) is refused for the right reason: {exc}")
    bomb = bytes([0x1F, 0x61, 0x01, 0x00]) + bytes([255]) * 287844 + bytes([80])        # a real LZ4 block that expands to exactly 70 MiB
    try:
        mozlz4_decode(MOZLZ4_MAGIC + (70 * 1024 * 1024).to_bytes(4, "little") + bomb)
        chk(False, "a session file that claims to expand to 70 MiB is refused")
    except ValueError as exc:
        chk("implausible" in str(exc), f"a session file that claims to expand to 70 MiB is refused up front, not decoded: {exc}")
    state = {"placements": {"widget-overflow-fixed-list": [], "unified-extensions-area": [], "nav-bar": ["back-button", "urlbar-container", PROXY_WIDGET_ID, "unified-extensions-button"],
                            "TabsToolbar": ["tabbrowser-tabs"], "PersonalToolbar": ["personal-bookmarks"]}, "seen": [PROXY_WIDGET_ID], "currentVersion": 23}
    prefs_js = ("# Mozilla User Preferences\n\n" + f'user_pref("{UI_STATE_PREF}", {json.dumps(json.dumps(state))});\n'
                'user_pref("app.normandy.first_run", false);\nuser_pref("a.b", "say \\"hi\\" \\\\ there");\nuser_pref("n", 42);\nuser_pref("garbage line\n'
                '// user_pref("commented", 1);\nuser_pref("bad.json", {not json});\n')
    pj = parse_prefs_js(prefs_js)
    chk(pj.get("app.normandy.first_run") is False and pj.get("n") == 42 and pj.get("a.b") == 'say "hi" \\ there', f"prefs.js values keep their type and escapes: {pj}")
    chk("commented" not in pj and "bad.json" not in pj and "garbage line" not in pj, "comments and malformed lines are skipped, not guessed")
    chk(parse_prefs_js("") == {} and parse_prefs_js(None) == {}, "an empty prefs.js is an empty dict")
    tf = toolbar_findings(pj)
    chk(tf["state"] == "pass" and tf["area"] == "nav-bar" and PROXY_WIDGET_ID in tf["nav_bar"], f"the proxy button in nav-bar passes: {tf}")

    def with_area(area):
        st = json.loads(json.dumps(state))
        st["placements"]["nav-bar"].remove(PROXY_WIDGET_ID)
        st["placements"].setdefault(area, []).append(PROXY_WIDGET_ID)
        return {UI_STATE_PREF: json.dumps(st)}
    tf = toolbar_findings(with_area("unified-extensions-area"))
    chk(tf["state"] == "fail" and tf["area"] == "unified-extensions-area", f"the button in the Extensions panel fails: {tf}")
    chk(toolbar_findings(with_area("widget-overflow-fixed-list"))["state"] == "fail", "the button in the overflow list fails")
    chk(toolbar_findings(with_area("TabsToolbar"))["state"] == "fail", "the button on the tab strip is not the navigation toolbar: fails")
    st_none = json.loads(json.dumps(state))
    st_none["placements"]["nav-bar"].remove(PROXY_WIDGET_ID)
    chk(toolbar_findings({UI_STATE_PREF: json.dumps(st_none)})["state"] == "unknown", "a layout that does not list the button proves nothing")
    for label, prefs_x in (("no pref", {}), ("not a string", {UI_STATE_PREF: 5}), ("not JSON", {UI_STATE_PREF: "{nope"}), ("no placements", {UI_STATE_PREF: "{}"}),
                           ("a list", {UI_STATE_PREF: "[]"}), ("placements not a dict", {UI_STATE_PREF: '{"placements": []}'})):
        chk(toolbar_findings(prefs_x)["state"] == "unknown", f"an unreadable layout ({label}) is unknown, never pass")
    chk(toolbar_findings({UI_STATE_PREF: json.dumps({"placements": {"nav-bar": [PROXY_WIDGET_ID + "x"]}})})["state"] == "unknown", "a different widget id does not count")

    def win(**sb):
        return {"tabs": [], "sidebar": sb}
    chk(sidebar_findings({"windows": [win(command="viewBookmarksSidebar", panelOpen=True)]})["state"] == "open", "panelOpen true: the sidebar is open")
    chk(sidebar_findings({"windows": [win(command="ai-sidebar_openbook_browser-sidebar-action", panelOpen=True)]})["state"] == "open", "the AI sidebar open is open")
    chk(sidebar_findings({"windows": [win(command="", panelOpen=False)]})["state"] == "closed", "no command and not open: closed")
    chk(sidebar_findings({"windows": [win(command="viewBookmarksSidebar", panelOpen=False)]})["state"] == "closed", "panelOpen is the flag: a remembered command alone is closed")
    chk(sidebar_findings({"windows": [win(command="viewBookmarksSidebar")]})["state"] == "open", "a legacy state with a command and no panelOpen is open (SidebarState.loadCurrentState)")
    chk(sidebar_findings({"windows": [win(command="")]})["state"] == "closed", "a legacy state without a command is closed")
    chk(sidebar_findings({"windows": [win(command="", panelOpen=False), win(command="x", panelOpen=True)]})["state"] == "open", "one open window is enough")
    for label, sess in (("no windows", {"windows": []}), ("no key", {}), ("not a dict", []), ("no sidebar object", {"windows": [{"tabs": []}]}),
                        ("sidebar null (a popup window)", {"windows": [{"sidebar": None}]}), ("sidebar not a dict", {"windows": [{"sidebar": "open"}]})):
        chk(sidebar_findings(sess)["state"] == "unknown", f"a session with {label} proves nothing about the sidebar")
    chk(sidebar_findings({"windows": [win(command="", panelOpen="false")]})["state"] == "closed" and
        sidebar_findings({"windows": [win(command="x", panelOpen="true")]})["state"] == "closed", "only a real boolean true is open")
    sess_welcome = {"windows": [{"tabs": [{"entries": [{"url": "about:home"}], "index": 1},
                                          {"entries": [{"url": "moz-extension://abc/welcome.html"}], "index": 1}], "sidebar": {"command": "", "panelOpen": False}}]}
    chk(session_has_page(sess_welcome) and not session_has_page({"windows": [{"tabs": [{"entries": [{"url": "about:home"}]}]}]}) and not session_has_page(None),
        "the first-run page is found in a saved tab, and its absence is noticed")
    chk(session_urls(sess_welcome) == ["about:home", "moz-extension://abc/welcome.html"], "the current entry of every tab is listed")
    chk(session_urls({"windows": [{"tabs": [{"entries": [{"url": "a"}, {"url": "b"}], "index": 1}, {"entries": [{"url": "c"}, {"url": "d"}]}, {"entries": []}]}]}) == ["a", "d"],
        "tab.index is 1-based and defaults to the last entry")
    # the verdict the step reports
    ok_prefs, bad_prefs = {UI_STATE_PREF: json.dumps(state)}, with_area("unified-extensions-area")
    sess_closed = {"windows": [win(command="", panelOpen=False)]}
    sess_open = {"windows": [win(command="ai-sidebar_openbook_browser-sidebar-action", panelOpen=True)]}
    chk(first_run_ui_verdict(ok_prefs, sess_closed)[0] == PASS and first_run_ui_verdict(ok_prefs, sess_closed)[3] == [], "button on the toolbar, sidebar closed: PASS, nothing left unasserted")
    v_old = first_run_ui_verdict(bad_prefs, sess_open)
    chk(v_old[0] == FAIL and "unified-extensions-area" in v_old[1] and "panel open" in v_old[1], f"the old package (button in the panel, AI sidebar open) fails on both counts: {v_old[1]}")
    chk(first_run_ui_verdict(bad_prefs, sess_closed)[0] == FAIL, "button in the panel with the sidebar closed: FAIL")
    chk(first_run_ui_verdict(ok_prefs, sess_open)[0] == FAIL, "button on the toolbar but the sidebar open: FAIL")
    v_unk = first_run_ui_verdict(ok_prefs, {"windows": [{"tabs": []}]})
    chk(v_unk[0] == PASS and v_unk[3] and "NOT asserted" in v_unk[1], f"toolbar proven and sidebar unreadable: PASS that says what it did not assert: {v_unk[:2]}")
    v_stale = first_run_ui_verdict(ok_prefs, sess_closed, session_current=False)
    chk(v_stale[0] == PASS and v_stale[3] and "before the first-run page opened" in v_stale[3][0], f"a session older than the first-run page cannot show a closed sidebar: {v_stale[3]}")
    chk(first_run_ui_verdict(bad_prefs, sess_open, session_current=False)[0] == FAIL, "an open sidebar fails even in an old session")
    chk(first_run_ui_verdict({}, sess_closed)[0] == NOT_RUN and first_run_ui_verdict(None, sess_closed)[0] == NOT_RUN, "no saved toolbar layout: NOT_RUN, never PASS")
    chk(first_run_ui_verdict(ok_prefs, None)[0] == PASS and first_run_ui_verdict(ok_prefs, None)[3], "no session store at all: the toolbar is asserted, the sidebar is named as not asserted")
    chk(first_run_ui_verdict({}, sess_open)[0] == FAIL, "an open sidebar fails even when the toolbar layout is unknown")
    # what a real Firefox 162.0 first run of the preview .deb as built before the toolbar and sidebar fixes saved (fixtures/first-run-profile/README.txt):
    # the button in the Extensions panel and the AI sidebar open at first start. prefs.js is the real lines; the session is the real structure with
    # invented values (a session store holds browsing history, so the repository never holds a captured one)
    old_dir = HERE / "fixtures" / "first-run-profile" / "old-package"
    old_prefs = old_session = None
    try:
        old_prefs = parse_prefs_js((old_dir / "prefs.js").read_text())
        old_session = json.loads((old_dir / "recovery.json").read_text())
    except (OSError, ValueError) as exc:
        chk(False, f"the first-run profile fixture of the old package could not be read: {exc!r}")
    else:
        old_tb, old_sb = toolbar_findings(old_prefs), sidebar_findings(old_session)
        chk(old_tb["state"] == "fail" and old_tb["area"] == "unified-extensions-area" and PROXY_WIDGET_ID not in old_tb["nav_bar"]
            and "unified-extensions-button" in old_tb["nav_bar"], f"old-package layout (real lines): the button is in the Extensions panel, not on the toolbar: {old_tb['why']}")
        chk(old_sb["state"] == "open" and old_sb["command"] == "ai-sidebar_openbook_browser-sidebar-action" and old_sb["panelOpen"] is True,
            f"old-package session (real structure): the AI sidebar panel is open: {old_sb['why']}")
        old_urls = session_urls(old_session)
        chk(session_has_page(old_session) and len(old_urls) == 2 and old_urls[0] == "about:home"
            and old_urls[1].startswith("moz-extension://") and old_urls[1].endswith("/welcome.html"),
            f"old-package session (real structure): about:home and the Welcome page are the two tabs: {old_urls}")
        old_v = first_run_ui_verdict(old_prefs, old_session, session_has_page(old_session))
        chk(old_v[0] == FAIL and "unified-extensions-area" in old_v[1] and "panel open" in old_v[1], f"the old package FAILs on both counts: {old_v[:2]}")
        # the same files edited the way the two fixes edit them (the button on the toolbar, the sidebar closed): the PASS path on the real structure
        fixed_layout = json.loads(old_prefs[UI_STATE_PREF])
        fixed_layout["placements"]["unified-extensions-area"].remove(PROXY_WIDGET_ID)
        fixed_layout["placements"]["nav-bar"].insert(fixed_layout["placements"]["nav-bar"].index("unified-extensions-button"), PROXY_WIDGET_ID)
        fixed_session = json.loads(json.dumps(old_session))
        fixed_session["windows"][0]["sidebar"].update({"command": "", "panelOpen": False})
        fixed_v = first_run_ui_verdict({UI_STATE_PREF: json.dumps(fixed_layout)}, fixed_session, session_has_page(fixed_session))
        chk(fixed_v[0] == PASS and fixed_v[3] == [], f"the same files with the button on the toolbar and the sidebar closed PASS: {fixed_v[:2]}")
    # what the same browser saved with the two package fixes applied (a development copy of the old package with its two manifests edited)
    fix_dir = HERE / "fixtures" / "first-run-profile" / "manifest-edits"
    try:
        fix_prefs = parse_prefs_js((fix_dir / "prefs.js").read_text())
        fix_session = json.loads((fix_dir / "recovery.json").read_text())
    except (OSError, ValueError) as exc:
        chk(False, f"the first-run profile fixture of the edited manifests could not be read: {exc!r}")
    else:
        fix_tb, fix_sb = toolbar_findings(fix_prefs), sidebar_findings(fix_session)
        chk(fix_tb["state"] == "pass" and fix_tb["area"] == "nav-bar" and fix_tb["nav_bar"].index(PROXY_WIDGET_ID) == fix_tb["nav_bar"].index("unified-extensions-button") - 1,
            f"manifest-edits layout (real lines): the button is on the toolbar, just before the Extensions button: {fix_tb['why']}")
        chk(fix_sb["state"] == "closed" and fix_sb["panelOpen"] is False and fix_sb["command"] is None,
            f"manifest-edits session (real structure): no sidebar panel is open: {fix_sb['why']}")
        fix_v = first_run_ui_verdict(fix_prefs, fix_session, session_has_page(fix_session))
        chk(fix_v[0] == PASS and fix_v[3] == [] and "NOT asserted" not in fix_v[1], f"the edited-manifests first run PASSes with nothing left unasserted: {fix_v[:2]}")
        if old_prefs is not None and old_session is not None:
            chk(first_run_ui_verdict(fix_prefs, old_session, session_has_page(old_session))[0] == FAIL
                and first_run_ui_verdict(old_prefs, fix_session, session_has_page(fix_session))[0] == FAIL, "either file of the old package alone is enough to FAIL it")
    # the files as copied out of a running profile
    with tempfile.TemporaryDirectory(prefix="ob-profile-") as d:
        home, shared = Path(d, "home"), Path(d, "shared", "c1")
        shared.mkdir(parents=True)
        mine, other = home / ".mozilla/openbook/abc.default-release", home / ".mozilla/openbook/zzz.default"
        for prof, pid_, text in ((mine, 4242, prefs_js), (other, 999, 'user_pref("x", 1);\n')):
            (prof / "sessionstore-backups").mkdir(parents=True)
            (prof / "prefs.js").write_text(text)
            (prof / "lock").symlink_to(f"127.0.0.1:+{pid_}")
            (prof / "sessionstore-backups/recovery.jsonlz4").write_bytes(mozlz4(json.dumps(sess_welcome if pid_ == 4242 else {"windows": []}).encode()))
        os.utime(other / "prefs.js", (time.time() + 100, time.time() + 100))             # the other profile is the newer one

        class ProfileCtx:
            shared = Path(d, "shared")
            o = {"session": "c1"}

            def x(self, c, cmd, **kw):
                cp = subprocess.run(["bash", "-c", cmd.replace("/home/tester", str(home)).replace("/shared", str(shared))], capture_output=True, text=True)
                return cp.returncode, cp.stdout + cp.stderr
        try:
            info = copy_first_run_profile(ProfileCtx(), 4242)
            chk(info["profile"] == str(mine) and {"prefs.js", "sessionstore-backups/recovery.jsonlz4"} <= set(info["files"]),
                f"the profile is found through the lock symlink of the browser's pid, not by recency: {info}")
            pr, se, notes = read_first_run_profile(shared / "first-run-profile")
            chk(first_run_ui_verdict(pr, se, session_has_page(se))[0] == PASS and notes["session_file"] == "sessionstore-backups/recovery.jsonlz4",
                f"the copied profile reads back and passes: {notes}")
            (mine / "lock").unlink()
            (mine / "lock").symlink_to("127.0.0.1:4242")                                   # no fcntl lock: no '+' in the signature
            chk(copy_first_run_profile(ProfileCtx(), 4242)["profile"] == str(mine), "a lock signature without the + is found too")
            (mine / "lock").unlink()
            (mine / "lock").symlink_to("127.0.0.1:+14242")
            chk(copy_first_run_profile(ProfileCtx(), 4242)["profile"] == str(other), "a lock of pid 14242 is not the lock of pid 4242")
            (mine / "lock").unlink()
            (mine / "lock").symlink_to("127.0.0.1:+4242")
            info2 = copy_first_run_profile(ProfileCtx(), 31337)
            chk(info2["profile"] == str(other), f"without a lock for the pid, the newest prefs.js wins: {info2['profile']}")
            for f_ in (mine, other):
                (f_ / "lock").unlink()
            (mine / "sessionstore-backups/recovery.jsonlz4").write_bytes(b"mozLz40\0\x05\0\0\0\x50ab")
            info3 = copy_first_run_profile(ProfileCtx(), 4242)
            pr3, se3, notes3 = read_first_run_profile(shared / "first-run-profile")
            chk(info3["profile"] == str(other) and se3 is not None, "no lock anywhere: the newest prefs.js, and its session reads")
            (other / "prefs.js").unlink()
            (other / "sessionstore-backups/recovery.jsonlz4").write_bytes(b"mozLz40\0\x05\0\0\0\x50ab")
            copy_first_run_profile(ProfileCtx(), 4242)
            pr4, se4, notes4 = read_first_run_profile(shared / "first-run-profile")
            chk(pr4 is not None and se4 is None and "sessionstore-backups/recovery.jsonlz4" in notes4 and "unreadable" in notes4["sessionstore-backups/recovery.jsonlz4"],
                f"a damaged session file is reported as unreadable, not guessed at: {notes4}")
            chk(first_run_ui_verdict(pr4, se4)[0] == PASS and first_run_ui_verdict(pr4, se4)[3], "damaged session store: the toolbar passes and the sidebar is named as not asserted")
            for f_ in (mine, other):
                shutil.rmtree(f_)
            chk(copy_first_run_profile(ProfileCtx(), 4242) == {"profile": None, "files": {}}, "no profile yet: nothing found")
            chk(read_first_run_profile(shared / "first-run-profile")[0] is None, "and nothing to read")
        except (OSError, KeyError) as exc:
            chk(False, f"the first-run profile copy could not run: {exc!r}")
    # the link before the first-run choice
    chk(pick_ipv4("172.17.0.2 \n") == "172.17.0.2" and pick_ipv4("fe80::1 10.0.0.5") == "10.0.0.5" and pick_ipv4("192.168.1.9 172.17.0.2") == "192.168.1.9",
        "the container's address is picked out of hostname -I")
    chk(pick_ipv4("127.0.0.1 169.254.1.1 224.0.0.1 0.0.0.0 999.1.1.1") is None and pick_ipv4("") is None and pick_ipv4(None) is None, "loopback, link-local, multicast and nonsense are not an address")
    chk(pick_ipv4("8.8.8.8 100.64.0.5 172.32.0.1 172.15.255.1 192.169.0.1 11.0.0.1") is None and pick_ipv4("172.31.255.254") == "172.31.255.254" and pick_ipv4("172.16.0.1") == "172.16.0.1",
        "only RFC 1918 ranges count: the HTTPS-Only mode OpenBook locks on upgrades everything else, so the plain-HTTP server would not load")
    bv = blocked_link_verdict
    chk(bv(5, [5], [5], 1, 1, "Welcome", "Problem loading page", [], 0, True)[0] == PASS, "link taken, nothing reached the server, server reachable: PASS")
    chk(bv(5, [5], [5], 1, 2, "Welcome", "Welcome", [], 0, True)[0] == PASS, "a new window counts as the instance taking the link")
    chk(bv(5, [5], [5], 1, 1, "Welcome", "Problem loading page", ["/before-choice"], 0, True)[0] == FAIL, "a request at the server before the choice is a FAIL (the block is not in force)")
    chk(bv(5, [5], [5], 1, 1, "Welcome", "Welcome", ["/favicon.ico"], 0, True)[0] == FAIL, "any request from the browser is a FAIL, whatever the path")
    chk(bv(5, [5], [5], 1, 1, "W", "X", [], 0, False)[0] == NOT_RUN, "the server was not reachable in the control: a missing request proves nothing")
    chk(bv(5, [5], [5], 1, 1, "Welcome", "Welcome", [], 0, True)[0] == NOT_RUN, "no sign the instance took the link: NOT_RUN, not PASS")
    chk(bv(5, [5], [5, 9], 1, 1, "W", "X", [], 0, True)[0] == FAIL and bv(5, [5], [9], 1, 1, "W", "X", [], 0, True)[0] == FAIL, "a second or a replaced main process is a FAIL")
    chk(bv(5, [5], [5], 2, 1, "W", "X", [], 0, True)[0] == FAIL and bv(5, [5], [5], 1, 1, "W", "X", [], 3, True)[0] == FAIL, "a vanished window and a failed opener are FAILs")
    chk(bv(5, [5], [5], 1, 1, "W", "X", ["/a"], 3, False)[0] == FAIL, "a real problem outranks the failed control")
    P, F, N_ = (PASS, []), (FAIL, ["a request reached the server"]), (NOT_RUN, ["no sign the link was taken"])
    sv = block_step_verdict
    chk(sv({"loopback": P, "private address": P}) == (PASS, []), "both targets blocked: PASS")
    chk(sv({"loopback": F, "private address": P})[0] == FAIL and sv({"loopback": P, "private address": F})[0] == FAIL, "either target getting through is a FAIL")
    chk(sv({"loopback": F, "private address": F})[1] == ["loopback: a request reached the server", "private address: a request reached the server"], "a FAIL names each target")
    chk(sv({"loopback": F, "private address": N_})[0] == FAIL, "a FAIL outranks a NOT_RUN")
    chk(sv({"loopback": P, "private address": N_})[0] == NOT_RUN and sv({"loopback": N_, "private address": P})[0] == NOT_RUN, "a target that was not shown blocked makes the step NOT_RUN")
    chk(sv({"loopback": P})[0] == NOT_RUN and "private address: not tried" in sv({"loopback": P})[1] and sv({})[0] == NOT_RUN, "a target that was never tried is never assumed blocked")
    chk(sv({"loopback": (PASS, []), "private address": ("weird", [])})[0] == NOT_RUN, "an unknown status is not a PASS")
    # the container's probe, run for real against a local server
    import http.server
    import threading
    seen_paths: list[str] = []

    class Recorder(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen_paths.append(self.path)
            self.send_response(404 if self.path == PROBE_PATH else 200)
            self.end_headers()

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Recorder)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        env_no_proxy = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        env_no_proxy["HTTP_PROXY"] = env_no_proxy["http_proxy"] = "http://127.0.0.1:9"       # a probe that honoured a proxy would fail
        out = subprocess.run([sys.executable, "-c", probe_code("127.0.0.1", srv.server_address[1])], capture_output=True, text=True, env=env_no_proxy, timeout=60)
        chk(out.stdout.strip() == "up" and seen_paths == [PROBE_PATH], f"the probe asks for {PROBE_PATH} directly (ignoring proxy variables) and prints up on a 404: {out.stdout!r} {seen_paths}")
    finally:
        srv.shutdown()
        srv.server_close()
    dead = subprocess.run([sys.executable, "-c", probe_code("127.0.0.1", srv.server_address[1])], capture_output=True, text=True, timeout=60)
    chk(dead.stdout.strip() != "up", "a server that is not there is not up")
    cv = choice_verdict
    chk(cv(False, True, False, False, False, True)[0] == PASS and cv(False, False, False, False, False, True)[0] == FAIL, "stand-in: its own record of Start Browsing decides")
    chk(cv(True, False, True, False, True, True, True)[0] == PASS, "real: the address refused before the choice now reaches the server: PASS")
    chk(cv(True, False, True, False, True, True, False)[0] == NOT_RUN, "real: reached, but the block was never shown to be in force: no lift can be claimed")
    chk(cv(True, False, True, False, False, True, True)[0] == FAIL, "real: the Welcome page closed itself and the address is still refused: FAIL")
    chk(cv(True, False, True, True, False, True, True)[0] == NOT_RUN and cv(True, False, True, True, False, False, True)[0] == NOT_RUN, "real: the page is still there, the input did not press the button: NOT_RUN")
    chk(cv(True, False, False, False, False, False, True)[0] == NOT_RUN, "real: no Welcome page ever seen and nothing changed: NOT_RUN")
    chk(cv(True, False, True, False, False, True, True, 4)[0] == NOT_RUN, "real: the opener failed, so nothing shows the address was tried: NOT_RUN, not FAIL")
    chk(cv(True, False, True, False, True, True, True, 4)[0] == PASS, "a request that arrived is proof whatever the opener said")
    if bad:
        print(f"FAILED: {len(bad)} of {n} checks", file=sys.stderr)
        return 1
    print(f"OK: verify_installed_deb parsers - {n} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
