#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""The install / desktop claims in the docs say no more than has been verified.

The Linux x64 preview may be called "installable through the GUI" only on a desktop where the
walkthrough in tests/desktop-integration/README.md was run on the exact release .deb. No such
record exists in release/evidence-manifest.json, so the documents must:

  * name ONE supported desktop (Ubuntu 24.04 LTS, amd64, stock GNOME) and call it a target that is
    NOT YET VERIFIED, and put every other desktop/distribution/OS outside the claim;
  * not tell every reader to use "your desktop's graphical installer", and not call the install,
    menu, dock or removal steps verified;
  * keep the graphical acceptance rows BLOCKED / NOT_RUN in the click-to-launch matrix;
  * agree with the packaging about what the package does to the user's default browser (nothing:
    no alternatives, no xdg-settings);
  * flip together with the evidence: when the evidence manifest gains a PASS row for the graphical
    walkthrough these claims must be re-worded, so the check below refuses a "not yet verified"
    claim next to such a PASS (and a "verified" claim without one).

Run: python3 -I tests/release/test_install_claims.py
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FAILS: list[str] = []
N = 0


def expect(cond: bool, msg: str) -> None:
    global N
    N += 1
    if not cond:
        FAILS.append(msg)
        print("  FAIL:", msg)


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def section(text: str, heading: str) -> str:
    """The body of a '## heading' section (up to the next '## ')."""
    m = re.search(rf"^## {re.escape(heading)}\s*\n(.*?)(?=^## |\Z)", text, re.DOTALL | re.MULTILINE)
    return m.group(1) if m else ""


def main() -> int:
    install = read("docs/INSTALL.md")
    click = read("docs/CLICK-TO-LAUNCH.md")
    readme = read("README.md")
    walk = read("tests/desktop-integration/README.md") if (ROOT / "tests/desktop-integration/README.md").exists() else ""
    evidence = json.loads(read("release/evidence-manifest.json"))

    # does the evidence record a graphical walkthrough as PASS? (no gate of that kind exists yet)
    gui_rows = [g for g in evidence.get("gates", [])
                if re.search(r"graphical|gui|walkthrough|desktop-install", str(g.get("id", "")), re.I)
                and g.get("id") != "desktop-and-launcher"]
    gui_pass = any(g.get("status") == "PASS" for g in gui_rows)

    sup = section(install, "Supported desktop")
    expect(bool(sup), "docs/INSTALL.md has a 'Supported desktop' section")
    expect("Ubuntu 24.04" in sup and "GNOME" in sup and "amd64" in sup,
           "the supported desktop is named exactly: Ubuntu 24.04 LTS, amd64, stock GNOME")
    expect(len(re.findall(r"Ubuntu \d\d\.\d\d", sup)) >= 1 and "Debian" in sup,
           "the section names Debian explicitly as outside the claim")
    expect(bool(re.search(r"not yet verified", sup, re.I)) != gui_pass,
           f"'not yet verified' is stated exactly when the evidence has no PASS graphical row (gui_pass={gui_pass})")
    expect("Not supported" in sup and re.search(r"Windows", sup) and re.search(r"macOS", sup),
           "every other desktop, Windows and macOS are put outside the claim")
    expect("tests/desktop-integration/README.md" in sup, "the section points at the walkthrough that would verify it")

    # the generic overclaims are gone
    expect("your desktop's graphical installer" not in install,
           "INSTALL.md does not send every reader to 'your desktop's graphical installer'")
    expect(not re.search(r"installs? (?:and removes )?cleanly", install, re.I) or gui_pass,
           "INSTALL.md does not claim a clean install that nobody observed")
    for step in ("Download", "Install", "Application menu", "Launch", "First run", "Dock", "Browser chooser",
                 "External link", "Uninstall"):
        expect(re.search(rf"^\| \d \| {step}\b", walk, re.M) is not None, f"the walkthrough has the step '{step}'")
    expect("NOT_RUN" in walk and "PASS" in walk and "FAIL" in walk, "the walkthrough records PASS / FAIL / NOT_RUN per step")
    expect("terminal" in walk.lower() and "BLOCKED" in walk, "the walkthrough says a step that needs a terminal is a FAIL and BLOCKS the candidate")

    # README says the same, once
    expect("Ubuntu 24.04" in readme and re.search(r"not yet verified", readme, re.I) is not None,
           "README names the one target desktop and says it is not yet verified")
    expect("docs/INSTALL.md" in readme and "Supported desktop" in readme, "README points at INSTALL.md 'Supported desktop'")

    # the matrix keeps the graphical rows honest
    rows = {m.group(1).strip(): m.group(0) for m in re.finditer(r"^\|\s*([^|]+?)\s*\|[^\n]*$", click, re.M)}
    for name in ("Install via graphical controls, no dev tools", "App appears with correct icon in the menu",
                 "External HTTP(S)/HTML open in OpenBook after user opts in",
                 "Uninstall removes owned artifacts, keeps personal profile"):
        row = rows.get(name, "")
        expect(bool(row), f"CLICK-TO-LAUNCH matrix has the row '{name}'")
        expect(gui_pass or "BLOCKED" in row or "NOT_RUN" in row,
               f"row '{name}' stays BLOCKED/NOT_RUN while no graphical PASS exists: {row[:120]!r}")
    expect("12 checks" not in click, "CLICK-TO-LAUNCH no longer quotes the stale '12 checks' for the .deb recipe suite")

    # one default-browser story, in the docs and in the packaging
    code = "\n".join(ln for ln in read("build/scripts/package.sh").splitlines() if not ln.lstrip().startswith("#"))
    expect("update-alternatives" not in code and "x-www-browser" not in code and "xdg-settings" not in code,
           "package.sh (comments aside) neither registers an alternative nor sets a default browser")
    expect("never selects a default browser" in click or "does not change your default browser" in install,
           "the docs say installing leaves the default browser alone")
    expect("x-www-browser" in click and "gnome-www-browser" in click,
           "CLICK-TO-LAUNCH records that no x-www-browser/gnome-www-browser alternative is registered")

    if FAILS:
        print(f"FAILED: {len(FAILS)} of {N} checks", file=sys.stderr)
        return 1
    print(f"OK: install and desktop claims match the verified state - {N} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
