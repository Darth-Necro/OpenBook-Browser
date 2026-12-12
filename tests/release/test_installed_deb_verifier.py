#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""The installed-package verifier cannot pass something it did not do.

tests/desktop-integration/verify_installed_deb.py is run by hand, with Docker, against the release .deb. It is not part of
the release gate (it needs Docker and the Ubuntu archive), so this offline test keeps its own logic honest:

  * its parser and verdict checks (--unit) pass;
  * the five steps that need a real graphical session (installer, app-menu search, dock, chooser, mouse-driven first run)
    are constants reported NOT_RUN: no run_step() ever executes them, and the walkthrough README names each of them;
  * every step it can run is documented in that README;
  * with Docker missing it lists every container step as NOT_RUN with the exact prerequisite, never PASS, and says the release
    walkthrough is not complete; a stand-in or unrecognized payload is never reported as complete evidence;
  * the desktop-entry rules it applies accept the shipped template (a verifier that rejected the real package would be useless)
    and refuse the defects that matter (wrong Exec/Icon, no StartupWMClass, handlers OpenBook does not implement);
  * its container image is the digest-pinned Ubuntu that tests/leak/capture/harness.py pins, and its hand-assembled stand-in
    ELF is one the packaging's own ELF reader accepts;
  * a missing --deb is a usage error (exit 2), not a silent pass;
  * the first-run assertions are real ones: the toolbar button and the sidebar are read from the saved profile (an unreadable layout
    is NOT_RUN, a button in the Extensions panel or an open sidebar is FAIL), and the fail-closed start is tested before the first-run
    choice with two links, one to loopback and one to the container's private address (the AutoConfig proxy block never applies to
    loopback, so the loopback link tests the extension's webRequest layer and the private one a destination neither layer exempts),
    each with a control that its server can be reached; either getting through, or either not being shown blocked, fails the step;
  * the first-run profile fixtures its --unit checks read hold no browser session store or capture (the .gitignore keeps those out of
    the repository: a fixture is synthesized, not captured) and are described by their README.

Run: python3 -I tests/release/test_installed_deb_verifier.py
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VERIFIER = ROOT / "tests/desktop-integration/verify_installed_deb.py"
FAILS: list[str] = []
N = 0


def expect(cond: bool, msg: str) -> None:
    global N
    N += 1
    if not cond:
        FAILS.append(msg)
        print("  FAIL:", msg)


def load():
    sys.path.insert(0, str(ROOT / "build" / "scripts"))
    spec = importlib.util.spec_from_file_location("verify_installed_deb_under_test", VERIFIER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_main(m, argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        rc = m.main(argv)
    return rc, buf.getvalue()


def tiny_deb(dest: Path) -> Path:
    """A valid but minimal .deb (or, with no dpkg-deb, a stand-in file): it must FAIL the identity step, never pass."""
    if shutil.which("dpkg-deb"):
        tree = dest / "tree"
        (tree / "DEBIAN").mkdir(parents=True)
        (tree / "DEBIAN/control").write_text("Package: openbook\nVersion: 0.0-1\nArchitecture: amd64\nMaintainer: t <t@example.invalid>\n"
                                             "Description: test\n")
        (tree / "usr/bin").mkdir(parents=True)
        (tree / "usr/bin/openbook").write_text("#!/bin/sh\nexit 0\n")
        os.chmod(tree / "usr/bin/openbook", 0o755)
        out = dest / "tiny.deb"
        cp = subprocess.run(["dpkg-deb", "--root-owner-group", "-b", str(tree), str(out)], capture_output=True, text=True)
        if cp.returncode == 0:
            return out
    out = dest / "tiny.deb"
    out.write_bytes(b"not a package")
    return out


def main() -> int:
    m = load()
    readme = (ROOT / "tests/desktop-integration/README.md").read_text(encoding="utf-8")
    src = VERIFIER.read_text(encoding="utf-8")

    # 1. the offline checks of the verifier itself
    cp = subprocess.run([sys.executable, "-I", str(VERIFIER), "--unit"], capture_output=True, text=True, cwd=str(ROOT))
    expect(cp.returncode == 0 and "OK: verify_installed_deb parsers" in cp.stdout, f"--unit passes: {cp.stdout[-200:]} {cp.stderr[-300:]}")

    # 2. the graphical steps are never run, never inferred
    gui = [g[0] for g in m.GUI_ONLY]
    expect(gui == ["graphical_installer", "app_menu_search", "dock_pinning", "browser_chooser_gui", "first_run_choice_by_mouse"],
           f"the five graphical steps are the NOT_RUN set: {gui}")
    for sid in gui:
        expect(f'run_step(ctx, "{sid}"' not in src and f"run_step(ctx, '{sid}'" not in src, f"{sid} is never executed by run_step")
        expect(f"`{sid}`" in readme, f"the README names the NOT_RUN step {sid}")
    expect("for sid, title, reason in GUI_ONLY:\n            not_run_step(" in src, "GUI_ONLY steps are reported through not_run_step in a finally block")
    expect(set(gui).isdisjoint(m.STEP_TITLES), "no runnable step shares an id with a graphical step")

    # 3. every runnable step is documented
    for sid in m.STEP_TITLES:
        expect(re.search(rf"^\|[^|]*`{sid}`[^|]*\|", readme, re.M) is not None, f"the README's step table has a row for {sid}")
    expect(m.DOCKER_STEPS == [k for k in m.STEP_TITLES if k != "deb_identity"], "only deb_identity runs without a container")

    # 4. verdicts never over-claim
    n_gui = len(m.GUI_ONLY)
    v = m.overall_verdict
    expect(v({"PASS": 30, "FAIL": 1, "NOT_RUN": n_gui}, "real-browser", False, n_gui) == ("FAIL", False), "a failed step is FAIL")
    expect(v({"PASS": 30, "FAIL": 0, "NOT_RUN": n_gui}, "stand-in", False, n_gui)[1] is False, "a stand-in run is never complete evidence")
    expect(v({"PASS": 30, "FAIL": 0, "NOT_RUN": n_gui}, "real-browser", False, n_gui)[0] == "HEADLESS_CHECKS_PASS_GUI_STEPS_NOT_RUN",
           "the best outcome names the graphical steps as not run, it is not a bare PASS")
    expect(v({"PASS": 30, "FAIL": 0, "NOT_RUN": n_gui + 1}, "real-browser", False, n_gui)[1] is False, "a skipped headless step is incomplete")
    expect(v({"PASS": 30, "FAIL": 0, "NOT_RUN": n_gui}, "unrecognized", False, n_gui)[1] is False, "an unrecognized payload is incomplete")

    # 5. with no Docker everything that needs a container is NOT_RUN with the reason, and the walkthrough is not complete
    with tempfile.TemporaryDirectory(prefix="ob-verifier-test-") as d:
        d = Path(d)
        bindir = d / "bin"
        bindir.mkdir()
        for tool in ("dpkg-deb", "rm", "tar", "xz", "gzip", "cat"):
            found = shutil.which(tool)
            if found:
                os.symlink(found, bindir / tool)
        deb = tiny_deb(d)
        saved = os.environ.get("PATH", "")
        os.environ["PATH"] = str(bindir)
        try:
            rc, text = run_main(m, ["--deb", str(deb), "--out", str(d / "out")])
        finally:
            os.environ["PATH"] = saved
        rep = json.loads((d / "out/report.json").read_text())
        by = {s["id"]: s for s in rep["steps"]}
        expect(rc in (1, 77), f"no Docker: exit 1 (identity failed) or 77 (prerequisite), not 0: {rc}")
        expect(all(by[sid]["status"] == "NOT_RUN" for sid in m.DOCKER_STEPS), "every container step is NOT_RUN without Docker")
        expect(all("docker is not installed" in by[sid]["detail"] for sid in m.DOCKER_STEPS), "each NOT_RUN names the missing prerequisite")
        expect(all(by[sid]["status"] == "NOT_RUN" for sid in gui), "the graphical steps are NOT_RUN in the report")
        expect(by["deb_identity"]["status"] in ("FAIL", "NOT_RUN"), f"a minimal package does not pass the identity step: {by['deb_identity']['status']}")
        expect(rep["release_walkthrough_complete"] is False and rep["headless_evidence_complete_on_real_browser"] is False,
               "the report never says the release walkthrough or the headless evidence is complete")
        expect(rep["overall"] != "PASS" and "PASS" not in rep["overall"].split(), f"overall is not a bare PASS: {rep['overall']}")
        expect(len(rep["deb"]["sha256"]) == 64 and rep["deb"]["file_name"] == "tiny.deb", "the report carries the package SHA-256 and name")
        expect(set(by) == set(m.STEP_TITLES) | set(gui), "every step is listed in the report, run or not")
        rc2, text2 = run_main(m, ["--deb", str(d / "missing.deb")])
        expect(rc2 == 2, f"a missing --deb is a usage error: {rc2}")

    # 6. the desktop-entry rules accept the shipped template and refuse the defects that matter
    tpl = (ROOT / "packaging/linux/openbook.desktop.in").read_text(encoding="utf-8").replace("@VERSION@", "162.0-1")
    expect(m.desktop_entry_problems(tpl) == [], f"the shipped desktop template passes the verifier's rules: {m.desktop_entry_problems(tpl)}")
    for label, bad in (("Exec", tpl.replace("Exec=/usr/bin/openbook %u", "Exec=openbook %u", 1)),
                       ("Icon", tpl.replace("Icon=openbook", "Icon=web-browser")),
                       ("StartupWMClass", tpl.replace("StartupWMClass=openbook\n", "")),
                       ("mailto", tpl.replace("MimeType=", "MimeType=x-scheme-handler/mailto;")),
                       ("Terminal", tpl.replace("Terminal=false", "Terminal=true"))):
        expect(m.desktop_entry_problems(bad), f"a desktop entry with a wrong {label} is refused")

    # 7. the image pin and the stand-in ELF
    harness = (ROOT / "tests/leak/capture/harness.py").read_text(encoding="utf-8")
    pin = re.search(r'DEFAULT_IMAGE\s*=\s*"(ubuntu@sha256:[0-9a-f]{64})"', harness)
    expect(bool(pin) and m.read_pin() == pin.group(1), "the verifier uses the image digest pinned in tests/leak/capture/harness.py")
    import deb_depends as dd
    with tempfile.TemporaryDirectory(prefix="ob-elf-") as d:
        p = Path(d) / "openbook"
        p.write_bytes(m.standin_elf())
        try:
            info = dd.parse_elf(str(p))
            ok = info is not None and not info.needed
        except Exception as exc:  # noqa: BLE001
            ok = False
            print("  parse_elf:", exc)
        expect(ok, "the stand-in ELF parses with the packaging's own ELF reader and needs no library")

    # 8. the first-run assertions
    order = ["first_launch", "first_run_screenshot", "first_run_toolbar_and_sidebar", "choose_openbook_with_user_tools", "link_blocked_before_choice",
             "first_run_choice_by_automation", "link_xdg_open", "link_gtk_launch", "relaunch_from_desktop_entry", "uninstall"]
    expect([k for k in m.STEP_TITLES if k in order] == order, f"the step table lists the first-run steps in the order they run: {[k for k in m.STEP_TITLES if k in order]}")
    pos = [src.index(f'run_step(ctx, "{sid}"') for sid in order]
    expect(pos == sorted(pos), "main() runs the first-run steps in that order: look, then link before the choice, then choose, then link again")
    for sid in ("first_run_toolbar_and_sidebar", "link_blocked_before_choice", "first_run_choice_by_automation"):
        expect(sid in m.REAL_BROWSER_STEPS, f"{sid} is a real-browser step (NOT_RUN where the payload is unrecognized)")
    expect("first_run_toolbar_and_sidebar" not in gui and "first_run_choice_by_automation" not in gui, "the automation steps are not the mouse-driven GUI step")
    manifest = json.loads((ROOT / "extensions/proxy-manager/manifest.json").read_text(encoding="utf-8"))
    gecko_id = ((manifest.get("browser_specific_settings") or manifest.get("applications") or {}).get("gecko") or {}).get("id", "")
    expect(re.sub(r"[^a-z0-9_-]", "_", gecko_id.lower()) + "-browser-action" == m.PROXY_WIDGET_ID,
           f"the widget id the verifier looks for is the one Firefox derives from the extension id {gecko_id!r}: {m.PROXY_WIDGET_ID}")
    state = {"placements": {"nav-bar": ["urlbar-container"], "unified-extensions-area": [m.PROXY_WIDGET_ID]}}
    old_pkg = m.first_run_ui_verdict({m.UI_STATE_PREF: json.dumps(state)}, {"windows": [{"sidebar": {"command": "ai-sidebar_openbook_browser-sidebar-action", "panelOpen": True}}]})
    expect(old_pkg[0] == "FAIL", f"the package as first built (button in the Extensions panel, AI sidebar open) fails: {old_pkg[:2]}")
    state["placements"] = {"nav-bar": ["urlbar-container", m.PROXY_WIDGET_ID], "unified-extensions-area": []}
    closed = {"windows": [{"sidebar": {"command": "", "panelOpen": False}}]}
    expect(m.first_run_ui_verdict({m.UI_STATE_PREF: json.dumps(state)}, closed)[0] == "PASS", "button on the toolbar and the sidebar closed passes")
    expect(m.first_run_ui_verdict({}, closed)[0] == "NOT_RUN" and m.first_run_ui_verdict(None, None)[0] == "NOT_RUN", "an unreadable toolbar layout is NOT_RUN, never PASS")
    unreadable_sidebar = m.first_run_ui_verdict({m.UI_STATE_PREF: json.dumps(state)}, None)
    expect(unreadable_sidebar[0] == "PASS" and unreadable_sidebar[3] and "NOT asserted" in unreadable_sidebar[1],
           "an unreadable sidebar state is never passed silently: the step names what it did not assert")
    expect(m.blocked_link_verdict(5, [5], [5], 1, 1, "Welcome", "Problem loading page", ["/before-choice"], 0, True)[0] == "FAIL",
           "a request from the browser before the first-run choice fails the step")
    expect(m.blocked_link_verdict(5, [5], [5], 1, 1, "Welcome", "Problem loading page", [], 0, False)[0] == "NOT_RUN",
           "without the control request to the server, silence from the browser proves nothing")
    expect(m.blocked_link_verdict(5, [5], [5], 1, 1, "Welcome", "Welcome", [], 0, True)[0] == "NOT_RUN", "no sign the instance took the link is NOT_RUN")
    expect(m.blocked_link_verdict(5, [5], [5], 1, 1, "Welcome", "Problem loading page", [], 0, True)[0] == "PASS", "link taken, server reachable, no request: PASS")
    expect(m.pick_ipv4("127.0.0.1\n") is None and m.pick_ipv4("8.8.8.8") is None and m.pick_ipv4("172.17.0.2") == "172.17.0.2",
           "the private address under test is RFC 1918 (HTTPS-Only upgrades public ones), never loopback")
    P, F, NR = ("PASS", []), ("FAIL", ["x"]), ("NOT_RUN", ["x"])
    expect(m.block_step_verdict({"loopback": P, "private address": P})[0] == "PASS", "both links blocked: PASS")
    expect(m.block_step_verdict({"loopback": F, "private address": P})[0] == "FAIL" and m.block_step_verdict({"loopback": P, "private address": F})[0] == "FAIL",
           "either link reaching its server fails the step")
    expect(m.block_step_verdict({"loopback": P})[0] == "NOT_RUN" and m.block_step_verdict({"loopback": P, "private address": NR})[0] == "NOT_RUN",
           "a link that was not tried or not shown blocked is never assumed blocked")
    body = re.search(r"def step_link_blocked_before_choice\(.*?\n\n\n", src, re.S)
    expect(bool(body) and 'f"http://127.0.0.1:{port}/before-choice-loopback"' in body.group(0) and 'f"http://{ip}:{BLOCK_TEST_PORT}/before-choice"' in body.group(0),
           "the step sends one link to loopback and one to the container's private address")
    expect(bool(body) and "server_probe(ctx, host, port)" in body.group(0) and "block_step_verdict(results)" in body.group(0),
           "each link has its control (a direct request to the same server) and the two results are combined by block_step_verdict")
    expect("Two layers block before the choice" in readme and "webRequest" in readme and "RFC 1918" in readme,
           "the README explains the two blocking layers and why the test address is private")
    fixtures = ROOT / "tests/desktop-integration/fixtures"
    captured = sorted(str(f.relative_to(fixtures)) for f in fixtures.rglob("*") if f.is_file() and f.suffix in (".jsonlz4", ".mozlz4", ".pcap", ".pcapng"))
    expect(not captured, f"no browser session store or capture among the fixtures (the .gitignore says a fixture is synthesized, not captured): {captured}")
    profile_fixtures = fixtures / "first-run-profile"
    fx_readme = (profile_fixtures / "README.txt").read_text(encoding="utf-8") if (profile_fixtures / "README.txt").is_file() else ""
    fx_dirs = sorted(d.name for d in profile_fixtures.iterdir() if d.is_dir()) if profile_fixtures.is_dir() else []
    expect(bool(fx_dirs) and all(re.search(rf"^{re.escape(d)}/", fx_readme, re.M) for d in fx_dirs),
           f"the fixtures README describes every fixture directory {fx_dirs}")
    expect("SYNTHESIZED" in fx_readme and "REAL" in fx_readme, "the fixtures README says which file is real and which is synthesized")

    if FAILS:
        print(f"FAILED: {len(FAILS)} of {N} checks", file=sys.stderr)
        return 1
    print(f"OK: installed-package verifier logic is honest - {N} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
