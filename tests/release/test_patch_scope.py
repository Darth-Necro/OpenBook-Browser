#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""OB6-09 gate: the upstream packaging patch is driven by the scope manifest.

`mach package` (run by build/scripts/package.sh) errors on every file that
browser/installer/package-manifest.in lists but dist/ does not contain. The
OpenBook packaging patch therefore may list ONLY what release/scope-manifest.json
ships for the preview:

  * the hardening layer: defaults/pref/autoconfig.js, openbook.cfg,
    distribution/policies.json;
  * exactly one XPI per scope-INCLUDED extension, in the APPLICATION add-on
    scope: <install root>/<extension_dir>/<addon_id>.xpi, where extension_dir is
    preview.install_root.extension_dir ("extensions" = Firefox's
    XRE_ADDON_APP_DIR, loaded unsigned via --with-unsigned-addon-scopes=app).
    The profile-scope distribution directory is NOT allowed: on a release build
    MOZ_REQUIRE_SIGNING refuses unsigned add-ons installed from there;
  * NO excluded extension and NO native-messaging host manifest / binary while
    install_root.native_hosts is empty.

Production entry points exercised (no helpers, no mocks):
  1. the patch that patches/SERIES applies to package-manifest.in, parsed line
     by line and applied with the real patch(1) and the exact flags
     build/scripts/apply-patches.sh uses, onto a fixture carrying the real
     upstream anchor lines (and, when OPENBOOK_UPSTREAM_SRC names a pristine
     Firefox source tree, dry-run onto the real file as well);
  2. build/scripts/apply-patches.sh itself, run under a controlling tty against
     a source tree that lacks the patch's target: it must FAIL (non-zero, no
     "File to patch:" prompt), never block on an interactive question.

Run: python3 tests/release/test_patch_scope.py
"""
from __future__ import annotations

import fcntl
import json
import os
import pty
import re
import select
import shutil
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SERIES = ROOT / "patches" / "SERIES"
APPLY = ROOT / "build" / "scripts" / "apply-patches.sh"
SCOPE = ROOT / "release" / "scope-manifest.json"
TARGET = "browser/installer/package-manifest.in"
ACTIVE_PATCH = "features/0002-package-openbook-hardening-layer.patch"
RETIRED_PATCH = "features/0002-register-native-messaging-hosts.patch"
# Real upstream lines the hunk anchors on (package-manifest.in; identical in
# Firefox 156.0 and 162.0, re-checked against the verified 162.0 source).
ANCHOR_BEFORE = "; [Browser Chrome Files]"
ANCHOR_AFTER = "@RESPATH@/browser/chrome.manifest"
# The hardening layer that install-config.sh places into dist/ (Build Plan §4).
HARDENING_LINES = {
    "@RESPATH@/defaults/pref/autoconfig.js",
    "@BINPATH@/openbook.cfg",
    "@RESPATH@/distribution/policies.json",
}
# Native-host artifacts that must never be listed while native_hosts == [].
NATIVE_TOKENS = ("native-messaging-hosts", "openbook-vault-host", "openbook-vpn-helper",
                 "org.openbook.vault_host", "org.openbook.vpn_helper")
PROFILE_SCOPE_DIR = "distribution/extensions"

FAILURES: list[str] = []
CHECKS = 0


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append(msg)
        print(f"  FAIL: {msg}", file=sys.stderr)


def series_entries() -> list[str]:
    """Parse patches/SERIES exactly as apply-patches.sh does."""
    out: list[str] = []
    for raw in SERIES.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


def patch_targets(text: str) -> set[str]:
    return {m.group(1) for m in re.finditer(r"^\+\+\+ b/(\S+)", text, re.MULTILINE)}


def hunk_lines(text: str) -> tuple[list[str], list[str], list[str]]:
    """Return (added, removed, context) lines of every hunk, without prefixes."""
    added: list[str] = []
    removed: list[str] = []
    context: list[str] = []
    in_hunk = False
    for line in text.splitlines():
        if line.startswith("@@"):
            in_hunk = True
            continue
        # A file header or the git format-patch trailer ends the hunk. The
        # trailer is exactly "-- " (nothing after it): a REMOVED line that
        # happens to start with "- " renders as "-- text" and must still count
        # as a removal, or the additions-only check below could be bypassed.
        if line.rstrip() == "--" or line.startswith(("diff --git", "--- a/", "+++ b/")):
            in_hunk = False
            continue
        if not in_hunk:
            continue
        if line.startswith("+"):
            added.append(line[1:])
        elif line.startswith("-"):
            removed.append(line[1:])
        elif line.startswith(" "):
            context.append(line[1:])
        elif line == "":
            context.append("")
    return added, removed, context


def payload(lines: list[str]) -> list[str]:
    """Manifest entries: everything that is not a ';' comment, a '#' preprocessor
    directive, or blank."""
    return [l.strip() for l in lines if l.strip() and not l.lstrip().startswith((";", "#"))]


def run_pty(cmd: list[str], cwd: Path, timeout: float) -> tuple[bool, int | None, str]:
    """Run cmd with a real controlling tty (so an interactive prompt would block
    exactly as it does for a maintainer). Returns (timed_out, returncode, output)."""
    master, slave = pty.openpty()

    def make_ctty() -> None:
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, cwd=str(cwd),
                            close_fds=True, preexec_fn=make_ctty)
    os.close(slave)
    out = b""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        ready, _, _ = select.select([master], [], [], 0.3)
        if ready:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
        elif proc.poll() is not None:
            break
    # EOF on the pty can arrive a moment before the child is reapable, so give
    # the exit itself the remaining budget before declaring a hang.
    try:
        proc.wait(timeout=max(0.5, deadline - time.monotonic()))
        timed_out = False
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.kill()
        proc.wait()
    os.close(master)
    return timed_out, proc.returncode, out.decode("utf-8", "replace")


def main() -> int:
    scope = json.loads(SCOPE.read_text(encoding="utf-8"))["preview"]
    install_root = scope["install_root"]
    ext_dir = install_root.get("extension_dir")
    # RUNTIME-VERIFIED (2026-09-18, built 156.0 candidate): the application
    # add-on scope is XRE_ADDON_APP_DIR/extensions, and XRE_ADDON_APP_DIR is the
    # XUL APP directory <install>/browser — NOT the directory holding
    # application.ini. Asking the running browser
    # (Services.dirsvc.get("XREAddonAppDir")) returned <install>/browser, and
    # XPIs placed one level up were silently never installed. This assertion
    # previously encoded the unverified guess "extensions"; it now encodes what
    # the browser does. Evidence: release/evidence/tester6/OB6-14-addon-scope-*.log
    check(isinstance(ext_dir, str) and ext_dir == "browser/extensions",
          "scope preview.install_root.extension_dir must be 'browser/extensions' "
          "(XRE_ADDON_APP_DIR = <install>/browser, verified against the running build)")
    ext_dir = ext_dir if isinstance(ext_dir, str) and ext_dir else "browser/extensions"
    included = [c for c in scope["components"]["included"] if c.get("kind") == "extension"]
    inc_ids = [c["addon_id"] for c in included]
    exc_ids = [c["addon_id"] for c in scope["components"]["excluded"] if c.get("kind") == "extension"]
    native_hosts = install_root.get("native_hosts", [])
    check(inc_ids, "scope must include at least one extension for this gate to be meaningful")

    # --- SERIES names the scope-driven packaging patch, not the retired one ---
    entries = series_entries()
    check(ACTIVE_PATCH in entries, f"patches/SERIES must list {ACTIVE_PATCH}")
    check(RETIRED_PATCH not in entries, f"patches/SERIES still lists retired {RETIRED_PATCH}")
    check((ROOT / "patches" / ACTIVE_PATCH).is_file(), f"patches/{ACTIVE_PATCH} is missing")
    check(not (ROOT / "patches" / RETIRED_PATCH).exists(),
          f"retired patches/{RETIRED_PATCH} must be removed (SERIES is authoritative, but a "
          "stray copy invites re-adding it)")

    # --- exactly one series patch touches package-manifest.in ----------------
    touching = []
    for entry in entries:
        p = ROOT / "patches" / entry
        if p.is_file() and TARGET in patch_targets(p.read_text(encoding="utf-8")):
            touching.append(entry)
    check(touching == [ACTIVE_PATCH],
          f"exactly {ACTIVE_PATCH} may patch {TARGET}; SERIES patches touching it: {touching}")
    patch_path = ROOT / "patches" / (touching[0] if touching else ACTIVE_PATCH)
    if not patch_path.is_file():
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks (no packaging patch to inspect)",
              file=sys.stderr)
        return 1
    text = patch_path.read_text(encoding="utf-8")
    added, removed, context = hunk_lines(text)
    entries_added = payload(added)

    # --- additions only, anchored on REAL upstream lines (README rule 1) ------
    check(not removed, f"packaging patch must only ADD lines; it removes: {removed}")
    check(ANCHOR_BEFORE in context and ANCHOR_AFTER in context,
          f"hunk must be anchored on {ANCHOR_BEFORE!r} / {ANCHOR_AFTER!r} context")
    check(not any("openbook" in c.lower() for c in context),
          "context lines must be real upstream lines, never OpenBook output")

    # --- the payload is EXACTLY scope: hardening layer + included XPIs ---------
    expected = set(HARDENING_LINES) | {f"@RESPATH@/{ext_dir}/{aid}.xpi" for aid in inc_ids}
    got = set(entries_added)
    check(got == expected,
          f"packaging patch entries must equal the scope exactly; "
          f"extra={sorted(got - expected)} missing={sorted(expected - got)}")
    for aid in inc_ids:
        n = sum(1 for e in entries_added if e == f"@RESPATH@/{ext_dir}/{aid}.xpi")
        check(n == 1, f"included extension {aid} must be listed exactly once under {ext_dir}/ (got {n})")
    xpi_re = re.compile(r"^@RESPATH@/(?P<dir>.+)/(?P<id>[^/]+)\.xpi$")
    for e in entries_added:
        if e.endswith(".xpi"):
            m = xpi_re.match(e)
            check(m is not None and m.group("dir") == ext_dir and m.group("id") in inc_ids,
                  f"XPI line {e!r} must be @RESPATH@/{ext_dir}/<included addon_id>.xpi")

    # --- nothing excluded, native, or profile-scope anywhere in the patch -----
    # (headers, commit body and ';' comments included: a stale claim there is a
    # stale claim in `git log` of every build).
    for aid in exc_ids:
        check(aid not in text, f"excluded extension {aid} must not appear in the packaging patch")
    if not native_hosts:
        for tok in NATIVE_TOKENS:
            check(tok not in text,
                  f"{tok!r} must not appear while scope install_root.native_hosts is empty")
    check(PROFILE_SCOPE_DIR not in text,
          f"{PROFILE_SCOPE_DIR!r} (profile add-on scope) must not appear; XPIs ship in "
          f"the application scope {ext_dir}/")
    check(not re.search(r"\bthree\b.*\b(extensions|XPIs)\b", text, re.IGNORECASE),
          "patch prose must not claim three extensions ship (scope ships two)")

    # --- the hunk applies with apply-patches.sh's exact patch(1) flags ---------
    apply_text = APPLY.read_text(encoding="utf-8")
    m = re.search(r"^\s*patch\s+(?P<flags>-p1[^\n]*?)\s+--input\s+\"\$patch_file\"", apply_text, re.MULTILINE)
    check(m is not None, "apply-patches.sh must invoke: patch -p1 <flags> --input \"$patch_file\"")
    flags = m.group("flags").split() if m else ["-p1", "--forward", "--fuzz=0"]
    check("--batch" in flags,
          "apply-patches.sh must pass --batch to patch(1): a missing target must FAIL, "
          "not prompt 'File to patch:' interactively")
    check("--fuzz=0" in flags and "--forward" in flags, "apply-patches.sh must keep --forward --fuzz=0")
    dry_flags = [f for f in flags if f != "--batch"] + ["--batch", "--dry-run"]

    with tempfile.TemporaryDirectory(prefix="ob6-09-") as tmp:
        fixture = Path(tmp) / "src"
        (fixture / "browser" / "installer").mkdir(parents=True)
        # Real upstream neighbourhood of the anchor (lines 221-226 of the pinned
        # Firefox 162.0 package-manifest.in).
        (fixture / TARGET).write_text(
            "@RESPATH@/browser/blank.pdf\n#endif\n\n"
            f"{ANCHOR_BEFORE}\n{ANCHOR_AFTER}\n"
            "@RESPATH@/browser/chrome/browser@JAREXT@\n", encoding="utf-8")
        r = subprocess.run(["patch", *dry_flags, "--input", str(patch_path)], cwd=fixture,
                           capture_output=True, text=True, stdin=subprocess.DEVNULL)
        check(r.returncode == 0,
              f"hunk must dry-run onto the upstream anchor lines with {dry_flags}: rc={r.returncode} "
              f"out={r.stdout.strip()!r} err={r.stderr.strip()!r}")
        r = subprocess.run(["patch", *[f for f in dry_flags if f != "--dry-run"], "--input", str(patch_path)],
                           cwd=fixture, capture_output=True, text=True, stdin=subprocess.DEVNULL)
        check(r.returncode == 0, f"hunk must apply for real: rc={r.returncode} {r.stdout.strip()!r}")
        applied = payload((fixture / TARGET).read_text(encoding="utf-8").splitlines())
        for e in sorted(expected):
            check(applied.count(e) == 1, f"applied manifest must carry {e} exactly once")

        upstream = os.environ.get("OPENBOOK_UPSTREAM_SRC")
        if upstream:
            r = subprocess.run(["patch", *dry_flags, "--input", str(patch_path)], cwd=upstream,
                               capture_output=True, text=True, stdin=subprocess.DEVNULL)
            check(r.returncode == 0,
                  f"hunk must dry-run onto OPENBOOK_UPSTREAM_SRC={upstream}: rc={r.returncode} "
                  f"{r.stdout.strip()!r} {r.stderr.strip()!r}")
            print(f"  upstream dry-run ({upstream}): rc={r.returncode} {r.stdout.strip()}")
        else:
            print("  (set OPENBOOK_UPSTREAM_SRC=<pristine firefox source> to also dry-run on the real tree)")

        # --- apply-patches.sh must FAIL, not prompt, when a target is missing --
        # Real entry point, real SERIES semantics, real controlling tty: the
        # source tree is empty, so patch(1) cannot find package-manifest.in.
        proot = Path(tmp) / "patches"
        (proot / "features").mkdir(parents=True)
        shutil.copy(patch_path, proot / ACTIVE_PATCH)
        (proot / "SERIES").write_text(f"{ACTIVE_PATCH}\n", encoding="utf-8")
        empty_src = Path(tmp) / "empty-src"
        empty_src.mkdir()
        timed_out, rc, out = run_pty([str(APPLY), "--source", str(empty_src), "--patch-root", str(proot)],
                                     cwd=Path(tmp), timeout=20.0)
        check(not timed_out,
              "apply-patches.sh BLOCKED on an interactive patch(1) prompt with a missing target "
              "(killed after 20s) — must fail closed instead")
        check("File to patch:" not in out,
              "apply-patches.sh must not reach patch(1)'s interactive 'File to patch:' prompt")
        check(rc not in (0, None), f"apply-patches.sh must exit non-zero on a missing target (rc={rc})")
        check("No file to patch" in out, "patch(1) --batch must report 'No file to patch' and skip")
        check("stage-branding" not in out and "Applied " not in out,
              "a failed series must not proceed to branding staging / report success")

    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} OB6-09 patch-scope checks", file=sys.stderr)
        return 1
    print(f"OK: packaging patch {patch_path.relative_to(ROOT)} lists exactly the scope "
          f"(hardening layer + {len(inc_ids)} app-scope XPIs under {ext_dir}/), "
          f"apply-patches.sh fails closed on a missing target ({CHECKS} checks)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
