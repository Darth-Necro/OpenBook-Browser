#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Linux .deb packaging gate (CTL-1 / proposal §5).

Builds a .deb from an INERT stub payload (a fake mach + a fake `openbook`
binary + the three privileged config files) under fakeroot, so the staged tree
is root-owned and the §11 permission verification + dpkg-deb build actually run.
This proves the packaging RECIPE + staging + perms integration; it is NOT a real
browser (real-browser .deb is a build-host gate — see the evidence manifest).

Run: python3 tests/install-upgrade/test_deb_build.py
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FAILURES: list[str] = []
CHECKS = 0


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append(msg)
        print(f"  FAIL: {msg}", file=sys.stderr)


def make_fake_source(d: str) -> str:
    src = os.path.join(d, "src")
    distbin = os.path.join(src, "obj-openbook-linux-x64", "dist", "bin")
    os.makedirs(os.path.join(distbin, "defaults", "pref"))
    os.makedirs(os.path.join(distbin, "distribution"))
    Path(distbin, "openbook.cfg").write_text("// cfg\n")
    Path(distbin, "defaults", "pref", "autoconfig.js").write_text("// loader\n")
    Path(distbin, "distribution", "policies.json").write_text("{}\n")
    ob = Path(distbin, "openbook")
    ob.write_text("#!/bin/sh\necho openbook\n")
    os.chmod(ob, 0o755)
    Path(distbin, "libxul.so").write_text("stub\n")  # a payload file
    mach = Path(src, "mach")
    mach.write_text("#!/usr/bin/env bash\nexit 0\n")  # deb path doesn't need a tar
    os.chmod(mach, os.stat(mach).st_mode | stat.S_IXUSR)
    return src


def run_pkg(src: str, use_fakeroot: bool) -> subprocess.CompletedProcess:
    cmd = ["build/scripts/package.sh", "--source", src, "--target", "linux-x64", "--format", "deb"]
    if use_fakeroot:
        cmd = ["fakeroot"] + cmd
    return subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)


def test_deb_build_under_fakeroot() -> None:
    if not shutil.which("fakeroot"):
        print("  SKIP: fakeroot not available")
        return
    if not shutil.which("dpkg-deb"):
        print("  SKIP: dpkg-deb not available")
        return
    with tempfile.TemporaryDirectory() as d:
        src = make_fake_source(d)
        cp = run_pkg(src, use_fakeroot=True)
        check(cp.returncode == 0, f"deb build must succeed under fakeroot; rc={cp.returncode}\n{cp.stderr}")
        deb = Path(src, "obj-openbook-linux-x64", "dist", "openbook-155.0.1-1-linux-x64.deb")
        check(deb.exists(), "the .deb artifact must be produced")
        if not deb.exists():
            return
        # Contents + ownership
        contents = subprocess.run(["dpkg-deb", "--contents", str(deb)], capture_output=True, text=True).stdout
        for needle in ("./usr/lib/openbook/openbook.cfg", "./usr/bin/openbook",
                       "./usr/share/applications/openbook.desktop",
                       "./usr/share/icons/hicolor/scalable/apps/openbook.svg"):
            check(needle in contents, f".deb must contain {needle}")
        # privileged file recorded root/root
        for line in contents.splitlines():
            if line.endswith("./usr/lib/openbook/openbook.cfg"):
                check("root/root" in line or "0/0" in line,
                      f"openbook.cfg must be root-owned in the .deb: {line}")
        # control metadata
        info = subprocess.run(["dpkg-deb", "--field", str(deb), "Package", "Version", "Architecture"],
                              capture_output=True, text=True).stdout
        check("openbook" in info and "155.0.1-1" in info and "amd64" in info,
              f".deb control metadata wrong: {info!r}")
        # provenance manifest
        man = Path(str(deb)[:-4] + ".manifest.json")
        check(man.exists(), "deb provenance manifest must be written")
        if man.exists():
            m = json.loads(man.read_text())
            check(m.get("format") == "deb" and len(m.get("content_sha256", "")) == 64,
                  "deb manifest must record format + content hash")


def test_deb_build_without_privilege_fails_closed() -> None:
    # As an ordinary user WITHOUT fakeroot, the chown to root:0 must fail and the
    # recipe must abort (you cannot honestly build a root-owned package).
    if os.geteuid() == 0:
        print("  SKIP: running as real root")
        return
    with tempfile.TemporaryDirectory() as d:
        src = make_fake_source(d)
        cp = run_pkg(src, use_fakeroot=False)
        check(cp.returncode != 0, "deb build without root/fakeroot must fail closed")
        check("fakeroot" in cp.stderr or "chown" in cp.stderr,
              "failure must point the maintainer at fakeroot/root")


def main() -> int:
    for fn in [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]:
        fn()
    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks", file=sys.stderr)
        return 1
    print(f"OK: .deb packaging recipe — {CHECKS} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
