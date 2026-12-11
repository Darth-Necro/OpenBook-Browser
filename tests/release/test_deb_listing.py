#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""verify_deb_listing.py must reject the .deb defects review finding 4 found.

Parses `dpkg-deb -c` output text, so it needs no dpkg and no root. Where dpkg-deb is
present a real throwaway .deb is also built and checked end to end.

Run: python3 -I tests/release/test_deb_listing.py
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "build" / "scripts"))
import verify_deb_listing as v  # noqa: E402

FAILS: list[str] = []
N = 0


def expect(cond: bool, msg: str) -> None:
    global N
    N += 1
    if not cond:
        FAILS.append(msg)
        print("  FAIL:", msg)


def line(perm: str, name: str, owner: str = "root/root") -> str:
    return f"{perm} {owner}       1234 2026-09-04 00:00 {name}"


GOOD = "\n".join([
    line("drwxr-xr-x", "./"), line("drwxr-xr-x", "./usr/"), line("drwxr-xr-x", "./usr/bin/"),
    line("-rwxr-xr-x", "./usr/bin/openbook"), line("-rw-r--r--", "./usr/lib/openbook/openbook.cfg"),
    line("lrwxrwxrwx", "./usr/lib/openbook/lib -> ../lib"),
])


def main() -> int:
    expect(v.check_listing(GOOD) == [], "a clean listing must pass")
    expect(any("0700" in p or "traversable" in p for p in v.check_listing(GOOD.replace(
        "drwxr-xr-x root/root       1234 2026-09-04 00:00 ./usr/bin/", "drwx------ root/root       1234 2026-09-04 00:00 ./usr/bin/"))),
        "a 0700 /usr/bin (umask 077 build) must be rejected")
    expect(v.check_listing(GOOD + "\n" + line("-rw-r--r--", "./usr/lib/openbook/x", "user/user")),
           "a non-root owner must be rejected")
    expect(v.check_listing(GOOD + "\n" + line("-rw-rw-r--", "./usr/lib/openbook/openbook.cfg")),
           "a group-writable file must be rejected")
    expect(v.check_listing(GOOD + "\n" + line("-rwsr-xr-x", "./usr/lib/openbook/helper")),
           "a setuid file must be rejected")
    expect(v.check_listing(GOOD + "\n" + line("-rw-r--rw-", "./usr/lib/openbook/y")),
           "an other-writable file must be rejected")
    expect(v.check_listing(GOOD + "\n" + line("-rw-------", "./usr/lib/openbook/z")),
           "an unreadable-to-users file must be rejected")
    expect(v.check_listing("") != [], "an empty listing must be rejected")
    expect(v.check_listing("garbage") != [], "an unparseable line must be rejected")

    if shutil.which("dpkg-deb"):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d, "r"); (root / "DEBIAN").mkdir(parents=True)
            (root / "DEBIAN" / "control").write_text(
                "Package: obtest\nVersion: 1\nArchitecture: all\nMaintainer: t <t@example.invalid>\nDescription: t\n")
            (root / "usr" / "bin").mkdir(parents=True)
            (root / "usr" / "bin" / "x").write_text("#!/bin/sh\n")
            os.chmod(root / "usr" / "bin" / "x", 0o755)
            for p in (root, root / "usr", root / "usr" / "bin"):
                os.chmod(p, 0o755)
            deb = str(Path(d, "ok.deb"))
            subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(root), deb], check=True, capture_output=True)
            expect(v.main(["x", deb]) == 0, "a real root-owned 0755 deb must pass")
            os.chmod(root / "usr" / "bin", 0o700)
            bad = str(Path(d, "bad.deb"))
            subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(root), bad], check=True, capture_output=True)
            expect(v.main(["x", bad]) == 1, "a real deb with a 0700 /usr/bin must be rejected")
    else:
        print("  SKIP: dpkg-deb unavailable - real-package cases not run")
    if FAILS:
        print(f"FAILED: {len(FAILS)} of {N} checks")
        return 1
    print(f"OK: verify_deb_listing - {N} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
