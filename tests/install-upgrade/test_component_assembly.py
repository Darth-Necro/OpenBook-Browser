#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Component-assembly scope gate (T2-10/T2-11/T2-13/T2-20/T2-21).

Proves package-components.sh, on the current scope (proxy-manager + ai-sidebar,
NO native hosts), assembles the correct XPIs and:
  * does NOT require Cargo for an empty native scope (T2-10 empty-array bug),
  * emits no native/rust/vault artifacts (scope enforcement),
  * uses a clean per-run output directory and checksums only the intended set.

Uses temporary dummy dist/ dirs for the two extensions (dist/ is git-ignored);
no browser is built. Cleans up afterward.

Run: python3 tests/install-upgrade/test_component_assembly.py
"""
from __future__ import annotations

import os
import shutil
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


def main() -> int:
    import re
    exts = ["proxy-manager", "ai-sidebar"]
    created: list[Path] = []
    try:
        for e in exts:
            ext_dir = ROOT / "extensions" / e
            dist = ext_dir / "dist"
            if not dist.exists():
                dist.mkdir(parents=True)
                created.append(dist)
            # Create exactly the dist/*.js each HTML page references, so the
            # entrypoint-closure check (T2-11) is satisfied by a real dependency set.
            needed = set()
            for html in ext_dir.glob("*.html"):
                for m in re.finditer(r'src="(dist/[^"]+\.js)"', html.read_text()):
                    needed.add(m.group(1))
            for rel in needed or {"dist/background.js"}:
                (ext_dir / rel).write_text("// dummy compiled output for assembly test\n")
        with tempfile.TemporaryDirectory() as out:
            env = os.environ.copy()
            env["SOURCE_DATE_EPOCH"] = "1600000000"
            # NO --skip-native: the empty native scope must not require Cargo.
            cp = subprocess.run(
                ["bash", str(ROOT / "build" / "scripts" / "package-components.sh"), "--out", out],
                cwd=str(ROOT), env=env, capture_output=True, text=True,
            )
            check(cp.returncode == 0,
                  f"assembly must succeed with empty native scope WITHOUT Cargo; rc={cp.returncode}\n{cp.stderr[-800:]}")
            check("cargo" not in cp.stderr.lower() or "not found" not in cp.stderr.lower(),
                  f"empty native scope must not require Cargo: {cp.stderr[-300:]}")
            sums = Path(out, "SHA256SUMS")
            if cp.returncode == 0:
                check(sums.is_file(), "SHA256SUMS must be produced")
                names = sums.read_text() if sums.is_file() else ""
                check("openbook-proxy-manager-155.0.1-1.xpi" in names, "proxy-manager XPI present")
                check("openbook-ai-sidebar-155.0.1-1.xpi" in names, "ai-sidebar XPI present")
                check("openbook-settings-155.0.1-1.tar.xz" in names, "settings overlay present")
                check("vault-ui" not in names, "excluded vault-ui must NOT be assembled")
                check("vault-host" not in names and "vpn-helper" not in names,
                      "excluded native hosts must NOT be assembled")
                check("rust-" not in names and "-linux-x64" not in names,
                      "no native/rust artifacts for an empty native scope (T2-20)")
    finally:
        for dist in created:
            shutil.rmtree(dist, ignore_errors=True)

    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks", file=sys.stderr)
        return 1
    print(f"OK: component assembly scope — {CHECKS} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
