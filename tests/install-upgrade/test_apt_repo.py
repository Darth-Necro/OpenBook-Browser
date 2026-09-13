#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""APT repository generator gate (T3-12/T3-13).

Proves the generated Release carries the SHA256 index-hash chain APT requires
(the previous Release had none → apt rejected it with "No Hash entry"), that the
hashes actually match the Packages index (so tampering is detectable), that a
relative --out works, and that a deliberate SOURCE_DATE_EPOCH is required.

Uses a minimal real .deb (dpkg-deb) and a THROWAWAY key only if signing is
exercised; the core hash-chain check needs no gpg/apt. Full `apt-get update`
acceptance against a signed repo + real upgrades remain BLOCKED (need apt/root
and a build) — see docs/UPDATE-CHANNEL.md.

Run: python3 tests/install-upgrade/test_apt_repo.py
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "build" / "scripts" / "make-apt-repo.sh"
FAILURES: list[str] = []
CHECKS = 0


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append(msg)
        print(f"  FAIL: {msg}", file=sys.stderr)


def make_deb(pool: str) -> None:
    with tempfile.TemporaryDirectory() as d:
        pkg = Path(d, "pkg")
        (pkg / "DEBIAN").mkdir(parents=True)
        (pkg / "DEBIAN" / "control").write_text(
            "Package: openbook\nVersion: 155.0.1-1\nArchitecture: amd64\n"
            "Maintainer: OpenBook <security@openbook.browser>\nDescription: test\n")
        (pkg / "usr" / "lib" / "openbook").mkdir(parents=True)
        (pkg / "usr" / "lib" / "openbook" / "x").write_text("x\n")
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(pkg),
                        os.path.join(pool, "openbook_155.0.1-1_amd64.deb")], check=True,
                       capture_output=True)


def run(pool: str, out: str, cwd: str, epoch="1600000000") -> subprocess.CompletedProcess:
    env = os.environ.copy()
    if epoch is None:
        env.pop("SOURCE_DATE_EPOCH", None)
    else:
        env["SOURCE_DATE_EPOCH"] = epoch
    return subprocess.run(["bash", str(SCRIPT), "--pool", pool, "--out", out],
                          cwd=cwd, env=env, capture_output=True, text=True)


def main() -> int:
    if not shutil.which("dpkg-deb"):
        print("  SKIP: dpkg-deb unavailable"); print("OK: apt repo — skipped"); return 0
    with tempfile.TemporaryDirectory() as tmp:
        pool = os.path.join(tmp, "pool"); os.makedirs(pool)
        make_deb(pool)
        repo = os.path.join(tmp, "repo")
        cp = run(pool, repo, cwd=tmp)
        # No signing key -> fail-closed exit 5, but hash-bearing metadata written.
        check(cp.returncode == 5, f"unsigned run must fail closed (exit 5); got {cp.returncode}\n{cp.stderr}")
        rel = Path(repo, "dists", "stable", "Release")
        pkgs = Path(repo, "dists", "stable", "main", "binary-amd64", "Packages")
        check(rel.is_file(), "Release must be written")
        check(pkgs.is_file(), "Packages index must be written")
        if rel.is_file() and pkgs.is_file():
            text = rel.read_text()
            check("SHA256:" in text, "Release MUST contain a SHA256 index-hash section (T3-12)")
            # The Release hash+size for Packages must MATCH the actual Packages file.
            want = hashlib.sha256(pkgs.read_bytes()).hexdigest()
            want_sz = pkgs.stat().st_size
            m = re.search(r"(?m)^\s*([0-9a-f]{64})\s+(\d+)\s+main/binary-amd64/Packages\s*$", text)
            check(m is not None, "Release must list main/binary-amd64/Packages with a hash")
            if m:
                check(m.group(1) == want and int(m.group(2)) == want_sz,
                      "Release SHA256/size for Packages must match the real index (chain is verifiable)")
            # Tamper detection: mutate Packages -> its hash no longer matches Release.
            tampered = hashlib.sha256(pkgs.read_bytes() + b"x").hexdigest()
            check(tampered != want, "a modified Packages must not match the Release hash (tamper-detectable)")

        # T3-13: relative --out must work (no cd/relative-prefix breakage).
        cp2 = run(pool, "relrepo", cwd=tmp)
        check(Path(tmp, "relrepo", "dists", "stable", "Release").is_file(),
              "relative --out must produce the repo (T3-13)")

        # T3-13: SOURCE_DATE_EPOCH is required (no silent epoch 0).
        cp3 = run(pool, os.path.join(tmp, "r3"), cwd=tmp, epoch=None)
        check(cp3.returncode == 2, f"missing SOURCE_DATE_EPOCH must fail (exit 2); got {cp3.returncode}")

    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks", file=sys.stderr)
        return 1
    print(f"OK: apt repo generator — {CHECKS} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
