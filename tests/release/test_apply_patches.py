#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""apply-patches.sh must refuse every way the series can silently drift (review SI-3, SI-5).

  - a git source tree applies EXACT context only: `git am --3way` used to fall back to a
    three-way merge and apply a privacy hunk the patch never described;
  - patches/SERIES is authoritative: a patch on disk that it omits, an entry that
    escapes the patch root, and a duplicate entry are all refused;
  - the real repository series still resolves (positive control).

Run: python3 -I tests/release/test_apply_patches.py
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "build" / "scripts" / "apply-patches.sh"
FAILS: list[str] = []
N = 0


def expect(cond: bool, msg: str) -> None:
    global N
    N += 1
    if not cond:
        FAILS.append(msg)
        print("  FAIL:", msg)


def sh(*a, cwd=None, check=True):
    r = subprocess.run(list(a), cwd=cwd, capture_output=True, text=True,
                       env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@e.invalid",
                            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@e.invalid"})
    if check and r.returncode:
        raise RuntimeError(f"{a}: {r.stderr}")
    return r


def apply(src: Path, patches: Path) -> subprocess.CompletedProcess:
    return sh("bash", str(SCRIPT), "--source", str(src), "--patch-root", str(patches), cwd=str(ROOT), check=False)


def main() -> int:
    for tool in ("git", "patch"):
        if not shutil.which(tool):
            print(f"FAIL: required tool missing: {tool}")
            return 2
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        base = "".join(f"line{i}\n" for i in range(1, 21))
        # 1. build a patch against `base`
        repo = t / "mk"; repo.mkdir()
        sh("git", "init", "-q", cwd=repo)
        (repo / "a.txt").write_text(base); sh("git", "add", ".", cwd=repo); sh("git", "commit", "-qm", "base", cwd=repo)
        (repo / "a.txt").write_text(base.replace("line10\n", "line10-patched\n"))
        diff = sh("git", "diff", cwd=repo).stdout

        pat = t / "patches"; (pat / "privacy").mkdir(parents=True)
        (pat / "privacy" / "0001-x.patch").write_text(diff)
        (pat / "SERIES").write_text("privacy/0001-x.patch\n")

        # 2. a source tree whose context HAS DRIFTED next to the hunk, but whose history
        #    still contains the patch's preimage blob (so --3way can merge it).
        drift = t / "drift"; drift.mkdir()
        sh("git", "init", "-q", cwd=drift)
        (drift / "a.txt").write_text(base); sh("git", "add", ".", cwd=drift); sh("git", "commit", "-qm", "base", cwd=drift)
        (drift / "a.txt").write_text(base.replace("line11\n", "line11-upstream-change\n").replace("line9\n", "line9-upstream\n"))
        sh("git", "commit", "-qam", "upstream drift", cwd=drift)
        r = apply(drift, pat)
        expect(r.returncode != 0, f"a drifted-context patch must be REFUSED in a git tree, rc={r.returncode}")
        expect("line10-patched" not in (drift / "a.txt").read_text(), "a refused patch must leave the tree untouched")

        # 3. positive control: exact context applies (stage-branding then fails in this
        #    synthetic tree, so assert on the patch step, not the exit code).
        ok = t / "ok"; ok.mkdir(); sh("git", "init", "-q", cwd=ok)
        (ok / "a.txt").write_text(base); sh("git", "add", ".", cwd=ok); sh("git", "commit", "-qm", "base", cwd=ok)
        r = apply(ok, pat)
        expect("Applied 1 patches." in r.stdout and "line10-patched" in (ok / "a.txt").read_text(),
               f"an exact-context patch must apply: {r.stdout[-200:]} {r.stderr[-200:]}")

        # 4. SERIES is authoritative and path-confined
        extra = t / "p2"; shutil.copytree(pat, extra)
        (extra / "privacy" / "0002-unlisted.patch").write_text(diff)
        r = apply(t / "ok", extra)
        expect(r.returncode == 4 and "not listed in SERIES" in r.stderr, f"an unlisted patch on disk must be REFUSED, rc={r.returncode} {r.stderr[-160:]}")

        esc = t / "p3"; shutil.copytree(pat, esc)
        (t / "outside.patch").write_text(diff)
        (esc / "SERIES").write_text("privacy/0001-x.patch\n../outside.patch\n")
        r = apply(t / "ok", esc)
        expect(r.returncode == 4 and "escapes the patch root" in r.stderr, f"a '..' SERIES entry must be REFUSED, rc={r.returncode} {r.stderr[-160:]}")
        (esc / "SERIES").write_text(f"privacy/0001-x.patch\n{t}/outside.patch\n")
        r = apply(t / "ok", esc)
        expect(r.returncode == 4 and "escapes the patch root" in r.stderr, "an absolute SERIES entry must be REFUSED")

        dup = t / "p4"; shutil.copytree(pat, dup)
        (dup / "SERIES").write_text("privacy/0001-x.patch\nprivacy/0001-x.patch\n")
        r = apply(t / "ok", dup)
        expect(r.returncode == 4 and "more than once" in r.stderr, f"a duplicate SERIES entry must be REFUSED, rc={r.returncode}")

        # 5. the repository's own series is complete (no unlisted file, no escaping entry)
        series = [l.split("#")[0].strip() for l in (ROOT / "patches" / "SERIES").read_text().splitlines()]
        listed = {l for l in series if l}
        on_disk = {str(p.relative_to(ROOT / "patches")) for p in (ROOT / "patches").rglob("*")
                   if p.is_file() and p.suffix in (".patch", ".diff")}
        expect(listed == on_disk, f"patches/SERIES must list exactly the patches on disk: {sorted(listed ^ on_disk)}")

    if FAILS:
        print(f"FAILED: {len(FAILS)} of {N} checks")
        return 1
    print(f"OK: apply-patches - {N} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
