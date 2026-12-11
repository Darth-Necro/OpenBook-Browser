#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Refuse a stale or unverifiable extension dist/ (fallback for extensions without `npm run verify-dist`).

dist/ is gitignored and package-components.sh used to package whatever it found, so an XPI could
ship compiled code that no longer matched src/ (the real candidate's proxy-manager did). This
recompiles src/ with the extension's OWN locked tsc into a scratch directory and compares every
emitted .js with dist/*.js byte for byte, in both directions (a stray dist/*.js with no source
is stale too).

Exit: 0 dist matches a fresh compile; 1 stale/mismatch; 77 cannot verify (no tsc, no tsconfig):
BLOCKED, never a pass; 2 usage.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile


def js_files(root: str) -> dict[str, bytes]:
    out = {}
    for dp, _, fns in os.walk(root):
        for f in fns:
            if f.endswith(".js"):
                p = os.path.join(dp, f)
                with open(p, "rb") as fh:
                    out[os.path.relpath(p, root)] = fh.read()
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 2 or not os.path.isdir(argv[1]):
        print("usage: verify_ext_dist.py <extension dir>", file=sys.stderr)
        return 2
    ext = os.path.abspath(argv[1])
    tsc = os.path.join(ext, "node_modules", ".bin", "tsc")
    if not os.access(tsc, os.X_OK) or not os.path.isfile(os.path.join(ext, "tsconfig.json")):
        print(f"verify_ext_dist: BLOCKED: no node_modules/.bin/tsc or tsconfig.json in {ext}; cannot recompile "
              f"src/ to compare with dist/ (npm ci --ignore-scripts first)", file=sys.stderr)
        return 77
    if not os.path.isdir(os.path.join(ext, "dist")):
        print("verify_ext_dist: dist/ is missing", file=sys.stderr)
        return 1
    with tempfile.TemporaryDirectory(prefix="ob-extdist-") as tmp:
        r = subprocess.run([tsc, "-p", "tsconfig.json", "--outDir", tmp], cwd=ext, capture_output=True, text=True)
        if r.returncode != 0:
            print(f"verify_ext_dist: tsc failed: {(r.stdout + r.stderr)[-400:]}", file=sys.stderr)
            return 1
        fresh, have = js_files(tmp), js_files(os.path.join(ext, "dist"))
    bad = [f"{k}: stale ({'missing from dist' if k not in have else 'differs from a fresh compile'})"
           for k in sorted(fresh) if have.get(k) != fresh[k]]
    bad += [f"{k}: in dist/ but not produced by src/" for k in sorted(set(have) - set(fresh))]
    if bad:
        print("verify_ext_dist: dist/ is STALE relative to src/:", file=sys.stderr)
        for b in bad:
            print(f"  - {b}", file=sys.stderr)
        return 1
    print(f"verify_ext_dist: OK {os.path.basename(ext)}: {len(fresh)} compiled files equal a fresh compile of src/")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
