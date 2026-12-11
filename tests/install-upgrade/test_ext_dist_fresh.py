#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Stale extension dist/ is refused at XPI staging (lead addendum; G2b found a shipped stale proxy-manager).

dist/ is gitignored, and package-components.sh used to package whatever it found. Release mode now
rebuilds and verifies. This drives (1) verify_ext_dist.py with a fake `tsc` over fresh, stale, stray
and unverifiable fixtures and (2) package-components.sh --release with a stub `npm` whose verify-dist
reports stale (-> exit 4, no XPI), unverifiable (-> 77) and whose build cannot run (-> not a pass).
Assumption about the real extensions: npm scripts named `build` and `verify-dist` (exit 0 fresh, 1
stale, 77 cannot verify)."""
import os, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VER = ROOT / "build/scripts/verify_ext_dist.py"
PC = ROOT / "build/scripts/package-components.sh"
n = 0; bad = []


def check(c, m):
    global n
    n += 1
    print(("  ok: " if c else "  FAIL: ") + m)
    if not c:
        bad.append(m)


FAKE_TSC = """#!/bin/sh
# emulates `tsc -p tsconfig.json --outDir D`: src/*.ts -> D/*.js (cat)
while [ $# -gt 0 ]; do [ "$1" = --outDir ] && out="$2"; shift; done
mkdir -p "$out"; for f in src/*.ts; do b=$(basename "$f" .ts); cp "$f" "$out/$b.js"; done
"""


def ext(base, name="e"):
    d = base / name
    (d / "src").mkdir(parents=True); (d / "dist").mkdir()
    (d / "node_modules/.bin").mkdir(parents=True)
    t = d / "node_modules/.bin/tsc"; t.write_text(FAKE_TSC); t.chmod(0o755)
    (d / "tsconfig.json").write_text("{}")
    (d / "src/a.ts").write_text("export const a = 2;\n")
    (d / "dist/a.js").write_text("export const a = 2;\n")
    return d


def v(d):
    return subprocess.run([sys.executable, "-I", str(VER), str(d)], capture_output=True, text=True).returncode


with tempfile.TemporaryDirectory() as t:
    base = Path(t)
    d = ext(base)
    check(v(d) == 0, "fresh dist/ equals a fresh compile: verified")
    (d / "dist/a.js").write_text("export const a = 1;\n")
    check(v(d) == 1, "stale dist/ (old compiled code) is refused (exit 1)")
    (d / "dist/a.js").write_text("export const a = 2;\n"); (d / "dist/old.js").write_text("x")
    check(v(d) == 1, "a stray dist/*.js that src/ no longer produces is refused")
    (d / "dist/old.js").unlink(); shutil.rmtree(d / "dist")
    check(v(d) == 1, "missing dist/ is refused")
    d2 = ext(base, "e2"); (d2 / "node_modules/.bin/tsc").unlink()
    check(v(d2) == 77, "no tsc: BLOCKED (77), never a pass")

    # package-components.sh --release with a stub npm
    stub = base / "bin"; stub.mkdir()
    (stub / "npm").write_text('#!/bin/sh\ncase "$*" in *verify-dist*) exit "${STUB_VERIFY:-0}";; esac\nexit "${STUB_OTHER:-0}"\n')
    (stub / "npm").chmod(0o755)
    repo = base / "repo"
    shutil.copytree(ROOT / "build/scripts", repo / "build/scripts", ignore=shutil.ignore_patterns("__pycache__"))
    for rel in ("VERSION", "release/scope-manifest.json"):
        (repo / rel).parent.mkdir(parents=True, exist_ok=True); shutil.copy(ROOT / rel, repo / rel)
    for e in ("proxy-manager", "ai-sidebar"):
        (repo / "extensions" / e).mkdir(parents=True)
        shutil.copy(ROOT / "extensions" / e / "manifest.json", repo / "extensions" / e / "manifest.json")
        (repo / "extensions" / e / "package.json").write_text('{"scripts": {"build": "x", "verify-dist": "x"}}')
    PC2 = repo / "build/scripts/package-components.sh"
    def pc(**env):
        out = base / "out"; shutil.rmtree(out, ignore_errors=True)
        e = {**os.environ, "PATH": f"{stub}:{os.environ['PATH']}", "SOURCE_DATE_EPOCH": "1600000000", **env}
        r = subprocess.run(["bash", str(PC2), "--out", str(out), "--skip-native", "--release"], capture_output=True, text=True, env=e)
        return r, list(out.glob("*.xpi")) if out.exists() else []
    r, x = pc(STUB_VERIFY="1")
    check(r.returncode == 4 and not x and "STALE" in r.stderr, f"--release with a stale dist/ exits 4 and stages no XPI (rc={r.returncode})")
    r, x = pc(STUB_VERIFY="77")
    check(r.returncode == 77 and not x, f"--release with an unverifiable dist/ is BLOCKED 77 (rc={r.returncode})")
    r, x = pc(STUB_OTHER="1")
    check(r.returncode == 4 and not x, f"--release where npm ci/build fails stages nothing (rc={r.returncode})")
print(f"\n{n} checks, {len(bad)} failures")
sys.exit(1 if bad else 0)
