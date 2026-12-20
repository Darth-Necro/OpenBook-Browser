#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Component-assembly gate (T3-09/10/11 + T2-10/11/13/20/21).

CRITICAL (T3-09): this test NEVER writes into the real repo's extensions/*/dist.
It builds an isolated copy of the working tree (git ls-files + copy, which
includes uncommitted changes but excludes .git / untracked dist) and runs
package-components.sh entirely inside that copy. An adversarial check hashes the
real repo's compiled output before and after and asserts it is untouched.

Also verifies: empty native scope needs no Cargo (T2-10), no vault/rust artifacts
ship, dynamic/transitive JS dependency closure (T3-10), and an unexpected file in
the output dir is rejected rather than silently checksummed (T3-11).

Run: python3 tests/install-upgrade/test_component_assembly.py
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXTS = ["proxy-manager", "ai-sidebar"]
FAILURES: list[str] = []
CHECKS = 0


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append(msg)
        print(f"  FAIL: {msg}", file=sys.stderr)


def _hash_tree(paths: list[Path]) -> dict[str, str]:
    out = {}
    for p in paths:
        if p.is_file():
            out[str(p)] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def _real_dist_files() -> list[Path]:
    files = []
    for e in EXTS:
        d = ROOT / "extensions" / e / "dist"
        if d.exists():
            files += [p for p in d.rglob("*") if p.is_file()]
    return files


_PRUNE_DIRS = {".git", "node_modules", "dist", ".mypy_cache", "__pycache__"}


def _copy_worktree(dst: str) -> None:
    """Copy the repo working tree WITHOUT depending on git (a released source
    tarball has no .git). Prunes .git / node_modules / dist so the copy is small
    and never carries pre-built compiled output."""
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in _PRUNE_DIRS]
        rel_root = os.path.relpath(dirpath, ROOT)
        if rel_root == "dist" or rel_root.startswith("dist" + os.sep):
            continue
        for fn in filenames:
            src = Path(dirpath, fn)
            rel = os.path.relpath(src, ROOT)
            d = Path(dst, rel)
            d.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, d)


def _seed_dist(repo: str, sentinel: bytes) -> None:
    """Create the dist/*.js each extension's HTML references, in the COPY only."""
    for e in EXTS:
        ext_dir = Path(repo, "extensions", e)
        needed = set()
        for html in ext_dir.glob("*.html"):
            for m in re.finditer(r'src="(dist/[^"]+\.js)"', html.read_text()):
                needed.add(m.group(1))
        for rel in needed or {"dist/background.js"}:
            p = ext_dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(sentinel)


def _resolve_real_lexer() -> str:
    """Locate a REAL installed es-module-lexer CJS entry. The copied worktree
    prunes node_modules (a released source tarball ships without it), so the
    build script cannot auto-resolve the parser inside the copy — we pin it
    explicitly via OPENBOOK_JS_LEXER.

    Resolution order (OB6-07):
      1. tools/gate-deps/node_modules — the LOCKED gate dependency installed by
         `npm ci --prefix tools/gate-deps`. release-gate.sh and the CI
         python-gates jobs install it in the SAME job BEFORE this gate runs, so
         the gate no longer depends on an extension's toolchain having been
         installed first (it never is in the python-gates job).
      2. any extension's node_modules (developer convenience only).
    Exit 77 (SKIP) when neither exists. 77 is NOT green: release-gate.sh and CI
    both fail on it; it exists only so the diagnostic names the missing
    bootstrap instead of a confusing parser error."""
    cands = [ROOT / "tools" / "gate-deps" / "node_modules" / "es-module-lexer" / "dist" / "lexer.cjs"]
    cands += [ROOT / "extensions" / e / "node_modules" / "es-module-lexer" / "dist" / "lexer.cjs"
              for e in EXTS + ["vault-ui"]]
    for cand in cands:
        if cand.is_file():
            return str(cand)
    print("SKIP (exit 77, NOT a pass): es-module-lexer is not installed. Bootstrap the locked "
          "gate dependency first: npm ci --prefix tools/gate-deps  (release-gate.sh and CI do "
          "this before the Python gates).", file=sys.stderr)
    sys.exit(77)


_REAL_LEXER = _resolve_real_lexer()
print(f"component-assembly: es-module-lexer = {os.path.relpath(_REAL_LEXER, ROOT)}")


def _run(repo: str, out: str) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["SOURCE_DATE_EPOCH"] = "1600000000"
    # The copied worktree has no node_modules; pin the real installed parser so
    # the script's fail-closed resolver finds a real JS lexer (T5-10).
    env["OPENBOOK_JS_LEXER"] = _REAL_LEXER
    return subprocess.run(
        ["bash", str(Path(repo, "build", "scripts", "package-components.sh")), "--out", out],
        cwd=repo, env=env, capture_output=True, text=True,
    )


def main() -> int:
    real_before = _hash_tree(_real_dist_files())
    with tempfile.TemporaryDirectory() as tmp:
        repo = os.path.join(tmp, "repo")
        os.makedirs(repo)
        _copy_worktree(repo)
        sentinel = b"/* SENTINEL compiled output that must survive assembly */\n"
        _seed_dist(repo, sentinel)
        out = os.path.join(tmp, "out")

        cp = _run(repo, out)
        check(cp.returncode == 0, f"assembly must succeed (empty native scope, no Cargo); rc={cp.returncode}\n{cp.stderr[-800:]}")
        sums = Path(out, "SHA256SUMS")
        if cp.returncode == 0:
            names = sums.read_text() if sums.is_file() else ""
            check("openbook-proxy-manager-162.0.1-1.xpi" in names, "proxy-manager XPI present")
            check("openbook-ai-sidebar-162.0.1-1.xpi" in names, "ai-sidebar XPI present")
            check("openbook-settings-162.0.1-1.tar.xz" in names, "settings overlay present")
            check("vault-ui" not in names and "vault-host" not in names and "vpn-helper" not in names,
                  "no excluded components in SHA256SUMS")
            check("rust-" not in names, "no rust artifacts for empty native scope (T2-20)")
            # The seeded compiled output must have been SHIPPED verbatim (read, not overwritten).
            shipped = subprocess.run(["unzip", "-p",
                                      str(Path(out, "openbook-proxy-manager-162.0.1-1.xpi")),
                                      "dist/background.js"], capture_output=True).stdout
            check(shipped == sentinel, "assembly must ship compiled output verbatim (not overwrite it)")
            # i18n catalogs must ship in every XPI whose manifest names a default_locale.
            for ext in ("proxy-manager", "ai-sidebar"):
                listing = subprocess.run(["unzip", "-Z1", str(Path(out, f"openbook-{ext}-162.0.1-1.xpi"))],
                                         capture_output=True, text=True).stdout.split()
                man = json.loads(Path(repo, "extensions", ext, "manifest.json").read_text())
                dl = man.get("default_locale")
                if dl:
                    check(f"_locales/{dl}/messages.json" in listing and "_locales/es/messages.json" in listing,
                          f"{ext} XPI ships its en + es message catalogs")

        # T3-11: an unexpected leftover in the output dir must be REJECTED.
        Path(out, "unexpected-note.txt").write_text("stray\n")
        cp2 = _run(repo, out)
        check(cp2.returncode != 0, "an unexpected file in the output dir must be REJECTED (T3-11)")
        check("unexpected" in cp2.stderr.lower(), "failure must name the unexpected artifact")

        # OBT4-14: an unexpected SYMLINK in the output dir must ALSO be rejected
        # (the old `find -type f` skipped it, so it escaped the checksum).
        Path(out, "unexpected-note.txt").unlink()
        os.symlink("/etc/hostname", os.path.join(out, "sneaky.link"))
        cp3 = _run(repo, out)
        check(cp3.returncode != 0, "an unexpected SYMLINK in the output dir must be REJECTED (OBT4-14)")
        check("symlink" in cp3.stderr.lower(), "failure must name the unexpected symlink (OBT4-14)")
        os.unlink(os.path.join(out, "sneaky.link"))

    # T3-09: the REAL repo's compiled output must be byte-identical afterward.
    real_after = _hash_tree(_real_dist_files())
    check(real_before == real_after, "the test MUST NOT modify the real extensions/*/dist output (T3-09)")

    # T3-10 / OBT4-13 negatives: the closure must catch missing dynamic page
    # scripts AND the import forms the old regex missed — a MULTILINE named
    # import, a BACKTICK dynamic import, and an unresolved BARE import — each of
    # a missing/unshipped module.
    scenarios = {
        "missing-welcome-js": None,  # delete welcome.js that welcome.html refs
        "missing-import": 'import "./missing-dep.js";\n',
        "multiline-missing-import": 'import {\n  thing,\n  other\n} from "./missing-multi.js";\n',
        "backtick-dynamic-missing": 'async function f(){ await import(`./missing-dyn.js`); }\n',
        "bare-unresolved-import": 'import "totally-unmapped-package";\n',
        # T5-10 false-NEGATIVE control: a regex literal /[/*]/ fools a comment
        # stripper into treating the following real import as commented-out and
        # HIDING it. A real JS parser must still see the missing import.
        "regex-literal-hides-import": 'const token = /[/*]/;\nimport "./missing.js";\n',
    }
    for scenario, payload in scenarios.items():
        with tempfile.TemporaryDirectory() as tmp2:
            repo = os.path.join(tmp2, "repo"); os.makedirs(repo)
            _copy_worktree(repo)
            _seed_dist(repo, b"// ok\n")
            pm = Path(repo, "extensions", "proxy-manager")
            if scenario == "missing-welcome-js":
                (pm / "dist" / "welcome.js").unlink(missing_ok=True)  # welcome.html refs it
            else:
                (pm / "dist" / "background.js").write_text(payload)
            cp = _run(repo, os.path.join(tmp2, "out"))
            check(cp.returncode != 0, f"assembly must fail: {scenario} (T3-10/OBT4-13)")

    # T5-10 false-POSITIVE control: an ordinary STRING that merely contains
    # import-like text is NOT a real import. A hand-rolled scanner rejects it as
    # an unresolved dependency; a real JS parser correctly ignores it, so the
    # extension MUST assemble successfully (no real import → nothing to resolve).
    with tempfile.TemporaryDirectory() as tmp3:
        repo = os.path.join(tmp3, "repo"); os.makedirs(repo)
        _copy_worktree(repo)
        _seed_dist(repo, b"// ok\n")
        pm = Path(repo, "extensions", "proxy-manager")
        (pm / "dist" / "background.js").write_text(
            'const s = "import \'./missing.js\'";\nexport const label = s;\n'
        )
        cp = _run(repo, os.path.join(tmp3, "out"))
        check(cp.returncode == 0,
              "an import-like STRING must NOT be treated as a real import — "
              f"assembly must succeed (T5-10 false-positive); rc={cp.returncode}\n{cp.stderr[-500:]}")

    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks", file=sys.stderr)
        return 1
    print(f"OK: component assembly — {CHECKS} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
