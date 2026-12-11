#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""CI / gate parity against ONE authoritative manifest (stream D3, review4 section 4).

tests/gate-manifest.json lists every offline Python gate script. This test proves,
for each of them, that .github/workflows/ci.yml, .github/workflows/release.yml and
build/scripts/release-gate.sh all run it - by its own path or by a glob the
manifest declares - so deleting a leak, acceptance or install gate from any one
runner fails HERE instead of surviving. It also pins the properties that make a
runner trustworthy: the python-gates job is not continue-on-error, and no required
step swallows its exit status with `|| true`.

The previous parity test only compared tests/release/*.
Run: python3 tests/release/test_gate_manifest.py
"""
from __future__ import annotations

import fnmatch
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECKS = 0
FAILURES: list = []


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append(msg)
        print(f"  FAIL: {msg}", file=sys.stderr)


def covered(path: str, text: str, globs: list) -> bool:
    """Does a runner's text run `path`: its literal path, or a declared glob that matches it?"""
    if path in text:
        return True
    return any(fnmatch.fnmatch(path, g) and g in text for g in globs)


def job_block(text: str, job: str) -> str:
    m = re.search(rf"^  {re.escape(job)}:\n((?:(?:    .*|\s*)\n)+)", text, re.M)
    return m.group(1) if m else ""


def lint_runner(name: str, text: str, *, allow_or_true=()) -> list:
    """Problems with a runner text: continue-on-error and `|| true` outside the allow-list."""
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        code = line.split("#", 1)[0]
        if "continue-on-error" in code and "true" in code:
            out.append(f"{name}:{i}: continue-on-error: {line.strip()}")
        if re.search(r"\|\|\s*true\b", code) and not any(a in code for a in allow_or_true):
            out.append(f"{name}:{i}: `|| true` swallows an exit status: {line.strip()}")
    return out


def analyse(manifest: dict, runners: dict, files_on_disk: list) -> list:
    """Every parity problem (empty list = consistent). Pure: the self-tests feed it mutated runners."""
    problems = []
    globs = manifest["globs"]
    listed = set(manifest["scripts"])
    excluded = {e["path"] for e in manifest["excluded"]}
    for e in manifest["excluded"]:
        if not e.get("reason"):
            problems.append(f"excluded {e.get('path')} has no reason")
    for rel in files_on_disk:
        if rel in listed or rel in excluded or any(fnmatch.fnmatch(rel, g) for g in globs):
            continue
        problems.append(f"{rel} is a test script in the tree but is neither in the gate manifest nor excluded with a reason")
    matched = sorted(f for f in files_on_disk if any(fnmatch.fnmatch(f, g) for g in globs))
    for rname, text in runners.items():
        for g in globs:
            if g not in text:
                problems.append(f"{rname} does not run the glob {g}")
        for rel in list(manifest["scripts"]):
            if not covered(rel, text, globs):
                problems.append(f"{rname} does not run {rel}")
    return problems


def main() -> int:
    manifest = json.loads((ROOT / "tests" / "gate-manifest.json").read_text())
    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    rel_yml = (ROOT / ".github/workflows/release.yml").read_text()
    gate = (ROOT / "build/scripts/release-gate.sh").read_text()
    runners = {"ci.yml": ci, "release.yml": rel_yml, "release-gate.sh": gate}

    on_disk = sorted(str(p.relative_to(ROOT)) for p in (ROOT / "tests").rglob("test_*.py")
                     if "node_modules" not in p.parts and "__pycache__" not in p.parts)
    for rel in manifest["scripts"]:
        check((ROOT / rel).is_file(), f"manifest entry {rel} exists")
    real = analyse(manifest, runners, on_disk)
    check(not real, "the committed runners and the manifest agree" + (f": {real[:6]}" if real else ""))
    for p in real:
        print(f"  PROBLEM: {p}", file=sys.stderr)

    # --- the python-gates job and the release gate job carry no escape hatches ---
    pg = job_block(ci, "python-gates")
    check(bool(pg) and "python3 tests/leak/test_capture_validity.py" in pg, "ci.yml: the python-gates job block is found and runs the leak gates")
    check("continue-on-error" not in pg, "ci.yml: python-gates has NO continue-on-error")
    check(not re.search(r"\|\|\s*true\b", pg), "ci.yml: python-gates has no `|| true`")
    check(not re.search(r"^\s*if:\s*(always\(\)|failure\(\))", pg, re.M), "ci.yml: no python-gates step is conditional on failure()/always()")
    # The release workflow: the gate job that runs these scripts.
    check("continue-on-error" not in rel_yml.split("extension-tests:")[0],
          "release.yml: the gate job has NO continue-on-error")
    check(not lint_runner("release.yml", rel_yml.split("extension-tests:")[0]),
          f"release.yml gate job: no `|| true` ({lint_runner('release.yml', rel_yml.split('extension-tests:')[0])})")
    # release-gate.sh: `|| true` is only allowed on the two read-only git queries
    sh_problems = lint_runner("release-gate.sh", gate, allow_or_true=("git -C", "rev-parse"))
    sh_problems = [p for p in sh_problems if "grep -iE" not in p]     # the message annotation's own grep
    check(not sh_problems, f"release-gate.sh: no `|| true` on a required step ({sh_problems})")
    check(re.search(r"^\s*\[\[ \"\$rc\" -eq 77 \]\]|elif \[\[ \"\$rc\" -eq 77 \]\]", gate, re.M) is not None,
          "release-gate.sh maps exit 77 explicitly (it is not a pass)")

    # --- self-test: the checker kills each way of removing a gate from a runner -------
    ml = manifest["scripts"]
    for victim in ("tests/leak/test_capture_validity.py", "tests/acceptance/test_marionette_probe.py",
                   "tests/install-upgrade/test_apt_repo.py", "tests/leak/test_detector_mutations.py",
                   "tests/repro/test_repro_build.py", "tests/install-upgrade/test_rehearse_update.py"):
        for rname in runners:
            mutated = dict(runners)
            mutated[rname] = runners[rname].replace(victim, "tests/NOPE")
            check(any(victim in p and rname in p for p in analyse(manifest, mutated, on_disk)),
                  f"self-test: removing {victim} from {rname} is detected")
    mutated = dict(runners)
    mutated["ci.yml"] = ci.replace("tests/release/test_*.py", "tests/release/NOPE")
    check(any("glob" in p for p in analyse(manifest, mutated, on_disk)), "self-test: dropping the tests/release glob from ci.yml is detected")
    check(any("not in the gate manifest" in p or "neither" in p
              for p in analyse(manifest, runners, on_disk + ["tests/leak/test_new_unlisted_gate.py"])),
          "self-test: a new test script nobody listed is detected")
    check(lint_runner("x", "      continue-on-error: true\n"), "self-test: continue-on-error: true is flagged")
    check(lint_runner("x", "      run: python3 tests/leak/failclosed_sim.py || true\n"), "self-test: `|| true` is flagged")
    check(not lint_runner("x", "      run: python3 t.py   # no || true here\n"), "self-test: a comment mentioning `|| true` is not flagged")
    check("continue-on-error" in job_block(ci.replace("  python-gates:\n", "  python-gates:\n    continue-on-error: true\n"), "python-gates"),
          "self-test: job_block sees a continue-on-error injected into python-gates")

    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks", file=sys.stderr)
        return 1
    print(f"OK: gate manifest parity — {CHECKS} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
