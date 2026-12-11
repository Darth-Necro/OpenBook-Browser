#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""release-gate.sh produces the machine-readable `component-gates` evidence row (F3).

promote.sh requires a `component-gates` row, but nothing emitted one: the row in
release/evidence-manifest.json was written by hand. These cases drive the
script's emit path (`--emit-from RESULTS.tsv EXIT_CODE`, the same function the
gate calls on each of its four exit paths) and assert the row's honesty: a run
that executed nothing, skipped, or was blocked is never PASS, and the row binds
to the candidate hash it was given or to none.

(The full gate is not run here: it executes this very test.)
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "build" / "scripts" / "release-gate.sh"
CAND = "ab" * 32
checks = 0
failures: list[str] = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        failures.append(msg)


def emit(tmp: Path, lines: list[str], rc: int, cand: str = CAND) -> dict | None:
    tsv = tmp / "r.tsv"
    tsv.write_text("".join(l + "\n" for l in lines))
    out = tmp / "ev.json"
    if out.exists():
        out.unlink()
    argv = ["bash", str(GATE), "--evidence-out", str(out), "--emit-from", str(tsv), str(rc)]
    if cand:
        argv[2:2] = ["--candidate-sha256", cand]
    cp = subprocess.run(argv, capture_output=True, text=True)
    if cp.returncode != 0 or not out.is_file():
        print(cp.stdout, cp.stderr)
        return None
    return json.loads(out.read_text())


def main() -> int:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        log = tmp / "t.log"; log.write_text("ok\n")
        p = [f"tests/a.py\tPASS\t0\t{log}", f"tests/b.py\tPASS\t0\t{log}"]
        doc = emit(tmp, p, 0)
        check(doc is not None, "the emit path writes an evidence manifest")
        if doc is None:
            return 1
        row = doc["gates"][0]
        check(doc["manifest_kind"] == "openbook-evidence-manifest" and len(doc["gates"]) == 1, "it is a one-row evidence manifest")
        check(row["id"] == "component-gates" and row["kind"] == "fixture-integration", "the row id/kind are the mandatory gate's")
        check(row["status"] == "PASS" and row["exit_code"] == 0, "all-pass with exit 0 is PASS")
        check(row["candidate_sha256"] == CAND, "the row binds to the candidate hash it was given")
        check([r["name"] for r in row["results"]] == ["tests/a.py", "tests/b.py"] and all(r["log_sha256"] for r in row["results"]),
              "every executed check is listed with its log hash")
        check("source_revision" in row and "source_tree_dirty" in row, "the row records the source revision and dirtiness")

        row = emit(tmp, p + [f"tests/c.py\tFAIL\t1\t{log}"], 1)["gates"][0]
        check(row["status"] == "FAIL", "a failing check makes the row FAIL")
        row = emit(tmp, p + [f"tests/c.py\tBLOCKED\t77\t{log}"], 2)["gates"][0]
        check(row["status"] == "BLOCKED", "a blocked check makes the row BLOCKED (never PASS)")
        row = emit(tmp, p, 3)["gates"][0]
        check(row["status"] == "BLOCKED", "an incomplete offline run (exit 3) is BLOCKED even if every executed check passed")
        row = emit(tmp, [], 0)["gates"][0]
        check(row["status"] == "NOT_RUN", "a run that executed nothing is NOT_RUN, not PASS")
        row = emit(tmp, p, 0, cand="")["gates"][0]
        check(row["candidate_sha256"] is None, "with no candidate hash the row binds to none (promotion refuses such a row)")

        # promotion consumes the row: unbound -> refused for lacking candidate_sha256
        bad = subprocess.run(["bash", str(GATE), "--candidate-sha256", "zz", "--emit-from", str(tmp / "r.tsv"), "0"],
                             capture_output=True, text=True)
        check(bad.returncode == 2, f"a malformed --candidate-sha256 is a usage error (rc={bad.returncode})")
    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
