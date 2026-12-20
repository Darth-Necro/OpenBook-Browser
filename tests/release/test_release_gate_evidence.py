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
sys.path.insert(0, str(ROOT / "build" / "scripts"))
import promote_candidate as pc  # noqa: E402  (the consumer of the document this script writes)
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
        check("source_revision" in doc and doc["source_revision"] == row["source_revision"],
              "the DOCUMENT states the row's source revision at its top level (promote reads it there, not in the row)")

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
        # ---- R3-03: the revision and dirtiness are measured from the SOURCE, before the export ----
        import os, shutil
        mini = tmp / "mini"
        (mini / "build/scripts").mkdir(parents=True)
        shutil.copy(GATE, mini / "build/scripts/release-gate.sh")
        shutil.copy(ROOT / "build/scripts/source_chain.py", mini / "build/scripts/source_chain.py")
        (mini / "README.md").write_text("hello\n")
        genv = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@invalid", "GIT_COMMITTER_NAME": "t",
                "GIT_COMMITTER_EMAIL": "t@invalid"}
        def git(*a):
            return subprocess.run(["git", "-C", str(mini), *a], capture_output=True, text=True, env=genv).stdout.strip()
        git("init", "-q"); git("add", "-A"); git("commit", "-q", "-m", "x")
        head = git("rev-parse", "HEAD")
        last_doc: dict = {}
        def clean_row():
            out = tmp / "clean-ev.json"
            out.unlink(missing_ok=True)
            env = {k: v for k, v in genv.items() if not k.startswith("OPENBOOK_")}
            subprocess.run(["bash", str(mini / "build/scripts/release-gate.sh"), "--clean", "--evidence-out", str(out)],
                           capture_output=True, text=True, env=env, cwd=str(mini), timeout=300)
            last_doc.clear()
            if out.is_file():
                last_doc.update(json.loads(out.read_text()))
            return last_doc["gates"][0] if last_doc else None
        r0 = clean_row()
        check(r0 is not None and r0["source_revision"] == head and r0["source_tree_dirty"] is False
              and r0["source_kind"] == "clean-export" and len(r0.get("exported_tree_sha256") or "") == 64,
              f"--clean on a clean checkout records the REAL revision, dirty=false and the exported tree hash ({r0 and (r0['source_revision'], r0['source_tree_dirty'])})")
        d0 = dict(last_doc)
        check(pc.evidence_source_problem(d0, "component-gates.json", head) is None,
              "the document the real emitter wrote, from a real clean checkout, passes promote's document-level source check")
        check(pc.evidence_source_problem(d0, "component-gates.json", "0" * 40) is not None
              and pc.evidence_source_problem(d0, "component-gates.json", "") is not None,
              "the same document is refused for any other revision and where the descriptor names none")
        old_shape = {k: v for k, v in d0.items() if k != "source_revision"}
        problem = pc.evidence_source_problem(old_shape, "component-gates.json", head)
        check(problem is not None and "<none>" in problem,
              "a document that states its revision only inside the row (what this script wrote before) is refused by promote: "
              "that is the defect the top-level field closes")
        (mini / "README.md").write_text("hello, dirtied\n")
        r1 = clean_row()
        check(last_doc.get("source_revision") == head, "a dirty tree's document still names the revision it was measured at")
        check(r1 is not None and r1["source_tree_dirty"] is True and r1["source_revision"] == head,
              f"dirtying a tracked file flips source_tree_dirty to true in the --clean evidence row ({r1 and r1['source_tree_dirty']})")
        (mini / "README.md").write_text("hello\n")
        (mini / "untracked.txt").write_text("x\n")
        r2 = clean_row()
        check(r2 is not None and r2["source_tree_dirty"] is True, "an untracked file also makes the row dirty")
        check(r0 and r1 and r0["exported_tree_sha256"] != r1["exported_tree_sha256"], "the exported tree hash differs when the tree differs")
        ng = tmp / "nogit/build/scripts"; ng.mkdir(parents=True); shutil.copy(GATE, ng / "release-gate.sh")
        (tmp / "nogit/r.tsv").write_text(f"tests/a.py\tPASS\t0\t{log}\n")
        subprocess.run(["bash", str(ng / "release-gate.sh"), "--evidence-out", str(tmp / "nogit/ev.json"), "--emit-from",
                        str(tmp / "nogit/r.tsv"), "0"], capture_output=True, text=True)
        nodoc = json.loads((tmp / "nogit/ev.json").read_text())
        check(nodoc["source_revision"] is None and pc.evidence_source_problem(nodoc, "component-gates.json", head) is not None,
              "where the revision cannot be determined the document's revision is null and promote refuses it")
        rb = nodoc["gates"][0]
        check(rb["status"] == "BLOCKED" and rb["source_revision"] is None and rb["source_tree_dirty"] is None,
              f"an all-PASS run whose revision/dirtiness cannot be determined is BLOCKED, not PASS (got {rb['status']})")
        # no git at all: the revision/dirtiness cannot be determined -> BLOCKED with nulls, never a clean-looking PASS
        shutil.rmtree(mini / ".git")
        r3 = clean_row()
        check(r3 is not None and r3["status"] != "PASS" and r3["source_revision"] is None
              and r3["source_tree_dirty"] is None and r3["blocked_reasons"],
              f"a clean export of a tree with no git is never PASS and records null revision/dirtiness (got {r3 and (r3['status'], r3['source_tree_dirty'])})")
    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
