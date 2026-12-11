#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Behavioural test of build/scripts/release-gate.sh's exit-code mapping (stream D3).

test_ci_workflows.py asserts strings in the script; nothing RAN its control flow.
This runs the REAL script in a scratch tree whose gate scripts, npm, node and the
node:test runner are STUBS with chosen exit codes, and asserts what a wrapper or CI
sees: 0 only when everything passed; 1 for a failing gate (and for a 77 SKIP that
has no excuse); 2 when something could not run; 3 for an acknowledged offline run;
never 0 for anything BLOCKED; and an evidence row whose status agrees.

Nothing here claims a real gate passed: every gate in the scratch tree is a stub.
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECKS = 0
FAILURES: list = []


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        FAILURES.append(msg)


STUB_PY = ("import json, os, sys\n"
           "m = json.loads(os.environ.get('STUB_RC_MAP', '{}'))\n"
           "sys.exit(int(m.get(os.path.basename(__file__), 0)))\n")
NPM = r'''#!/usr/bin/env bash
mode="${STUB_NPM:-ok}"
if [[ "$1" == "ci" ]]; then
  case "$mode" in
    ok) exit 0 ;;
    network) echo "npm ERR! code ENOTFOUND registry.npmjs.org" >&2; exit 1 ;;
    nonnet)  echo "npm ERR! code ERESOLVE could not resolve" >&2; exit 1 ;;
  esac
fi
exit 0
'''
NODE = "#!/usr/bin/env bash\necho 22.0.0\n"
TSRUN = "#!/usr/bin/env bash\nexit ${STUB_NODETEST_RC:-0}\n"


def make_tree(td: Path) -> Path:
    t = td / "tree"
    (t / "build/scripts").mkdir(parents=True)
    shutil.copy(ROOT / "build/scripts/release-gate.sh", t / "build/scripts/release-gate.sh")
    manifest = json.loads((ROOT / "tests/gate-manifest.json").read_text())
    for rel in manifest["scripts"] + ["tests/privacy-regression/test_a.py", "tests/release/test_b.py"]:
        p = t / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(STUB_PY)
    (t / "tools/tsrun").mkdir(parents=True)
    (t / "tools/tsrun/run.sh").write_text(TSRUN)
    (t / "tools/tsrun/run.sh").chmod(0o755)
    (t / "tools/gate-deps").mkdir(parents=True)
    (t / "extensions/ext1").mkdir(parents=True)
    for d in ("ci", "branding", "packaging"):
        (t / d).mkdir()
    (t / "release").mkdir()
    (t / "release/scope-manifest.json").write_text(json.dumps(
        {"preview": {"components": {"included": [{"id": "ext1", "kind": "extension"}]}}}))
    # R3-03: the evidence row is only PASS for a tree whose revision/dirtiness are measurable,
    # so the fixture tree is a real (throwaway) git work tree with everything committed.
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "init", "-q"], cwd=t, check=True)
    subprocess.run(["git", "add", "-A"], cwd=t, check=True)
    subprocess.run(git + ["commit", "-q", "-m", "fixture"], cwd=t, check=True)
    return t


def tool_dir(td: Path, *, npm: bool, node: bool) -> Path:
    d = td / ("bin-%s-%s" % (npm, node))
    d.mkdir(exist_ok=True)
    if npm:
        (d / "npm").write_text(NPM)
        (d / "npm").chmod(0o755)
    if node:
        (d / "node").write_text(NODE)
        (d / "node").chmod(0o755)
    return d


def clean_path(td: Path) -> Path:
    """System tools only: a symlink farm without npm, node or npx, so 'not installed' is real."""
    farm = td / "farm"
    if farm.exists():
        return farm
    farm.mkdir()
    for src in ("/usr/bin", "/bin", "/usr/local/bin"):
        if not os.path.isdir(src):
            continue
        for n in os.listdir(src):
            if n in ("npm", "node", "npx", "nodejs", "corepack") or (farm / n).exists():
                continue
            try:
                os.symlink(os.path.join(src, n), farm / n)
            except OSError:
                pass
    return farm


def run_gate(td: Path, tree: Path, *, rc_map=None, npm="ok", have_npm=True, have_node=True,
             nodetest_rc=0, offline=False, evidence=False) -> tuple:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("OPENBOOK_", "STUB_"))}
    env["PATH"] = f"{tool_dir(td, npm=have_npm, node=have_node)}:{clean_path(td)}"
    env.update(STUB_RC_MAP=json.dumps(rc_map or {}), STUB_NPM=npm, STUB_NODETEST_RC=str(nodetest_rc),
               OPENBOOK_GATE_LOGDIR=str(td / f"logs-{len(list(td.glob('logs-*')))}"))
    if offline:
        env["OPENBOOK_GATE_ALLOW_OFFLINE"] = "1"
    cmd = ["bash", str(tree / "build/scripts/release-gate.sh")]
    ev = td / "evidence.json"
    ev.unlink(missing_ok=True)
    if evidence:
        cmd += ["--evidence-out", str(ev)]
    r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=240, cwd=str(tree))
    row = None
    if ev.is_file():
        row = json.loads(ev.read_text())["gates"][0]
    return r.returncode, r.stdout + r.stderr, row


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="ob-gate-beh-") as t:
        td = Path(t)
        tree = make_tree(td)

        rc, out, row = run_gate(td, tree, evidence=True)
        check(rc == 0 and "COMPONENT GATES: PASS" in out and row and row["status"] == "PASS" and row["exit_code"] == 0,
              f"POSITIVE CONTROL: every stub gate passing -> exit 0 and a PASS evidence row ({rc}, {row and row['status']})\n{out[-400:]}")

        rc, out, row = run_gate(td, tree, rc_map={"test_capture_validity.py": 1}, evidence=True)
        check(rc == 1 and "FAIL tests/leak/test_capture_validity.py" in out and row["status"] == "FAIL",
              f"one failing gate -> exit 1 and a FAIL row ({rc}, {row and row['status']})")

        rc, out, row = run_gate(td, tree, rc_map={"test_capture_validity.py": 2})
        check(rc == 1, f"any non-zero, non-77 code from a gate is a FAIL, exit 1 ({rc})")

        rc, out, row = run_gate(td, tree, rc_map={"test_apt_repo.py": 77}, evidence=True)
        check(rc == 1 and "exit 77 SKIP is not a pass" in out and row["status"] == "FAIL",
              f"a gate that exits 77 with no excuse is a FAIL, never a pass ({rc}, {row and row['status']})")

        rc, out, row = run_gate(td, tree, npm="network", evidence=True)
        check(rc == 2 and "COMPONENT GATES: FAIL" in out and row["status"] == "BLOCKED",
              f"registry unreachable -> exit 2 and a BLOCKED row, not a pass ({rc}, {row and row['status']})")
        rc, out, row = run_gate(td, tree, npm="network", offline=True, evidence=True)
        check(rc == 3 and "INCOMPLETE" in out and "NOT a pass" in out and row["status"] == "BLOCKED",
              f"the acknowledged offline run exits 3 (never 0) with a BLOCKED row ({rc}, {row and row['status']})")
        rc, out, row = run_gate(td, tree, npm="network", offline=True, rc_map={"test_capture_validity.py": 1})
        check(rc == 1, f"offline acknowledgement never hides a FAIL elsewhere ({rc})")
        rc, out, row = run_gate(td, tree, npm="network", rc_map={"test_component_assembly.py": 77}, evidence=True)
        check(rc == 2 and "BLOCKED tests/install-upgrade/test_component_assembly.py" in out and row["status"] == "BLOCKED",
              f"a 77 gate while the registry is down is BLOCKED (exit 2), not FAIL and not pass ({rc})")
        check("gate dependencies could not be installed" not in out,
              "the 77 annotation no longer asserts a cause the gate did not report")

        rc, out, row = run_gate(td, tree, npm="nonnet")
        check(rc == 1 and "NON-network reason" in out, f"a lockfile/ERESOLVE npm failure is a real FAIL (exit 1) ({rc})")

        rc, out, row = run_gate(td, tree, have_npm=False, evidence=True)
        check(rc != 0 and "npm is not installed" in out and "NON-network" not in out and row["status"] == "BLOCKED",
              f"npm missing is BLOCKED with an honest message, not 'NON-network reason' FAIL ({rc})\n{out[-600:]}")
        tsv = sorted(td.glob("logs-*/results.tsv"))[-1].read_text()
        ext_rows = [l.split("\t") for l in tsv.splitlines() if "npm ci+build+test" in l]
        check(ext_rows and all(r[1] == "BLOCKED" and r[2] == "127" for r in ext_rows),
              f"every extension row is BLOCKED/127 when npm is missing, never PASS ({ext_rows})")
        rc, out, row = run_gate(td, tree, have_node=False, have_npm=True, evidence=True)
        check(rc != 0 and "BLOCKED node:test" in out and "node is not installed" in out and row["status"] in ("BLOCKED", "FAIL"),
              f"node missing is reported as a missing tool and never passes ({rc})")
        rc, out, row = run_gate(td, tree, nodetest_rc=1, evidence=True)
        check(rc == 1 and "FAIL node:test" in out and row["status"] == "FAIL", f"a failing node:test run is a FAIL ({rc})")

    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks", file=sys.stderr)
        return 1
    print(f"OK: release-gate.sh exit mapping — {CHECKS} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
