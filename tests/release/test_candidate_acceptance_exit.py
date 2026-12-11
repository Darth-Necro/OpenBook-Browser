#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""candidate-acceptance.sh's PROCESS EXIT CONTRACT (stream D3, review4 section 3).

The script used to exit 0 whenever no gate FAILED, so an acceptance in which every
gate was BLOCKED looked like success to any wrapper reading $?. Contract under test:

  0   every gate PASSED
  1   at least one gate FAILED
  77  nothing FAILED but at least one gate is BLOCKED (never success)

and a capture that cannot be retained next to the evidence can never leave the
egress row PASS (the copy used to be `|| true`).

Uses the same mini repository as test_candidate_acceptance.py (real script, stubbed
probe/observer). No gate here can reach PASS for real: the probe stub exits 3.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_candidate_acceptance as base  # noqa: E402

CHECKS = 0
FAILURES: list = []


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        FAILURES.append(msg)


def run(repo, cand, out, env_extra=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("OPENBOOK_")}
    env.update(env_extra or {})
    cp = subprocess.run(["bash", str(repo / "build/scripts/candidate-acceptance.sh"), "--candidate", str(cand),
                         "--out", str(out)], capture_output=True, text=True, env=env, timeout=300)
    gates = {g["id"]: g for g in json.loads(out.read_text())["gates"]} if out.is_file() else {}
    return cp.returncode, cp.stdout + cp.stderr, gates


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="ob-acc-exit-") as td:
        td = Path(td)
        repo = base.mini_repo(td)
        cand = base.candidate(td)
        # Make the two source-level gates pass and take the browser away, so NOTHING fails
        # and the rest is BLOCKED: the exact case that used to exit 0.
        (repo / "build/scripts/verify-release-permissions.sh").write_text("#!/usr/bin/env bash\nexit 0\n")
        (repo / "build/scripts/verify_payload.py").write_text("import sys\nsys.exit(0)\n")
        import io, tarfile
        nobrowser = td / "nobrowser-162.0-1-linux-x64.tar.xz"
        with tarfile.open(nobrowser, "w:xz") as tf:
            for name, data, mode in (("firefox/application.ini", b"[App]\nName=OpenBook\n", 0o644),
                                     ("firefox/openbook", b"x", 0o644), ("firefox/openbook.cfg", b"//\n", 0o644)):
                ti = tarfile.TarInfo(name); ti.size = len(data); ti.mode = mode; ti.uid = ti.gid = 0
                tf.addfile(ti, io.BytesIO(data))
        rc, out, gates = run(repo, nobrowser, td / "a.json")
        statuses = {g["status"] for g in gates.values()}
        check("BLOCKED" in statuses and "FAIL" not in statuses,
              f"(setup) the mini acceptance has BLOCKED gates and no FAIL ({sorted(statuses)})")
        check(rc == 77, f"BLOCKED gates and no FAIL: exit 77, never 0 ({rc})")
        check("NOT accepted" in out and "exit 77" in out, "the message says the candidate is not accepted")
        check(rc != 0, "a wrapper reading $? cannot mistake a BLOCKED acceptance for success")

        # a FAILED gate: make the observer exit 1
        obs = repo / "tests/leak/netns_egress_observer.py"
        orig = obs.read_text()
        obs.write_text("import sys\nsys.exit(1)\n")
        rc, out, gates = run(repo, cand, td / "b.json")
        check(gates.get("independent-egress-capture", {}).get("status") == "FAIL" and rc == 1,
              f"an observer that FAILS -> that row FAIL and the script exits 1 ({rc})")
        obs.write_text(orig)

        # retained evidence cannot be copied: the stub replaces the destination directory with a file
        obs.write_text('''import argparse, json, os, sys
ap = argparse.ArgumentParser(); ap.add_argument("--out"); a = ap.parse_args()
os.makedirs(os.path.join(a.out, "first-launch-idle"), exist_ok=True)
open(os.path.join(a.out, "first-launch-idle", "capture.pcap"), "wb").write(b"PCAPBYTES")
json.dump({"verdict": "PASS", "scenarios": {"first-launch-idle": {"verdict": "PASS"}}, "not_run": []},
          open(os.path.join(a.out, "verdicts.json"), "w"))
logs = os.path.join(os.path.dirname(os.path.abspath(a.out)), "logs")
open(os.path.join(logs, "egress-evidence"), "w").write("not a directory")
''')
        rc, out, gates = run(repo, cand, td / "c.json")
        eg = gates.get("independent-egress-capture", {})
        check(eg.get("status") == "BLOCKED" and "could not be retained" in json.dumps(eg),
              f"observer exit 0 but the capture could not be retained -> BLOCKED, never PASS ({eg.get('status')})")
        # control: the same stub with a copyable destination is PASS
        obs.write_text(orig)
        rc, out, gates = run(repo, cand, td / "d.json", {"OB_STUB_ALL_RUN": "1"})
        check(gates.get("independent-egress-capture", {}).get("status") == "PASS",
              "control: with the capture retained and every scenario run the row is PASS")
        src = (repo / "build/scripts/candidate-acceptance.sh").read_text()
        check("cp -a" in src and not any("cp -a" in l and "|| true" in l for l in src.splitlines()),
              "the retained-evidence copy no longer ends in `|| true`")

    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks", file=sys.stderr)
        return 1
    print(f"OK: candidate-acceptance exit contract — {CHECKS} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
