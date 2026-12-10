#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""candidate-acceptance.sh: exit contract and report, through the real script.

The script needs a built browser, which no checkout has. So this test builds a
THROWAWAY copy of the parts of the repository the script reads, and replaces
only the things that need a real browser with stubs whose result the test
chooses:

  real   candidate-acceptance.sh, acceptance_report.py, promotion_policy.py,
         verify-release-permissions (run on a synthetic, root-owned archive),
         release/mandatory-gates.json, release/scope-manifest.json, VERSION
  stub   verify_payload.py, the Marionette probe, the egress observer, and the
         `openbook` binary inside the candidate

Everything here is FIXTURE evidence about the acceptance COMMAND. No record it
produces describes a browser, and none is installed-candidate evidence for any
release gate.

Run: python3 tests/release/test_candidate_acceptance.py
"""
from __future__ import annotations

import hashlib
import io
import json
import lzma
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "build" / "scripts"
REPORT = SCRIPTS / "acceptance_report.py"
VERSION = (ROOT / "VERSION").read_text().strip()
ARCHIVE = "openbook-fixture-linux-x64.tar.xz"

checks = 0
failures: list[str] = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        failures.append(msg)


STUB_RC = '''#!/usr/bin/env python3
import os, sys
sys.exit(int(os.environ.get("{var}", "0")))
'''

STUB_PROBE = '''#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
if "--json" in a:
    open(a[a.index("--json") + 1], "w").write(json.dumps({"stub": True}) + "\\n")
print("stub probe")
sys.exit(int(os.environ.get("STUB_PROBE_RC", "0")))
'''

# Writes what the real observer writes (tests/leak/netns_egress_observer.py):
# the deliberate-leak control, a scenario capture and the verdicts. Synthetic
# bytes only; no network is touched.
STUB_OBSERVER = '''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
a = sys.argv[1:]
out = Path(a[a.index("--out") + 1])
tag = os.environ.get("STUB_RUN_TAG", "run")
rc = int(os.environ.get("STUB_EGRESS_RC", "0"))
if os.environ.get("STUB_EGRESS_WRITES", "1") == "1":
    for d in ("negative-control", "first-run"):
        (out / d).mkdir(parents=True, exist_ok=True)
        (out / d / "capture.pcap").write_bytes(b"\\xd4\\xc3\\xb2\\xa1synthetic-" + tag.encode() + d.encode())
        (out / d / "flows.json").write_text(json.dumps([{"tag": tag, "scenario": d}]) + "\\n")
    (out / "first-run" / "verdicts.json").write_text(json.dumps({"tag": tag, "verdict": "PASS" if rc == 0 else "FAIL"}) + "\\n")
    (out / "verdicts.json").write_text(json.dumps({"tag": tag, "scenarios": {
        "negative-control": {"verdict": "PASS", "detected": ["DNS", "TCP", "UDP", "IPv6"]},
        "first-run": {"verdict": "PASS" if rc == 0 else "FAIL"}}}) + "\\n")
print("stub egress observer:", tag)
sys.exit(rc)
'''

FAKE_BROWSER = b'''#!/bin/sh
# Inert stand-in for the browser binary: writes the profile marker the launch
# gate looks for and stays alive. It opens no socket.
while [ $# -gt 0 ]; do [ "$1" = "-profile" ] && { p="$2"; shift; }; shift; done
[ -n "${p:-}" ] && : > "$p/prefs.js"
exec sleep 300
'''


def make_tree(base: Path, *, scope_gates: bool = True) -> Path:
    """A throwaway repository skeleton for candidate-acceptance.sh."""
    tree = base / "repo"
    (tree / "build").mkdir(parents=True)
    shutil.copytree(SCRIPTS, tree / "build" / "scripts",
                    ignore=shutil.ignore_patterns("__pycache__"))
    (tree / "build/scripts/verify_payload.py").write_text(STUB_RC.format(var="STUB_PAYLOAD_RC"))
    (tree / "release").mkdir()
    mandatory = json.loads((ROOT / "release/mandatory-gates.json").read_text())
    scope = json.loads((ROOT / "release/scope-manifest.json").read_text())
    if not scope_gates:
        # A scope with no pre-ship extension gates, and the matching policy —
        # the only way a COMPLETE outcome is reachable without a real harness.
        for comp in scope["preview"]["components"]["included"]:
            comp.pop("acceptance_gates", None)
        mandatory["gates"] = {k: v for k, v in mandatory["gates"].items() if "scope_component" not in v}
    (tree / "release/mandatory-gates.json").write_text(json.dumps(mandatory))
    (tree / "release/scope-manifest.json").write_text(json.dumps(scope))
    shutil.copy(ROOT / "VERSION", tree / "VERSION")
    (tree / "tests/acceptance").mkdir(parents=True)
    (tree / "tests/acceptance/marionette_probe.py").write_text(STUB_PROBE)
    (tree / "tests/acceptance/expect-preview.json").write_text("{}\n")
    (tree / "tests/leak").mkdir(parents=True)
    (tree / "tests/leak/netns_egress_observer.py").write_text(STUB_OBSERVER)
    return tree


def candidate_tar(*, runnable: bool) -> bytes:
    """A root-owned install tree that satisfies the permissions gate. With
    `runnable` the fake browser is executable, so the launch, probe and egress
    gates run (against stubs); without it they are BLOCKED."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tf:
        def add(name, body=None, mode=0o644):
            ti = tarfile.TarInfo(name)
            ti.uname = ti.gname = "root"
            if body is None:
                ti.type, ti.mode = tarfile.DIRTYPE, 0o755
                tf.addfile(ti)
            else:
                ti.mode, ti.size = mode, len(body)
                tf.addfile(ti, io.BytesIO(body))
        for d in ("openbook", "openbook/defaults", "openbook/defaults/pref", "openbook/distribution"):
            add(d)
        add("openbook/application.ini", b"[App]\nVendor=OpenBook\nName=OpenBook\n")
        add("openbook/openbook.cfg", b"// fixture\n")
        add("openbook/defaults/pref/autoconfig.js", b"// fixture\n")
        add("openbook/distribution/policies.json", b"{}\n")
        add("openbook/openbook", FAKE_BROWSER, 0o755 if runnable else 0o644)
    return lzma.compress(raw.getvalue())


def descriptor(sha: str) -> dict:
    return {"manifest_kind": "openbook-package-manifest", "archive": ARCHIVE, "version": VERSION,
            "content_sha256": sha, "classification": "release", "dev_only": False,
            "build_provenance": {"verified": True, "authenticated_signature": True}}


class Run:
    def __init__(self, cp, out: Path, sha: str):
        self.rc, self.stdout, self.stderr, self.out, self.sha = cp.returncode, cp.stdout, cp.stderr, out, sha
        self.doc = json.loads(out.read_text()) if out.is_file() else None
        self.rows = {g["id"]: g for g in self.doc["gates"]} if self.doc else {}

    def statuses(self) -> dict:
        return {k: v["status"] for k, v in self.rows.items()}


def accept(tree: Path, work: Path, *, runnable: bool = False, with_descriptor: bool = True,
           out: Path | None = None, extra: tuple[str, ...] = (), **env) -> Run:
    work.mkdir(parents=True, exist_ok=True)
    cand = work / ARCHIVE
    if not cand.exists():
        cand.write_bytes(candidate_tar(runnable=runnable))
    sha = hashlib.sha256(cand.read_bytes()).hexdigest()
    args = ["bash", str(tree / "build/scripts/candidate-acceptance.sh"), "--candidate", str(cand)]
    if with_descriptor:
        (work / "d.json").write_text(json.dumps(descriptor(sha)))
        args += ["--descriptor", str(work / "d.json")]
    out = out or work / "acceptance.json"
    args += ["--out", str(out), *extra]
    tmpdir = work / "tmp"
    tmpdir.mkdir(exist_ok=True)
    cp = subprocess.run(args, capture_output=True, text=True, timeout=300,
                        env={**os.environ, "TMPDIR": str(tmpdir), **{k: str(v) for k, v in env.items()}})
    return Run(cp, out, sha)


# --------------------------------------------------------------------------
# The exit contract, on acceptance_report.py directly: all four outcomes.
# --------------------------------------------------------------------------
def report_cli(tmp: Path, name: str, statuses: list[str], out: Path | None = None):
    d = tmp / name
    (d / "logs").mkdir(parents=True)
    (d / "logs/x.log").write_text("log\n")
    gates = d / "gates.jsonl"
    gates.write_text("".join(json.dumps({"id": f"gate-{i}", "status": s, "kind": "installed-candidate",
                                         "log": str(d / "logs/x.log"), "candidate_sha256": "a" * 64}) + "\n"
                             for i, s in enumerate(statuses)))
    out = out or d / "report.json"
    cp = subprocess.run([sys.executable, str(REPORT), "--gates", str(gates), "--out", str(out),
                         "--sha256", "a" * 64, "--archive", ARCHIVE, "--logs", str(d / "logs")],
                        capture_output=True, text=True)
    return cp, (json.loads(out.read_text()) if out.is_file() else None)


def exit_contract_unit(tmp: Path) -> None:
    cases = [
        ("complete", ["PASS", "PASS", "PASS"], 0, "COMPLETE"),
        ("failed", ["PASS", "FAIL", "PASS"], 1, "FAILED"),
        ("incomplete", ["PASS", "BLOCKED", "PASS"], 4, "INCOMPLETE"),
        ("mixed", ["FAIL", "BLOCKED", "PASS"], 5, "FAILED+INCOMPLETE"),
        ("all-blocked", ["BLOCKED", "BLOCKED"], 4, "INCOMPLETE"),
        ("unknown-status", ["PASS", "SKIPPED"], 1, "FAILED"),
        ("no-gates", [], 4, "INCOMPLETE"),
    ]
    for name, statuses, want, outcome in cases:
        cp, doc = report_cli(tmp, name, statuses)
        check(cp.returncode == want, f"report exit for {name} {statuses} is {want} (got {cp.returncode})")
        check(doc is not None and doc.get("outcome") == outcome and doc.get("exit_code") == want
              and [g["status"] for g in doc["gates"]] == statuses,
              f"the report is written for the {name} outcome and records it ({outcome})")
    codes = {c[2] for c in cases[:4]}
    check(len(codes) == 4, "complete, failed, incomplete and mixed have four distinct exit codes")
    # The report cannot be written at all: its parent is a regular file.
    (tmp / "plainfile").write_text("x")
    cp, doc = report_cli(tmp, "unwritable-report", ["PASS"], out=tmp / "plainfile" / "report.json")
    check(cp.returncode == 6 and doc is None and "could not be written" in cp.stderr,
          f"an unwritable report is exit 6 with the reason on stderr (got {cp.returncode}: {cp.stderr.strip()[-120:]})")


# --------------------------------------------------------------------------
# The same contract through candidate-acceptance.sh.
# --------------------------------------------------------------------------
def exit_contract_script(tmp: Path) -> None:
    tree = make_tree(tmp / "t1")

    r = accept(tree, tmp / "incomplete")
    st = r.statuses()
    check(r.doc is not None, f"the report exists for a blocked-only run ({r.stderr.strip()[-200:]})")
    check(st.get("release-permissions-invariant") == "PASS" and st.get("package-identity-and-seal") == "PASS"
          and "FAIL" not in st.values() and "BLOCKED" in st.values(),
          f"fixture: nothing failed and something is blocked ({st})")
    check(r.rc == 4, f"candidate-acceptance.sh exits 4 (INCOMPLETE), not 0, when gates are only BLOCKED (got {r.rc})")
    check(r.doc is not None and r.doc.get("outcome") == "INCOMPLETE" and r.doc.get("exit_code") == 4,
          "the report records outcome INCOMPLETE")
    check("INCOMPLETE" in r.stderr and "not a pass" in r.stderr, "the INCOMPLETE verdict is printed on stderr")

    r = accept(tree, tmp / "mixed", STUB_PAYLOAD_RC=1)
    st = r.statuses()
    check(st.get("package-identity-and-seal") == "FAIL" and "BLOCKED" in st.values(),
          f"fixture: one gate failed and others are blocked ({st})")
    check(r.rc == 5, f"candidate-acceptance.sh exits 5 for failed + blocked (got {r.rc})")
    check(r.doc is not None and r.doc.get("outcome") == "FAILED+INCOMPLETE",
          "the report is written for a failed + blocked run and records it")

    cp = subprocess.run(["bash", str(tree / "build/scripts/candidate-acceptance.sh"), "--bogus"],
                        capture_output=True, text=True)
    check(cp.returncode == 2, f"a usage error is still exit 2 (got {cp.returncode})")
    cp = subprocess.run(["bash", str(tree / "build/scripts/candidate-acceptance.sh"), "-h"],
                        capture_output=True, text=True)
    check(cp.returncode == 0 and all(s in cp.stdout for s in ("COMPLETE", "INCOMPLETE", "FAILED and INCOMPLETE")),
          "-h prints the exit contract")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="openbook-acceptance-test-") as td:
        tmp = Path(td)
        exit_contract_unit(tmp)
        exit_contract_script(tmp)
    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
