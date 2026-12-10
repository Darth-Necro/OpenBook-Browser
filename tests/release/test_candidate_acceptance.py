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
    # A clean egress verdict with nothing kept behind it is not acceptable.
    d = tmp / "pass-without-evidence"
    (d / "logs").mkdir(parents=True)
    (d / "gates.jsonl").write_text(json.dumps({"id": "independent-egress-capture", "status": "PASS",
                                               "kind": "installed-candidate", "log": None}) + "\n")
    cp = subprocess.run([sys.executable, str(REPORT), "--gates", str(d / "gates.jsonl"), "--out", str(d / "r.json"),
                         "--sha256", "a" * 64, "--archive", ARCHIVE, "--logs", str(d / "logs"),
                         "--egress", str(d / "no-such-dir")], capture_output=True, text=True)
    ev = json.loads((d / "r.json").read_text())["evidence"]
    check(cp.returncode == 1 and ev["status"] == "INCOMPLETE" and "egress-verdict" in ev["error"]
          and "EVIDENCE INCOMPLETE" in cp.stderr,
          f"an egress PASS with no verdict/capture/control files retained fails the run (rc={cp.returncode}, {ev['status']})")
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


# --------------------------------------------------------------------------
# Evidence retention (synthetic captures from the stub observer).
# --------------------------------------------------------------------------
def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def snapshot(d: Path) -> dict:
    return {str(p.relative_to(d)): sha256_file(p) for p in sorted(d.rglob("*")) if p.is_file()}


def references_resolve(r: Run, label: str) -> None:
    base = r.out.parent
    ev = r.doc["evidence"]
    check(ev["status"] == "RETAINED" and ev["candidate_sha256"] == r.sha and f"/{r.sha}/" in ev["directory"] + "/",
          f"{label}: evidence is RETAINED in a directory bound to the candidate SHA-256 ({ev.get('directory')})")
    bad = [f["path"] for f in ev["files"]
           if os.path.isabs(f["path"]) or not (base / f["path"]).is_file()
           or sha256_file(base / f["path"]) != f["sha256"]]
    check(ev["files"] and not bad, f"{label}: every evidence reference is report-relative, resolves and matches its SHA-256 (bad: {bad})")
    roles = {f["role"] for f in ev["files"]}
    check({"log", "egress-capture", "egress-verdict", "egress-collector-control"} <= roles,
          f"{label}: captures, verdicts, the collector control and the logs are all retained ({sorted(roles)})")
    logs = [g["log"] for g in r.doc["gates"]]
    check(all(l and not os.path.isabs(l) and (base / l).is_file() for l in logs),
          f"{label}: every gate's log reference is report-relative and resolves")
    eg = r.rows["independent-egress-capture"].get("evidence") or []
    check(any(p.endswith("egress/verdicts.json") for p in eg) and any(p.endswith(".pcap") for p in eg)
          and any("/negative-control/" in p for p in eg) and all((base / p).is_file() for p in eg),
          f"{label}: the egress gate names its verdicts, captures and control observation")
    man = json.loads((base / ev["manifest"]).read_text())
    check(man["candidate"]["sha256"] == r.sha and man["run_id"] == ev["run_id"],
          f"{label}: the run directory's MANIFEST.json is bound to the candidate SHA-256")
    check(json.loads((base / ev["report_copy"]).read_text()) == r.doc,
          f"{label}: the run directory holds a copy of its own report")
    left = list((r.out.parent / "tmp").glob("openbook-acceptance.*"))
    check(not left, f"{label}: the work directory was cleaned up ({left})")


def evidence_retention(tmp: Path) -> None:
    tree = make_tree(tmp / "t2")
    w = tmp / "retain"

    # 1. a normal run, with cleanup
    r1 = accept(tree, w, runnable=True, STUB_RUN_TAG="first")
    check(r1.doc is not None and r1.rows["independent-egress-capture"]["status"] == "PASS",
          f"fixture: the stub observer ran and the egress gate is PASS (rc={r1.rc} {r1.stderr.strip()[-200:]})")
    if r1.doc is None:
        return
    references_resolve(r1, "normal run")
    dir1 = w / r1.doc["evidence"]["directory"]
    before = snapshot(dir1)

    # 2. a FAILED rerun of the same candidate must not disturb run 1's evidence
    r2 = accept(tree, w, runnable=True, STUB_RUN_TAG="second", STUB_EGRESS_RC=1)
    check(r2.doc is not None and r2.rows["independent-egress-capture"]["status"] == "FAIL" and r2.rc & 1,
          f"fixture: the rerun failed (rc={r2.rc})")
    dir2 = w / r2.doc["evidence"]["directory"]
    check(dir2 != dir1 and dir2.is_dir(), "failed rerun: its evidence went to a NEW run directory")
    check(snapshot(dir1) == before, "failed rerun: the previous run's evidence is byte-for-byte intact")
    old_report = json.loads((dir1 / "acceptance.json").read_text())
    old_verdict = json.loads((dir1 / "egress/verdicts.json").read_text())
    check(old_report == r1.doc and old_verdict.get("tag") == "first"
          and {g["id"]: g["status"] for g in old_report["gates"]}["independent-egress-capture"] == "PASS",
          "failed rerun: the previous run's report and verdicts are still readable and still say PASS for run 1")
    check(json.loads((dir2 / "egress/verdicts.json").read_text()).get("tag") == "second",
          "failed rerun: the failing run's own verdicts are retained too")


def unwritable_destination(tmp: Path) -> None:
    tree = make_tree(tmp / "t3")
    w = tmp / "unwritable"
    w.mkdir()
    # Running as root ignores mode bits, so the destination is made unusable by
    # putting a regular file where the evidence directory has to go.
    (w / (ARCHIVE + ".acceptance-evidence")).write_text("not a directory\n")
    r = accept(tree, w)
    ev = r.doc["evidence"] if r.doc else {}
    check(r.doc is not None, "unwritable evidence destination: the report is still written")
    check(ev.get("status") == "NOT-RETAINED" and "could not copy the evidence" in ev.get("error", ""),
          f"unwritable evidence destination: the report says so ({ev.get('status')}: {ev.get('error')})")
    check(r.rc == 5 and r.doc and r.doc.get("exit_code") == 5 and r.doc.get("outcome") == "FAILED+INCOMPLETE",
          f"unwritable evidence destination: the exit status carries the failure (rc={r.rc}; 4 without it)")
    check("EVIDENCE NOT RETAINED" in r.stderr, "unwritable evidence destination: the failure is printed on stderr")
    check(all(g.get("log") is None and g.get("log_not_retained") for g in (r.doc or {}).get("gates", [{}])),
          "unwritable evidence destination: no gate is left pointing at a removed work directory")
    # …and promotion refuses that report for this reason, by name.
    (w / "approved.gpg").write_bytes(b"")
    cp = subprocess.run(
        ["bash", str(SCRIPTS / "promote.sh"), "--candidate", str(w / ARCHIVE), "--descriptor", str(w / "d.json"),
         "--evidence", str(r.out), "--approved-keyring", str(w / "approved.gpg"),
         "--signing-key", "A" * 40, "--dry-run"], capture_output=True, text=True)
    check(cp.returncode == 1 and "evidence was not retained" in cp.stderr,
          f"promote.sh refuses a report whose evidence was not retained (rc={cp.returncode})")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="openbook-acceptance-test-") as td:
        tmp = Path(td)
        # The cases that launch the fake browser wait out the launch gate's 30 s
        # each, so they run beside the quick ones.
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            slow = [pool.submit(evidence_retention, tmp)]
            exit_contract_unit(tmp)
            exit_contract_script(tmp)
            unwritable_destination(tmp)
            for f in slow:
                f.result()
    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
