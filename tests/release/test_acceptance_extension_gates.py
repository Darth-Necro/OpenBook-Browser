#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""candidate-acceptance.sh: the shipped extensions' pre-ship gates, per-run evidence
retention, and the packaged-tree payload check (ADR-0057).

Runs the real script in the mini repository of test_candidate_acceptance.py (real
build/scripts, stubbed browser parts). Nothing here starts a browser or a container:
the extension harnesses are either scripted stubs that write REAL verdict documents
through tests/acceptance/gate_common.py, or the real harnesses with the container
runtime shadowed by a `docker` that refuses, which is the BLOCKED path.

  * both gates the scope manifest names are ALWAYS rows: BLOCKED with the reason
    when there is no harness, no browser, or a prerequisite is missing; never absent;
  * a row is PASS only when the harness exited 0 AND its verdict and result-contract
    documents say PASS for this candidate with nothing blocked or unreported;
  * every run keeps its evidence in its own directory, never deleting an earlier
    run's, with report-relative log paths; a failed copy leaves no PASS and no exit 0;
  * the packaged tree is not compared with the build-output seal, and the
    attestation's identity is still enforced.

This is FIXTURE evidence about the wiring. It is not installed-candidate evidence.

Run: python3 tests/release/test_acceptance_extension_gates.py
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import test_candidate_acceptance as base  # noqa: E402

CHECKS = 0
FAILURES: list = []
GATES = ("proxy-live-leak-capture", "ai-provider-integration")
HARNESS = {"proxy-live-leak-capture": "proxy_leak_gate.py", "ai-provider-integration": "ai_provider_gate.py"}

STUB = '''import argparse, os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import gate_common as gc
GATE = "@GATE@"
ap = argparse.ArgumentParser()
for o in ("--binary", "--out", "--candidate-sha256"):
    ap.add_argument(o)
a = ap.parse_args()
out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
mode = os.environ.get("OB_STUB_EXT", "pass")
(out / "capture.pcap").write_bytes(b"PCAPBYTES-" + GATE.encode())
if mode == "crash":
    sys.exit(9)
if mode == "silent0":
    sys.exit(0)
subs = [gc.sub("a", "PASS", "held"), gc.sub("b", "PASS", "held")]
doc = {"gate": GATE, "candidate_sha256": a.candidate_sha256, "harness": "stub", "subchecks": subs}
required = ("a", "b")
if mode == "blocked":
    doc["subchecks"] = []
    doc["blocked_reason"] = ("prerequisite(s) missing: a container runtime for the watched namespace "
                             "(docker daemon not reachable)")
if mode in ("fail", "lie0"):
    subs[1] = gc.sub("b", "FAIL", "a packet left the namespace")
if mode == "wrongsha":
    doc["candidate_sha256"] = "cd" * 32
if mode == "othergate":
    doc["gate"] = "some-other-gate"
if mode == "unreported":
    required = ("a", "b", "c")
rc = gc.emit(GATE, out, doc, required)
sys.exit(0 if mode == "lie0" else rc)
'''


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        FAILURES.append(msg)


def run(repo: Path, cand: Path, out: Path, *extra: str, env_extra: dict | None = None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("OPENBOOK_")}
    env.update(env_extra or {})
    cp = subprocess.run(["bash", str(repo / "build/scripts/candidate-acceptance.sh"), "--candidate", str(cand),
                         "--out", str(out), *extra], capture_output=True, text=True, env=env, timeout=600)
    doc = json.loads(out.read_text()) if out.is_file() else {}
    return cp.returncode, cp.stdout + cp.stderr, doc, {g["id"]: g for g in doc.get("gates", [])}


def install_stubs(repo: Path) -> None:
    acc = repo / "tests/acceptance"
    shutil.copy(ROOT / "tests/acceptance/gate_common.py", acc / "gate_common.py")
    shutil.copytree(ROOT / "tests/lib", repo / "tests/lib", ignore=shutil.ignore_patterns("__pycache__"), dirs_exist_ok=True)
    for gid, name in HARNESS.items():
        (acc / name).write_text(STUB.replace("@GATE@", gid))


def install_real_harnesses(repo: Path) -> None:
    acc = repo / "tests/acceptance"
    for name in ("gate_common.py", "observed_browser.py", "local_fixtures.py", "proxy_leak_gate.py",
                 "ai_provider_gate.py"):
        shutil.copy(ROOT / "tests/acceptance" / name, acc / name)
    # the real Marionette client (the mini repo's probe is a stub that exits 3)
    shutil.copy(ROOT / "tests/acceptance/marionette_probe.py", acc / "marionette_probe_real.py")
    probe = (acc / "marionette_probe.py").read_text()
    (acc / "marionette_probe.py").write_text(
        "import sys\nif __name__ == '__main__':\n    sys.exit(3)\nfrom marionette_probe_real import *  # noqa\n"
        "from marionette_probe_real import AUTOMATION_PREF, Marionette, MarionetteError  # noqa\n")
    assert "sys.exit(3)" in probe
    shutil.copytree(ROOT / "tests/leak/capture", repo / "tests/leak/capture", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(ROOT / "tests/lib", repo / "tests/lib", ignore=shutil.ignore_patterns("__pycache__"), dirs_exist_ok=True)
    shutil.copy(ROOT / "release/egress-policy.json", repo / "release/egress-policy.json")


def gate_rows(td: Path) -> None:
    print("\n== the scope's extension gates are always rows")
    repo = base.mini_repo(td / "norows")
    cand = base.candidate(td)
    sha = hashlib.sha256(cand.read_bytes()).hexdigest()
    rc, out, doc, g = run(repo, cand, td / "none.json")
    for gid in GATES:
        row = g.get(gid, {})
        check(row.get("status") == "BLOCKED" and row.get("kind") == "installed-candidate"
              and "no installed-candidate harness" in row.get("command", "") and row.get("candidate_sha256") == sha,
              f"{gid}: with no harness in the checkout the row is BLOCKED and says so, bound to the candidate "
              f"(got {row.get('status')})")
    check(rc in (1, 77), f"with the extension gates blocked the acceptance never exits 0 ({rc})")

    install_stubs(repo)
    rc, out, doc, g = run(repo, cand, td / "pass.json", env_extra={"OB_STUB_EXT": "pass"})
    for gid in GATES:
        row = g.get(gid, {})
        check(row.get("status") == "PASS" and row.get("kind") == "installed-candidate" and row.get("exit_code") == 0
              and row.get("subchecks") == {"PASS": ["a", "b"]} and len(row.get("evidence_tree_sha256", "")) == 64,
              f"{gid}: harness exit 0 with a PASS verdict and contract for this candidate -> PASS, sub-checks and "
              f"evidence tree hash on the row (got {row.get('status')})")
        kept = td / (doc.get("evidence_retention", {}).get("run_dir") or "missing") / f"{gid}-evidence"
        check((kept / "capture.pcap").is_file() and (kept / "verdict.json").is_file()
              and (kept / "result-contract.json").is_file(),
              f"{gid}: the capture, verdict and result contract are kept with this run's evidence")

    def expect(mode, status, needle, label, exit_code=None):
        rc, out, doc, g = run(repo, cand, td / f"{mode}.json", env_extra={"OB_STUB_EXT": mode})
        for gid in GATES:
            row = g.get(gid, {})
            blob = json.dumps(row)
            check(row.get("status") == status and needle in blob, f"{gid}: {label} -> {status} (got {row.get('status')})")
        if exit_code is not None:
            check(rc == exit_code, f"{label}: the acceptance exits {exit_code} ({rc})")

    expect("blocked", "BLOCKED", "docker daemon not reachable",
           "a harness that could not run (exit 77) names the exact prerequisite")
    expect("fail", "FAIL", "failed sub-checks: b", "a failed sub-check (exit 1)", exit_code=1)
    expect("crash", "FAIL", "the harness itself failed", "a harness that crashes (exit 9, no verdict)", exit_code=1)
    expect("silent0", "BLOCKED", "do not establish a PASS", "exit 0 with NO verdict document is not a pass")
    expect("wrongsha", "BLOCKED", "different candidate hash", "exit 0 with a verdict for ANOTHER artifact is not a pass")
    expect("othergate", "BLOCKED", "is for gate", "exit 0 with a verdict for another gate is not a pass")
    expect("lie0", "BLOCKED", "does not match the harness exit status", "exit 0 contradicted by a FAIL verdict is not a pass")
    expect("unreported", "BLOCKED", "c (never reported)", "a required sub-check that never reported blocks the gate")

    # the evidence cannot be retained: the harness replaces the destination with a file
    for name in HARNESS.values():
        f = repo / "tests/acceptance" / name
        f.write_text(f.read_text().replace(
            "rc = gc.emit(GATE, out, doc, required)",
            "rc = gc.emit(GATE, out, doc, required)\n"
            "open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(a.out))), 'logs', GATE + '-evidence'), 'w').write('x')"))
    rc, out, doc, g = run(repo, cand, td / "nokeep.json", env_extra={"OB_STUB_EXT": "pass"})
    for gid in GATES:
        check(g.get(gid, {}).get("status") == "BLOCKED" and "could not be retained" in json.dumps(g.get(gid, {})),
              f"{gid}: harness exit 0 but its evidence could not be retained -> BLOCKED, never PASS")

    # no browser binary: the harness is not started
    install_stubs(repo)
    import io, tarfile
    nobrowser = td / "nobrowser-162.0-1-linux-x64.tar.xz"
    with tarfile.open(nobrowser, "w:xz") as tf:
        for name, data in (("firefox/application.ini", b"[App]\nName=OpenBook\n"), ("firefox/openbook", b"x")):
            ti = tarfile.TarInfo(name); ti.size = len(data); ti.mode = 0o644; ti.uid = ti.gid = 0
            tf.addfile(ti, io.BytesIO(data))
    rc, out, doc, g = run(repo, nobrowser, td / "nb.json", env_extra={"OB_STUB_EXT": "pass"})
    for gid in GATES:
        check(g.get(gid, {}).get("status") == "BLOCKED" and "no browser binary" in g.get(gid, {}).get("command", ""),
              f"{gid}: a candidate with no executable browser -> BLOCKED (the harness is not started)")


def real_harness_blocked(td: Path) -> None:
    print("\n== the real harnesses, with the container runtime refusing")
    repo = base.mini_repo(td / "real")
    install_real_harnesses(repo)
    cand = base.candidate(td / "real")
    fake = td / "fakebin"; fake.mkdir()
    (fake / "docker").write_text("#!/bin/sh\necho 'Cannot connect to the Docker daemon (test shadow)' >&2\nexit 1\n")
    (fake / "docker").chmod(0o755)
    rc, out, doc, g = run(repo, cand, td / "real.json", env_extra={"PATH": f"{fake}:{os.environ['PATH']}"})
    for gid in GATES:
        row = g.get(gid, {})
        check(row.get("status") == "BLOCKED" and row.get("exit_code") == 77
              and "a container runtime for the watched namespace" in row.get("command", ""),
              f"{gid}: the real harness without a usable container runtime -> BLOCKED with that prerequisite "
              f"(got {row.get('status')}: {row.get('command', '')[:120]})")
        kept = td / (doc.get("evidence_retention", {}).get("run_dir") or "missing") / f"{gid}-evidence"
        contract = json.loads((kept / "result-contract.json").read_text()) if (kept / "result-contract.json").is_file() else {}
        st = {c["id"]: c["status"] for c in contract.get("controls", [])}
        check(st and set(st.values()) == {"BLOCKED"} and "capture-validity" in st,
              f"{gid}: every required sub-check is in the kept result contract as BLOCKED ({len(st)} controls)")
    check(rc in (1, 77), f"the acceptance never exits 0 ({rc})")


def retention(td: Path) -> None:
    print("\n== per-run evidence retention")
    repo = base.mini_repo(td / "ret")
    install_stubs(repo)
    cand = base.candidate(td / "ret")
    out = td / "ret" / "ev.json"
    rc1, _, d1, g1 = run(repo, cand, out, env_extra={"OB_STUB_EXT": "pass"})
    first = (td / "ret" / d1["evidence_retention"]["run_dir"]) if d1.get("evidence_retention", {}).get("run_dir") else None
    check(first is not None and first.is_dir() and first.parent.name == f"{cand.name}.acceptance-logs",
          "the run's evidence is in its own directory under <archive>.acceptance-logs/")
    if first is None:
        return
    before = {str(p.relative_to(first)): hashlib.sha256(p.read_bytes()).hexdigest() for p in first.rglob("*") if p.is_file()}
    logs_ok = all(g.get("log") and not os.path.isabs(g["log"]) and (out.parent / g["log"]).is_file() for g in g1.values())
    check(logs_ok, "every row names its log RELATIVE to the report, and the file exists there")
    moved = td / "moved"; moved.mkdir()
    shutil.copy(out, moved / "ev.json"); shutil.copytree(first.parent, moved / first.parent.name)
    check(all((moved / g["log"]).is_file() for g in g1.values() if g.get("log")),
          "the report and its evidence can be moved together and the references still resolve")

    rc2, _, d2, g2 = run(repo, cand, out, env_extra={"OB_STUB_EXT": "fail"})
    second = td / "ret" / (d2.get("evidence_retention", {}).get("run_dir") or "missing")
    after = {str(p.relative_to(first)): hashlib.sha256(p.read_bytes()).hexdigest() for p in first.rglob("*") if p.is_file()}
    check(second != first and second.is_dir(), "a second run gets a directory of its own")
    check(before and after == before, "the first run's evidence is byte-identical after the second run "
                                      "(it used to be deleted before the new copy)")
    vfile = "proxy-live-leak-capture-evidence/verdict.json"
    check((first / vfile).is_file() and (second / vfile).is_file()
          and json.loads((first / vfile).read_text())["status"] == "PASS"
          and json.loads((second / vfile).read_text())["status"] == "FAIL",
          "each run's verdict is the one that run produced")

    # the copy fails: <archive>.acceptance-logs is a FILE in a fresh output directory
    bad = td / "ret-bad"; bad.mkdir()
    (bad / f"{cand.name}.acceptance-logs").write_text("not a directory")
    # make the two source-level gates pass so PASS rows exist to be downgraded
    (repo / "build/scripts/verify-release-permissions.sh").write_text("#!/usr/bin/env bash\nexit 0\n")
    rc3, text, d3, g3 = run(repo, cand, bad / "ev.json", env_extra={"OB_STUB_EXT": "pass", "OB_STUB_ALL_RUN": "1"})
    check(d3.get("evidence_retention", {}).get("retained") is False and d3.get("evidence_retention", {}).get("reason"),
          "a failed copy is recorded in the report (evidence_retention.retained false, with the reason)")
    check(g3 and not any(g["status"] == "PASS" for g in g3.values()) and rc3 != 0,
          f"with nothing retained no row stays PASS and the exit status is not 0 ({rc3})")
    check("EVIDENCE NOT RETAINED" in text, "the failure is printed, not swallowed")
    check(any("could not be retained" in g.get("command", "") for g in g3.values()),
          "the downgraded rows say why")
    rc4, _, d4, g4 = run(repo, cand, td / "ret" / "ev-ok.json", env_extra={"OB_STUB_EXT": "pass", "OB_STUB_ALL_RUN": "1"})
    check(any(g["status"] == "PASS" for g in g4.values()),
          "control: the same run with a writable evidence directory keeps its PASS rows")


def packaged_tree(td: Path) -> None:
    print("\n== the packaged tree is not compared with the build-output seal")
    import test_promotion as tp
    import deb_fixture
    for tool in ("gpg", "gpgv"):
        if not shutil.which(tool):
            print(f"  BLOCKED: {tool} unavailable; the attestation cases did not run (not a pass)")
            FAILURES.append(f"{tool} unavailable")
            return
    repo = base.mini_repo(td / "pk")
    d = td / "pk"
    (d / "att").mkdir()
    att = tp.make_attestation(d / "att")
    chain = deb_fixture.make_chain(d / "chain", att) if shutil.which("dpkg-deb") else None
    if chain is None:
        print("  BLOCKED: dpkg-deb unavailable; the signed archive fixture could not be built (not a pass)")
        FAILURES.append("dpkg-deb unavailable")
        return
    # verify_payload judges a real Gecko payload; the fixture is inert, so it is stubbed (as in
    # test_candidate_acceptance.py) - and the stub records how it was called.
    argv_log = d / "payload-argv.txt"
    (repo / "build/scripts/verify_payload.py").write_text(
        f"import sys\nopen({str(argv_log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\nsys.exit(0)\n")
    arc = chain["archive"]
    sha = hashlib.sha256(arc.read_bytes()).hexdigest()

    def accept(version: str, label: str):
        (repo / "VERSION").write_text(version + "\n")
        desc = tp.good_descriptor(sha)
        desc["build_provenance"]["attestation_sha256"] = att["sha"]
        desc["build_provenance"]["package_inventory_sha256"] = chain["inventory_sha"]
        desc["version"] = version
        desc["archive"] = arc.name
        (d / f"{label}.desc.json").write_text(json.dumps(desc))
        return run(repo, arc, d / f"{label}.ev.json", "--descriptor", str(d / f"{label}.desc.json"),
                   "--provenance", str(att["path"]), "--package-inventory", str(chain["inventory"]),
                   "--approved-key", att["fpr"], "--approved-keyring", str(att["keyring"]))

    rc, out, doc, g = accept("156.0-1", "honest")
    row = g.get("package-identity-and-seal", {})
    check(row.get("status") == "PASS", f"positive control: the honest archive with its attestation and signed seal "
                                       f"passes package-identity-and-seal (got {row.get('status')})")
    calls = argv_log.read_text() if argv_log.is_file() else ""
    check(calls and "--build-provenance" not in calls and "--root" in calls,
          "verify_payload.py is run on the unpacked tree WITHOUT the build attestation (it would compare the "
          "packaged tree with the build-output seal)")
    rc, out, doc, g = accept("157.0-1", "otherversion")
    row = g.get("package-identity-and-seal", {})
    log = (d / row["log"]).read_text() if row.get("log") and (d / row["log"]).is_file() else ""
    check(row.get("status") == "FAIL" and "openbook_build" in log,
          f"an attestation of ANOTHER version still FAILS the gate: the identity check moved, it was not dropped "
          f"(got {row.get('status')})")
    # a release-grade gap in the attestation is still refused
    (d / "att2").mkdir()
    weak = tp.make_attestation(d / "att2", mutate=lambda p: p.update(builder=""))
    chain2 = deb_fixture.make_chain(d / "chain2", weak)
    sha2 = hashlib.sha256(chain2["archive"].read_bytes()).hexdigest()
    (repo / "VERSION").write_text("156.0-1\n")
    desc = tp.good_descriptor(sha2)
    desc["build_provenance"]["attestation_sha256"] = weak["sha"]
    desc["build_provenance"]["package_inventory_sha256"] = chain2["inventory_sha"]
    desc["version"] = "156.0-1"; desc["archive"] = chain2["archive"].name
    (d / "weak.desc.json").write_text(json.dumps(desc))
    rc, out, doc, g = run(repo, chain2["archive"], d / "weak.ev.json", "--descriptor", str(d / "weak.desc.json"),
                          "--provenance", str(weak["path"]), "--package-inventory", str(chain2["inventory"]),
                          "--approved-key", weak["fpr"], "--approved-keyring", str(weak["keyring"]))
    row = g.get("package-identity-and-seal", {})
    log = (d / row["log"]).read_text() if row.get("log") and (d / row["log"]).is_file() else ""
    check(row.get("status") == "FAIL" and "not release-grade" in log,
          f"an attestation that is not release-grade (no builder) still FAILS the gate (got {row.get('status')})")
    src = (ROOT / "build/scripts/candidate-acceptance.sh").read_text()
    check("--build-provenance \"$PROVENANCE\"" not in src.split("verify_payload.py\" --root \"$INSTALL_ROOT\"")[1].split(">\"$LOGS/payload.log\"")[0],
          "the script's verify_payload.py invocation carries no --build-provenance")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="ob-acc-ext-") as tdname:
        td = Path(tdname)
        for fn in (gate_rows, real_harness_blocked, retention, packaged_tree):
            sub = td / fn.__name__
            sub.mkdir()
            fn(sub)
    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks", file=sys.stderr)
        return 1
    print(f"\nOK: acceptance extension gates, retention and packaged-tree payload check - {CHECKS} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
