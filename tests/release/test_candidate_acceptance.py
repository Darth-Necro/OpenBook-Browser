#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""candidate-acceptance.sh gate producers (F3, F2, M4).

Runs the real script over an inert candidate inside a MINI REPOSITORY that holds
the real build/scripts but stubs the parts that need a browser or docker (the
Marionette probe and the egress observer), so only the script's own gate logic is
under test:

  * the update gate is emitted under the single id signed-update-n-to-n1 and is
    BLOCKED unless a rehearsal record bound to THIS candidate is supplied;
  * package-identity-and-seal is BLOCKED (not PASS) when the attestation was not
    re-verified, even though the descriptor says it was;
  * the egress capture is KEPT next to the evidence, hashed into the row, and the
    scenarios the observer did not run are recorded on the row.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
checks = 0
failures: list[str] = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        failures.append(msg)


def mini_repo(base: Path) -> Path:
    repo = base / "repo"
    shutil.copytree(ROOT / "build" / "scripts", repo / "build" / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
    for rel in ("VERSION", "release/scope-manifest.json"):
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, repo / rel)
    (repo / "tests/acceptance").mkdir(parents=True)
    (repo / "tests/acceptance/expect-preview.json").write_text("{}")
    probe = repo / "tests/acceptance/marionette_probe.py"
    probe.write_text("import sys\nsys.exit(3)\n"); probe.chmod(0o755)
    (repo / "tests/leak").mkdir(parents=True)
    obs = repo / "tests/leak/netns_egress_observer.py"
    obs.write_text('''import argparse, json, os, sys
ap = argparse.ArgumentParser(); ap.add_argument("--out"); a = ap.parse_args()
os.makedirs(os.path.join(a.out, "first-launch-idle"), exist_ok=True)
open(os.path.join(a.out, "first-launch-idle", "capture.pcap"), "wb").write(b"PCAPBYTES")
json.dump({"verdict": "PASS", "scenarios": {"first-launch-idle": {"verdict": "PASS"}},
           "not_run": ([] if os.environ.get("OB_STUB_ALL_RUN") else [{"id": "proxy-fail-closed"}, {"id": "webrtc"}])}, open(os.path.join(a.out, "verdicts.json"), "w"))
''')
    obs.chmod(0o755)
    return repo


def candidate(base: Path) -> Path:
    arc = base / "openbook-162.0-1-linux-x64.tar.xz"
    with tarfile.open(arc, "w:xz") as tf:
        def add(name, data=b"", mode=0o644, d=False):
            ti = tarfile.TarInfo(name); ti.uid = ti.gid = 0
            if d:
                ti.type = tarfile.DIRTYPE; ti.mode = 0o755; tf.addfile(ti)
            else:
                ti.size = len(data); ti.mode = mode; tf.addfile(ti, io.BytesIO(data))
        add("firefox", d=True)
        add("firefox/application.ini", b"[App]\nName=OpenBook\n")
        add("firefox/openbook", b"\x7fELF-not-runnable", mode=0o755)
        add("firefox/openbook.cfg", b"//\n")
    return arc


def run(repo: Path, cand: Path, out: Path, *extra: str) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("OPENBOOK_")}
    cp = subprocess.run(["bash", str(repo / "build/scripts/candidate-acceptance.sh"), "--candidate", str(cand),
                         "--out", str(out), *extra], capture_output=True, text=True, env=env, timeout=300)
    if not out.is_file():
        print(cp.stdout, cp.stderr)
        return {}
    return {g["id"]: g for g in json.loads(out.read_text())["gates"]}


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="ob-acc-") as td:
        base = Path(td)
        repo = mini_repo(base)
        cand = candidate(base)
        sha = hashlib.sha256(cand.read_bytes()).hexdigest()
        gates = run(repo, cand, base / "ev.json")
        check(bool(gates), "the acceptance script produced an evidence document")
        if not gates:
            return 1
        ids = list(gates)
        check("signed-update-n-to-n1" in ids and not any("n-to-n1" in i and i != "signed-update-n-to-n1" for i in ids),
              "the update gate is emitted under the single id signed-update-n-to-n1")
        check(gates["signed-update-n-to-n1"]["status"] == "BLOCKED", "the update gate is BLOCKED without a rehearsal")

        # a rehearsal record that does not bind THIS candidate / lacks its log stays BLOCKED
        rdir = base / "reh"; rdir.mkdir()
        log = rdir / "reh.log"; log.write_text("apt-get upgrade ok\n")
        good = {"manifest_kind": "openbook-update-rehearsal", "status": "PASS",
                "from": {"version": "162.0-1", "sha256": "11" * 32}, "to": {"version": "162.0-2", "sha256": sha},
                "schema_version": 2, "blocked_reasons": [],
                **{k: True for k in ("repo_signatures_verified", "repo_is_dev_unpromotable", "versions_ordered",
                                     "installed_n_from_staging", "upgraded_over_signed_channel", "unsigned_package_refused",
                                     "wrong_key_refused", "tampered_package_refused", "downgrade_refused",
                                     "installed_files_match_package", "profile_preserved", "extension_state_preserved",
                                     "protection_state_preserved", "restart_probe_passed", "interrupted_upgrade_recovered")},
                "log": "reh.log", "log_sha256": hashlib.sha256(log.read_bytes()).hexdigest()}
        for label, mut in (("a different candidate", lambda d: d["to"].update(sha256="22" * 32)),
                           ("an unsigned package that was not refused", lambda d: d.update(unsigned_package_refused=False)),
                           ("a tampered log", lambda d: d.update(log_sha256="0" * 64)),
                           ("no from-build", lambda d: d.pop("from")),
                           ("no profile-preservation observation", lambda d: d.update(profile_preserved=None)),
                           ("no restart probe pass", lambda d: d.pop("restart_probe_passed")),
                           ("a pre-v2 schema", lambda d: d.update(schema_version=1))):
            d = json.loads(json.dumps(good)); mut(d)
            (rdir / "r.json").write_text(json.dumps(d))
            g = run(repo, cand, base / "ev2.json", "--update-rehearsal", str(rdir / "r.json"))
            check(g.get("signed-update-n-to-n1", {}).get("status") == "BLOCKED",
                  f"a rehearsal record with {label} does NOT unblock the update gate")
        # positive control for the partial-run rule: every scenario run -> the row IS PASS
        os.environ["OB_STUB_ALL_RUN"] = "1"
        try:
            g_all = run(repo, cand, base / "ev_allrun.json")
        finally:
            os.environ.pop("OB_STUB_ALL_RUN", None)
        check(g_all.get("independent-egress-capture", {}).get("status") == "PASS",
              f"positive control: observer exit 0 with NO scenarios left unrun -> PASS (got {g_all.get('independent-egress-capture', {}).get('status')})")
        (rdir / "r.json").write_text(json.dumps(good))
        g = run(repo, cand, base / "ev3.json", "--update-rehearsal", str(rdir / "r.json"))
        check(g.get("signed-update-n-to-n1", {}).get("status") == "PASS",
              "a complete rehearsal record bound to this candidate yields PASS under the same id")

        # egress evidence is kept and the not-run scenarios are recorded
        eg = g.get("independent-egress-capture", {})
        check(eg.get("status") == "BLOCKED", f"stubbed observer exit 0 with scenarios NOT run -> row BLOCKED, never PASS (got {eg.get('status')})")
        check(eg.get("scenarios_not_run") == ["proxy-fail-closed", "webrtc"],
              f"the scenarios that were NOT run are recorded on the row ({eg.get('scenarios_not_run')})")
        check(len(eg.get("evidence_tree_sha256", "")) == 64 and eg.get("evidence_files", 0) >= 2,
              "the capture's tree hash and file count are recorded on the row")
        kept = base / "ev3.json"
        kept_dir = base / f"{cand.name}.acceptance-logs" / "egress-evidence"
        check((kept_dir / "first-launch-idle" / "capture.pcap").is_file(),
              "the capture itself survives the run (it used to be deleted with the work directory)")

        # the descriptor's own claims are not re-verification
        desc = base / "desc.json"
        desc.write_text(json.dumps({"content_sha256": sha, "archive": cand.name, "version": (ROOT / "VERSION").read_text().strip(),
                                    "build_provenance": {"verified": True, "authenticated_signature": True}}))
        g = run(repo, cand, base / "ev4.json", "--descriptor", str(desc))
        pid = g.get("package-identity-and-seal", {})
        check(pid.get("status") != "PASS", f"a descriptor that merely claims authentication is not a PASS (got {pid.get('status')})")
    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
