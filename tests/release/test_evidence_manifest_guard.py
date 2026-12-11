#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Guard against hand-flipping release/evidence-manifest.json rows (stream D3, review4 s.5).

The committed manifest is read by promote.sh and several docs. Its PASS rows used to
be hand-written text: a result such as "61 checks" went stale (the suite had 77), a
row could be flipped to PASS and every other test stayed green. This guard

  * RE-RUNS the command of every PASS unit / fixture-integration row (a single
    `python3 tests/...py`), requires exit 0, and recomputes the check counts from the
    runner's actual output, rejecting a stored count that disagrees;
  * rejects a PASS installed-candidate / native / reproducibility / signing row unless
    it carries the hash of THE candidate recorded in the manifest and a hashed result
    log, and the candidate is not marked stale for the current pin;
  * rejects a PASS component-gates row not produced by release-gate.sh (it needs a
    results list with a log hash per check and the candidate hash);
  * accepts non-PASS rows only with a status from the documented vocabulary.

`--refresh` rewrites stored counts from real runs (it never changes a status).
Run: python3 tests/release/test_evidence_manifest_guard.py [--refresh]
"""
from __future__ import annotations

import concurrent.futures
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "release" / "evidence-manifest.json"
CHECKS = 0
FAILURES: list = []
HEX64 = re.compile(r"^[0-9a-f]{64}$")
COUNT = re.compile(r"(\d+) (?:checks?|mutations)\b")
STATUSES = ("PASS", "FAIL", "BLOCKED", "NOT_RUN")


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append(msg)
        print(f"  FAIL: {msg}", file=sys.stderr)


def script_of(command: str):
    m = re.fullmatch(r"python3 (tests/\S+\.py)", command or "")
    return m.group(1) if m else None


def run_script(rel: str) -> tuple:
    r = subprocess.run([sys.executable, str(ROOT / rel)], capture_output=True, text=True, timeout=600, cwd=str(ROOT))
    return r.returncode, r.stdout + r.stderr


def counts_in(text: str) -> set:
    return {int(n) for n in COUNT.findall(text or "")}


def analyse(doc: dict, run=run_script, unverified=None) -> list:
    """Every problem with the manifest's rows. `run(script) -> (exit code, output)`.
    A PASS row whose script exits 77 here (a missing prerequisite on THIS host) cannot
    be re-verified: it is appended to `unverified`, and the guard then exits 77, which
    is not a pass."""
    problems = []
    unverified = unverified if unverified is not None else []
    cand = (doc.get("candidate") or {})
    cand_sha = (cand.get("sha256") or "").lower()
    seen = set()
    todo = []
    for g in doc.get("gates", []):
        gid, st, kind = g.get("id"), g.get("status"), g.get("kind")
        if gid in seen:
            problems.append(f"{gid}: duplicated row")
        seen.add(gid)
        if st not in STATUSES:
            problems.append(f"{gid}: status {st!r} is not one of {STATUSES}")
            continue
        if st != "PASS":
            continue
        if gid == "component-gates":
            rs = g.get("results") or []
            if g.get("generated_by") != "release-gate.sh" or not rs:
                problems.append(f"{gid}: a PASS needs the row release-gate.sh --evidence-out wrote (generated_by + results)")
            elif not all(r.get("status") == "PASS" and HEX64.match(r.get("log_sha256") or "") for r in rs):
                problems.append(f"{gid}: every result needs status PASS and a log_sha256")
            if (g.get("candidate_sha256") or "").lower() != cand_sha or not cand_sha:
                problems.append(f"{gid}: PASS without the candidate hash of THE candidate")
            continue
        if kind in ("unit", "fixture-integration"):
            script = script_of(g.get("command"))
            if script is None:
                problems.append(f"{gid}: a PASS {kind} row must name one re-runnable `python3 tests/...py` command, got {g.get('command')!r}")
            else:
                todo.append((g, script))
            continue
        # installed-candidate / native / reproducibility / signing
        if (g.get("candidate_sha256") or "").lower() != cand_sha or not cand_sha:
            problems.append(f"{gid}: PASS {kind} without the hash of THE candidate (row {g.get('candidate_sha256')!r}, manifest {cand_sha!r})")
        if cand.get("stale_for_current_pin"):
            problems.append(f"{gid}: PASS {kind} against a candidate marked stale for the current pin")
        if not HEX64.match((g.get("log_sha256") or "").lower()):
            problems.append(f"{gid}: PASS {kind} with no hashed result log (log_sha256)")
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
        results = list(ex.map(lambda gs: run(gs[1]), todo))
    for (g, script), (rc, out) in zip(todo, results):
        gid = g["id"]
        if rc == 77:
            unverified.append(f"{gid}: {script} exits 77 here (a prerequisite is missing), so its PASS cannot be re-verified")
            continue
        if rc != 0:
            problems.append(f"{gid}: PASS but {script} now exits {rc}")
            continue
        stored = counts_in(g.get("result", ""))
        actual = counts_in(out)
        # Every count the runner reports must be listed in the stored text. A suite whose count depends on
        # privilege (the root-only uid-drop checks) lists both values, e.g. "206 checks (208 as root)".
        if stored and not actual <= stored:
            problems.append(f"{gid}: stored result says {sorted(stored)} check(s), the runner reports {sorted(actual)} (stale; run with --refresh)")
    return problems


def refresh(doc: dict) -> int:
    n = 0
    for g in doc["gates"]:
        script = script_of(g.get("command"))
        if g.get("status") != "PASS" or g.get("kind") not in ("unit", "fixture-integration") or not script:
            continue
        rc, out = run_script(script)
        stored, actual = counts_in(g.get("result", "")), sorted(counts_in(out))
        if rc == 0 and stored and not set(actual) <= stored and len(stored) == 1 and len(actual) >= 1:
            new = re.sub(COUNT, lambda m: m.group(0).replace(m.group(1), str(actual[0]), 1), g["result"], count=1)
            g["result"] = new
            n += 1
    return n


def main() -> int:
    doc = json.loads(MANIFEST.read_text())
    if "--refresh" in sys.argv:
        n = refresh(doc)
        MANIFEST.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
        print(f"refreshed {n} stored count(s)")
        return 0
    unver: list = []
    real = analyse(doc, unverified=unver)
    check(not real, "the committed evidence manifest has no hand-flipped or stale PASS row" + (f": {real}" if real else ""))
    for p in real:
        print(f"  PROBLEM: {p}", file=sys.stderr)

    # ---- self-tests: each hand edit is detected (stubbed runner: deterministic and fast) ----
    def stub(rc=0, out="77 checks, 0 failures"):
        return lambda script: (rc, out)

    def flipped(gid, **edits):
        d = json.loads(json.dumps(doc))
        for g in d["gates"]:
            if g["id"] == gid:
                g.update(edits)
        return d

    for gid in ("independent-egress-capture", "installed-candidate-launch", "runtime-hardening-effective",
                "installed-extension-activation", "signed-update-n-to-n1"):
        p = analyse(flipped(gid, status="PASS"), stub())
        check(any(gid in x for x in p), f"self-test: hand-flipping {gid} to PASS is rejected ({p[:1]})")
    p = analyse(flipped("independent-egress-capture", status="PASS", log_sha256="a" * 64), stub())
    check(any("stale for the current pin" in x for x in p), "self-test: a PASS bound to the 156.0 candidate is refused for the 162.0 pin")
    d = flipped("independent-egress-capture", status="PASS", log_sha256="a" * 64, candidate_sha256="b" * 64)
    d["candidate"] = dict(d["candidate"], stale_for_current_pin=False)
    check(any("hash of THE candidate" in x for x in analyse(d, stub())), "self-test: a PASS carrying a different candidate hash is refused")
    d = flipped("independent-egress-capture", status="PASS", log_sha256="a" * 64)
    d["candidate"] = dict(d["candidate"], stale_for_current_pin=False)
    check(not any("independent-egress-capture" in x for x in analyse(d, stub())),
          "self-test control: with the candidate hash, a hashed log and a non-stale candidate the same row is accepted")
    un: list = []
    p = analyse(flipped("deb-recipe", status="PASS"), stub(rc=77), unverified=un)
    check(not p and any("deb-recipe" in x for x in un),
          "self-test: flipping the BLOCKED deb-recipe row to PASS is NOT accepted: re-running it gives 77, which makes the guard exit 77")
    p = analyse(flipped("deb-recipe", status="PASS"), stub(rc=1))
    check(any("deb-recipe" in x and "exits 1" in x for x in p), "self-test: flipping a row whose script now FAILS to PASS is caught")
    p = analyse(flipped("scope-consistency", result="OK: scope manifest consistent (61 checks)"), stub(out="OK (77 checks)"))
    check(any("scope-consistency" in x and "stale" in x for x in p), "self-test: a stale stored check count is rejected")
    p = analyse(flipped("scope-consistency", result="OK (77 checks)"), stub(out="OK (77 checks)"))
    check(not any("scope-consistency" in x for x in p), "self-test control: a matching count is accepted")
    p = analyse(flipped("component-gates", status="PASS"), stub())
    check(any("component-gates" in x for x in p), "self-test: a hand-written component-gates PASS (no results, no log hashes) is rejected")
    p = analyse(flipped("repo-structure", command="echo ok"), stub())
    check(any("repo-structure" in x and "re-runnable" in x for x in p), "self-test: a PASS row whose command cannot be re-run is rejected")
    p = analyse(flipped("repo-structure", status="DONE"), stub())
    check(any("DONE" in x for x in p), "self-test: an out-of-vocabulary status is rejected")

    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks", file=sys.stderr)
        return 1
    if unver:
        print(f"\nBLOCKED: {CHECKS} checks passed, but " + "; ".join(unver) + " (exit 77: not a pass)", file=sys.stderr)
        return 77
    print(f"OK: evidence manifest guard — {CHECKS} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
