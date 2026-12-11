#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Validator for docs/remediation/ledger.json (stream E2).

The ledger separates what the merged code does (implementation_status) from the highest
boundary at which it was actually exercised (verification_status / verified_boundary). This
test keeps it honest:

  * schema 2, header fields, unique ids, enum statuses (from the file's own vocabulary AND the
    values hard-coded here, so the vocabulary cannot be widened to hide an entry);
  * every referenced repository path exists (regression_tests, repo evidence);
  * no entry is verified at a boundary without an evidence path; installed-candidate evidence is
    external, carries a sha256 and names the candidate, and only an explicit allowlist of entries
    (those really observed in a browser by streams F, G2a, G2b, A3) may claim that boundary;
  * every changed_in commit resolves when the history is available;
  * the evidence manifest has no PASS installed-candidate row (the ledger and the manifest must
    not disagree about what was observed).

The checker is mutation-tested in-file: each seeded defect must be reported.
Run: python3 tests/release/test_ledger.py
"""
from __future__ import annotations

import copy
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LEDGER = ROOT / "docs" / "remediation" / "ledger.json"
MANIFEST = ROOT / "release" / "evidence-manifest.json"

IMPL = ("implemented", "partial", "open", "owner-action")
VERIF = ("none", "source-review", "component-test", "integration-fixture", "installed-candidate-observed", "blocked")
BOUNDARY = ("none", "source-review", "component-test", "integration-fixture", "installed-candidate")
BOUNDARY_TO_VERIF = {
    "none": ("none", "blocked"),
    "source-review": ("source-review",),
    "component-test": ("component-test",),
    "integration-fixture": ("integration-fixture",),
    "installed-candidate": ("installed-candidate-observed",),
}
SEVERITY = ("critical", "high", "medium", "low")
# Entries that were observed in a real running browser (pre-wave candidate) by streams F, G2a,
# G2b and A3. Extending this list needs external evidence recorded in the entry.
INSTALLED_ALLOWLIST = {"F01", "F7", "F9", "OBS-01", "OBS-02", "G2A-1"}
HEX = re.compile(r"^[0-9a-f]{7,40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
REQUIRED = ("id", "subject", "baseline_claim", "current_applicability", "severity", "release_priority", "owner",
            "implementation_status", "implementation_note", "verification_status", "verified_boundary",
            "verified_at_boundary", "changed_in", "regression_ids", "regression_tests", "evidence", "remaining",
            "reviewer_disposition")


def _git_ok() -> bool:
    try:
        r = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--is-shallow-repository"], capture_output=True, text=True, timeout=20)
        return r.returncode == 0 and r.stdout.strip() == "false"
    except Exception:
        return False


def _commit_exists(sha: str) -> bool:
    r = subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e", sha + "^{commit}"], capture_output=True, timeout=20)
    return r.returncode == 0


def analyse(doc: dict, manifest: dict, root: Path = ROOT, check_git: bool = True) -> list:
    problems: list = []
    if doc.get("schema") != 2:
        problems.append("schema must be 2")
    for k in ("source_head", "reviewed_snapshot", "upstream_pin", "candidate", "vocabulary", "findings"):
        if k not in doc:
            problems.append(f"header: missing {k}")
    if not HEX.match(str(doc.get("source_head", ""))):
        problems.append("source_head is not a hex commit id")
    if not re.match(r"^[0-9a-f]{40}$", str(doc.get("reviewed_snapshot", ""))):
        problems.append("reviewed_snapshot must be a full 40-hex commit id")
    cand = doc.get("candidate") or {}
    if cand.get("accepted") is not None:
        problems.append("candidate.accepted must stay null: no candidate has been accepted")
    pre = cand.get("pre_wave_candidate") or {}
    if not HEX64.match(str(pre.get("archive_sha256", ""))):
        problems.append("candidate.pre_wave_candidate.archive_sha256 missing or not sha256")
    vocab = doc.get("vocabulary") or {}
    for key, fixed in (("implementation_status", IMPL), ("verification_status", VERIF), ("verified_boundary", BOUNDARY)):
        if tuple(vocab.get(key) or ()) != fixed:
            problems.append(f"vocabulary.{key} differs from the enumeration the validator enforces")
    if check_git and HEX.match(str(doc.get("source_head", ""))) and _git_ok():
        if not _commit_exists(doc["source_head"]):
            problems.append(f"source_head {doc['source_head']} does not resolve")
    seen = set()
    findings = doc.get("findings")
    if not isinstance(findings, list) or not findings:
        return problems + ["findings is empty or not a list"]
    git = check_git and _git_ok()
    for e in findings:
        eid = e.get("id", "<no id>")
        if eid in seen:
            problems.append(f"{eid}: duplicate id")
        seen.add(eid)
        for k in REQUIRED:
            if k not in e:
                problems.append(f"{eid}: missing field {k}")
        if e.get("implementation_status") not in IMPL:
            problems.append(f"{eid}: implementation_status {e.get('implementation_status')!r} not in {IMPL}")
        if e.get("verification_status") not in VERIF:
            problems.append(f"{eid}: verification_status {e.get('verification_status')!r} not in {VERIF}")
        if e.get("verified_boundary") not in BOUNDARY:
            problems.append(f"{eid}: verified_boundary {e.get('verified_boundary')!r} not in {BOUNDARY}")
        if e.get("severity") not in SEVERITY:
            problems.append(f"{eid}: severity {e.get('severity')!r} not in {SEVERITY}")
        b, v = e.get("verified_boundary"), e.get("verification_status")
        if b in BOUNDARY_TO_VERIF and v not in BOUNDARY_TO_VERIF[b]:
            problems.append(f"{eid}: verification_status {v!r} does not match verified_boundary {b!r}")
        for k in ("remaining", "implementation_note", "verified_at_boundary"):
            if not isinstance(e.get(k), str) or not e.get(k).strip():
                problems.append(f"{eid}: {k} must be a non-empty string")
        for c in e.get("changed_in") or []:
            if not HEX.match(str(c)):
                problems.append(f"{eid}: changed_in entry {c!r} is not a hex commit id")
            elif git and not _commit_exists(c):
                problems.append(f"{eid}: changed_in commit {c} does not resolve")
        tests = e.get("regression_tests") or []
        for t in tests:
            if not (root / t).is_file():
                problems.append(f"{eid}: regression test path does not exist: {t}")
        ev = e.get("evidence") or []
        if b not in (None, "none") and not ev:
            problems.append(f"{eid}: verified at boundary {b!r} without an evidence path")
        if b in ("component-test", "integration-fixture") and not tests:
            problems.append(f"{eid}: boundary {b!r} needs at least one regression test path")
        has_external = False
        for item in ev:
            sc, p = item.get("scope"), item.get("path")
            if not p:
                problems.append(f"{eid}: evidence item without a path")
                continue
            if sc == "repo":
                if not (root / p).exists():
                    problems.append(f"{eid}: evidence path does not exist: {p}")
            elif sc == "external":
                has_external = True
                if not str(p).startswith("/"):
                    problems.append(f"{eid}: external evidence path must be absolute: {p}")
                if not HEX64.match(str(item.get("sha256", ""))):
                    problems.append(f"{eid}: external evidence {p} has no sha256")
                if not item.get("candidate"):
                    problems.append(f"{eid}: external evidence {p} does not name its candidate")
            else:
                problems.append(f"{eid}: evidence scope {sc!r} is neither repo nor external")
        if b == "installed-candidate":
            if eid not in INSTALLED_ALLOWLIST:
                problems.append(f"{eid}: installed-candidate verification claimed but not observed in a real browser (not in the allowlist)")
            if not has_external:
                problems.append(f"{eid}: installed-candidate verification needs external evidence with sha256")
        if e.get("implementation_status") == "implemented" and b == "none":
            problems.append(f"{eid}: implemented but verified at no boundary")
        if e.get("reviewer_disposition") not in ("pending final review passes",):
            problems.append(f"{eid}: reviewer_disposition must stay 'pending final review passes' until the reviews finish")
    for g in (manifest or {}).get("gates", []):
        if g.get("kind") == "installed-candidate" and g.get("status") == "PASS":
            problems.append(f"evidence manifest: installed-candidate row {g.get('id')} is PASS; no accepted candidate exists")
    return problems


CHECKS = 0
FAILURES: list = []


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append(msg)
        print(f"  FAIL: {msg}", file=sys.stderr)


def main() -> int:
    doc = json.loads(LEDGER.read_text(encoding="utf-8"))
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    problems = analyse(doc, manifest)
    for p in problems:
        check(False, p)
    check(True, "ledger analysed")
    ids = {e["id"] for e in doc["findings"]}
    for must in ["F%02d" % i for i in range(1, 16)] + ["N%02d" % i for i in range(1, 10)] + ["X%02d" % i for i in range(1, 9)] \
            + ["P1", "P2", "P3", "D1", "D2", "S1", "S2", "V1", "V2", "V3", "V4", "F7", "F9", "MV"] + ["R3-%02d" % i for i in range(1, 13)]:
        check(must in ids, f"ledger lacks entry {must}")
    # mutation tests: each seeded defect must be reported
    def mutated(fn):
        d = copy.deepcopy(doc)
        fn(d)
        return analyse(d, manifest, check_git=False)
    F = lambda d, i: d["findings"][i]
    muts = {
        "duplicate id": lambda d: F(d, 1).__setitem__("id", F(d, 0)["id"]),
        "bad implementation status": lambda d: F(d, 0).__setitem__("implementation_status", "done"),
        "bad verification status": lambda d: F(d, 0).__setitem__("verification_status", "verified"),
        "missing regression test path": lambda d: F(d, 1)["regression_tests"].append("tests/release/does_not_exist.py"),
        "verified without evidence": lambda d: [F(d, 1).__setitem__("evidence", []), F(d, 1).__setitem__("verified_boundary", "component-test")],
        "installed claim outside allowlist": lambda d: [F(d, 1).__setitem__("verified_boundary", "installed-candidate"), F(d, 1).__setitem__("verification_status", "installed-candidate-observed")],
        "external evidence without sha256": lambda d: next(i for i in F(d, 0)["evidence"] if i["scope"] == "external").pop("sha256"),
        "accepted candidate": lambda d: d["candidate"].__setitem__("accepted", "deadbeef"),
        "status/boundary mismatch": lambda d: F(d, 1).__setitem__("verification_status", "source-review"),
        "unresolvable repo evidence": lambda d: F(d, 1)["evidence"].append({"scope": "repo", "path": "docs/nope.md"}),
    }
    for name, fn in muts.items():
        check(bool(mutated(fn)), f"mutation not detected: {name}")
    mm = copy.deepcopy(manifest)
    mm["gates"].append({"id": "x", "kind": "installed-candidate", "status": "PASS"})
    check(bool(analyse(doc, mm, check_git=False)), "mutation not detected: PASS installed-candidate row in the manifest")
    if FAILURES:
        print(f"FAILED: {len(FAILURES)} of {CHECKS} checks", file=sys.stderr)
        return 1
    n = len(doc["findings"])
    inst = sorted(e["id"] for e in doc["findings"] if e["verified_boundary"] == "installed-candidate")
    print(f"OK: ledger valid ({n} entries, {CHECKS} checks); installed-candidate observed: {', '.join(inst)} (pre-wave and rebuilt e91744c candidates only; none accepted)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
