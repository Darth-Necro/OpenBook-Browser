#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Write the candidate-acceptance report and decide the command's exit status.

build/scripts/candidate-acceptance.sh records one JSON line per gate while it
runs and then calls this module, which is the ONLY place the outcome of an
acceptance run is decided. It always writes the report first — for every
outcome — and only then returns the exit status, so a caller can read the
per-gate detail whatever the status is.

Exit contract (also the contract of candidate-acceptance.sh):

  0  COMPLETE    every recorded gate is PASS. Nothing FAILED, nothing BLOCKED.
  1  FAILED      at least one gate FAILED; none is BLOCKED.
  4  INCOMPLETE  no gate FAILED, but at least one is BLOCKED (could not run,
                 or its evidence is missing). NOT a pass: promotion refuses it.
  5  FAILED and INCOMPLETE  at least one FAILED and at least one BLOCKED.
  6  the report itself could not be written (reason on stderr).

Evidence retention. The gate logs, everything the egress observer wrote
(packet captures, structured verdicts, the deliberate-leak control that proves
the collector can see traffic) and everything the two installed-extension
harnesses wrote under logs/<gate id>/ (verdict, captures, fixture logs) are
copied out of the work directory before it is removed, to

  <report dir>/<archive>.acceptance-evidence/<candidate sha256>/<run id>/

Every run gets its OWN directory, built under a temporary name and renamed into
place, and nothing that an earlier run retained is ever deleted or overwritten:
a failed rerun leaves the previous run's evidence exactly as it was. The report
refers to the files by paths RELATIVE to the report, with a SHA-256 for each,
and the run directory carries a copy of the report and a MANIFEST.json bound to
the candidate hash. If the copy fails — or the observer reached a verdict but
reported a clean run but left no verdict/control/capture files to keep — the
report says so in `evidence.status` ("NOT-RETAINED" or "INCOMPLETE", with the
error) and the exit status has the failed bit set: a verdict whose evidence was
lost is not an acceptable result. build/scripts/promote.sh refuses such a report.

The codes are a bit set — 1 = something failed, 4 = something is incomplete —
so a failure is always visible in bit 0 whatever else is true: `rc & 1` means
"a gate failed", any non-zero status means "do not promote". A record with a
status other than PASS/FAIL/BLOCKED is counted as FAILED: this producer never
writes one, so it can only mean the record is damaged. An empty record set is
INCOMPLETE. (candidate-acceptance.sh itself still uses 2 for a usage error and
3 for an input it cannot open; no report exists in those two cases because no
gate was evaluated.)
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import shutil
import sys

EXIT_COMPLETE = 0
EXIT_FAILED = 1
EXIT_INCOMPLETE = 4
EXIT_FAILED_INCOMPLETE = 5
EXIT_REPORT_UNWRITABLE = 6

OUTCOMES = {
    EXIT_COMPLETE: "COMPLETE",
    EXIT_FAILED: "FAILED",
    EXIT_INCOMPLETE: "INCOMPLETE",
    EXIT_FAILED_INCOMPLETE: "FAILED+INCOMPLETE",
}


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def classify(gates: list[dict]) -> tuple[int, list[str], list[str]]:
    """(exit status, failed gate ids, blocked gate ids) for a set of records."""
    failed = [str(g.get("id")) for g in gates if g.get("status") not in ("PASS", "BLOCKED")]
    blocked = [str(g.get("id")) for g in gates if g.get("status") == "BLOCKED"]
    code = (EXIT_FAILED if failed else 0) | (EXIT_INCOMPLETE if blocked or not gates else 0)
    return code, failed, blocked


EGRESS_GATE = "independent-egress-capture"
EVIDENCE_SUFFIX = ".acceptance-evidence"
# Gates whose harness writes its own evidence directory, logs/<gate id>/ (a
# verdict.json, the packet capture(s) behind it, and the fixtures' own logs).
# A PASS for one of these with no verdict or no capture retained is not
# acceptable, exactly as for the egress gate.
HARNESS_GATES = ("proxy-live-leak-capture", "ai-provider-integration")


class RetentionError(Exception):
    """The run's evidence could not be kept next to the report."""


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _role(rel: str) -> str:
    parts = rel.split("/")
    if parts[0] == "logs" and len(parts) > 2 and parts[1] in HARNESS_GATES:
        if parts[2:] == ["verdict.json"]:
            return "gate-verdict"
        if parts[-1].endswith((".pcap", ".pcapng")):
            return "gate-capture"
        return "gate-observation"
    if parts[0] == "logs":
        return "log"
    if "negative-control" in parts:
        # The repository calls the deliberate-leak run the negative control; it
        # is the positive control of the COLLECTOR (it must see the leak).
        return "egress-collector-control"
    if parts[-1] == "verdicts.json":
        return "egress-verdict"
    if parts[-1].endswith((".pcap", ".pcapng")):
        return "egress-capture"
    return "egress-observation"


def harness_gate_files(files: list[dict], gate: str, role: str | None = None) -> list[dict]:
    """The retained files of one harness gate (its logs/<gate id>/ directory)."""
    return [f for f in files if f["role"].startswith("gate-") and f"/logs/{gate}/" in f["path"]
            and (role is None or f["role"] == role)]


def retain_evidence(report_path: str, archive: str, sha256: str, logs: str, egress: str | None,
                    run_id: str, egress_expected: str | None,
                    harness_passed: tuple[str, ...] = ()) -> dict:
    """Copy this run's evidence to its own directory next to the report.

    Returns the `evidence` block of the report (paths relative to the report).
    Raises RetentionError; in that case nothing of an earlier run was touched.
    """
    report_dir = os.path.dirname(os.path.abspath(report_path))
    rel_root = f"{archive}{EVIDENCE_SUFFIX}/{sha256}"
    parent = os.path.join(report_dir, *rel_root.split("/"))
    final = os.path.join(parent, run_id)
    staging = os.path.join(parent, f".{run_id}.partial")
    try:
        os.makedirs(parent, exist_ok=True)
        if os.path.lexists(final) or os.path.lexists(staging):
            raise RetentionError(f"evidence directory for run {run_id} already exists; refusing to overwrite it")
        os.mkdir(staging)
        shutil.copytree(logs, os.path.join(staging, "logs"))
        if egress and os.path.isdir(egress):
            shutil.copytree(egress, os.path.join(staging, "egress"))
        files = []
        for base, _dirs, names in os.walk(staging):
            for n in sorted(names):
                full = os.path.join(base, n)
                rel = os.path.relpath(full, staging).replace(os.sep, "/")
                files.append({"path": f"{rel_root}/{run_id}/{rel}", "role": _role(rel),
                              "bytes": os.path.getsize(full), "sha256": _sha256(full)})
        files.sort(key=lambda f: f["path"])
        manifest = {"manifest_kind": "openbook-acceptance-evidence", "schema_version": 1,
                    "candidate": {"archive": archive, "sha256": sha256}, "run_id": run_id,
                    "files": [{**f, "path": f["path"][len(f"{rel_root}/{run_id}/"):]} for f in files]}
        with open(os.path.join(staging, "MANIFEST.json"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        os.rename(staging, final)
    except RetentionError:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    except OSError as e:
        shutil.rmtree(staging, ignore_errors=True)
        raise RetentionError(f"could not copy the evidence to {final}: {e}") from None
    # The observer reported a clean run: the things that make that verdict
    # checkable must be among what was kept. (After a FAIL or a crash whatever
    # exists is kept as it is — the gate has already failed.)
    roles = {f["role"] for f in files}
    missing = ([r for r in ("egress-verdict", "egress-collector-control", "egress-capture") if r not in roles]
               if egress_expected == "PASS" else [])
    problems = ([f"{EGRESS_GATE} is PASS but the observer left no {', '.join(missing)} file(s) to retain"]
                if missing else [])
    for gate in harness_passed:
        lacking = [r for r in ("gate-verdict", "gate-capture") if not harness_gate_files(files, gate, r)]
        if lacking:
            problems.append(f"{gate} is PASS but its harness left no {', '.join(lacking)} file(s) to retain")
    if problems:
        return {"status": "INCOMPLETE", "candidate_sha256": sha256, "run_id": run_id,
                "error": "; ".join(problems),
                "directory": f"{rel_root}/{run_id}", "manifest": f"{rel_root}/{run_id}/MANIFEST.json",
                "report_copy": f"{rel_root}/{run_id}/acceptance.json",
                "paths_relative_to": "the directory containing this report", "files": files}
    return {"status": "RETAINED", "candidate_sha256": sha256, "run_id": run_id,
            "directory": f"{rel_root}/{run_id}", "manifest": f"{rel_root}/{run_id}/MANIFEST.json",
            "report_copy": f"{rel_root}/{run_id}/acceptance.json",
            "paths_relative_to": "the directory containing this report", "files": files}


def write_atomically(path: str, text: str) -> None:
    """Replace `path` in one rename, so a reader never sees half a report and a
    failed write leaves the previous report in place."""
    tmp = f"{path}.tmp.{os.getpid()}"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--gates", required=True, help="JSON-lines gate records")
    ap.add_argument("--out", required=True, help="report to write")
    ap.add_argument("--sha256", required=True, help="SHA-256 of the candidate")
    ap.add_argument("--archive", required=True, help="candidate file name")
    ap.add_argument("--logs", required=True, help="directory of gate logs")
    ap.add_argument("--egress", default="", help="directory the egress observer wrote (may not exist)")
    ap.add_argument("--descriptor", default="",
                    help="the candidate's *.manifest.json; its source_revision is recorded in the report")
    args = ap.parse_args(argv)

    with open(args.gates, encoding="utf-8") as fh:
        gates = [json.loads(line) for line in fh if line.strip()]

    # The report names the source revision the candidate was built from, taken
    # from the descriptor the candidate shipped with. promote_candidate.py refuses
    # evidence whose revision is absent or differs from the descriptor's, so a run
    # without a readable descriptor records "" and cannot be promoted (ADR-0035).
    source_revision = ""
    if args.descriptor:
        try:
            with open(args.descriptor, encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict):
                source_revision = str(loaded.get("source_revision") or "")
        except (OSError, ValueError):
            source_revision = ""

    code, failed, blocked = classify(gates)
    now = datetime.datetime.now(datetime.timezone.utc)
    run_id = f"{now.strftime('%Y%m%dT%H%M%SZ')}-{os.getpid()}"
    egress_status = next((g.get("status") for g in gates if g.get("id") == EGRESS_GATE), None)
    try:
        evidence = retain_evidence(args.out, args.archive, args.sha256, args.logs, args.egress or None,
                                   run_id, egress_status,
                                   tuple(g["id"] for g in gates
                                         if g.get("id") in HARNESS_GATES and g.get("status") == "PASS"))
    except RetentionError as e:
        evidence = {"status": "NOT-RETAINED", "candidate_sha256": args.sha256, "run_id": run_id,
                    "error": str(e), "files": []}
        code |= EXIT_FAILED
        print(f"acceptance: EVIDENCE NOT RETAINED — {e}", file=sys.stderr)
    if evidence["status"] == "INCOMPLETE":
        code |= EXIT_FAILED
        print(f"acceptance: EVIDENCE INCOMPLETE — {evidence['error']}", file=sys.stderr)
    for g in gates:
        name = os.path.basename(g["log"]) if g.get("log") else None
        if evidence["status"] != "NOT-RETAINED":
            if name:
                g["log"] = f"{evidence['directory']}/logs/{name}"
            if g.get("id") == EGRESS_GATE:
                g["evidence"] = [f["path"] for f in evidence["files"] if f["role"].startswith("egress-")]
            if g.get("id") in HARNESS_GATES:
                g["evidence"] = [f["path"] for f in harness_gate_files(evidence["files"], g["id"])]
        elif name:
            # The work directory is about to be removed: do not leave a path
            # that points into it.
            g["log"] = None
            g["log_not_retained"] = name
    doc = {
        "manifest_kind": "openbook-candidate-acceptance",
        "schema_version": 2,
        "candidate": {"archive": args.archive, "sha256": args.sha256},
        "source_revision": source_revision,
        "generated_utc": utc_now(),
        "outcome": OUTCOMES[code],
        "exit_code": code,
        "evidence": evidence,
        "note": ("Runtime acceptance of ONE artifact. A gate that could not run is BLOCKED with its "
                 "prerequisite, never omitted and never PASS; build/scripts/promote.sh treats BLOCKED "
                 "exactly like FAIL, so an unrunnable gate cannot pass by staying silent. `outcome` is "
                 "COMPLETE only when every gate here is PASS and this run's evidence was retained. "
                 "`log` and `evidence` paths are relative to the directory containing this report."),
        "gates": gates,
    }
    text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    try:
        if evidence["status"] != "NOT-RETAINED":
            # Each run directory is self-contained: a later run replaces the
            # report next to the candidate, never this copy.
            write_atomically(os.path.join(os.path.dirname(os.path.abspath(args.out)),
                                          *evidence["report_copy"].split("/")), text)
        write_atomically(args.out, text)
    except OSError as e:
        print(f"acceptance: the report could not be written to {args.out}: {e}", file=sys.stderr)
        return EXIT_REPORT_UNWRITABLE

    passed = sum(1 for g in gates if g.get("status") == "PASS")
    print(f"\nacceptance: {len(gates)} gates — {passed} PASS, {len(failed)} FAIL, {len(blocked)} BLOCKED"
          f" — outcome {OUTCOMES[code]} (exit {code})")
    if failed:
        print("  FAILED:  " + ", ".join(failed))
    if blocked:
        print("  BLOCKED: " + ", ".join(blocked))
    print(f"acceptance report: {args.out}")
    if evidence["status"] != "NOT-RETAINED":
        print(f"acceptance evidence files ({len(evidence['files'])}): "
              f"{os.path.join(os.path.dirname(os.path.abspath(args.out)), evidence['directory'])}")
    else:
        print("acceptance evidence files: NOT RETAINED (see above) — this run is not acceptable")
    return code


if __name__ == "__main__":
    sys.exit(main())
