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
    args = ap.parse_args(argv)

    with open(args.gates, encoding="utf-8") as fh:
        gates = [json.loads(line) for line in fh if line.strip()]

    # Logs outlive the work dir so a reviewer can read what actually happened.
    keep = os.path.join(os.path.dirname(os.path.abspath(args.out)), f"{args.archive}.acceptance-logs")
    try:
        shutil.rmtree(keep, ignore_errors=True)
        shutil.copytree(args.logs, keep)
        for g in gates:
            if g.get("log"):
                g["log"] = os.path.join(keep, os.path.basename(g["log"]))
    except OSError:
        pass

    code, failed, blocked = classify(gates)
    doc = {
        "manifest_kind": "openbook-candidate-acceptance",
        "schema_version": 2,
        "candidate": {"archive": args.archive, "sha256": args.sha256},
        "generated_utc": utc_now(),
        "outcome": OUTCOMES[code],
        "exit_code": code,
        "note": ("Runtime acceptance of ONE artifact. A gate that could not run is BLOCKED with its "
                 "prerequisite, never omitted and never PASS; build/scripts/promote.sh treats BLOCKED "
                 "exactly like FAIL, so an unrunnable gate cannot pass by staying silent. `outcome` is "
                 "COMPLETE only when every gate here is PASS."),
        "gates": gates,
    }
    try:
        write_atomically(args.out, json.dumps(doc, indent=2, sort_keys=True) + "\n")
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
    print(f"acceptance evidence: {args.out}")
    print(f"acceptance logs:     {keep}")
    return code


if __name__ == "__main__":
    sys.exit(main())
