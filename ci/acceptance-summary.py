#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Render one candidate-acceptance run of the hosted evidence workflow (ADR-0059).

Reads the report ``build/scripts/candidate-acceptance.sh`` wrote (if it wrote
one) and prints a Markdown summary: every gate promotion requires with its
status, the detail of every gate that did not pass, and what the egress
observer's negative control saw. It decides nothing (the job's result is the
acceptance command's own exit status) and it never edits the report or its
logs.

The gate list is not kept here. It is ``promote_candidate.required_gate_ids``:
``release/mandatory-gates.json`` UNION the acceptance gates of every component
``release/scope-manifest.json`` ships (ADR-0041), i.e. exactly the set promotion
will ask for.

A required gate is never left out:

* recorded in the report: shown with the status the report gives it;
* not recorded, and only offline evidence may satisfy it (``component-gates``):
  ``NOT PRODUCED HERE``;
* not recorded although acceptance is where it must come from: ``BLOCKED``, with
  the reason (no report at all, or a report that has no row for it, which
  ``promote_candidate.py`` refuses exactly as it refuses a FAIL).

``--context-out`` also writes a small JSON document for the uploaded artifact
that states, next to the report, what the report has no field for: the candidate
was signed with a disposable key generated inside the CI job and is NOT
promotable.

Run:
    python3 ci/acceptance-summary.py --report <acceptance.json> \\
        [--stopped-at TEXT] [--acceptance-exit N] [--key-fingerprint FPR] \\
        [--ipv6-preflight TEXT] [--candidate-sha256 HEX] [--run-url URL] \\
        [--context-out hosted-run.json]

Exit: 0 the summary was written; 2 usage; 3 the gate policy could not be read
(the summary cannot list the required gates, so it refuses to print a partial one).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

NOT_PROMOTABLE = (
    "This candidate is signed with a DISPOSABLE key generated inside the CI job. "
    "It is NOT promotable and must not be published or installed as a release: "
    "promotion needs the maintainer's signing key and the signed-update decision "
    "(docs/PROMOTION.md, docs/UPDATE-CHANNEL.md)."
)

# build/scripts/candidate-acceptance.sh, "Exit:" in its header.
EXIT_MEANING = {
    0: "every gate the command records PASSED for this exact artifact",
    1: "FAILED: at least one gate failed",
    77: "BLOCKED: no gate failed, but at least one could not run; not a pass",
    2: "usage error: no gate ran",
    3: "missing input: no gate ran",
}

ABSENT = ("no row in the acceptance report: candidate-acceptance.sh at this revision does not "
          "run this gate. promote_candidate.py refuses a required gate that is absent, exactly "
          "as it refuses a FAIL")


def load(path: Path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def cell(text: object, limit: int = 600) -> str:
    s = " ".join(str(text).split())
    if len(s) > limit:
        s = s[: limit - 3] + "..."
    return s.replace("|", "\\|")


def required_gates(mandatory: dict, scope: dict | None) -> list[str]:
    """The set promotion requires, from promotion's own function (ADR-0041)."""
    sys.path.insert(0, str(ROOT / "build" / "scripts"))
    import promote_candidate  # noqa: E402  (the repository's own module)
    return promote_candidate.required_gate_ids(mandatory, scope)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--report", required=True, help="acceptance report (may not exist)")
    ap.add_argument("--mandatory", default=str(ROOT / "release" / "mandatory-gates.json"))
    ap.add_argument("--scope-manifest", default=str(ROOT / "release" / "scope-manifest.json"))
    ap.add_argument("--stopped-at", default="", help="why there is no report, when there is none")
    ap.add_argument("--acceptance-exit", default="", help="exit status of candidate-acceptance.sh")
    ap.add_argument("--key-fingerprint", default="")
    ap.add_argument("--ipv6-preflight", default="", help="result line of ci/ipv6-preflight.sh")
    ap.add_argument("--candidate-sha256", default="")
    ap.add_argument("--run-url", default="")
    ap.add_argument("--context-out", default="", help="write the run-context JSON here")
    args = ap.parse_args(argv)

    mandatory = load(Path(args.mandatory))
    scope = load(Path(args.scope_manifest))
    if not isinstance(mandatory, dict) or not isinstance(mandatory.get("gates"), dict) or not mandatory["gates"] \
            or not isinstance(scope, dict):
        print("acceptance-summary: cannot read the gate policy "
              f"({args.mandatory}, {args.scope_manifest}): refusing to print a summary that could omit a gate",
              file=sys.stderr)
        return 3
    rules = mandatory["gates"]
    required = required_gates(mandatory, scope)

    report_path = Path(args.report)
    report = load(report_path) if report_path.is_file() else None
    if not isinstance(report, dict) or not isinstance(report.get("gates"), list):
        report = None

    recorded: dict[str, dict] = {}
    for g in (report or {}).get("gates") or []:
        if isinstance(g, dict) and g.get("id"):
            recorded[str(g["id"])] = g

    cand = (report or {}).get("candidate") if isinstance((report or {}).get("candidate"), dict) else {}
    sha = args.candidate_sha256 or str(cand.get("sha256") or "")
    archive = str(cand.get("archive") or "")
    why_absent = args.stopped_at or "candidate-acceptance.sh left no report"

    # (gate id, status, detail, has a row in the report)
    rows: list[tuple[str, str, str, bool]] = []
    for gid in required:
        g = recorded.get(gid)
        kinds = (rules.get(gid) or {}).get("allowed_kinds") or []
        if g is not None:
            rows.append((gid, str(g.get("status")), str(g.get("command") or ""), True))
        elif gid in rules and "installed-candidate" not in kinds:
            rows.append((gid, "NOT PRODUCED HERE",
                         "offline evidence (build/scripts/release-gate.sh, the OpenBook CI workflow); "
                         "candidate acceptance never records it", False))
        elif report is None:
            rows.append((gid, "BLOCKED", "did not run: " + why_absent, False))
        else:
            rows.append((gid, "BLOCKED", ABSENT, False))
    for gid, g in recorded.items():
        if gid not in required:
            rows.append((gid, str(g.get("status")), str(g.get("command") or ""), True))

    out: list[str] = []
    out.append("## Hosted candidate acceptance (evidence only)")
    out.append("")
    out.append("> **" + NOT_PROMOTABLE + "**")
    out.append("")
    if args.key_fingerprint:
        out.append(f"- Disposable signing key: `{args.key_fingerprint}` (generated in this job; valid one day)")
    if archive or sha:
        out.append(f"- Candidate: `{archive or 'not named'}`" + (f", SHA-256 `{sha}`" if sha else ""))
    else:
        out.append("- Candidate: none was produced")
    if report is not None and report.get("source_revision"):
        out.append(f"- Source revision (from the candidate's descriptor): `{cell(report['source_revision'], 80)}`")
    if args.ipv6_preflight:
        out.append(f"- IPv6 preflight: {cell(args.ipv6_preflight)}")
    if args.acceptance_exit != "":
        try:
            code: object = int(args.acceptance_exit)
            meaning = EXIT_MEANING.get(code, "not a documented exit status of candidate-acceptance.sh")
        except ValueError:
            code, meaning = args.acceptance_exit, "unreadable"
        out.append(f"- `candidate-acceptance.sh` exit status: **{code}** ({meaning})")
    else:
        out.append(f"- `candidate-acceptance.sh` did not run: {cell(why_absent)}")
    out.append("")
    out.append("| Gate | Status | Detail |")
    out.append("|---|---|---|")
    for gid, status, detail, _ in rows:
        shown = "" if status == "PASS" else cell(detail)
        out.append(f"| `{cell(gid, 80)}` | **{cell(status, 40)}** | {shown} |")
    out.append("")
    counts: dict[str, int] = {}
    for _, status, _, _ in rows:
        counts[status] = counts.get(status, 0) + 1
    out.append("Totals: " + ", ".join(f"{n} {s}" for s, n in sorted(counts.items())) + ".")
    out.append("BLOCKED is never a pass: the gate could not run, and promotion refuses it exactly as it refuses a FAIL.")
    not_recorded = [gid for gid, status, _, has in rows if not has and status == "BLOCKED"]
    if report is not None and not_recorded:
        out.append("")
        out.append("The command's exit status covers only the gates it records. Not recorded by it, and "
                   "therefore not reflected in that status: " + ", ".join(f"`{g}`" for g in not_recorded) + ".")
    out.append("")

    # What the egress observer's negative control saw: the part of this run that
    # needs IPv6. candidate-acceptance.sh keeps its logs in
    # <archive>.acceptance-logs/ beside the report and the capture under
    # egress-evidence/ there; the gate row's `log` names that directory.
    egress: dict[str, object] = {}
    eg = recorded.get("independent-egress-capture")
    if eg is not None:
        egress["status"] = eg.get("status")
        egress["scenarios_run"] = eg.get("scenarios_run")
        egress["scenarios_not_run"] = eg.get("scenarios_not_run")
        log = eg.get("log")
        verdicts = load(Path(str(log)).parent / "egress-evidence" / "verdicts.json") if log else None
        if isinstance(verdicts, dict):
            nc = (verdicts.get("scenarios") or {}).get("negative-control") or {}
            egress["negative_control"] = {
                "verdict": nc.get("verdict"), "blind_to": nc.get("blind_to"),
                "warnings": nc.get("warnings"), "capture_problems": nc.get("capture_problems"),
                "observer_verdict": verdicts.get("verdict"), "reason": verdicts.get("reason")}
    out.append("### Egress observer (the IPv6-dependent part)")
    out.append("")
    nc = egress.get("negative_control")
    if isinstance(nc, dict):
        blind = ", ".join(str(x) for x in (nc.get("blind_to") or [])) or "nothing"
        out.append(f"- Negative control: **{cell(nc.get('verdict'), 40)}** (collector blind to: {cell(blind)}); "
                   f"observer verdict **{cell(nc.get('observer_verdict'), 40)}**"
                   + (f": {cell(nc.get('reason'))}" if nc.get("reason") else ""))
        for w in (nc.get("warnings") or []) + (nc.get("capture_problems") or []):
            out.append(f"  - {cell(w, 400)}")
    elif eg is not None:
        out.append("- `independent-egress-capture` is recorded, but no observer verdict file "
                   "(`egress-evidence/verdicts.json`) was found beside its log")
    else:
        out.append("- `independent-egress-capture` has no row: the observer did not run")
    if eg is not None:
        nr = eg.get("scenarios_not_run")
        if isinstance(nr, list) and nr:
            out.append(f"- Scenarios the observer did NOT run ({len(nr)}): "
                       + ", ".join(f"`{cell(x, 80)}`" for x in nr)
                       + ". A partial observation cannot reach PASS (ADR-0047).")
    out.append("")
    print("\n".join(out))

    if args.context_out:
        ctx = {
            "manifest_kind": "openbook-hosted-candidate-run",
            "schema_version": 1,
            "promotable": False,
            "statement": NOT_PROMOTABLE,
            "signing_key": {"disposable": True, "generated_in_job": True,
                            "fingerprint": args.key_fingerprint or None},
            "candidate": {"archive": archive or None, "sha256": sha or None},
            "source_revision": (report or {}).get("source_revision") or None,
            "ipv6_preflight": args.ipv6_preflight or None,
            "acceptance": {
                "report_present": report is not None,
                "exit_status": args.acceptance_exit if args.acceptance_exit != "" else None,
                "stopped_at": None if report is not None else why_absent,
                "gates": [{"id": gid, "status": status, "recorded_by_acceptance": has}
                          for gid, status, _, has in rows],
            },
            "egress_observer": egress,
            "run_url": args.run_url or None,
        }
        with open(args.context_out, "w", encoding="utf-8") as fh:
            json.dump(ctx, fh, indent=2, sort_keys=True)
            fh.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
