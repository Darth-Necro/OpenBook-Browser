#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Render one candidate-acceptance run of the hosted evidence workflow.

Reads the report ``build/scripts/candidate-acceptance.sh`` wrote (if it wrote
one) and prints a Markdown summary: every mandatory gate with its status, the
detail of every gate that did not pass, and what the two IPv6-dependent gates
actually observed. It decides nothing — the job's status is the acceptance
command's own exit status — and it never edits the report or its evidence.

A gate is never left out. A mandatory gate the report does not mention, or
every gate when there is no report at all (the run stopped before acceptance),
is listed BLOCKED with the reason.

``--context-out`` also writes a small JSON document for the uploaded artifact
that states, next to the report, what the report itself has no field for: the
candidate was signed with a disposable key generated inside the CI job and is
NOT promotable.

Run:
    python3 ci/acceptance-summary.py --report <acceptance.json> \\
        [--stopped-at TEXT] [--acceptance-exit N] [--key-fingerprint FPR] \\
        [--ipv6-preflight TEXT] [--candidate-sha256 HEX] [--run-url URL] \\
        [--context-out hosted-run.json]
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

EXIT_MEANING = {
    0: "COMPLETE — every gate passed for this exact artifact",
    1: "FAILED — a gate failed (none blocked), or the evidence was not retained",
    4: "INCOMPLETE — nothing failed, but a gate is BLOCKED; not a pass",
    5: "FAILED+INCOMPLETE — a gate failed and others are BLOCKED",
    6: "the acceptance report could not be written",
}


def load(path: Path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def cell(text: object, limit: int = 600) -> str:
    s = " ".join(str(text).split())
    if len(s) > limit:
        s = s[: limit - 1] + "…"
    return s.replace("|", "\\|")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--report", required=True, help="acceptance report (may not exist)")
    ap.add_argument("--mandatory", default=str(ROOT / "release" / "mandatory-gates.json"))
    ap.add_argument("--stopped-at", default="", help="why there is no report, when there is none")
    ap.add_argument("--acceptance-exit", default="", help="exit status of candidate-acceptance.sh")
    ap.add_argument("--key-fingerprint", default="")
    ap.add_argument("--ipv6-preflight", default="", help="result line of ci/ipv6-preflight.sh")
    ap.add_argument("--candidate-sha256", default="")
    ap.add_argument("--run-url", default="")
    ap.add_argument("--context-out", default="", help="write the run-context JSON here")
    args = ap.parse_args(argv)

    report_path = Path(args.report)
    report = load(report_path) if report_path.is_file() else None
    if not isinstance(report, dict):
        report = None
    mandatory = load(Path(args.mandatory)) or {}
    mgates = mandatory.get("gates") if isinstance(mandatory.get("gates"), dict) else {}

    recorded = {}
    for g in (report or {}).get("gates") or []:
        if isinstance(g, dict) and g.get("id"):
            recorded[str(g["id"])] = g

    sha = args.candidate_sha256 or str(((report or {}).get("candidate") or {}).get("sha256") or "")
    archive = str(((report or {}).get("candidate") or {}).get("archive") or "")
    why_absent = args.stopped_at or "candidate-acceptance.sh left no report"

    rows: list[tuple[str, str, str]] = []
    for gid, spec in mgates.items():
        kinds = (spec or {}).get("allowed_kinds") or []
        g = recorded.get(gid)
        if g is not None:
            rows.append((gid, str(g.get("status")), str(g.get("command") or "")))
        elif "installed-candidate" not in kinds:
            rows.append((gid, "NOT PRODUCED HERE",
                         "offline evidence (build/scripts/release-gate.sh, the OpenBook CI workflow); "
                         "candidate acceptance never records it"))
        elif report is None:
            rows.append((gid, "BLOCKED", "did not run: " + why_absent))
        else:
            rows.append((gid, "BLOCKED", "the acceptance report holds no record for this mandatory gate"))
    for gid, g in recorded.items():
        if gid not in mgates:
            rows.append((gid, str(g.get("status")), str(g.get("command") or "")))

    out: list[str] = []
    out.append("## Hosted candidate acceptance (evidence only)")
    out.append("")
    out.append("> **" + NOT_PROMOTABLE + "**")
    out.append("")
    if args.key_fingerprint:
        out.append(f"- Disposable signing key: `{args.key_fingerprint}` (generated in this job; valid one day)")
    if archive or sha:
        out.append(f"- Candidate: `{archive or 'not built'}`" + (f", SHA-256 `{sha}`" if sha else ""))
    else:
        out.append("- Candidate: none was produced")
    if report is not None and report.get("source_revision"):
        out.append(f"- Source revision (signed attestation): `{report['source_revision']}`")
    if args.ipv6_preflight:
        out.append(f"- IPv6 preflight: {args.ipv6_preflight}")
    if args.acceptance_exit != "":
        try:
            code = int(args.acceptance_exit)
            meaning = EXIT_MEANING.get(code, "not an acceptance outcome (usage or input error: no gate ran)")
        except ValueError:
            code, meaning = args.acceptance_exit, "unreadable"
        out.append(f"- `candidate-acceptance.sh` exit status: **{code}** — {meaning}")
    elif report is None:
        out.append(f"- `candidate-acceptance.sh` did not run: {why_absent}")
    if report is not None:
        out.append(f"- Report outcome: **{report.get('outcome')}**; evidence: "
                   f"{(report.get('evidence') or {}).get('status')}")
    out.append("")
    out.append("| Gate | Status | Detail |")
    out.append("|---|---|---|")
    for gid, status, detail in rows:
        shown = "" if status == "PASS" else cell(detail)
        out.append(f"| `{gid}` | **{status}** | {shown} |")
    out.append("")
    counts: dict[str, int] = {}
    for _, status, _ in rows:
        counts[status] = counts.get(status, 0) + 1
    out.append("Totals: " + ", ".join(f"{n} {s}" for s, n in sorted(counts.items())) + ".")
    out.append("BLOCKED is never a pass: the gate could not run, and promotion refuses it exactly as it refuses a FAIL.")
    out.append("")

    # What the two IPv6-dependent gates observed, from this run's evidence.
    ipv6: dict[str, object] = {}
    if report is not None:
        ev_dir = (report.get("evidence") or {}).get("directory")
        base = report_path.parent / ev_dir if ev_dir else None
        if base is not None and base.is_dir():
            verdicts = load(base / "egress" / "verdicts.json")
            if isinstance(verdicts, dict):
                nc = (verdicts.get("scenarios") or {}).get("negative-control") or {}
                ipv6["egress_negative_control"] = {
                    "verdict": nc.get("verdict"), "blind_to": nc.get("blind_to"),
                    "observer_verdict": verdicts.get("verdict"), "reason": verdicts.get("reason")}
            pv = load(base / "logs" / "proxy-live-leak-capture" / "verdict.json")
            if isinstance(pv, dict):
                subs = [s for s in pv.get("subchecks") or [] if isinstance(s, dict)]
                ipv6["proxy_gate"] = {
                    "status": pv.get("status"), "blocked_reason": pv.get("blocked_reason"),
                    "subchecks_not_passed": [
                        {"id": s.get("id"), "status": s.get("status"), "detail": s.get("detail")}
                        for s in subs if s.get("status") != "PASS"],
                    "ipv6_subchecks": [
                        {"id": s.get("id"), "status": s.get("status"), "detail": s.get("detail")}
                        for s in subs if "ipv6" in str(s.get("id"))],
                    "subchecks_total": len(subs)}
    out.append("### The two IPv6-dependent gates")
    out.append("")
    nc = ipv6.get("egress_negative_control")
    if isinstance(nc, dict):
        blind = ", ".join(nc.get("blind_to") or []) or "nothing"
        out.append(f"- `independent-egress-capture` negative control: **{nc.get('verdict')}** "
                   f"(collector blind to: {blind}); observer verdict **{nc.get('observer_verdict')}**"
                   + (f" — {cell(nc.get('reason'))}" if nc.get("reason") else ""))
    else:
        out.append("- `independent-egress-capture`: no observer verdict file in this run's evidence")
    pg = ipv6.get("proxy_gate")
    if isinstance(pg, dict):
        out.append(f"- `proxy-live-leak-capture` harness verdict: **{pg.get('status')}**, "
                   f"{pg['subchecks_total'] - len(pg['subchecks_not_passed'])}/{pg['subchecks_total']} sub-checks PASS"
                   + (f"; blocked: {cell(pg.get('blocked_reason'))}" if pg.get("blocked_reason") else ""))
        listed = {s["id"] for s in pg["subchecks_not_passed"]}
        for s in pg["subchecks_not_passed"] + [s for s in pg["ipv6_subchecks"] if s["id"] not in listed]:
            out.append(f"  - `{s['id']}`: **{s['status']}** — {cell(s.get('detail'), 400)}")
    else:
        out.append("- `proxy-live-leak-capture`: no harness verdict file in this run's evidence")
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
            "source_revision": (report or {}).get("source_revision"),
            "ipv6_preflight": args.ipv6_preflight or None,
            "acceptance": {
                "report_present": report is not None,
                "exit_status": args.acceptance_exit if args.acceptance_exit != "" else None,
                "outcome": (report or {}).get("outcome"),
                "stopped_at": None if report is not None else why_absent,
                "gates": [{"id": gid, "status": status} for gid, status, _ in rows],
            },
            "ipv6_dependent_gates": ipv6,
            "run_url": args.run_url or None,
        }
        with open(args.context_out, "w", encoding="utf-8") as fh:
            json.dump(ctx, fh, indent=2, sort_keys=True)
            fh.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
