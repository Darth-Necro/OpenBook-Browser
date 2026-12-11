#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Decide whether ONE exact candidate may be promoted to the consumer channel.

tester6 OB6-13: signing and APT publication took an artifact path and a key
handle. Nothing made them consume the candidate's evidence, so a maintainer
holding the release key could sign and publish a package whose mandatory runtime
gates had never run — the release checklist was documentation, not a boundary.

This is that boundary, and it is deliberately boring: it recomputes the
candidate's hash and refuses unless EVERYTHING lines up with that exact hash.

  * the packager's descriptor names this artifact, this version, this source
    revision, classification "release", and an AUTHENTICATED build attestation;
  * the scope manifest and the mandatory-gate policy agree (promotion_policy.py):
    every pre-ship acceptance gate an INCLUDED scope component names is a
    mandatory, installed-candidate-only gate. A mismatch refuses — the two
    manifests once drifted, and the gates the scope called pre-ship were simply
    not enforced;
  * every mandatory gate is present in the evidence with status PASS, a kind the
    gate is allowed to be satisfied by, and a candidate_sha256 equal to the
    candidate actually being promoted;
  * installed-candidate evidence was written by the candidate-acceptance command
    and observed within the policy's freshness window (undated, future-dated and
    too-old evidence refuse);
  * EVERY record offered for a mandatory gate must satisfy the above on its own,
    and records for one gate must agree — a PASS can never outvote a FAIL filed
    beside it, in the same document or another;
  * every evidence document names the source revision it was produced from, and
    it is the descriptor's; an absent or different revision refuses;
  * only the exact string "PASS" is a pass: FAIL / SKIPPED / NOT_RUN / NOT-RUN /
    BLOCKED / PARTIAL / 'pass' / 'Pass' / any other word / missing / stale /
    malformed evidence all refuse. Absence is never consent.

On success it emits the approval descriptor that make-apt-repo.sh consumes; that
file is then signed by the release key, so publication can verify approval
independently of whoever runs it.

Exit: 0 approved (approval written); 1 refused; 2 usage; 3 missing input.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import promotion_policy  # noqa: E402  (sibling module; this script is run by path)

EXIT_OK, EXIT_REFUSED, EXIT_USAGE, EXIT_MISSING = 0, 1, 2, 3

DEFAULT_SCOPE = Path(__file__).resolve().parents[2] / "release" / "scope-manifest.json"
APPROVAL_KIND = "openbook-candidate-approval"
# Only the exact string "PASS" is an affirmative status; every other value (any
# case, any new word) refuses, so no status string can be silently treated as success.
INSTALLED = promotion_policy.INSTALLED
# The two documents that carry gate records: the per-candidate output of
# build/scripts/candidate-acceptance.sh, and the repository's evidence manifest.
EVIDENCE_KINDS = {"openbook-candidate-acceptance", "openbook-evidence-manifest"}
SHA256_RE = re.compile(r"[0-9a-f]{64}")
UTC_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
# How far ahead of this machine's clock an observation may claim to be before it
# is treated as wrong rather than as clock skew between two hosts.
FUTURE_SKEW = datetime.timedelta(minutes=10)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_json(path: Path, what: str) -> dict:
    if not path.is_file():
        raise SystemExit(f"promote: {what} not found: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"promote: {what} is not valid JSON: {exc}")


def parse_utc(value) -> datetime.datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.datetime.strptime(value, UTC_FORMAT).replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None


def collect_evidence(sources: list[tuple[str, object]], digest: str,
                     source_revision: str) -> tuple[dict[str, list[dict]], list[str]]:
    """Group every gate record by gate id, across ALL evidence documents.

    Nothing is dropped and nothing is overwritten: a later record never replaces
    an earlier one. A document or record that is not shaped like evidence is a
    refusal, not something to skip past — skipping is how a malformed FAIL row
    would stop counting.
    """
    refusals: list[str] = []
    by_gate: dict[str, list[dict]] = {}
    for name, doc in sources:
        if not isinstance(doc, dict):
            refusals.append(f"evidence document {name} is malformed: top level is not an object")
            continue
        if doc.get("manifest_kind") not in EVIDENCE_KINDS:
            refusals.append(f"evidence document {name} is malformed: manifest_kind "
                            f"{doc.get('manifest_kind')!r} is not one of {sorted(EVIDENCE_KINDS)}")
            continue
        gates = doc.get("gates")
        if not isinstance(gates, list):
            refusals.append(f"evidence document {name} is malformed: 'gates' is not a list")
            continue
        # Evidence must say which source it was produced from, and it must be the
        # source the descriptor was built from. Without this, hand-written or stale
        # PASS records bound only to a hash anyone can copy would be accepted.
        doc_rev = doc.get("source_revision")
        doc_rev = doc_rev if isinstance(doc_rev, str) else ""
        if not doc_rev or not source_revision or doc_rev != source_revision:
            refusals.append(
                f"evidence document {name} names source revision {doc_rev[:12] or '<none>'}…, "
                f"the descriptor names {source_revision[:12] or '<none>'}… — evidence must be "
                f"produced from the source the candidate was built from")
        # A candidate-acceptance document is evidence about ONE artifact. If that
        # is not this artifact, none of its rows are about this candidate.
        cand = doc.get("candidate")
        if doc.get("manifest_kind") == "openbook-candidate-acceptance":
            doc_sha = cand.get("sha256") if isinstance(cand, dict) else None
            if doc_sha != digest:
                refusals.append(
                    f"evidence document {name} is the acceptance record of candidate "
                    f"{str(doc_sha)[:12]}…, not {digest[:12]}… — wrong artifact")
            # The producer says when it could not keep the logs, captures and
            # verdicts behind its records. Such a document is not evidence.
            kept = doc.get("evidence")
            if kept is not None and (not isinstance(kept, dict) or kept.get("status") != "RETAINED"):
                why = kept.get("error") if isinstance(kept, dict) else "malformed 'evidence' block"
                refusals.append(f"evidence document {name} says its evidence was not retained: {why}")
        for i, rec in enumerate(gates):
            if not isinstance(rec, dict) or not isinstance(rec.get("id"), str) or not rec["id"]:
                refusals.append(f"evidence document {name} is malformed: gates[{i}] is not a "
                                f"record with a gate id")
                continue
            entry = dict(rec)
            entry["_source"] = name
            entry["_document_utc"] = doc.get("generated_utc")
            by_gate.setdefault(rec["id"], []).append(entry)
    return by_gate, refusals


def check_record(gate_id: str, rule: dict, rec: dict, digest: str, rules: dict,
                 now: datetime.datetime) -> list[str]:
    """Every reason ONE record fails to satisfy its gate. Empty means it does."""
    where = f"mandatory gate {gate_id!r} ({rec.get('_source')})"
    status = rec.get("status")
    if not isinstance(status, str):
        return [f"{where}: malformed record — status is not a string"]
    # Exact match. Normalising case would turn 'pass' or 'Pass' written by a
    # hand-edited or foreign document into a PASS.
    if status != "PASS":
        return [f"{where} status is {status!r}, not PASS"]
    kind = rec.get("kind")
    if not isinstance(kind, str) or not kind:
        return [f"{where}: malformed record — it records no evidence kind"]
    allowed = rule.get("allowed_kinds") or []
    if kind not in allowed:
        return [f"{where} was satisfied by kind {kind!r}; this gate may only be satisfied by "
                f"{sorted(allowed)} (a unit or fixture test cannot stand in for an "
                f"installed-candidate observation)"]
    problems: list[str] = []
    g_hash = rec.get("candidate_sha256")
    if g_hash is None or g_hash == "":
        problems.append(f"{where} records no candidate_sha256 — it cannot be shown to have run "
                        f"against this candidate")
    elif not isinstance(g_hash, str) or not SHA256_RE.fullmatch(g_hash):
        problems.append(f"{where}: malformed record — candidate_sha256 is not 64 lowercase hex")
    elif g_hash != digest:
        problems.append(f"{where} ran against candidate {g_hash[:12]}…, not {digest[:12]}… "
                        f"— evidence for a different artifact")
    if kind == INSTALLED:
        want = rules.get("producer")
        if rec.get("producer") != want:
            problems.append(
                f"{where}: installed-candidate evidence must be produced by {want!r}, not "
                f"{rec.get('producer')!r} — a hand-filed row is not an observation")
        stamp = rec.get("observed_utc", rec.get("_document_utc"))
        seen = parse_utc(stamp)
        max_age = datetime.timedelta(days=int(rules.get("max_age_days") or 0))
        if stamp is None:
            problems.append(f"{where} records no observed_utc — undated installed-candidate "
                            f"evidence cannot be shown to be current")
        elif seen is None:
            problems.append(f"{where}: malformed record — observed_utc {stamp!r} is not "
                            f"YYYY-MM-DDTHH:MM:SSZ")
        elif seen > now + FUTURE_SKEW:
            problems.append(f"{where} claims to have been observed at {stamp}, in the future")
        elif now - seen > max_age:
            problems.append(f"{where} was observed at {stamp}, more than "
                            f"{max_age.days} days ago — stale evidence; re-run "
                            f"build/scripts/candidate-acceptance.sh")
    return problems


def evaluate(candidate: Path, descriptor: dict, evidence: list[tuple[str, object]],
             mandatory: dict, scope: dict, *, version: str, signing_identity: str,
             now: datetime.datetime | None = None) -> tuple[list[str], dict]:
    """Return (refusals, approval). An empty refusal list means promotable."""
    refusals: list[str] = []
    digest = sha256_file(candidate)
    now = now or datetime.datetime.now(datetime.timezone.utc)

    # ---- the descriptor must describe THIS artifact --------------------------
    if not isinstance(descriptor, dict):
        return ["descriptor is malformed: top level is not an object"], {}
    d_hash = (descriptor.get("content_sha256") or "").lower()
    if d_hash != digest:
        refusals.append(
            f"descriptor content_sha256 {d_hash[:12] or '<none>'}… != candidate {digest[:12]}… "
            f"— the descriptor describes a different artifact")
    d_archive = descriptor.get("archive") or ""
    if d_archive and d_archive != candidate.name:
        refusals.append(f"descriptor archive {d_archive!r} != candidate file {candidate.name!r}")
    if descriptor.get("classification") != "release":
        refusals.append(
            f"descriptor classification {descriptor.get('classification')!r} is not 'release' "
            f"(a dev-only build is never promotable)")
    if descriptor.get("dev_only"):
        refusals.append("descriptor marks the candidate dev_only")
    if version and descriptor.get("version") != version:
        refusals.append(f"descriptor version {descriptor.get('version')!r} != {version!r}")
    if not descriptor.get("source_revision"):
        refusals.append("descriptor has no source_revision (null provenance)")
    prov = descriptor.get("build_provenance") or {}
    if not prov.get("verified") or not prov.get("authenticated_signature"):
        refusals.append(
            "descriptor's build attestation is not authenticated — a release requires a detached "
            "signature that verifies against the approved key in an isolated keyring (OB6-01)")

    # ---- what is required: the policy, cross-checked against the scope --------
    required, rules, drift = promotion_policy.required_gates(mandatory, scope)
    for problem in drift:
        refusals.append(f"promotion policy mismatch: {problem}")

    # ---- every mandatory gate, bound to THIS hash ----------------------------
    d_rev = descriptor.get("source_revision")
    by_gate, malformed = collect_evidence(evidence, digest, d_rev if isinstance(d_rev, str) else "")
    refusals.extend(malformed)
    accepted: dict[str, dict] = {}
    for gate_id in sorted(required):
        rule = required[gate_id]
        records = by_gate.get(gate_id) or []
        if not records:
            refusals.append(f"mandatory gate {gate_id!r} is absent from the evidence")
            continue
        # Records for one gate must tell one story. Taking any single one of a
        # disagreeing set would be choosing the answer, so none is taken.
        stories = {(str(r.get("status")), str(r.get("kind")), str(r.get("candidate_sha256")))
                   for r in records}
        if len(stories) > 1:
            refusals.append(
                f"mandatory gate {gate_id!r} has contradictory records: "
                + "; ".join(f"{r.get('status')}/{r.get('kind')}@"
                            f"{str(r.get('candidate_sha256') or '')[:12]} in {r.get('_source')}"
                            for r in records))
        gate_problems: list[str] = []
        for rec in records:
            gate_problems.extend(check_record(gate_id, rule, rec, digest, rules, now))
        refusals.extend(gate_problems)
        if len(stories) == 1 and not gate_problems:
            accepted[gate_id] = records[0]

    approval = {
        "approval_kind": APPROVAL_KIND,
        "schema_version": 1,
        "candidate": {
            "archive": candidate.name,
            "sha256": digest,
            "version": descriptor.get("version"),
            "source_revision": descriptor.get("source_revision"),
            "build_id": descriptor.get("build_id") or (descriptor.get("upstream") or {}).get("build_id"),
        },
        "signing_identity": signing_identity.upper(),
        "approved_utc": None,  # stamped by the caller (promote.sh) — never invented here
        # Only gates whose every record satisfied the policy are listed. On a
        # refusal this document is never written, so a partial list cannot leak.
        "mandatory_gates": [
            {"id": gid, "status": accepted[gid].get("status"),
             "kind": accepted[gid].get("kind"),
             "candidate_sha256": accepted[gid].get("candidate_sha256"),
             "scope_component": required[gid].get("scope_component"),
             "producer": accepted[gid].get("producer"),
             "observed_utc": accepted[gid].get("observed_utc", accepted[gid].get("_document_utc"))}
            for gid in sorted(accepted)
        ],
        "classification": "release",
    }
    return refusals, approval


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Approve ONE exact candidate for the consumer channel")
    ap.add_argument("--candidate", required=True)
    ap.add_argument("--descriptor", required=True, help="the *.manifest.json package.sh emitted")
    ap.add_argument("--evidence", required=True, action="append",
                    help="per-gate evidence. Repeatable: the component gates and the "
                         "candidate-acceptance results live in different documents, and a "
                         "release needs both. Every record for a mandatory gate must pass on "
                         "its own, and records for the same gate must agree.")
    ap.add_argument("--mandatory", required=True, help="release/mandatory-gates.json")
    ap.add_argument("--scope", default=str(DEFAULT_SCOPE),
                    help="release/scope-manifest.json; its pre-ship acceptance gates are "
                         "cross-checked against --mandatory and a mismatch refuses")
    ap.add_argument("--signing-key", required=True, help="40-hex fingerprint of the approved release key")
    ap.add_argument("--version", required=True,
                    help="the OpenBook version being promoted; the descriptor must name exactly this")
    ap.add_argument("--approved-utc", default="", help="RFC3339 stamp supplied by the caller")
    ap.add_argument("--out", default="", help="where to write the approval (default: <candidate>.approval.json)")
    args = ap.parse_args(argv)

    candidate = Path(args.candidate)
    if not candidate.is_file():
        print(f"promote: candidate not found: {candidate}", file=sys.stderr)
        return EXIT_MISSING
    key = args.signing_key.strip().upper()
    if len(key) != 40 or any(c not in "0123456789ABCDEF" for c in key):
        print("promote: --signing-key must be a full 40-hex fingerprint (short ids are refused)",
              file=sys.stderr)
        return EXIT_USAGE

    descriptor = load_json(Path(args.descriptor), "descriptor")
    # Every document is kept whole. evaluate() judges each record for a mandatory
    # gate on its own and refuses when two records disagree, so neither the order
    # of --evidence arguments nor a duplicate row can pick the outcome.
    evidence = [(src, load_json(Path(src), "evidence manifest")) for src in args.evidence]
    mandatory = load_json(Path(args.mandatory), "mandatory-gate policy")
    scope = load_json(Path(args.scope), "scope manifest")

    refusals, approval = evaluate(candidate, descriptor, evidence, mandatory, scope,
                                  version=args.version, signing_identity=key)
    if refusals:
        print("promote: REFUSED — this candidate may not be promoted to the consumer channel:",
              file=sys.stderr)
        for r in refusals:
            print(f"  - {r}", file=sys.stderr)
        return EXIT_REFUSED

    approval["approved_utc"] = args.approved_utc or None
    out = Path(args.out) if args.out else candidate.with_suffix(candidate.suffix + ".approval.json")
    out.write_text(json.dumps(approval, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"promote: APPROVED {candidate.name} ({approval['candidate']['sha256'][:12]}…) -> {out}")
    print("promote: this approval is inert until it is signed by the approved release key.")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
