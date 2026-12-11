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
  * every gate listed in release/mandatory-gates.json is present in the evidence
    manifest with status PASS, a kind the gate is allowed to be satisfied by, and
    a candidate_sha256 equal to the candidate actually being promoted;
  * FAIL / SKIPPED / NOT_RUN / NOT-RUN / BLOCKED / PARTIAL / missing / stale
    evidence all refuse. Absence is never consent.

On success it emits the approval descriptor that make-apt-repo.sh consumes; that
file is then signed by the release key, so publication can verify approval
independently of whoever runs it.

Exit: 0 approved (approval written); 1 refused; 2 usage; 3 missing input.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

EXIT_OK, EXIT_REFUSED, EXIT_USAGE, EXIT_MISSING = 0, 1, 2, 3

APPROVAL_KIND = "openbook-candidate-approval"
# Only the exact string "PASS" is an affirmative status; every other value (any
# case, any new word) refuses, so no status string can be silently treated as success.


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


def evaluate(candidate: Path, descriptor: dict, evidence: dict, mandatory: dict,
             *, version: str, signing_identity: str) -> tuple[list[str], dict]:
    """Return (refusals, approval). An empty refusal list means promotable."""
    refusals: list[str] = []
    digest = sha256_file(candidate)

    # ---- the descriptor must describe THIS artifact --------------------------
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

    # ---- every mandatory gate, bound to THIS hash ----------------------------
    gates = {}
    for g in evidence.get("gates", []):
        if isinstance(g, dict) and g.get("id"):
            gates[g["id"]] = g
    # The policy is the contract. An empty, missing or malformed one would make the
    # loop below approve anything, so it is itself a refusal (review finding 4).
    policy = mandatory.get("gates")
    if not isinstance(policy, dict) or not policy:
        refusals.append("the mandatory-gate policy defines no gates, so it cannot gate anything")
        policy = {}
    for gate_id, rule in policy.items():
        rule = rule if isinstance(rule, dict) else {}
        allowed_kinds = set(rule.get("allowed_kinds") or [])
        if not allowed_kinds:
            refusals.append(
                f"mandatory gate {gate_id!r} names no allowed_kinds, so any kind of evidence "
                f"(a unit test included) would satisfy it")
            continue
        g = gates.get(gate_id)
        if g is None:
            refusals.append(f"mandatory gate {gate_id!r} is absent from the evidence manifest")
            continue
        # Exact match. Normalising case would turn 'pass' or 'Pass' written by a
        # hand-edited or foreign document into a PASS.
        if g.get("status") != "PASS":
            refusals.append(f"mandatory gate {gate_id!r} status is {g.get('status')!r}, not PASS")
            continue
        kind = str(g.get("kind", ""))
        if kind not in allowed_kinds:
            refusals.append(
                f"mandatory gate {gate_id!r} was satisfied by kind {kind!r}; this gate may only be "
                f"satisfied by {sorted(allowed_kinds)} (a unit test cannot stand in for an "
                f"installed-candidate observation)")
            continue
        g_hash = (g.get("candidate_sha256") or "").lower()
        if not g_hash:
            refusals.append(
                f"mandatory gate {gate_id!r} records no candidate_sha256 — it cannot be shown to "
                f"have run against this candidate")
        elif g_hash != digest:
            refusals.append(
                f"mandatory gate {gate_id!r} ran against candidate {g_hash[:12]}…, not {digest[:12]}… "
                f"— stale evidence")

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
        "mandatory_gates": [
            {"id": gid, "status": gates.get(gid, {}).get("status"),
             "kind": gates.get(gid, {}).get("kind"),
             "candidate_sha256": (gates.get(gid, {}).get("candidate_sha256") or "").lower()}
            for gid in sorted((mandatory.get("gates") or {}))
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
                         "release needs both. A gate appearing in more than one must agree.")
    ap.add_argument("--mandatory", required=True, help="release/mandatory-gates.json")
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
    evidence = {"gates": []}
    seen: dict[str, dict] = {}
    want_rev = str(descriptor.get("source_revision") or "")
    for src in args.evidence:
        doc = load_json(Path(src), "evidence manifest")
        # Evidence must say which source it was produced from, and it must be the
        # source the descriptor was built from. Without this, hand-written or stale
        # PASS records bound only to a hash anyone can copy would be accepted.
        doc_rev = str(doc.get("source_revision") or "")
        if not doc_rev or not want_rev or doc_rev != want_rev:
            print(f"promote: REFUSED — evidence document {src} names source revision "
                  f"{doc_rev[:12] or '<none>'}…, the descriptor names {want_rev[:12] or '<none>'}…",
                  file=sys.stderr)
            return EXIT_REFUSED
        for g in doc.get("gates", []):
            if not isinstance(g, dict) or not g.get("id"):
                continue
            gid = g["id"]
            prev = seen.get(gid)
            if prev is not None and (prev.get("status"), prev.get("kind"),
                                     prev.get("candidate_sha256")) != \
                    (g.get("status"), g.get("kind"), g.get("candidate_sha256")):
                # Two documents disagree about the same gate. Refusing is the only
                # safe reading: taking either one would be choosing the answer.
                print(f"promote: REFUSED — evidence documents disagree about gate {gid!r}: "
                      f"{prev.get('status')}@{(prev.get('candidate_sha256') or '')[:12]} vs "
                      f"{g.get('status')}@{(g.get('candidate_sha256') or '')[:12]}", file=sys.stderr)
                return EXIT_REFUSED
            seen[gid] = g
    evidence["gates"] = list(seen.values())
    mandatory = load_json(Path(args.mandatory), "mandatory-gate policy")

    refusals, approval = evaluate(candidate, descriptor, evidence, mandatory,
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
