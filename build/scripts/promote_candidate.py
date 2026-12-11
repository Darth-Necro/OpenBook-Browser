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
  * every REQUIRED gate is present in the evidence manifest with status PASS, a
    kind the gate is allowed to be satisfied by, and a candidate_sha256 equal to
    the candidate actually being promoted. The required set is the gates of
    release/mandatory-gates.json UNION the acceptance_gates of every component the
    scope manifest ships (so a retained feature cannot ship without its gate);
    an empty policy, a policy with no "gates", or a rule with no allowed_kinds
    REFUSES instead of approving vacuously;
  * the build attestation is RE-VERIFIED here (signature against the approved
    key in an isolated keyring, identity, completeness, and for archives the
    signed post-packaging inventory) rather than trusting booleans the
    descriptor carries about itself;
  * the approval records the policy hash, scope hash, the exact gate-id set and
    the hash of every evidence document, so the publisher can compare them with
    the repository-pinned set;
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

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_provenance as bp  # noqa: E402

EXIT_OK, EXIT_REFUSED, EXIT_USAGE, EXIT_MISSING = 0, 1, 2, 3

APPROVAL_KIND = "openbook-candidate-approval"
# Anything that is not an affirmative PASS refuses. Listed explicitly so a new
# status string cannot be silently treated as success.
NON_PASS = {"FAIL", "FAILED", "SKIP", "SKIPPED", "NOT_RUN", "NOT-RUN", "NOTRUN",
            "BLOCKED", "PARTIAL", "INCOMPLETE", "UNKNOWN", ""}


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


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def policy_problems(mandatory: object) -> list[str]:
    """A policy that cannot demand anything must not approve everything."""
    if not isinstance(mandatory, dict):
        return ["mandatory-gate policy is not a JSON object"]
    gates = mandatory.get("gates")
    if not isinstance(gates, dict) or not gates:
        return ["mandatory-gate policy has no 'gates' (missing or empty): refusing to approve against "
                "an empty requirement set"]
    problems = []
    for gid, rule in gates.items():
        kinds = rule.get("allowed_kinds") if isinstance(rule, dict) else None
        if not isinstance(kinds, list) or not kinds or not all(isinstance(k, str) and k for k in kinds):
            problems.append(f"mandatory gate {gid!r} has no allowed_kinds: any kind of evidence "
                            f"(including a unit test) would satisfy it")
    return problems


def scope_gate_ids(scope: dict | None) -> list[str]:
    """acceptance_gates of every INCLUDED component of the scope manifest."""
    ids: list[str] = []
    comps = (((scope or {}).get("preview") or {}).get("components") or {}).get("included") or []
    for c in comps:
        for gid in (c.get("acceptance_gates") or []):
            if isinstance(gid, str) and gid and gid not in ids:
                ids.append(gid)
    return ids


def required_gate_ids(mandatory: dict, scope: dict | None) -> list[str]:
    return sorted(set((mandatory.get("gates") or {})) | set(scope_gate_ids(scope)))


def verify_attestation(descriptor: dict, candidate: Path, digest: str, *, provenance: Path | None,
                       inventory: Path | None, keyring: str, key: str, version: str) -> list[str]:
    """Re-verify the build attestation instead of trusting the descriptor.

    The descriptor used to be accepted when it SAID verified/authenticated_signature
    were true, for any file. Now the attestation itself is loaded, its detached
    signature is checked against the approved key in an isolated keyring, its
    identity and completeness are checked, and for an archive the signed
    post-packaging inventory is verified against the candidate's bytes."""
    why: list[str] = []
    dprov = descriptor.get("build_provenance") or {}
    if provenance is None or not provenance.is_file():
        return ["no --provenance given: the build attestation cannot be re-verified, and a descriptor that "
                "merely claims it was authenticated is not evidence"]
    if not key or not keyring:
        return ["no approved attestation key / isolated keyring supplied (--provenance-key, --approved-keyring)"]
    try:
        prov = bp.load(str(provenance))
    except bp.ProvenanceError as e:
        return [f"attestation unusable: {e}"]
    p_hash = bp.sha256_file(str(provenance))
    if (dprov.get("attestation_sha256") or "").lower() != p_hash:
        why.append("descriptor does not name this attestation (build_provenance.attestation_sha256 "
                   f"{(dprov.get('attestation_sha256') or '<none>')[:12]} != {p_hash[:12]}…)")
    ok, reason = bp.verify_signature(str(provenance), approved_key=key, keyring=keyring)
    if not ok:
        why.append(f"attestation signature not authenticated: {reason}")
    up = (descriptor.get("upstream") or {}).get("version") or (version.rsplit("-", 1)[0] if version else "")
    try:
        bp.assert_identity(prov, ob_version=descriptor.get("version") or version, upstream_version=up)
    except bp.ProvenanceError as e:
        why.append(f"attestation identity: {e}")
    why.extend(f"attestation is not release-grade: {g}" for g in bp.release_grade_errors(prov))
    if descriptor.get("source_revision") and prov.get("source_revision") != descriptor.get("source_revision"):
        why.append("attestation source_revision != descriptor source_revision")
    is_archive = candidate.name.endswith((".tar.xz", ".tar.gz", ".tar.bz2")) or descriptor.get("format") == "tar.xz"
    if is_archive:
        if inventory is None or not inventory.is_file():
            why.append("an archive candidate needs its SIGNED post-packaging inventory (--package-inventory)")
        else:
            iok, ireason = bp.verify_signature(str(inventory), approved_key=key, keyring=keyring)
            if not iok:
                why.append(f"package inventory signature not authenticated: {ireason}")
            if (dprov.get("package_inventory_sha256") or "").lower() != bp.sha256_file(str(inventory)):
                why.append("descriptor does not name this package inventory")
            try:
                inv = json.loads(inventory.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as e:
                inv = None
                why.append(f"package inventory unreadable: {e}")
            if inv is not None:
                ierrs, _ = bp.verify_package_inventory(inv, str(candidate), prov, provenance_path=str(provenance))
                why.extend(f"package inventory: {e}" for e in ierrs)
    return why


def evaluate(candidate: Path, descriptor: dict, evidence: dict, mandatory: dict,
             *, version: str, signing_identity: str, scope: dict | None = None,
             provenance: Path | None = None, inventory: Path | None = None,
             keyring: str = "", provenance_key: str = "",
             policy_sha256: str = "", scope_sha256: str = "",
             evidence_sha256: dict | None = None) -> tuple[list[str], dict]:
    """Return (refusals, approval). An empty refusal list means promotable."""
    refusals: list[str] = []
    digest = sha256_file(candidate)
    refusals.extend(policy_problems(mandatory))
    if scope is None:
        refusals.append("no scope manifest: the components the release ships (and their acceptance "
                        "gates) cannot be determined")
    required = required_gate_ids(mandatory, scope) if isinstance(mandatory, dict) else []
    rules = dict((mandatory.get("gates") or {})) if isinstance(mandatory, dict) else {}
    for gid in scope_gate_ids(scope):
        if gid not in rules:
            refusals.append(f"scope manifest ships a component gated on {gid!r} but the mandatory-gate "
                            f"policy has no rule for it")

    # ---- the descriptor must describe THIS artifact --------------------------
    d_hash = (descriptor.get("content_sha256") or "").lower()
    if d_hash != digest:
        refusals.append(
            f"descriptor content_sha256 {d_hash[:12] or '<none>'}… != candidate {digest[:12]}… "
            f"— the descriptor describes a different artifact")
    d_archive = descriptor.get("archive") or ""
    if d_archive != candidate.name:
        refusals.append(f"descriptor archive {d_archive!r} != candidate file {candidate.name!r} "
                        f"(an empty archive name does not describe this file)")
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
    # The booleans above are only what the descriptor says about itself. Re-verify.
    refusals.extend(verify_attestation(descriptor, candidate, digest, provenance=provenance,
                                       inventory=inventory, keyring=keyring, key=provenance_key,
                                       version=version))

    # ---- every mandatory gate, bound to THIS hash ----------------------------
    gates = {}
    for g in evidence.get("gates", []):
        if isinstance(g, dict) and g.get("id"):
            gates[g["id"]] = g
    for gate_id in required:
        rule = rules.get(gate_id) or {}
        allowed_kinds = set(rule.get("allowed_kinds") or [])
        g = gates.get(gate_id)
        if g is None:
            refusals.append(f"mandatory gate {gate_id!r} is absent from the evidence manifest")
            continue
        status = str(g.get("status", "")).upper()
        if status in NON_PASS or status != "PASS":
            refusals.append(f"mandatory gate {gate_id!r} status is {g.get('status')!r}, not PASS")
            continue
        kind = str(g.get("kind", ""))
        if not allowed_kinds or kind not in allowed_kinds:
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
            for gid in required
        ],
        # What the approval was decided AGAINST, so the publisher can compare it
        # with the repository-pinned requirement set instead of trusting this list.
        "required_gate_ids": required,
        "policy_sha256": policy_sha256 or None,
        "scope_manifest_sha256": scope_sha256 or None,
        "evidence_sha256": dict(sorted((evidence_sha256 or {}).items())),
        "attestation_sha256": (descriptor.get("build_provenance") or {}).get("attestation_sha256"),
        "package_inventory_sha256": (descriptor.get("build_provenance") or {}).get("package_inventory_sha256"),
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
    ap.add_argument("--scope-manifest", default=str(Path(__file__).resolve().parents[2] / "release" / "scope-manifest.json"),
                    help="release/scope-manifest.json: components it ships contribute their acceptance_gates")
    ap.add_argument("--provenance", default="", help="the SIGNED build attestation, re-verified here")
    ap.add_argument("--package-inventory", default="", help="the SIGNED post-packaging inventory (archives)")
    ap.add_argument("--approved-keyring", default=os.environ.get("OPENBOOK_PROVENANCE_KEYRING", ""),
                    help="ISOLATED keyring holding only approved keys")
    ap.add_argument("--provenance-key", default=os.environ.get("OPENBOOK_PROVENANCE_PUBKEY", ""),
                    help="40-hex fingerprint the attestation must be signed by")
    ap.add_argument("--signing-key", required=True, help="40-hex fingerprint of the approved release key")
    ap.add_argument("--version", default="")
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
    evidence_hashes: dict[str, str] = {}
    for src in args.evidence:
        evidence_hashes[Path(src).name] = sha256_file(Path(src))
        doc = load_json(Path(src), "evidence manifest")
        for g in doc.get("gates", []):
            if not isinstance(g, dict) or not g.get("id"):
                continue
            gid = g["id"]
            prev = seen.get(gid)
            if prev is not None and (prev.get("status"), prev.get("candidate_sha256")) != \
                    (g.get("status"), g.get("candidate_sha256")):
                # Two documents disagree about the same gate. Refusing is the only
                # safe reading: taking either one would be choosing the answer.
                print(f"promote: REFUSED — evidence documents disagree about gate {gid!r}: "
                      f"{prev.get('status')}@{(prev.get('candidate_sha256') or '')[:12]} vs "
                      f"{g.get('status')}@{(g.get('candidate_sha256') or '')[:12]}", file=sys.stderr)
                return EXIT_REFUSED
            seen[gid] = g
    evidence["gates"] = list(seen.values())
    mandatory = load_json(Path(args.mandatory), "mandatory-gate policy")
    scope = load_json(Path(args.scope_manifest), "scope manifest")

    refusals, approval = evaluate(
        candidate, descriptor, evidence, mandatory, version=args.version, signing_identity=key,
        scope=scope, provenance=Path(args.provenance) if args.provenance else None,
        inventory=Path(args.package_inventory) if args.package_inventory else None,
        keyring=args.approved_keyring, provenance_key=(args.provenance_key or "").strip().upper(),
        policy_sha256=sha256_file(Path(args.mandatory)), scope_sha256=sha256_file(Path(args.scope_manifest)),
        evidence_sha256=evidence_hashes)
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
