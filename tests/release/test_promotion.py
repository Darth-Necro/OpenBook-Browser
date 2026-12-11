#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""OB6-13 regression: promotion to the consumer channel is a real boundary.

Before this, build/scripts/sign.sh took an artifact path and a key handle and
build/scripts/make-apt-repo.sh took a pool directory. Neither consumed the
candidate's evidence, so whoever held the release key could sign and publish a
package whose mandatory runtime gates had never run — the release checklist was
documentation, not a control.

Every case below drives build/scripts/promote_candidate.py, the decision the
promote.sh boundary makes, and asserts it REFUSES: absent evidence, a non-PASS
status, evidence from a different candidate, a gate satisfied by the wrong kind
of evidence (a unit test standing in for an installed-candidate observation), an
unauthenticated attestation, a dev-only descriptor, a mismatched hash and a short
signing-key id. The happy path must still approve, or the boundary would just be
a wall.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROMOTE = ROOT / "build" / "scripts" / "promote_candidate.py"
MANDATORY = ROOT / "release" / "mandatory-gates.json"
KEY = "A" * 40

checks = 0
failures: list[str] = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        failures.append(msg)


def run(tmp: Path, *, descriptor: dict, evidence: dict, candidate: bytes = b"inert-candidate",
        signing_key: str = KEY, version: str | None = "156.0-1", mandatory: dict | None = None,
        extra_evidence: dict | None = None) -> subprocess.CompletedProcess:
    cand = tmp / "openbook-156.0-1-linux-x64.deb"
    cand.write_bytes(candidate)
    (tmp / "d.json").write_text(json.dumps(descriptor))
    (tmp / "e.json").write_text(json.dumps(evidence))
    mand_path = MANDATORY
    if mandatory is not None:
        mand_path = tmp / "mandatory.json"
        mand_path.write_text(json.dumps(mandatory))
    cmd = [sys.executable, str(PROMOTE), "--candidate", str(cand),
           "--descriptor", str(tmp / "d.json"), "--evidence", str(tmp / "e.json"),
           "--mandatory", str(mand_path), "--signing-key", signing_key,
           "--out", str(tmp / "approval.json")]
    if extra_evidence is not None:
        (tmp / "e2.json").write_text(json.dumps(extra_evidence))
        cmd += ["--evidence", str(tmp / "e2.json")]
    if version is not None:
        cmd += ["--version", version]
    return subprocess.run(cmd, capture_output=True, text=True)


def good_descriptor(digest: str) -> dict:
    return {
        "manifest_kind": "openbook-package-manifest",
        "archive": "openbook-156.0-1-linux-x64.deb",
        "version": "156.0-1",
        "content_sha256": digest,
        "source_revision": "b" * 40,
        "build_id": "20260916172247",
        "classification": "release",
        "dev_only": False,
        "build_provenance": {"verified": True, "authenticated_signature": True},
    }


def good_evidence(digest: str) -> dict:
    policy = json.loads(MANDATORY.read_text())
    gates = []
    for gid, rule in policy["gates"].items():
        gates.append({"id": gid, "status": "PASS",
                      "kind": sorted(rule["allowed_kinds"])[0],
                      "candidate_sha256": digest})
    return {"manifest_kind": "openbook-evidence-manifest", "source_revision": "b" * 40,
            "gates": gates}


def main() -> int:
    digest = hashlib.sha256(b"inert-candidate").hexdigest()

    with tempfile.TemporaryDirectory(prefix="openbook-promote-") as td:
        tmp = Path(td)

        # ---- the happy path must approve ----------------------------------
        cp = run(tmp, descriptor=good_descriptor(digest), evidence=good_evidence(digest))
        check(cp.returncode == 0, f"a complete, hash-bound candidate is approved ({cp.stderr.strip()[:90]})")
        if cp.returncode == 0:
            appr = json.loads((tmp / "approval.json").read_text())
            check(appr["approval_kind"] == "openbook-candidate-approval", "an approval descriptor is emitted")
            check(appr["candidate"]["sha256"] == digest, "the approval names the exact candidate hash")
            check(appr["signing_identity"] == KEY, "the approval pins the approved signing identity")
            check(len(appr["mandatory_gates"]) == len(json.loads(MANDATORY.read_text())["gates"]),
                  "the approval records every mandatory gate it checked")

        # ---- refusals -------------------------------------------------------
        def refuses(label: str, **kw) -> None:
            cp = run(tmp, **kw)
            check(cp.returncode == 1, f"REFUSES {label}")

        ev = good_evidence(digest)

        missing = {"gates": [g for g in ev["gates"] if g["id"] != "independent-egress-capture"]}
        refuses("a missing mandatory gate", descriptor=good_descriptor(digest), evidence=missing)

        for bad_status in ("FAIL", "SKIPPED", "NOT_RUN", "NOT-RUN", "BLOCKED", "PARTIAL", "INCOMPLETE"):
            broken = json.loads(json.dumps(ev))
            for g in broken["gates"]:
                if g["id"] == "independent-egress-capture":
                    g["status"] = bad_status
            refuses(f"a mandatory gate whose status is {bad_status}",
                    descriptor=good_descriptor(digest), evidence=broken)

        stale = json.loads(json.dumps(ev))
        for g in stale["gates"]:
            if g["id"] == "installed-candidate-launch":
                g["candidate_sha256"] = "c" * 64
        refuses("evidence produced against a DIFFERENT candidate", descriptor=good_descriptor(digest),
                evidence=stale)

        unbound = json.loads(json.dumps(ev))
        for g in unbound["gates"]:
            if g["id"] == "installed-candidate-launch":
                g.pop("candidate_sha256")
        refuses("a gate that records no candidate hash at all", descriptor=good_descriptor(digest),
                evidence=unbound)

        wrong_kind = json.loads(json.dumps(ev))
        for g in wrong_kind["gates"]:
            if g["id"] == "independent-egress-capture":
                g["kind"] = "unit"
        refuses("a unit test standing in for an installed-candidate gate",
                descriptor=good_descriptor(digest), evidence=wrong_kind)

        d = good_descriptor(digest); d["classification"] = "developer-preview"
        refuses("a dev-only classification", descriptor=d, evidence=ev)

        d = good_descriptor(digest); d["dev_only"] = True
        refuses("a descriptor flagged dev_only", descriptor=d, evidence=ev)

        d = good_descriptor(digest); d["build_provenance"] = {"verified": False,
                                                              "authenticated_signature": False}
        refuses("an unauthenticated build attestation", descriptor=d, evidence=ev)

        d = good_descriptor(digest); d["build_provenance"] = {"verified": True,
                                                              "authenticated_signature": False}
        refuses("a 'verified' attestation with no authenticated signature", descriptor=d, evidence=ev)

        d = good_descriptor(digest); d["content_sha256"] = "d" * 64
        refuses("a descriptor describing a different artifact", descriptor=d, evidence=ev)

        d = good_descriptor(digest); d["source_revision"] = ""
        refuses("a descriptor with null provenance", descriptor=d, evidence=ev)

        d = good_descriptor(digest); d["version"] = "155.0.1-1"
        refuses("a version mismatch", descriptor=d, evidence=ev)

        # ---- review finding 4 / angle 4 F3: the evaluator must not be satisfiable by an
        # empty or lax policy, a sloppy status, a missing version, or unbound evidence ----
        for label, pol in (("an empty gates policy", {"gates": {}}),
                           ("a policy with no gates key", {"manifest_kind": "x"}),
                           ("a policy whose gates is not an object", {"gates": []})):
            cp = run(tmp, descriptor=good_descriptor(digest), evidence=ev, mandatory=pol)
            check(cp.returncode == 1, f"REFUSES {label} (an empty loop would approve anything)")

        lax = json.loads(MANDATORY.read_text())
        first = next(iter(lax["gates"]))
        lax["gates"][first].pop("allowed_kinds")
        wk = json.loads(json.dumps(ev))
        for g in wk["gates"]:
            if g["id"] == first:
                g["kind"] = "unit"
        cp = run(tmp, descriptor=good_descriptor(digest), evidence=wk, mandatory=lax)
        check(cp.returncode == 1, "REFUSES a gate rule with no allowed_kinds (any kind would satisfy it)")

        for odd in ("pass", "Pass", "MAYBE", "OK", "", "PASSED"):
            sloppy = json.loads(json.dumps(ev))
            for g in sloppy["gates"]:
                if g["id"] == "independent-egress-capture":
                    g["status"] = odd
            refuses(f"a gate whose status is {odd!r}, which is not exactly PASS",
                    descriptor=good_descriptor(digest), evidence=sloppy)

        cp = run(tmp, descriptor=good_descriptor(digest), evidence=ev, version=None)
        check(cp.returncode == 2, "REFUSES a missing --version (an empty one skips the version check)")

        unrev = json.loads(json.dumps(ev)); unrev.pop("source_revision")
        refuses("evidence that names no source revision", descriptor=good_descriptor(digest),
                evidence=unrev)
        other_rev = json.loads(json.dumps(ev)); other_rev["source_revision"] = "e" * 40
        refuses("evidence produced from a DIFFERENT source revision",
                descriptor=good_descriptor(digest), evidence=other_rev)

        # Two evidence documents that disagree ONLY on kind: the last one used to win,
        # so a unit test could stand in for an installed-candidate gate by being first.
        weak = json.loads(json.dumps(ev))
        for g in weak["gates"]:
            if g["id"] == "independent-egress-capture":
                g["kind"] = "unit"
        for order, (a, b) in (("bad first", (weak, ev)), ("good first", (ev, weak))):
            cp = run(tmp, descriptor=good_descriptor(digest), evidence=a, extra_evidence=b)
            check(cp.returncode == 1, f"REFUSES evidence documents that differ only in kind ({order})")

        cp = run(tmp, descriptor=good_descriptor(digest), evidence=ev, signing_key=KEY[:16])
        check(cp.returncode == 2, "REFUSES a short (16-hex) signing-key id")

        # A candidate whose bytes changed after the evidence was produced.
        other = hashlib.sha256(b"tampered").hexdigest()
        cp = run(tmp, descriptor=good_descriptor(other), evidence=good_evidence(other),
                 candidate=b"tampered-after-the-fact")
        check(cp.returncode == 1 or json.loads((tmp / "approval.json").read_text())["candidate"]["sha256"]
              == hashlib.sha256(b"tampered-after-the-fact").hexdigest(),
              "the candidate hash is recomputed from the file, never taken from the descriptor")

    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
