#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Promotion to the consumer channel is a real boundary (OB6-13), and it
enforces the preview's REAL pre-ship requirements.

Before OB6-13, build/scripts/sign.sh took an artifact path and a key handle and
build/scripts/make-apt-repo.sh took a pool directory. Neither consumed the
candidate's evidence, so whoever held the release key could sign and publish a
package whose mandatory runtime gates had never run.

A later review found the boundary enforced a list that had drifted from the
scope: release/scope-manifest.json names `proxy-live-leak-capture` and
`ai-provider-integration` as pre-ship acceptance gates of the two shipping
extensions, and release/mandatory-gates.json omitted both — a candidate could be
approved with neither ever having run against an installed browser.

Every case drives the NORMAL promotion entry point, `build/scripts/promote.sh`
(with --dry-run, so the decision is made and nothing is signed or published),
and a refusal is only counted when promote.sh names the EXPECTED reason and no
other: a boundary that refuses everything would otherwise pass every negative
case here. The happy path must still approve, or it would just be a wall.

No evidence in this file is real. Every candidate is an inert byte string and
every record is synthesised in a temp directory; nothing here records, implies
or changes the status of any gate for any real artifact.
"""
from __future__ import annotations

import copy
import datetime
import hashlib
import json
import io
import lzma
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROMOTE = ROOT / "build" / "scripts" / "promote.sh"
EVALUATOR = ROOT / "build" / "scripts" / "promote_candidate.py"
ACCEPT = ROOT / "build" / "scripts" / "candidate-acceptance.sh"
MANDATORY = ROOT / "release" / "mandatory-gates.json"
SCOPE = ROOT / "release" / "scope-manifest.json"
# Read, never hard-coded: promote.sh requires the candidate to be a build of
# this checkout's version, and an upstream bump must not break this gate.
VERSION = (ROOT / "VERSION").read_text().strip()
ARCHIVE = f"openbook-{VERSION}-linux-x64.deb"
KEY = "A" * 40
REVISION = "b" * 40
PRODUCER = "build/scripts/candidate-acceptance.sh"
INSTALLED = "installed-candidate"
# The two pre-ship gates of the shipping extensions, and the scope component
# each belongs to. The scope manifest is the source of truth for this pairing;
# main() asserts the manifest still says so.
SCOPE_GATES = {"proxy-live-leak-capture": "proxy-manager",
               "ai-provider-integration": "ai-sidebar"}

checks = 0
failures: list[str] = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        failures.append(msg)


def utc(delta_days: float = 0.0) -> str:
    t = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=delta_days)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def run(tmp: Path, *, descriptor: dict, evidence, candidate: bytes = b"inert-candidate",
        signing_key: str = KEY, mandatory: Path = MANDATORY,
        scope: Path = SCOPE) -> subprocess.CompletedProcess:
    """promote.sh --dry-run over a synthetic candidate. `evidence` is one
    document or a list of documents (each becomes its own --evidence)."""
    cand = tmp / ARCHIVE
    cand.write_bytes(candidate)
    approval = tmp / (ARCHIVE + ".approval.json")
    if approval.exists():
        approval.unlink()
    (tmp / "d.json").write_text(json.dumps(descriptor))
    docs = evidence if isinstance(evidence, list) else [evidence]
    ev_args: list[str] = []
    for i, doc in enumerate(docs):
        path = tmp / f"e{i}.json"
        path.write_text(doc if isinstance(doc, str) else json.dumps(doc))
        ev_args += ["--evidence", str(path)]
    # --dry-run never reads the keyring; promote.sh only requires that one is named.
    keyring = tmp / "approved.gpg"
    keyring.write_bytes(b"")
    # The policy paths are passed only when a case substitutes them, so the
    # ordinary cases exercise promote.sh's own defaults.
    policy_args: list[str] = []
    if mandatory != MANDATORY:
        policy_args += ["--mandatory", str(mandatory)]
    if scope != SCOPE:
        policy_args += ["--scope", str(scope)]
    return subprocess.run(
        ["bash", str(PROMOTE), "--candidate", str(cand), "--descriptor", str(tmp / "d.json"),
         *ev_args, *policy_args,
         "--approved-keyring", str(keyring), "--signing-key", signing_key, "--dry-run"],
        capture_output=True, text=True)


def refusal_lines(cp: subprocess.CompletedProcess) -> list[str]:
    return [ln[4:] for ln in cp.stderr.splitlines() if ln.startswith("  - ")]


def good_descriptor(digest: str) -> dict:
    return {
        "manifest_kind": "openbook-package-manifest",
        "archive": ARCHIVE,
        "version": VERSION,
        "content_sha256": digest,
        "source_revision": REVISION,
        "build_id": "20260916172247",
        "classification": "release",
        "dev_only": False,
        "build_provenance": {"verified": True, "authenticated_signature": True},
    }


def good_record(gid: str, rule: dict, digest: str) -> dict:
    kind = sorted(rule["allowed_kinds"])[0]
    rec = {"id": gid, "status": "PASS", "kind": kind, "candidate_sha256": digest}
    if kind == INSTALLED:
        rec["producer"] = PRODUCER
        rec["observed_utc"] = utc()
    return rec


def good_evidence(digest: str, mandatory: Path = MANDATORY) -> dict:
    policy = json.loads(mandatory.read_text())
    # source_revision equals good_descriptor()'s: promotion refuses evidence that
    # names no source revision or a different one.
    return {"manifest_kind": "openbook-candidate-acceptance",
            "candidate": {"archive": ARCHIVE, "sha256": digest},
            "source_revision": REVISION,
            "generated_utc": utc(),
            "gates": [good_record(gid, rule, digest) for gid, rule in policy["gates"].items()]}


def edit(ev: dict, gid: str, **changes) -> dict:
    """A deep copy of `ev` with one gate's record changed (None deletes a key)."""
    out = copy.deepcopy(ev)
    for g in out["gates"]:
        if g["id"] == gid:
            for k, v in changes.items():
                if v is None:
                    g.pop(k, None)
                else:
                    g[k] = v
    return out


def without(ev: dict, gid: str) -> dict:
    out = copy.deepcopy(ev)
    out["gates"] = [g for g in out["gates"] if g["id"] != gid]
    return out


def inert_candidate_tar() -> bytes:
    """A tar.xz shaped just enough like a candidate for candidate-acceptance.sh
    to unpack it and find an install root. It contains no browser."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tf:
        body = b"[App]\nVendor=OpenBook\nName=OpenBook\n"
        info = tarfile.TarInfo("openbook/application.ini")
        info.size = len(body)
        tf.addfile(info, io.BytesIO(body))
    return lzma.compress(raw.getvalue())


def main() -> int:
    digest = hashlib.sha256(b"inert-candidate").hexdigest()
    policy = json.loads(MANDATORY.read_text())
    scope = json.loads(SCOPE.read_text())

    # ---- the scope manifest still names these as pre-ship gates ------------
    declared = {g: c["id"] for c in scope["preview"]["components"]["included"]
                for g in c.get("acceptance_gates", [])}
    check(declared == SCOPE_GATES,
          f"the scope manifest's pre-ship acceptance gates are the ones this file exercises ({declared})")
    for gid, comp in SCOPE_GATES.items():
        rule = policy["gates"].get(gid, {})
        check(rule.get("allowed_kinds") == [INSTALLED] and rule.get("scope_component") == comp,
              f"{gid} is a mandatory, installed-candidate-only gate of scope component {comp}")
    check("signed-update-n-to-n1" in policy["gates"]
          and policy["gates"]["signed-update-n-to-n1"]["allowed_kinds"] == [INSTALLED],
          "signed-update-n-to-n1 is still a mandatory, installed-candidate-only gate")

    with tempfile.TemporaryDirectory(prefix="openbook-promote-") as td:
        tmp = Path(td)
        ev = good_evidence(digest)
        desc = good_descriptor(digest)

        # ---- the happy path must approve ----------------------------------
        cp = run(tmp, descriptor=desc, evidence=ev)
        check(cp.returncode == 0,
              f"a candidate with valid evidence for EVERY mandatory gate is approved ({cp.stderr.strip()[:200]})")
        if cp.returncode == 0:
            appr = json.loads((tmp / (ARCHIVE + ".approval.json")).read_text())
            check(appr["approval_kind"] == "openbook-candidate-approval", "an approval descriptor is emitted")
            check(appr["candidate"]["sha256"] == digest, "the approval names the exact candidate hash")
            check(appr["signing_identity"] == KEY, "the approval pins the approved signing identity")
            listed = {g["id"]: g for g in appr["mandatory_gates"]}
            check(set(listed) == set(policy["gates"]),
                  "the approval records every mandatory gate it checked")
            for gid, comp in SCOPE_GATES.items():
                g = listed.get(gid, {})
                check(g.get("status") == "PASS" and g.get("kind") == INSTALLED
                      and g.get("candidate_sha256") == digest and g.get("scope_component") == comp,
                      f"the approval records {gid} as installed-candidate evidence bound to the candidate hash")

        def refuses(label: str, needle: str, *, only: bool = True, **kw) -> None:
            """Refused, for the EXPECTED reason — and (only=True) for no other."""
            kw.setdefault("descriptor", desc)
            cp = run(tmp, **kw)
            lines = refusal_lines(cp)
            named = [ln for ln in lines if needle in ln]
            ok = cp.returncode == 1 and bool(named) and (not only or len(lines) == len(named))
            check(ok, f"REFUSES {label}" + ("" if ok else
                  f" — rc={cp.returncode}, wanted {needle!r}, got {lines or cp.stderr.strip()[:300]}"))
            check(not (tmp / (ARCHIVE + ".approval.json")).exists(),
                  f"no approval is written when promotion refuses {label}")

        # ---- the two pre-ship extension gates, and signed-update ------------
        for gid in (*SCOPE_GATES, "signed-update-n-to-n1"):
            tag = f"mandatory gate {gid!r}"
            refuses(f"{gid} absent (every other gate PASS)", f"{tag} is absent",
                    evidence=without(ev, gid))
            for bad in ("BLOCKED", "FAIL", "SKIPPED", "NOT_RUN", "PARTIAL"):
                refuses(f"{gid} recorded {bad}", f"status is {bad!r}, not PASS",
                        evidence=edit(ev, gid, status=bad))

        for gid in SCOPE_GATES:
            other = hashlib.sha256(b"a different artifact").hexdigest()
            refuses(f"{gid} evidence bound to a DIFFERENT artifact", "evidence for a different artifact",
                    evidence=edit(ev, gid, candidate_sha256=other))
            refuses(f"{gid} evidence with no artifact hash", "records no candidate_sha256",
                    evidence=edit(ev, gid, candidate_sha256=None))
            max_age = policy.get("evidence_rules", {}).get(INSTALLED, {}).get("max_age_days", 30)
            refuses(f"{gid} evidence older than the {max_age}-day freshness window", "stale evidence",
                    evidence=edit(ev, gid, observed_utc=utc(-(max_age + 1))))
            cp = run(tmp, descriptor=desc, evidence=edit(ev, gid, observed_utc=utc(-(max_age - 1))))
            check(cp.returncode == 0, f"{gid} evidence INSIDE the freshness window is still accepted "
                                      f"({cp.stderr.strip()[:120]})")
            undated = edit(ev, gid, observed_utc=None)
            undated.pop("generated_utc")
            refuses(f"UNDATED {gid} evidence", "records no observed_utc", evidence=undated)
            refuses(f"{gid} evidence dated in the future", "in the future",
                    evidence=edit(ev, gid, observed_utc=utc(+2)))
            refuses(f"{gid} evidence with an unparsable date", "is not YYYY-MM-DDTHH:MM:SSZ",
                    evidence=edit(ev, gid, observed_utc="last tuesday"))
            for kind in ("unit", "fixture-integration"):
                refuses(f"{kind} evidence offered for the installed-candidate gate {gid}",
                        f"was satisfied by kind {kind!r}", evidence=edit(ev, gid, kind=kind))
            refuses(f"{gid} evidence with no evidence kind", "records no evidence kind",
                    evidence=edit(ev, gid, kind=None))
            refuses(f"{gid} evidence not produced by candidate-acceptance.sh",
                    "must be produced by", evidence=edit(ev, gid, producer="tests/leak/failclosed_sim.py"))
            refuses(f"{gid} evidence that names no producer", "must be produced by",
                    evidence=edit(ev, gid, producer=None))
            refuses(f"{gid} evidence with a malformed artifact hash", "is not 64 lowercase hex",
                    evidence=edit(ev, gid, candidate_sha256=digest.upper()))
            refuses(f"{gid} evidence with a non-string status", "status is not a string",
                    evidence=edit(ev, gid, status=True))

            # Contradictory records must never yield a pass — in one document or
            # across two, and whichever comes first.
            blocked = {"manifest_kind": "openbook-evidence-manifest", "source_revision": REVISION,
                       "gates": [{"id": gid, "status": "BLOCKED", "kind": INSTALLED,
                                  "candidate_sha256": digest}]}
            for order, docs in (("PASS then BLOCKED", [ev, blocked]), ("BLOCKED then PASS", [blocked, ev])):
                refuses(f"contradictory {gid} records across documents ({order})",
                        "contradictory records", only=False, evidence=docs)
            dup = copy.deepcopy(ev)
            dup["gates"].append({"id": gid, "status": "FAIL", "kind": INSTALLED,
                                 "candidate_sha256": digest, "producer": PRODUCER,
                                 "observed_utc": utc()})
            refuses(f"a PASS and a FAIL for {gid} in ONE document", "contradictory records",
                    only=False, evidence=dup)
            dup = copy.deepcopy(ev)
            dup["gates"].insert(0, {"id": gid, "status": "PASS", "kind": "unit",
                                    "candidate_sha256": digest})
            refuses(f"a unit PASS filed beside the installed PASS for {gid}", "contradictory records",
                    only=False, evidence=dup)

        # ---- malformed evidence documents ------------------------------------
        refuses("an evidence document that is not an object", "top level is not an object",
                only=False, evidence="[]")
        bad = copy.deepcopy(ev); bad["manifest_kind"] = "openbook-unit-report"
        refuses("an evidence document of an unknown kind", "manifest_kind", only=False, evidence=bad)
        bad = copy.deepcopy(ev); bad["gates"] = {g["id"]: g for g in ev["gates"]}
        refuses("an evidence document whose gates are not a list", "'gates' is not a list",
                only=False, evidence=bad)
        bad = copy.deepcopy(ev); bad["gates"].append("proxy-live-leak-capture: PASS")
        refuses("an evidence row that is not a record", "is not a record with a gate id", evidence=bad)
        cp = run(tmp, descriptor=desc, evidence="{not json")
        check(cp.returncode == 1 and "not valid JSON" in cp.stderr,
              "REFUSES an evidence document that is not JSON")
        bad = copy.deepcopy(ev); bad["candidate"]["sha256"] = "e" * 64
        refuses("an acceptance document recorded for a different candidate", "wrong artifact", evidence=bad)

        # ---- the scope manifest and the mandatory list cannot drift ---------
        drift_scope = copy.deepcopy(scope)
        drift_scope["preview"]["components"]["included"][-1]["acceptance_gates"].append("new-preship-gate")
        (tmp / "scope-extra.json").write_text(json.dumps(drift_scope))
        refuses("a scope pre-ship gate that the mandatory list does not carry",
                "requires acceptance gate 'new-preship-gate', which is NOT in the mandatory-gate policy",
                evidence=ev, scope=tmp / "scope-extra.json")

        for gid in SCOPE_GATES:
            dropped = copy.deepcopy(policy)
            dropped["gates"].pop(gid, None)
            path = tmp / f"mandatory-without-{gid}.json"
            path.write_text(json.dumps(dropped))
            # The evidence is complete for the SHORTER list: only the cross-check
            # against the scope manifest can refuse this.
            refuses(f"a mandatory list that has lost {gid} (the original drift)",
                    f"requires acceptance gate {gid!r}, which is NOT in the mandatory-gate policy",
                    evidence=good_evidence(digest, path), mandatory=path)

            widened = copy.deepcopy(policy)
            widened["gates"].setdefault(gid, {})["allowed_kinds"] = ["unit", INSTALLED]
            path = tmp / f"mandatory-widened-{gid}.json"
            path.write_text(json.dumps(widened))
            refuses(f"a mandatory list that lets unit evidence satisfy {gid}",
                    "must accept 'installed-candidate' evidence only",
                    evidence=edit(ev, gid, kind="unit", producer=None, observed_utc=None), mandatory=path)

        orphan_scope = copy.deepcopy(scope)
        for c in orphan_scope["preview"]["components"]["included"]:
            c.pop("acceptance_gates", None)
        (tmp / "scope-none.json").write_text(json.dumps(orphan_scope))
        refuses("a scope manifest that silently dropped its pre-ship gates",
                "no INCLUDED component in the scope manifest lists it", evidence=ev,
                scope=tmp / "scope-none.json")

        norules = copy.deepcopy(policy); norules.pop("evidence_rules", None)
        (tmp / "mandatory-norules.json").write_text(json.dumps(norules))
        refuses("a mandatory list with no installed-candidate evidence rules",
                "has no evidence_rules.installed-candidate", only=False, evidence=ev,
                mandatory=tmp / "mandatory-norules.json")

        # ---- the pre-existing boundary (OB6-13) is unchanged -----------------
        refuses("a missing mandatory gate", "'independent-egress-capture' is absent",
                evidence=without(ev, "independent-egress-capture"))
        for bad_status in ("FAIL", "SKIPPED", "NOT_RUN", "NOT-RUN", "BLOCKED", "PARTIAL", "INCOMPLETE"):
            refuses(f"a mandatory gate whose status is {bad_status}", f"status is {bad_status!r}, not PASS",
                    evidence=edit(ev, "independent-egress-capture", status=bad_status))
        refuses("evidence produced against a DIFFERENT candidate", "evidence for a different artifact",
                evidence=edit(ev, "installed-candidate-launch", candidate_sha256="c" * 64))
        refuses("a gate that records no candidate hash at all", "records no candidate_sha256",
                evidence=edit(ev, "installed-candidate-launch", candidate_sha256=None))
        refuses("a unit test standing in for an installed-candidate gate", "was satisfied by kind 'unit'",
                evidence=edit(ev, "independent-egress-capture", kind="unit"))
        for gid in ("component-gates", "release-permissions-invariant", "package-identity-and-seal"):
            check(INSTALLED not in policy["gates"][gid]["allowed_kinds"]
                  or len(policy["gates"][gid]["allowed_kinds"]) > 1,
                  f"{gid} keeps its pre-existing evidence kinds ({policy['gates'][gid]['allowed_kinds']})")

        d = good_descriptor(digest); d["classification"] = "developer-preview"
        refuses("a dev-only classification", "is not 'release'", descriptor=d, evidence=ev)
        d = good_descriptor(digest); d["dev_only"] = True
        refuses("a descriptor flagged dev_only", "dev_only", descriptor=d, evidence=ev)
        d = good_descriptor(digest); d["build_provenance"] = {"verified": False,
                                                              "authenticated_signature": False}
        refuses("an unauthenticated build attestation", "not authenticated", descriptor=d, evidence=ev)
        d = good_descriptor(digest); d["build_provenance"] = {"verified": True,
                                                              "authenticated_signature": False}
        refuses("a 'verified' attestation with no authenticated signature", "not authenticated",
                descriptor=d, evidence=ev)
        d = good_descriptor(digest); d["content_sha256"] = "d" * 64
        refuses("a descriptor describing a different artifact", "describes a different artifact",
                descriptor=d, evidence=ev)
        d = good_descriptor(digest); d["source_revision"] = ""
        # Also refused because no evidence can match a revision the descriptor does not name.
        refuses("a descriptor with null provenance", "no source_revision", only=False,
                descriptor=d, evidence=ev)
        d = good_descriptor(digest); d["version"] = "1.0-1"
        refuses("a version mismatch", "descriptor version", descriptor=d, evidence=ev)

        cp = run(tmp, descriptor=desc, evidence=ev, signing_key=KEY[:16])
        check(cp.returncode == 1 and "40-hex" in cp.stderr, "REFUSES a short (16-hex) signing-key id")

        # An acceptance report that says it could not keep its evidence.
        for kept in ({"status": "NOT-RETAINED", "error": "could not copy the evidence"},
                     {"status": "INCOMPLETE", "error": "no egress-verdict file(s)"}, "yes"):
            refuses(f"an acceptance report whose evidence block is {kept!r}", "evidence was not retained",
                    descriptor=desc, evidence={**ev, "evidence": kept})
        cp = run(tmp, descriptor=desc, evidence={**ev, "evidence": {"status": "RETAINED", "files": []}})
        check(cp.returncode == 0, f"an acceptance report with RETAINED evidence is accepted (rc={cp.returncode})")

        # ---- the evaluator must not be satisfiable by an empty or lax policy, a
        # sloppy status, a missing version, or evidence unbound to the source ----
        for label, pol, needle in (
                ("an empty gates policy", {"gates": {}}, "mandatory-gate policy is not"),
                ("a policy with no gates key", {"manifest_kind": "x"}, "mandatory-gate policy is not"),
                ("a policy whose gates is not an object", {"gates": []}, "mandatory-gate policy is not"),
                ("a well-formed policy that lists no gates",
                 {**policy, "gates": {}}, "mandatory-gate policy lists no gates"),
                ("a well-formed policy whose gates is a list",
                 {**policy, "gates": []}, "mandatory-gate policy lists no gates")):
            (tmp / "mandatory-empty.json").write_text(json.dumps(pol))
            refuses(f"{label} (an empty loop would approve anything)", needle, only=False,
                    evidence=ev, mandatory=tmp / "mandatory-empty.json")

        lax = copy.deepcopy(policy)
        first = next(iter(lax["gates"]))
        lax["gates"][first].pop("allowed_kinds")
        (tmp / "mandatory-lax.json").write_text(json.dumps(lax))
        refuses("a gate rule with no allowed_kinds (any kind would satisfy it)",
                f"mandatory gate {first!r}: allowed_kinds must be a non-empty list", only=False,
                evidence=edit(ev, first, kind="unit"), mandatory=tmp / "mandatory-lax.json")

        for odd in ("pass", "Pass", "MAYBE", "OK", "", "PASSED"):
            refuses(f"a gate whose status is {odd!r}, which is not exactly PASS",
                    f"status is {odd!r}, not PASS",
                    evidence=edit(ev, "independent-egress-capture", status=odd))

        # promote.sh always passes --version; the evaluator itself must not run without it.
        cand = tmp / ARCHIVE
        cand.write_bytes(b"inert-candidate")
        (tmp / "d.json").write_text(json.dumps(desc))
        (tmp / "e0.json").write_text(json.dumps(ev))
        cp = subprocess.run(
            [sys.executable, str(EVALUATOR), "--candidate", str(cand), "--descriptor", str(tmp / "d.json"),
             "--evidence", str(tmp / "e0.json"), "--mandatory", str(MANDATORY),
             "--signing-key", KEY, "--out", str(tmp / "direct-approval.json")],
            capture_output=True, text=True)
        check(cp.returncode == 2 and not (tmp / "direct-approval.json").exists(),
              "promote_candidate.py REFUSES a missing --version (an empty one skips the version check)")

        unrev = copy.deepcopy(ev); unrev.pop("source_revision")
        refuses("evidence that names no source revision", "names source revision <none>", evidence=unrev)
        other_rev = copy.deepcopy(ev); other_rev["source_revision"] = "e" * 40
        refuses("evidence produced from a DIFFERENT source revision", "names source revision eeeeeeeeeeee",
                evidence=other_rev)
        refuses("evidence whose source revision is not a string", "names source revision <none>",
                evidence={**ev, "source_revision": 7})
        # One document bound to the right revision never covers for one that is not.
        refuses("two evidence documents, one from a different source revision",
                "names source revision eeeeeeeeeeee", evidence=[ev, other_rev])

        # Two evidence documents that disagree ONLY on kind: the last one used to win,
        # so a unit test could stand in for an installed-candidate gate by being first.
        weak = edit(ev, "independent-egress-capture", kind="unit")
        for order, docs in (("bad first", [weak, ev]), ("good first", [ev, weak])):
            refuses(f"evidence documents that differ only in kind ({order})", "contradictory records",
                    only=False, evidence=docs)

        # A candidate whose bytes changed after the evidence was produced: the
        # hash is recomputed from the file, never taken from the descriptor.
        other = hashlib.sha256(b"tampered").hexdigest()
        refuses("a candidate changed after its evidence was produced", "wrong artifact", only=False,
                descriptor=good_descriptor(other), evidence=good_evidence(other),
                candidate=b"tampered-after-the-fact")

        # ---- evidence GENERATION never omits a pre-ship gate -----------------
        # candidate-acceptance.sh on an inert archive (no browser inside): the
        # two scope gates must be written, by name, BLOCKED — and that document
        # must refuse promotion on them. Nothing here can produce a PASS.
        cand = tmp / "inert-acceptance-fixture.tar.xz"
        cand.write_bytes(inert_candidate_tar())
        out = tmp / "acceptance.json"
        acc = subprocess.run(["bash", str(ACCEPT), "--candidate", str(cand), "--out", str(out)],
                             capture_output=True, text=True,
                             env={**os.environ, "TMPDIR": str(tmp)})
        check(out.is_file(), f"candidate-acceptance.sh wrote its evidence document ({acc.stderr.strip()[-200:]})")
        if out.is_file():
            doc = json.loads(out.read_text())
            rows = {g["id"]: g for g in doc["gates"]}
            cand_sha = hashlib.sha256(cand.read_bytes()).hexdigest()
            for gid in (*SCOPE_GATES, "signed-update-n-to-n1"):
                g = rows.get(gid, {})
                check(g.get("status") == "BLOCKED" and g.get("kind") == INSTALLED
                      and g.get("candidate_sha256") == cand_sha and g.get("producer") == PRODUCER
                      and isinstance(g.get("observed_utc"), str),
                      f"candidate-acceptance.sh records {gid} BLOCKED, installed-candidate, hash-bound "
                      f"(never omitted, never PASS) — got {g.get('status')!r}")
            check(not any(g.get("status") == "PASS" and g.get("kind") == INSTALLED for g in doc["gates"]),
                  "an archive with no browser in it yields no installed-candidate PASS at all")
            check(doc.get("source_revision") == "",
                  "a run with no --descriptor records an empty source_revision, never an invented one")
            (tmp / "d2.json").write_text(json.dumps({**good_descriptor(cand_sha), "archive": cand.name}))
            # No --mandatory / --scope: this run uses promote.sh's own defaults.
            cp = subprocess.run(
                ["bash", str(PROMOTE), "--candidate", str(cand), "--descriptor", str(tmp / "d2.json"),
                 "--evidence", str(out), "--approved-keyring", str(tmp / "approved.gpg"),
                 "--signing-key", KEY, "--dry-run"], capture_output=True, text=True)
            lines = refusal_lines(cp)
            check(cp.returncode == 1 and any("names source revision <none>" in ln for ln in lines),
                  "promote.sh refuses that document for naming no source revision")
            for gid in SCOPE_GATES:
                check(cp.returncode == 1 and any(f"mandatory gate {gid!r}" in ln and "'BLOCKED'" in ln
                                                 for ln in lines),
                      f"promote.sh (default policy paths) refuses that document on {gid} BLOCKED")

    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
