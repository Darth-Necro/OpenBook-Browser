#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""The promotion policy: which gates a candidate must pass, derived in ONE place.

Two manifests say what the preview needs before it ships:

  * release/scope-manifest.json   — each INCLUDED component lists the
    `acceptance_gates` it must pass in an installed browser before it ships;
  * release/mandatory-gates.json  — the gates build/scripts/promote.sh enforces.

They were maintained by hand, and they drifted: the scope manifest named
`proxy-live-leak-capture` and `ai-provider-integration` as pre-ship gates of the
two shipping extensions while the mandatory list omitted both, so a candidate
could be approved with neither ever having run. This module is the cross-check
that makes that drift a hard failure instead of a silent gap. Every consumer —
the promotion decision (promote_candidate.py), the publisher's re-verification
(make-apt-repo.sh), the evidence producer (candidate-acceptance.sh) and the
offline gate (tests/release/test_scope_manifest.py) — asks this module, so none
of them can hold a private, older idea of what is required.

The rules:

  1. Every acceptance gate an INCLUDED scope component names must be a mandatory
     gate, must accept `installed-candidate` evidence ONLY, and must name that
     component in `scope_component`.
  2. Every mandatory gate that names a `scope_component` must be listed by that
     component in the scope manifest (no orphan left behind by a scope edit).
  3. The policy must state the rules for installed-candidate evidence: who may
     produce it and how old it may be.

CLI (prints the required gates as JSON; exit 1 and the problems on drift):

  promotion_policy.py --mandatory release/mandatory-gates.json \
                      --scope release/scope-manifest.json [--scope-gates]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

MANDATORY_KIND = "openbook-mandatory-gates"
SCOPE_KIND = "openbook-scope-manifest"
INSTALLED = "installed-candidate"
# The evidence kinds release/evidence-manifest.json defines. A rule naming any
# other kind is a typo that would make its gate unsatisfiable or, worse, match
# an equally mistyped record.
KNOWN_KINDS = frozenset({"unit", "fixture-integration", INSTALLED, "native",
                         "reproducibility", "signing"})


def scope_acceptance_gates(scope: dict) -> tuple[dict[str, str], list[str]]:
    """Map each acceptance gate an INCLUDED component names to that component."""
    problems: list[str] = []
    gates: dict[str, str] = {}
    if not isinstance(scope, dict) or scope.get("manifest_kind") != SCOPE_KIND:
        return {}, [f"scope manifest is not an {SCOPE_KIND!r} document"]
    try:
        included = scope["preview"]["components"]["included"]
    except (KeyError, TypeError):
        return {}, ["scope manifest has no preview.components.included list"]
    if not isinstance(included, list) or not included:
        return {}, ["scope manifest preview.components.included is not a non-empty list"]
    for comp in included:
        if not isinstance(comp, dict) or not isinstance(comp.get("id"), str) or not comp["id"]:
            problems.append("scope manifest lists an included component with no id")
            continue
        declared = comp.get("acceptance_gates", [])
        if not isinstance(declared, list) or not all(isinstance(g, str) and g for g in declared):
            problems.append(f"scope component {comp['id']!r}: acceptance_gates must be a list of gate ids")
            continue
        for gid in declared:
            if gid in gates:
                problems.append(f"acceptance gate {gid!r} is claimed by two scope components "
                                f"({gates[gid]!r} and {comp['id']!r})")
            gates[gid] = comp["id"]
    return gates, problems


def required_gates(mandatory: dict, scope: dict) -> tuple[dict[str, dict], dict, list[str]]:
    """Return (gates, evidence_rules, problems).

    `problems` non-empty means the two manifests disagree (or one is malformed)
    and NOTHING may be promoted until they are reconciled: choosing either
    manifest's answer would be choosing the laxer one.
    """
    problems: list[str] = []
    if not isinstance(mandatory, dict) or mandatory.get("manifest_kind") != MANDATORY_KIND:
        return {}, {}, [f"mandatory-gate policy is not an {MANDATORY_KIND!r} document"]
    gates = mandatory.get("gates")
    if not isinstance(gates, dict) or not gates:
        return {}, {}, ["mandatory-gate policy lists no gates"]

    for gid, rule in gates.items():
        if not isinstance(rule, dict):
            problems.append(f"mandatory gate {gid!r}: rule must be an object")
            continue
        kinds = rule.get("allowed_kinds")
        if not isinstance(kinds, list) or not kinds or not all(isinstance(k, str) for k in kinds):
            problems.append(f"mandatory gate {gid!r}: allowed_kinds must be a non-empty list")
        elif set(kinds) - KNOWN_KINDS:
            problems.append(f"mandatory gate {gid!r}: unknown evidence kind(s) "
                            f"{sorted(set(kinds) - KNOWN_KINDS)}")

    rules = mandatory.get("evidence_rules")
    inst = rules.get(INSTALLED) if isinstance(rules, dict) else None
    if not isinstance(inst, dict):
        problems.append(f"mandatory-gate policy has no evidence_rules.{INSTALLED} "
                        f"(producer and max_age_days)")
        inst = {}
    else:
        if not isinstance(inst.get("producer"), str) or not inst["producer"]:
            problems.append(f"evidence_rules.{INSTALLED}.producer must name the evidence producer")
        age = inst.get("max_age_days")
        if not isinstance(age, int) or isinstance(age, bool) or age <= 0:
            problems.append(f"evidence_rules.{INSTALLED}.max_age_days must be a positive integer")

    scope_gates, scope_problems = scope_acceptance_gates(scope)
    problems.extend(scope_problems)
    for gid, comp in sorted(scope_gates.items()):
        rule = gates.get(gid)
        if not isinstance(rule, dict):
            problems.append(
                f"scope component {comp!r} requires acceptance gate {gid!r}, which is NOT in the "
                f"mandatory-gate policy — promotion would not enforce a pre-ship requirement")
            continue
        if rule.get("allowed_kinds") != [INSTALLED]:
            problems.append(
                f"mandatory gate {gid!r} is a pre-ship gate of scope component {comp!r} and must "
                f"accept {INSTALLED!r} evidence only, not {rule.get('allowed_kinds')!r}")
        if rule.get("scope_component") != comp:
            problems.append(
                f"mandatory gate {gid!r} must name scope_component {comp!r} "
                f"(found {rule.get('scope_component')!r})")
    for gid, rule in sorted(gates.items()):
        if isinstance(rule, dict) and "scope_component" in rule and gid not in scope_gates:
            problems.append(
                f"mandatory gate {gid!r} names scope_component {rule.get('scope_component')!r}, but "
                f"no INCLUDED component in the scope manifest lists it as an acceptance gate")

    return ({g: r for g, r in gates.items() if isinstance(r, dict)}, inst, problems)


def load(path: Path, what: str) -> dict:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise SystemExit(f"promotion-policy: {what} not readable: {exc}")
    except ValueError as exc:
        raise SystemExit(f"promotion-policy: {what} is not valid JSON: {exc}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Derive and cross-check the promotion policy")
    ap.add_argument("--mandatory", required=True)
    ap.add_argument("--scope", required=True)
    ap.add_argument("--scope-gates", action="store_true",
                    help="print only the scope-derived gates as '<gate id>\\t<component>' lines")
    args = ap.parse_args(argv)
    gates, rules, problems = required_gates(load(args.mandatory, "mandatory-gate policy"),
                                            load(args.scope, "scope manifest"))
    if problems:
        print("promotion-policy: the scope manifest and the mandatory-gate policy disagree:",
              file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 1
    if args.scope_gates:
        for gid in sorted(gates):
            if "scope_component" in gates[gid]:
                print(f"{gid}\t{gates[gid]['scope_component']}")
        return 0
    print(json.dumps({"gates": {g: {"allowed_kinds": gates[g]["allowed_kinds"],
                                    "scope_component": gates[g].get("scope_component")}
                                for g in sorted(gates)},
                      "evidence_rules": {INSTALLED: rules}}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
