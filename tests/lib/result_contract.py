#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""One machine-readable result contract for required controls.

The runners that EMIT this document today are listed in docs/ACCEPTANCE.md
("Result contract adoption"); every other runner still speaks only the exit-code
convention below (0 pass / 1 fail / 77 blocked) and is NOT claimed to emit it.
The contract defines the four outcomes and exit codes so that a wrapper (shell, Python, CI, promotion) cannot turn "could not run" into
"passed" by losing a distinction on the way:

  PASS     the control ran, asserted something (executed > 0), and held.
  FAIL     the control ran and found a defect (exit 1).
  BLOCKED  the control is REQUIRED but its prerequisite is missing, or its
           evidence is incomplete (exit 77). Never a pass. Names the prerequisite.
  SKIP     the control is NOT required in this context and did not run (exit 0
           for that control alone). A required control can never be SKIP.

Exit code of a whole set: 1 if any FAIL, else 77 if any BLOCKED, else 0 - and 77
when nothing at all was executed (an empty run is not a pass).

The document a runner emits (`ResultSet.to_dict()`):

  {"contract": "openbook-result-contract/1", "status": ..., "exit_code": ...,
   "counts": {"executed", "passed", "failed", "blocked", "skipped", "controls"},
   "environment": {...}, "identity": {...}, "controls": [<Control>...]}

  <Control> = {"id", "status", "required", "evidence_kind", "command",
               "assertions": {"executed", "passed", "failed"},
               "prerequisite": {"missing": [...], "reason": "..."},
               "reason", "identity": {...}, "log_refs": [{"path", "sha256"}]}

`validate()` is the single place that decides whether such a document is
internally honest; the tests drive it with deliberately dishonest documents.
"""
from __future__ import annotations

import hashlib
import json
import platform
import sys
from dataclasses import dataclass, field
from pathlib import Path

CONTRACT = "openbook-result-contract/1"
PASS, FAIL, BLOCKED, SKIP = "PASS", "FAIL", "BLOCKED", "SKIP"
STATUSES = (PASS, FAIL, BLOCKED, SKIP)
EVIDENCE_KINDS = ("unit", "fixture-integration", "observed-capture", "installed-candidate", "static")
EXIT_PASS, EXIT_FAIL, EXIT_BLOCKED = 0, 1, 77


class ContractError(ValueError):
    pass


def status_from_exit(code: int | None, *, required: bool = True) -> str:
    """Map a runner's process exit code to a status, the one way every wrapper
    must: 0 PASS, 77 BLOCKED (SKIP when the control is not required), anything
    else - including a signal, a crash, a missing code - FAIL."""
    if code == EXIT_PASS:
        return PASS
    if code == EXIT_BLOCKED:
        return BLOCKED if required else SKIP
    return FAIL


def exit_for(statuses) -> int:
    statuses = list(statuses)
    if FAIL in statuses:
        return EXIT_FAIL
    if BLOCKED in statuses:
        return EXIT_BLOCKED
    if PASS not in statuses:
        return EXIT_BLOCKED          # nothing executed: an empty run is not a pass
    return EXIT_PASS


def environment() -> dict:
    return {"python": platform.python_version(), "platform": platform.platform(), "machine": platform.machine()}


def log_ref(path: Path, root: Path | None = None) -> dict:
    p = Path(path)
    rel = str(p.relative_to(root)) if root and p.is_absolute() and root in p.parents else str(p)
    return {"path": rel, "sha256": hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None}


@dataclass
class Control:
    id: str
    status: str
    required: bool = True
    evidence_kind: str = "unit"
    command: str = ""
    executed: int = 0
    passed: int = 0
    failed: int = 0
    missing: list = field(default_factory=list)
    reason: str = ""
    identity: dict = field(default_factory=dict)
    log_refs: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"id": self.id, "status": self.status, "required": self.required,
                "evidence_kind": self.evidence_kind, "command": self.command,
                "assertions": {"executed": self.executed, "passed": self.passed, "failed": self.failed},
                "prerequisite": {"missing": list(self.missing), "reason": self.reason},
                "reason": self.reason, "identity": dict(self.identity), "log_refs": list(self.log_refs)}


class ResultSet:
    def __init__(self, *, identity: dict | None = None, env: dict | None = None,
                 expected: list | None = None):
        # `expected`: ids of REQUIRED controls this set must report. One that never
        # reports is not absent from the answer: it is BLOCKED (never ran).
        self.expected = list(expected or [])
        self.controls: list = []
        self.identity = dict(identity or {})
        self.env = dict(env or environment())

    def add(self, **kw) -> Control:
        c = Control(**kw)
        self.controls.append(c)
        return c

    def _missing(self) -> list:
        have = {c.id for c in self.controls}
        return [i for i in self.expected if i not in have]

    def _all(self) -> list:
        extra = [Control(id=i, status=BLOCKED, required=True, command="(never reported)",
                         missing=[i], reason=f"required control {i!r} never reported a result")
                 for i in self._missing()]
        return self.controls + extra

    def counts(self) -> dict:
        n = lambda s: sum(1 for c in self._all() if c.status == s)  # noqa: E731
        return {"executed": sum(1 for c in self._all() if c.status in (PASS, FAIL)),
                "passed": n(PASS), "failed": n(FAIL), "blocked": n(BLOCKED), "skipped": n(SKIP),
                "controls": len(self._all())}

    def status(self) -> str:
        code = exit_for(c.status for c in self._all())
        return {EXIT_PASS: PASS, EXIT_FAIL: FAIL, EXIT_BLOCKED: BLOCKED}[code]

    def exit_code(self) -> int:
        return exit_for(c.status for c in self._all())

    def to_dict(self) -> dict:
        doc = {"contract": CONTRACT, "status": self.status(), "exit_code": self.exit_code(),
               "counts": self.counts(), "environment": self.env, "identity": self.identity,
               "controls": [c.to_dict() for c in self._all()]}
        if self.expected:
            doc["expected_required"] = list(self.expected)
        validate(doc)
        return doc


def validate(doc: dict) -> None:
    """Raise ContractError unless `doc` is an honest result document."""
    if not isinstance(doc, dict) or doc.get("contract") != CONTRACT:
        raise ContractError(f"not a {CONTRACT} document")
    controls = doc.get("controls")
    if not isinstance(controls, list):
        raise ContractError("controls must be a list")
    seen = set()
    for c in controls:
        cid = c.get("id")
        if not cid or cid in seen:
            raise ContractError(f"control id missing or duplicated: {cid!r}")
        seen.add(cid)
        st = c.get("status")
        if st not in STATUSES:
            raise ContractError(f"{cid}: status {st!r} is not one of {STATUSES}")
        if c.get("evidence_kind") not in EVIDENCE_KINDS:
            raise ContractError(f"{cid}: evidence_kind {c.get('evidence_kind')!r} is not one of {EVIDENCE_KINDS}")
        a = c.get("assertions") or {}
        pre = c.get("prerequisite") or {}
        if st == PASS:
            if not a.get("executed"):
                raise ContractError(f"{cid}: PASS with no assertion executed (vacuous)")
            if a.get("failed") or a.get("passed", 0) != a.get("executed"):
                raise ContractError(f"{cid}: PASS but assertions passed={a.get('passed')} "
                                    f"failed={a.get('failed')} executed={a.get('executed')}")
            if pre.get("missing"):
                raise ContractError(f"{cid}: PASS with a missing prerequisite {pre['missing']}")
            if c.get("evidence_kind") == "installed-candidate":
                # An installed-candidate PASS must be bound to the candidate it saw and
                # to a hashed log: otherwise it is a claim, not evidence.
                refs = [r for r in (c.get("log_refs") or []) if isinstance(r, dict) and r.get("sha256")]
                ident = c.get("identity") or {}
                if not refs or not any(str(k).endswith(("sha256", "hash")) and ident[k] for k in ident):
                    raise ContractError(f"{cid}: installed-candidate PASS needs a candidate hash in identity "
                                        f"and at least one hashed log_ref")
        if st == FAIL and not a.get("failed") and not c.get("reason"):
            raise ContractError(f"{cid}: FAIL with neither a failed assertion nor a reason")
        if st in (BLOCKED, SKIP):
            if not (pre.get("missing") or c.get("reason")):
                raise ContractError(f"{cid}: {st} must name the prerequisite or reason")
        if st == SKIP and c.get("required"):
            raise ContractError(f"{cid}: a REQUIRED control cannot be SKIP (it is BLOCKED)")
        if not c.get("command"):
            raise ContractError(f"{cid}: no command recorded")
        for ref in c.get("log_refs") or []:
            if not isinstance(ref, dict) or "path" not in ref:
                raise ContractError(f"{cid}: malformed log_ref {ref!r}")
    for want_id in doc.get("expected_required") or []:
        got = next((c for c in controls if c.get("id") == want_id), None)
        if got is None or not got.get("required"):
            raise ContractError(f"expected required control {want_id!r} is absent or not marked required")
    counts = doc.get("counts") or {}
    derived = {"executed": sum(1 for c in controls if c["status"] in (PASS, FAIL)),
               "passed": sum(1 for c in controls if c["status"] == PASS),
               "failed": sum(1 for c in controls if c["status"] == FAIL),
               "blocked": sum(1 for c in controls if c["status"] == BLOCKED),
               "skipped": sum(1 for c in controls if c["status"] == SKIP),
               "controls": len(controls)}
    if counts != derived:
        raise ContractError(f"counts {counts} do not match the controls {derived}")
    want = exit_for(c["status"] for c in controls)
    if doc.get("exit_code") != want:
        raise ContractError(f"exit_code {doc.get('exit_code')} contradicts the controls (must be {want})")
    want_status = {EXIT_PASS: PASS, EXIT_FAIL: FAIL, EXIT_BLOCKED: BLOCKED}[want]
    if doc.get("status") != want_status:
        raise ContractError(f"status {doc.get('status')} contradicts the controls (must be {want_status})")


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) == 2 and args[0] == "validate":
        try:
            doc = json.loads(Path(args[1]).read_text(encoding="utf-8"))
            validate(doc)
        except (OSError, ValueError) as exc:
            print(f"INVALID: {exc}", file=sys.stderr)
            return EXIT_FAIL
        print(f"valid {CONTRACT}: {doc['status']} ({doc['counts']})")
        return EXIT_PASS
    print("usage: result_contract.py validate FILE.json", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
