#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""release-gate.sh: the privilege the root-only Python gate runs under (ADR-0062).

`release-gate.sh` is the only producer of the `component-gates` evidence row, and that row
is one of the ten mandatory promotion gates. One of the Python gates it runs,
tests/install-upgrade/test_rehearse_update.py, needs real root (unshare, chroot) and answers
`SKIP: needs root for namespaces`, exit 77, to an ordinary user. Exit 77 is counted as a FAIL,
which is right: a gate that did not run is not a pass. But CI runs that gate through
`sudo -E env "PATH=$PATH"` (ci.yml, release.yml) while the gate loop ran it as the invoking
user, so the first end-to-end run of the script as an ordinary user with passwordless sudo
recorded component-gates=FAIL with that one failing row, and the row could not be PASS for any
candidate, whoever ran it.

The loop now asks `gate_prefix` for each gate. This test pins that function down through the
script's own `--privilege-plan` entry point, with `id` and `sudo` shadowed on a private PATH so
it behaves the same unprivileged in CI and as root on a build host, and asserts:

  * an ordinary user with passwordless sudo runs ONLY test_rehearse_update.py through
    `sudo -n -E env PATH=... PYTHONDONTWRITEBYTECODE=1`, after probing sudo exactly once;
  * when the context cannot be had (no sudo, a sudo that wants a password) the prefix is
    empty, so the gate still exits 77 and the unchanged rule still counts that a FAIL;
  * root, and every other gate, run as themselves; root never touches sudo;
  * the loop really applies the prefix, the 77-is-a-FAIL rule is intact, and the escalation
    has the same shape as the CI step;
  * each mutation of the above is noticed.

This is FIXTURE evidence about the wiring. That one invocation reaches PASS is shown by running
the real script, which is the record in docs/DECISIONS.md ADR-0062, not by this test.

Run: python3 tests/release/test_release_gate_privilege.py
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SCRIPT_REL = "build/scripts/release-gate.sh"

REHEARSE = "tests/install-upgrade/test_rehearse_update.py"
DEB_BUILD = "tests/install-upgrade/test_deb_build.py"
OTHERS = (
    DEB_BUILD,
    "tests/release/test_promotion.py",
    "tests/install-upgrade/test_apt_repo.py",
    "tests/leak/test_egress_classifier.py",
    "tests/acceptance/test_marionette_probe.py",
    "tests/phase0/test_phase0_structure.py",
)

CHECKS = 0
FAILURES: list = []


def check(cond: bool, msg: str) -> bool:
    global CHECKS
    CHECKS += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        FAILURES.append(msg)
    return bool(cond)


def real(tool: str) -> str:
    p = shutil.which(tool)
    if not p:
        print(f"  FAIL: {tool} is not installed; the test cannot build its private PATH")
        sys.exit(1)
    return p


def make_path(d: Path, *, sudo: bool) -> Path:
    """A PATH holding only what the plan needs. `id` always answers $OB_TEST_EUID; `sudo` exists
    only when asked, so `command -v sudo` sees the host the case describes."""
    d.mkdir(parents=True)
    for tool in ("dirname", "env"):
        (d / tool).symlink_to(real(tool))

    def w(name: str, body: str) -> None:
        p = d / name
        p.write_text("#!/bin/sh\n" + body)
        p.chmod(0o755)

    w("id", 'case "$1" in -u) echo "$OB_TEST_EUID";; *) echo "id: unexpected $*" >&2; exit 99;; esac\n')
    if sudo:
        # Only the non-interactive form; `-n true` answers whether passwordless sudo exists.
        w("sudo", 'echo "sudo $*" >> "$OB_TEST_LOG"\n'
                  '[ "$1" = "-n" ] || exit 99\nshift\n'
                  '[ "$OB_TEST_SUDO" = yes ] || exit 1\n'
                  '[ "$1" = "true" ] && exit 0\nexit 98\n')
    return d


class Host:
    """One described host: who is running the script, and whether sudo is installed and passwordless."""

    def __init__(self, td: Path, name: str, *, euid: int, sudo: bool, sudo_ok: bool = True,
                 script: Path | None = None):
        self.dir = td / name
        self.dir.mkdir(parents=True)
        self.path = make_path(self.dir / "bin", sudo=sudo)
        self.log = self.dir / "calls.log"
        self.log.write_text("")
        self.euid = euid
        self.sudo_ok = sudo_ok
        self.script = script or (ROOT / SCRIPT_REL)

    def plan(self, gate: str) -> tuple[list, str]:
        env = {"PATH": str(self.path), "OB_TEST_EUID": str(self.euid), "OB_TEST_LOG": str(self.log),
               "OB_TEST_SUDO": "yes" if self.sudo_ok else "no", "LC_ALL": "C"}
        cp = subprocess.run([real("bash"), str(self.script), "--privilege-plan", gate],
                            capture_output=True, text=True, env=env, timeout=60)
        if cp.returncode != 0:
            return ["<script failed>", cp.stderr.strip()[:200]], ""
        prefix, note = [], ""
        for line in cp.stdout.splitlines():
            if line.startswith("prefix:"):
                prefix = line[len("prefix:"):].split()
            elif line.startswith("note:"):
                note = line[len("note:"):].strip()
        return prefix, note

    def calls(self) -> list:
        return self.log.read_text().splitlines()


def expectations(td: Path, tag: str, script: Path | None = None, *, report: bool = False) -> list:
    """The behaviours that must hold. Returns [(ok, message)]; `report` prints them as checks."""
    out: list = []

    def add(ok: bool, msg: str) -> None:
        out.append((bool(ok), msg))

    # --- an ordinary user with passwordless sudo (CI runner, developer machine) ---
    h = Host(td, f"{tag}-user", euid=4242, sudo=True, script=script)
    pre, note = h.plan(REHEARSE)
    add(pre[:4] == ["sudo", "-n", "-E", "env"] and len(pre) == 6 and pre[4] == f"PATH={h.path}"
        and pre[5] == "PYTHONDONTWRITEBYTECODE=1",
        f"an ordinary user with passwordless sudo runs {REHEARSE} through `sudo -n -E env PATH=... PYTHONDONTWRITEBYTECODE=1` ({pre})")
    add(note == "run as root through sudo -n", f"...and the note says so ({note!r})")
    add(h.calls().count("sudo -n true") == 1, f"...after probing passwordless sudo exactly once ({h.calls()})")
    add(all(h.plan(g) == ([], "") for g in OTHERS), "an ordinary user runs every other gate (test_deb_build.py included) as itself")
    add(h.calls() == ["sudo -n true"], f"no other gate probes or uses sudo ({h.calls()})")

    # --- an ordinary user whose sudo wants a password, or that has no sudo: nothing escalates ---
    h = Host(td, f"{tag}-pw", euid=4242, sudo=True, sudo_ok=False, script=script)
    add(h.plan(REHEARSE) == ([], "") and h.calls() == ["sudo -n true"],
        f"a sudo that needs a password is probed, not used: the gate still exits 77 and is still a FAIL ({h.calls()})")
    h = Host(td, f"{tag}-nosudo", euid=4242, sudo=False, script=script)
    add(h.plan(REHEARSE) == ([], ""), "a host without sudo does not escalate")

    # --- root: every gate runs as itself, and sudo is never touched ---
    h = Host(td, f"{tag}-root", euid=0, sudo=True, script=script)
    add(h.plan(REHEARSE) == ([], "") and all(h.plan(g) == ([], "") for g in OTHERS),
        "root runs every gate as itself")
    add(h.calls() == [], f"root never touches sudo ({h.calls()})")

    if report:
        for ok, msg in out:
            check(ok, msg)
    return out


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def mutate(text: str, old: str, new: str) -> str:
    if old not in text:
        print(f"  FAIL: mutation target not found (the test is stale): {old!r}")
        FAILURES.append(f"stale mutation: {old!r}")
        sys.exit(1)
    return text.replace(old, new, 1)


def main() -> int:
    td = Path(tempfile.mkdtemp(prefix="ob-gate-priv."))
    try:
        print("== the privilege the root-only gate runs under")
        expectations(td, "real", report=True)

        print("\n== the loop applies it, and the exit-77 rule is unchanged")
        text = read(SCRIPT_REL)
        check('gate_prefix "$t"' in text and '${GATE_PREFIX[@]+"${GATE_PREFIX[@]}"} python3 "$t"' in text,
              "the Python gate loop asks gate_prefix for every gate and runs `python3 $t` behind the prefix")
        check(text.count(REHEARSE) >= 2 and text.count(DEB_BUILD) >= 1,
              "both gates are still in the loop, and gate_prefix names the root-only one")
        check('FAIL $t (exit 77 SKIP is not a pass — the gate did not run' in text,
              "exit 77 is still a FAIL: the privilege change excuses nothing")
        check("sudo -n -E env" in text, "the escalation is the non-interactive form (no prompt, no hang)")
        for wf in (".github/workflows/ci.yml", ".github/workflows/release.yml"):
            check(f'sudo -E env "PATH=$PATH" python3 {REHEARSE}' in read(wf),
                  f"{wf} still runs test_rehearse_update.py through `sudo -E env \"PATH=$PATH\"`: the script matches CI")

        print("\n== mutations: the checks above notice each wiring defect")
        mutations = [
            ('[[ "$(id -u)" -ne 0 ]] && command -v sudo', 'command -v sudo',
             "root escalating with sudo (the not-root guard removed)"),
            ('sudo -n true >/dev/null 2>&1; then\n        GATE_PREFIX=(sudo', 'true; then\n        GATE_PREFIX=(sudo',
             "escalating without probing passwordless sudo (a prompt, or a hang, on a host that needs a password)"),
            ('GATE_PREFIX=(sudo -n -E env', 'GATE_PREFIX=(sudo -n env',
             "an escalation that drops the environment CI keeps (-E)"),
            (' PYTHONDONTWRITEBYTECODE=1)\n        GATE_NOTE="run as root', ')\n        GATE_NOTE="run as root',
             "an escalated gate that may leave root-owned bytecode in the checkout"),
            ('tests/install-upgrade/test_rehearse_update.py)\n      if', 'tests/install-upgrade/test_deb_build.py)\n      if',
             "the escalation attached to the wrong gate"),
        ]
        for i, (old, new, what) in enumerate(mutations):
            mdir = td / f"mut{i}" / "build" / "scripts"
            mdir.mkdir(parents=True)
            mscript = mdir / "release-gate.sh"
            mscript.write_text(mutate(text, old, new))
            res = expectations(td, f"mut{i}", mscript)
            failed = [m for ok, m in res if not ok]
            check(bool(failed), f"mutation: {what} is detected ({len(failed)} expectation(s) fail)")

        loop = mutate(text, '${GATE_PREFIX[@]+"${GATE_PREFIX[@]}"} python3 "$t"', 'python3 "$t"')
        check('${GATE_PREFIX[@]+"${GATE_PREFIX[@]}"} python3 "$t"' not in loop,
              "mutation: a loop that ignores the prefix no longer matches the loop assertion")
        loop = mutate(text, 'FAIL $t (exit 77 SKIP is not a pass', 'BLOCKED $t (exit 77 SKIP is excused')
        check('FAIL $t (exit 77 SKIP is not a pass' not in loop,
              "mutation: excusing exit 77 no longer matches the exit-77 assertion")
    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\n{CHECKS} checks, {len(FAILURES)} failures")
    for f in FAILURES:
        print("  FAILED:", f)
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
