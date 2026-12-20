#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""candidate-acceptance.sh: who runs what (ADR-0060).

ADR-0059 pins the hosted workflow to the ordinary runner user (the launch gate is
"starts as an ordinary user"); ADR-0057's extension harnesses need root (nsenter
into the watched namespace). Each ADR held alone; composed, a hosted run could never
PASS `proxy-live-leak-capture` or `ai-provider-integration`. The command now serves
both, whoever starts it:

  * started as an ordinary user: the browser gates run as that user; each extension
    harness runs through `sudo -n` ONLY when OPENBOOK_ACCEPTANCE_SUDO=1 is set and
    passwordless sudo works (the hosted workflow sets it), and the evidence it wrote
    is handed back to the invoking user; root is never taken silently, so a host that
    merely has passwordless sudo (a CI runner, a warm sudo timestamp) runs the harnesses
    unescalated unless asked, and the stub-driven tests stay hermetic there;
  * started as root: each harness runs as root; the browser gates (launch, probe)
    drop to an unprivileged uid with setpriv; when that is impossible (no setpriv, a
    uid that is not unprivileged) those rows are BLOCKED, never a root launch recorded
    as an ordinary-user launch.

This is FIXTURE evidence about the wiring: the mini repository of
test_candidate_acceptance.py (real build/scripts), a browser that only logs that it
was started, and `id`, `setpriv`, `sudo` and `chown` shadowed on PATH so the test can
run unprivileged in CI and still observe exactly which command line each gate used.
It is not evidence that a candidate was launched unprivileged: the row of a real run
records the uid it started as, and the report of that run is the evidence.

Run: python3 tests/release/test_acceptance_privilege.py
"""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import test_acceptance_extension_gates as ext  # noqa: E402
import test_candidate_acceptance as base  # noqa: E402

CHECKS = 0
FAILURES: list = []
GATES = ext.GATES
SCRIPT_REL = "build/scripts/candidate-acceptance.sh"


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        FAILURES.append(msg)


def real(tool: str) -> str:
    p = shutil.which(tool)
    if not p:
        print(f"  FAIL: {tool} is not installed; the test cannot shadow it")
        sys.exit(1)
    return p


def make_stubs(d: Path) -> None:
    """`id`, `setpriv`, `sudo`, `chown` shadows that log what the script ran."""
    d.mkdir(parents=True)
    real_id = real("id")

    def w(name: str, body: str) -> None:
        p = d / name
        p.write_text("#!/bin/sh\n" + body)
        p.chmod(0o755)

    w("id", f'case "$1" in -u) echo "$OB_TEST_EUID";; -g) echo "$OB_TEST_EGID";; *) exec {real_id} "$@";; esac\n')
    # setpriv: log, drop its own options, run the rest (the test is not root and cannot change uid).
    w("setpriv", 'echo "setpriv $*" >> "$OB_TEST_LOG"\n'
                 'while [ $# -gt 0 ]; do case "$1" in --reuid|--regid) shift 2;; --clear-groups) shift;; *) break;; esac; done\n'
                 'exec "$@"\n')
    # sudo: only the non-interactive form; `-n true` answers whether passwordless sudo exists.
    w("sudo", 'echo "sudo $*" >> "$OB_TEST_LOG"\n'
              '[ "$1" = "-n" ] || exit 99\nshift\n'
              '[ "$OB_TEST_SUDO" = yes ] || exit 1\n'
              '[ "$1" = "true" ] && exit 0\n'
              '[ "$1" = "-H" ] && shift\n'
              'exec "$@"\n')
    w("chown", 'echo "chown $*" >> "$OB_TEST_LOG"\nexit 0\n')


def candidate(td: Path) -> Path:
    """An archive whose `openbook` only records that it was started."""
    arc = td / "openbook-162.0-1-linux-x64.tar.xz"
    launcher = b'#!/bin/sh\necho "openbook started: $*" >> "$OB_TEST_LOG"\nexit 0\n'
    with tarfile.open(arc, "w:xz") as tf:
        def add(name, data=b"", mode=0o644, d=False):
            ti = tarfile.TarInfo(name)
            ti.uid = ti.gid = 0
            if d:
                ti.type = tarfile.DIRTYPE
                ti.mode = 0o755
                tf.addfile(ti)
            else:
                ti.size = len(data)
                ti.mode = mode
                tf.addfile(ti, io.BytesIO(data))
        add("firefox", d=True)
        add("firefox/application.ini", b"[App]\nName=OpenBook\n")
        add("firefox/openbook", launcher, mode=0o755)
        add("firefox/openbook.cfg", b"//\n")
    return arc


class Run:
    def __init__(self, td: Path, name: str, *, euid, sudo: bool, extra_env: dict | None = None,
                 repo: Path | None = None):
        self.dir = td / name
        self.dir.mkdir(parents=True)
        self.repo = repo or base.mini_repo(self.dir)
        ext.install_stubs(self.repo)
        stubs = self.dir / "stubs"
        make_stubs(stubs)
        self.log = self.dir / "calls.log"
        self.log.write_text("")
        cand = candidate(self.dir)
        # The test may itself run as root (a build host) or not (CI): the uid the script SEES is
        # always the one the case names, never the real one.
        uid, gid = 4242, 4243
        env = {k: v for k, v in os.environ.items() if not k.startswith("OPENBOOK_")}
        env.update({"PATH": f"{stubs}:{os.environ['PATH']}", "OB_TEST_LOG": str(self.log),
                    "OB_TEST_EUID": str(uid if euid == "user" else 0), "OB_TEST_EGID": str(gid if euid == "user" else 0),
                    "OB_TEST_SUDO": "yes" if sudo else "no", "OB_STUB_EXT": "pass"})
        env.update(extra_env or {})
        out = self.dir / "acceptance.json"
        self.cp = subprocess.run(["bash", str(self.repo / SCRIPT_REL), "--candidate", str(cand), "--out", str(out)],
                                 capture_output=True, text=True, env=env, timeout=600)
        self.rows = {g["id"]: g for g in json.loads(out.read_text())["gates"]} if out.is_file() else {}
        self.calls = self.log.read_text().splitlines()
        self.uid = uid
        self.gid = gid

    def lines(self, *needles: str) -> list:
        return [c for c in self.calls if all(n in c for n in needles)]


def case_root(r: Run) -> dict:
    return {
        "launch_dropped": bool(r.lines("setpriv --reuid 65534 --regid 65534 --clear-groups env HOME=", "/openbook -headless -no-remote -profile")),
        "probe_dropped": bool(r.lines("setpriv --reuid 65534", "python3", "marionette_probe.py --binary")),
        "harness_not_dropped": not r.lines("setpriv", "_gate.py"),
        "observer_not_dropped": not r.lines("setpriv", "netns_egress_observer.py"),
        "no_sudo": not [c for c in r.calls if c.startswith("sudo ")],
        "started": bool(r.lines("openbook started:")),
    }


def case_user_sudo(r: Run) -> dict:
    return {
        "no_setpriv": not [c for c in r.calls if c.startswith("setpriv ")],
        "asked_sudo": "sudo -n true" in r.calls,
        "harness_escalated": all(r.lines("sudo -n -H env PATH=", "python3", ext.HARNESS[g], "--binary") for g in GATES),
        "env_passed": all(r.lines("sudo -n -H env PATH=", "OPENBOOK_REQUIRE_TOOLS=1", ext.HARNESS[g]) for g in GATES),
        "handed_back": all(r.lines(f"sudo -n chown -R {r.uid}:{r.gid}", f"/ext/{g}") for g in GATES),
        # ADR-0069: the egress observer's driven scenarios enter the watched namespace, so it takes root too
        "observer_escalated": bool(r.lines("sudo -n -H env PATH=", "env OPENBOOK_BIN=", "netns_egress_observer.py", "--out")),
        "observer_env_passed": bool(r.lines("sudo -n -H env PATH=", "OPENBOOK_REQUIRE_TOOLS=1", "env OPENBOOK_BIN=")),
        "observer_handed_back": bool(r.lines(f"sudo -n chown -R {r.uid}:{r.gid}", "/egress")),
        "started": bool(r.lines("openbook started:")),
    }


def mutate(repo: Path, old: str, new: str) -> None:
    p = repo / SCRIPT_REL
    text = p.read_text()
    assert text.count(old) == 1, f"mutation target not unique or missing: {old!r}"
    p.write_text(text.replace(old, new))


def main() -> int:
    td = Path(tempfile.mkdtemp(prefix="ob-priv-"))
    try:
        print("\n== started as root: harnesses run as root, the browser gates drop to uid 65534")
        r = Run(td, "root", euid="root", sudo=False)
        got = case_root(r)
        check(got["launch_dropped"], "the launch gate starts the browser through setpriv --reuid 65534 --regid 65534 --clear-groups")
        check(got["probe_dropped"], "the runtime probe runs through setpriv --reuid 65534")
        check(got["started"], "the (logging) browser was in fact started")
        check(got["harness_not_dropped"], "the extension harnesses are NOT dropped: they keep root (nsenter)")
        check(got["observer_not_dropped"], "the egress observer (its driven scenarios need nsenter) is NOT dropped either")
        check(got["no_sudo"], "started as root, sudo is not used at all")
        launch = r.rows.get("installed-candidate-launch", {})
        check("uid 65534 (dropped from root with setpriv)" in launch.get("command", ""),
              f"the launch row records the uid the browser started as ({launch.get('command')!r})")
        check(all(r.rows.get(g, {}).get("status") == "PASS" for g in GATES),
              "both extension gates reach PASS through their harnesses when run as root")
        check(r.lines("chown -R 65534:65534"), "the run directory is handed to the unprivileged uid before the browser starts")

        print("\n== started as root, setpriv unavailable: the browser gates are BLOCKED, never a root launch")
        r = Run(td, "nosetpriv", euid="root", sudo=False, extra_env={"OPENBOOK_ACCEPTANCE_SETPRIV": str(td / "no-such-setpriv")})
        for gid in ("installed-candidate-launch", "runtime-hardening-effective", "installed-extension-activation"):
            row = r.rows.get(gid, {})
            check(row.get("status") == "BLOCKED" and "setpriv" in row.get("command", "") and "ordinary user" in row.get("command", ""),
                  f"{gid}: BLOCKED, naming setpriv (got {row.get('status')})")
        check(not r.lines("openbook started:"), "the browser was never started as root")
        check(all(r.rows.get(g, {}).get("status") == "PASS" for g in GATES), "the extension gates are unaffected (they run as root)")
        check(r.cp.returncode in (1, 77), f"the acceptance does not exit 0 with a blocked gate ({r.cp.returncode})")

        print("\n== started as root with a uid that is not unprivileged: refused")
        for bad in ("0", "root", "-1", ""):
            r = Run(td, "baduid" + (bad or "empty").replace("-", "m"), euid="root", sudo=False,
                    extra_env={"OPENBOOK_ACCEPTANCE_UID": bad} if bad else {"OPENBOOK_ACCEPTANCE_UID": ""})
            if bad == "":
                # an empty value falls back to the default (65534): that is not a refusal
                check(case_root(r)["launch_dropped"], "an empty OPENBOOK_ACCEPTANCE_UID falls back to 65534")
                continue
            row = r.rows.get("installed-candidate-launch", {})
            check(row.get("status") == "BLOCKED" and "not an unprivileged numeric uid" in row.get("command", "")
                  and not r.lines("openbook started:"),
                  f"OPENBOOK_ACCEPTANCE_UID={bad!r}: BLOCKED and the browser is not started")

        print("\n== started as an ordinary user with passwordless sudo (the hosted runner)")
        r = Run(td, "user-sudo", euid="user", sudo=True,
                extra_env={"OPENBOOK_REQUIRE_TOOLS": "1", "OPENBOOK_ACCEPTANCE_SUDO": "1"})
        got = case_user_sudo(r)
        check(got["no_setpriv"] and got["started"], "the browser gates run as the invoking user: no privilege drop is attempted")
        check(got["asked_sudo"], "passwordless sudo is probed with `sudo -n true`")
        check(got["harness_escalated"], "each extension harness runs through `sudo -n -H env PATH=... python3 <harness>`")
        check(got["env_passed"], "OPENBOOK_* variables reach the escalated harness")
        check(all("run as root through sudo -n" in r.rows.get(g, {}).get("command", "") for g in GATES),
              "the harness rows say they were run as root through sudo -n")
        check(got["handed_back"], "the evidence each harness wrote is handed back to the invoking user")
        check(got["observer_escalated"], "ADR-0069: the egress observer runs through `sudo -n -H env PATH=... env OPENBOOK_BIN=... python3 <observer>`")
        check(got["observer_env_passed"], "OPENBOOK_* variables reach the escalated observer")
        check(got["observer_handed_back"], "the egress evidence the observer wrote is handed back to the invoking user")
        launch = r.rows.get("installed-candidate-launch", {})
        check(f"uid {r.uid}" in launch.get("command", ""), f"the launch row records the invoking uid ({launch.get('command')!r})")
        check(all(r.rows.get(g, {}).get("status") == "PASS" for g in GATES), "both extension gates reach PASS")

        print("\n== started as an ordinary user, sudo available but NOT asked for (a CI runner): nothing is escalated")
        r = Run(td, "user-optout", euid="user", sudo=True)
        check(not [c for c in r.calls if c.startswith("sudo ")], f"sudo is not even probed ({[c for c in r.calls if c.startswith('sudo ')]})")
        check(not r.lines("setpriv"), "no privilege drop either")
        check(all(r.rows.get(g, {}).get("status") == "PASS" and "sudo" not in r.rows[g].get("command", "") for g in GATES),
              "the harnesses ran as the invoking user, and the stub's own control variable reached them")

        print("\n== asked for, but sudo is not available: nothing is escalated")
        r = Run(td, "user-nosudo", euid="user", sudo=False, extra_env={"OPENBOOK_ACCEPTANCE_SUDO": "1"})
        check([c for c in r.calls if c.startswith("sudo ")] == ["sudo -n true"], f"only the probe was made ({[c for c in r.calls if c.startswith('sudo ')]})")
        check(not r.lines("setpriv"), "no privilege drop either")

        print("\n== mutations: the checks above notice each wiring defect")
        # each mutation edits a fresh mini repository BEFORE its run: construct, mutate, run
        mut_repo = base.mini_repo(td / "mut-launch")
        mutate(mut_repo, '( ${AS_UNPRIV[@]+"${AS_UNPRIV[@]}"} "$BIN" -headless', '( "$BIN" -headless')
        r = Run(td, "mut-launch-run", euid="root", sudo=False, repo=mut_repo)
        check(not case_root(r)["launch_dropped"], "mutation: the launch without the privilege drop is detected")
        mut_repo = base.mini_repo(td / "mut-probe")
        mutate(mut_repo, '  ${AS_UNPRIV[@]+"${AS_UNPRIV[@]}"} python3 "$PROBE"', '  python3 "$PROBE"')
        r = Run(td, "mut-probe-run", euid="root", sudo=False, repo=mut_repo)
        check(not case_root(r)["probe_dropped"], "mutation: the probe without the privilege drop is detected")
        mut_repo = base.mini_repo(td / "mut-optin")
        mutate(mut_repo, 'elif [[ "${OPENBOOK_ACCEPTANCE_SUDO:-}" == "1" ]] && command -v sudo', 'elif command -v sudo')
        r = Run(td, "mut-optin-run", euid="user", sudo=True, repo=mut_repo)
        check(bool([c for c in r.calls if c.startswith("sudo ")]),
              "mutation: escalation without the opt-in (the CI failure) is detected: sudo is probed although it was not asked for")
        mut_repo = base.mini_repo(td / "mut-harness")
        mutate(mut_repo, '  ${AS_ROOT[@]+"${AS_ROOT[@]}"} python3 "$harness"', '  python3 "$harness"')
        r = Run(td, "mut-harness-run", euid="user", sudo=True, repo=mut_repo,
                extra_env={"OPENBOOK_ACCEPTANCE_SUDO": "1"})
        check(not case_user_sudo(r)["harness_escalated"], "mutation: a harness that is not escalated is detected")
        mut_repo = base.mini_repo(td / "mut-handback")
        mutate(mut_repo, '[[ ${#AS_ROOT[@]} -eq 0 ]] || sudo -n chown -R "$(id -u):$(id -g)" "$gout"',
               '[[ ${#AS_ROOT[@]} -eq 0 ]] || true # sudo -n chown -R "$(id -u):$(id -g)" "$gout"')
        r = Run(td, "mut-handback-run", euid="user", sudo=True, repo=mut_repo,
                extra_env={"OPENBOOK_ACCEPTANCE_SUDO": "1"})
        check(not case_user_sudo(r)["handed_back"], "mutation: evidence that is not handed back is detected")
        mut_repo = base.mini_repo(td / "mut-observer")
        mutate(mut_repo, '  ${AS_ROOT[@]+"${AS_ROOT[@]}"} env OPENBOOK_BIN="$INSTALL_ROOT" python3 "$OBS"',
               '  env OPENBOOK_BIN="$INSTALL_ROOT" python3 "$OBS"')
        r = Run(td, "mut-observer-run", euid="user", sudo=True, repo=mut_repo, extra_env={"OPENBOOK_ACCEPTANCE_SUDO": "1"})
        check(not case_user_sudo(r)["observer_escalated"], "mutation: an observer that is not escalated (its driven scenarios would be BLOCKED) is detected")
        mut_repo = base.mini_repo(td / "mut-observer-handback")
        mutate(mut_repo, '[[ ${#AS_ROOT[@]} -eq 0 ]] || sudo -n chown -R "$(id -u):$(id -g)" "$WORK/egress"',
               '[[ ${#AS_ROOT[@]} -eq 0 ]] || true # sudo -n chown "$WORK/egress"')
        r = Run(td, "mut-observer-handback-run", euid="user", sudo=True, repo=mut_repo, extra_env={"OPENBOOK_ACCEPTANCE_SUDO": "1"})
        check(not case_user_sudo(r)["observer_handed_back"], "mutation: egress evidence that is not handed back is detected")
    finally:
        shutil.rmtree(td, ignore_errors=True)

    print(f"\n{CHECKS} checks, {len(FAILURES)} failures")
    for f in FAILURES:
        print("  FAILED:", f)
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
