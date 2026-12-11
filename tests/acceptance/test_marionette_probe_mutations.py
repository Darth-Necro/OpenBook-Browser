#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Regressions for the eight marionette_probe.py mutations that survived review4
(stream D3): wrong pref value, nonexistent pref, add-on missing, policy engine
reporting none, browser exiting mid-probe, an unknown expectation section, a
non-executable binary and unusable appinfo. Each case drives the probe's REAL main()
(through test_marionette_probe.run's scripted fake browser, or a stubbed client
where the failure is a race), and asserts the exact exit code and message.
"""
from __future__ import annotations

import io
import contextlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import marionette_probe as mp  # noqa: E402
import test_marionette_probe as base  # noqa: E402

checks = 0
failures: list = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        failures.append(msg)


def variant(**edits):
    d = json.loads(json.dumps(base.GOOD))
    for k, v in edits.items():
        d[k] = v
    return d


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="ob-mpm-") as t:
        t = Path(t)
        rc, out, _ = base.run(t / "ok", base.EXPECT)
        check(rc == 0, f"(control) the satisfied expectation set exits 0 ({rc})")

        wrong = json.loads(json.dumps(base.GOOD))
        wrong["prefs"]["network.trr.mode"]["value"] = 2
        rc, out, _ = base.run(t / "a", base.EXPECT, data=wrong)
        check(rc == 1 and "effective value 2, expected 3" in out, f"a locked pref with the WRONG value FAILS ({rc}) {out[-120:]!r}")

        gone = json.loads(json.dumps(base.GOOD))
        gone["prefs"]["network.trr.mode"] = {"exists": False}
        rc, out, _ = base.run(t / "b", base.EXPECT, data=gone)
        check(rc == 1 and "pref does not exist" in out, f"an expected pref that does not exist FAILS ({rc})")

        rc, out, _ = base.run(t / "c", base.EXPECT, data=variant(addons=[]))
        check(rc == 1 and "NOT INSTALLED" in out, f"an expected add-on that is not installed FAILS ({rc})")

        rc, out, _ = base.run(t / "d", base.EXPECT, data=variant(policies={"status": 0, "active": None}))
        check(rc == 1 and "reported no active policies" in out, f"a policy engine reporting no active policies FAILS ({rc})")

        rc, out, launched = base.run(t / "e", {"locked_bools": {"toolkit.telemetry.enabled": False},
                                               "locked_boools": {"typo": True}})
        check(rc == 2 and not launched and "unknown expectation section" in out,
              f"an unknown section next to a valid one is refused (exit 2, no launch): ({rc}) {out[-140:]!r}")
        n, pr = mp.validate_expectations({"locked_bools": {"a": True}, "adons_enabled": ["x@y"]})
        check(any("adons_enabled" in p for p in pr), f"validate_expectations names the typo'd section ({pr})")

        nox = t / "nox"
        nox.mkdir()
        binp = nox / "openbook"
        binp.write_text("#!/bin/sh\nexit 0\n")
        binp.chmod(0o644)
        (nox / "e.json").write_text(json.dumps(base.EXPECT))
        r = subprocess.run([sys.executable, "-I", str(HERE / "marionette_probe.py"), "--binary", str(binp),
                            "--expect", str(nox / "e.json"), "--port", str(base.free_port())],
                           capture_output=True, text=True, timeout=60)
        check(r.returncode == 3 and "not an executable browser binary" in r.stderr and "Traceback" not in r.stderr,
              f"a non-executable binary is BLOCKED (exit 3), not a traceback ({r.returncode})")
        r = subprocess.run([sys.executable, "-I", str(HERE / "marionette_probe.py"), "--binary", str(nox / "missing"),
                            "--expect", str(nox / "e.json")], capture_output=True, text=True, timeout=60)
        check(r.returncode == 3, "a missing binary is BLOCKED (exit 3)")

        bad_ai = variant(appinfo={"version": "162.0", "error": "boom"})
        rc, out, _ = base.run(t / "g", base.EXPECT, data=bad_ai)
        check(rc == 1 and "no usable application info" in out,
              f"appinfo that carries an error is unusable even if it names the right version ({rc})")

    # browser exits while it is being probed: deterministic, through the real main()
    class FakeProc:
        returncode = 9
        def poll(self): return 9
        def terminate(self): pass
        def wait(self, timeout=None): return 9
        def kill(self): pass

    class FakeClient:
        def __init__(self, *a, **k): pass
        def connect(self, deadline, alive=None): return {}
        def command(self, name, params=None):
            return {"value": base.GOOD} if name == "WebDriver:ExecuteAsyncScript" else {}
        def close(self): pass

    real = (mp.launch, mp.Marionette, mp.port_in_use)
    with tempfile.TemporaryDirectory(prefix="ob-mpm2-") as t:
        t = Path(t)
        binp = t / "openbook"
        binp.write_text("#!/bin/sh\n")
        binp.chmod(0o755)
        (t / "e.json").write_text(json.dumps(base.EXPECT))
        mp.launch, mp.Marionette, mp.port_in_use = (lambda *a, **k: FakeProc()), FakeClient, (lambda *a, **k: False)
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                rc = mp.main(["--binary", str(binp), "--expect", str(t / "e.json"), "--timeout", "5"])
        finally:
            mp.launch, mp.Marionette, mp.port_in_use = real
        check(rc == 3 and "exited" in err.getvalue() and "cannot be attributed" in err.getvalue(),
              f"a browser that exited while being probed is BLOCKED, never a pass on its answer ({rc})")

    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
