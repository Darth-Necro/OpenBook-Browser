#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""marionette_probe.py must not pass vacuously or against the wrong browser.

No browser exists in this checkout, so the probe's REAL main() is driven against a
scripted fake browser: an executable that parses the same command line, reads the
Marionette port from the profile's user.js (as Firefox does), speaks the real
Marionette framing and answers the real commands with data this file chooses. What
is under test is the probe's own judgement - empty or malformed expectations, a
stale listener on the port, a browser that dies, a wrong application, a mistyped
pref - not Gecko. Nothing here claims a candidate passed.

Exit codes under test: 0 verified, 1 expectation failed, 2 usage, 3 BLOCKED.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PROBE = HERE / "marionette_probe.py"
sys.path.insert(0, str(HERE))
import marionette_probe as mp  # noqa: E402

checks = 0
failures: list = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        failures.append(msg)


FAKE_BROWSER = r'''#!/usr/bin/env python3
import json, os, re, socket, struct, sys, time
args = sys.argv[1:]
marker = os.environ.get("FAKE_LAUNCH_MARKER")
if marker:
    open(marker, "a").write("launched\n")
mode = os.environ.get("FAKE_MODE", "good")
if mode == "die":
    sys.exit(5)
prof = args[args.index("-profile") + 1]
port = 2828
try:
    m = re.search(r'marionette\.port", (\d+)', open(os.path.join(prof, "user.js")).read())
    port = int(m.group(1)) if m else 2828
except OSError:
    pass
data = json.load(open(os.environ["FAKE_DATA"]))
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port)); srv.listen(1)
def send(c, obj):
    b = json.dumps(obj).encode(); c.sendall(str(len(b)).encode() + b":" + b)
def recv(c, buf=[b""]):
    while b":" not in buf[0]:
        d = c.recv(65536)
        if not d: raise EOFError
        buf[0] += d
    n, _, rest = buf[0].partition(b":"); n = int(n)
    while len(rest) < n:
        d = c.recv(65536)
        if not d: raise EOFError
        rest += d
    buf[0] = rest[n:]
    return json.loads(rest[:n])
c, _ = srv.accept()
send(c, {"applicationType": "gecko", "marionetteProtocol": 3})
while True:
    try:
        _k, i, name, _p = recv(c)
    except EOFError:
        break
    if name == "WebDriver:ExecuteAsyncScript":
        send(c, [1, i, None, {"value": data}])
    else:
        send(c, [1, i, None, {}])
'''

GOOD = {
    "prefs": {
        "toolkit.telemetry.enabled": {"exists": True, "locked": True, "value": False, "type": "bool", "hasUserValue": False},
        "network.trr.mode": {"exists": True, "locked": True, "value": 3, "type": "int", "hasUserValue": False},
        "privacy.resistFingerprinting": {"exists": True, "locked": False, "value": True, "type": "bool", "hasUserValue": False},
    },
    "addons": [{"id": "proxy-manager@openbook.browser", "isActive": True, "scope": 4, "signedState": 2}],
    "policies": {"status": 2, "active": ["DisableTelemetry"]},
    "appinfo": {"name": "OpenBook", "vendor": "OpenBook", "version": "162.0", "appBuildID": "20260101000000",
                "ID": "{ec8030f7-c20a-464f-9b0e-13a3a9e97384}", "remotingName": "openbook"},
}
EXPECT = {"locked_bools": {"toolkit.telemetry.enabled": False}, "locked_ints": {"network.trr.mode": 3},
          "default_bools": {"privacy.resistFingerprinting": True},
          "addons_enabled": ["proxy-manager@openbook.browser"], "policies_active": ["DisableTelemetry"],
          "appinfo": {"version": "162.0"}}


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def run(td: Path, expect, data=GOOD, *, mode="good", extra=(), stale_listener=False, expect_raw=None) -> tuple:
    """Run the probe's real main() in a subprocess against the fake browser.
    Returns (exit code, stdout+stderr, browser was launched)."""
    td.mkdir(parents=True, exist_ok=True)
    binary = td / "openbook"
    binary.write_text(FAKE_BROWSER)
    binary.chmod(0o755)
    (td / "data.json").write_text(json.dumps(data))
    exp = td / "expect.json"
    exp.write_text(expect_raw if expect_raw is not None else json.dumps(expect))
    marker = td / "launched"
    marker.unlink(missing_ok=True)
    port = free_port()
    env = dict(os.environ, FAKE_DATA=str(td / "data.json"), FAKE_MODE=mode, FAKE_LAUNCH_MARKER=str(marker))
    srv = None
    if stale_listener:
        srv = socket.socket()
        srv.bind(("127.0.0.1", port))
        srv.listen(5)
    try:
        cmd = [sys.executable, "-I", str(PROBE), "--binary", str(binary), "--port", str(port), "--timeout", "8"]
        if expect is not None or expect_raw is not None:
            cmd += ["--expect", str(exp)]
        r = subprocess.run(cmd + list(extra), capture_output=True, text=True, env=env, timeout=90)
    finally:
        if srv:
            srv.close()
    return r.returncode, r.stdout + r.stderr, marker.exists()


def main() -> int:
    # --- expectation validation (pure) -------------------------------------
    n, pr = mp.validate_expectations(EXPECT)
    check(n == 6 and not pr, f"(sanity) a complete expectation set is accepted with its assertions counted ({n}, {pr})")
    for label, e in (("{}", {}), ("only comments", {"_comment": "x"}), ("empty sections", {"locked_bools": {}, "addons_enabled": []}),
                     ("probe_prefs only", {"probe_prefs": ["a"]}), ("a typo'd section", {"locked_bool": {"a": True}}),
                     ("a string where a bool belongs", {"locked_bools": {"a": "false"}}),
                     ("an int where a bool belongs", {"locked_bools": {"a": 1}}),
                     ("a bool where an int belongs", {"locked_ints": {"a": True}}),
                     ("addons not a list", {"addons_enabled": "x"}), ("empty appinfo", {"appinfo": {}}),
                     ("unknown appinfo key", {"appinfo": {"colour": "red"}}), ("a list", [1, 2])):
        n, pr = mp.validate_expectations(e)
        check(bool(pr) and n >= 0, f"expectations rejected: {label} ({pr[:1]})")

    # --- evaluate(): 1 == True and friends ---------------------------------
    ok, bad = mp.evaluate({"locked_bools": {"a": True}}, {"prefs": {"a": {"exists": True, "locked": True, "value": 1, "type": "int"}}})
    check(bad and not ok, "an int pref holding 1 does NOT satisfy a bool expectation")
    ok, bad = mp.evaluate({"locked_ints": {"a": 1}}, {"prefs": {"a": {"exists": True, "locked": True, "value": True, "type": "bool"}}})
    check(bad and not ok, "a bool pref holding true does NOT satisfy an int expectation")
    ok, bad = mp.evaluate({"locked_strings": {"a": ""}}, {"prefs": {"a": {"exists": True, "locked": True, "value": "", "type": "string"}}})
    check(ok and not bad, "an empty string pref matches an empty-string expectation")
    ok, bad = mp.evaluate({"appinfo": {"version": "162.0"}}, {"prefs": {}, "appinfo": {"error": "x"}})
    check(bad, "an errored appinfo cannot satisfy an appinfo expectation")
    ok, bad = mp.evaluate({"appinfo": {"version": "162.0"}}, {"prefs": {}, "appinfo": {"version": "161.0"}})
    check(bad and "161.0" in bad[0], "a different application version fails the appinfo expectation")

    with tempfile.TemporaryDirectory(prefix="ob-mp-") as t:
        t = Path(t)
        rc, out, launched = run(t / "a", EXPECT)
        check(rc == 0 and launched and "6 ok, 0 failed" in out, f"POSITIVE CONTROL: a fake browser that satisfies every expectation exits 0 ({rc}) {out[-160:]!r}")
        # nonempty expectations are required, and the browser is not even launched
        for label, kw in (("{}", dict(expect={})), ("no --expect", dict(expect=None)),
                          ("only probe_prefs", dict(expect={"probe_prefs": ["a"]})),
                          ("unparseable file", dict(expect=None, expect_raw="{nope")),
                          ("an unknown section", dict(expect={"locked_bool": {"a": True}}))):
            rc, out, launched = run(t / "b", **kw)
            check(rc == 2 and not launched, f"{label}: exit 2 (usage) and no browser launched ({rc}, launched={launched})")
        rc, out, launched = run(t / "c", None, extra=["--diagnostic"])
        check(rc == 3 and "NOT a verification" in out, f"--diagnostic without expectations exits 3, never 0 ({rc})")
        # a stale listener already owns the port: whatever answers is not this browser
        rc, out, launched = run(t / "d", EXPECT, stale_listener=True)
        check(rc == 3 and not launched and "already listening" in out, f"a stale listener on the port is BLOCKED and the candidate is not launched ({rc})")
        # the browser dies at once
        rc, out, launched = run(t / "e", EXPECT, mode="die")
        check(rc == 3 and launched and "exited" in out, f"a browser that exits before Marionette answers is BLOCKED ({rc}) {out[-140:]!r}")
        # wrong application answers
        rc, out, _ = run(t / "f", EXPECT, data=dict(GOOD, appinfo=dict(GOOD["appinfo"], version="161.0")))
        check(rc == 1 and "appinfo version" in out, f"a browser reporting the wrong version FAILS the appinfo pin ({rc})")
        rc, out, _ = run(t / "g", EXPECT, data=dict(GOOD, appinfo={}))
        check(rc == 1, f"a browser reporting no appinfo FAILS ({rc})")
        # a mistyped pref
        bad_pref = json.loads(json.dumps(GOOD))
        bad_pref["prefs"]["toolkit.telemetry.enabled"].update(type="int", value=1)
        rc, out, _ = run(t / "h", EXPECT, data=bad_pref)
        check(rc == 1 and "expected a bool" in out, f"an int 1 standing in for bool false/true FAILS ({rc})")
        unlocked = json.loads(json.dumps(GOOD))
        unlocked["prefs"]["network.trr.mode"]["locked"] = False
        rc, out, _ = run(t / "i", EXPECT, data=unlocked)
        check(rc == 1 and "NOT LOCKED" in out, f"a correct but unlocked locked_* pref FAILS ({rc})")
        inactive = json.loads(json.dumps(GOOD))
        inactive["addons"][0]["isActive"] = False
        rc, out, _ = run(t / "j", EXPECT, data=inactive)
        check(rc == 1 and "NOT ACTIVE" in out, f"an installed but inactive add-on FAILS ({rc})")
        nopol = json.loads(json.dumps(GOOD))
        nopol["policies"] = {"status": 0, "active": []}
        rc, out, _ = run(t / "k", EXPECT, data=nopol)
        check(rc == 1, f"a missing active policy FAILS ({rc})")
        rc, out, _ = run(t / "l", EXPECT, data={"error": "no prefs"})
        check(rc == 3, f"an answer with no pref report at all is BLOCKED, not read as zero failures ({rc})")

    # --- the production launch(): what the browser is actually started with ----
    # (Stream F5.) Firefox 162 rejects `-remote-allow-system-access` ("unrecognized
    # command line flag") and needs MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1; the port must
    # reach the browser through user.js; and remote.prefs.recommended must be false
    # or Marionette rewrites the very prefs the probe judges.
    with tempfile.TemporaryDirectory(prefix="ob-mp-launch-") as t:
        t = Path(t)
        spy = t / "spy.py"
        spy.write_text("#!/usr/bin/env python3\nimport json,os,sys\n"
                       "json.dump({'argv':sys.argv[1:],'allow':os.environ.get('MOZ_REMOTE_ALLOW_SYSTEM_ACCESS'),"
                       "'marionette':os.environ.get('MOZ_MARIONETTE')}, open(os.environ['SPY_OUT'],'w'))\n")
        spy.chmod(0o755)
        prof = t / "prof"
        prof.mkdir()
        os.environ["SPY_OUT"] = str(t / "out.json")
        proc = mp.launch(spy, prof, 4242, t / "log")
        proc.wait(timeout=20)
        seen = json.loads((t / "out.json").read_text())
        check(seen["allow"] == "1", f"launch sets MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1 ({seen['allow']!r})")
        check("-remote-allow-system-access" not in seen["argv"],
              f"launch does not pass the flag Firefox 162 rejects ({seen['argv']})")
        uj = (prof / "user.js").read_text()
        check('user_pref("marionette.port", 4242);' in uj, f"launch passes --port to the browser via user.js ({uj!r})")
        check('user_pref("remote.prefs.recommended", false);' in uj,
              "launch turns Marionette's recommended-pref rewrite OFF so the probe reads product values")
        prof2 = t / "prof2"
        prof2.mkdir()
        mp.launch(spy, prof2, 2828, t / "log2").wait(timeout=20)
        check('marionette.port", 2828' in (prof2 / "user.js").read_text(), "the default port is written too (no implicit assumption)")

    # --- contamination guard -----------------------------------------------------
    polluted = {"prefs": {"remote.prefs.recommended.applied": {"exists": True, "locked": False, "value": True, "type": "bool"},
                          "a": {"exists": True, "locked": True, "value": True, "type": "bool"}}}
    ok, bad = mp.evaluate({"locked_bools": {"a": True}}, polluted)
    check(bad and any("remote.prefs.recommended.applied" in b for b in bad),
          "values read while Marionette's recommended prefs were applied can never pass")
    clean = {"prefs": {"remote.prefs.recommended.applied": {"exists": False}, "a": polluted["prefs"]["a"]}}
    ok, bad = mp.evaluate({"locked_bools": {"a": True}}, clean)
    check(ok and not bad, "an absent remote.prefs.recommended.applied (Marionette applied nothing) is clean")

    # --- the boundary document names the directory the scope manifest names -------
    doc = (HERE / "installed-extension-boundary.md").read_text()
    ext_dir = json.loads((ROOT / "release" / "scope-manifest.json").read_text())["preview"]["install_root"]["extension_dir"]
    check(f'.get("extension_dir","{ext_dir}")' in doc,
          f"installed-extension-boundary.md falls back to the scope manifest's extension_dir ({ext_dir!r}), not a stale literal")
    check("`<root>/extensions/<id>.xpi`, *not*" not in doc,
          "installed-extension-boundary.md no longer claims the XPIs live at <root>/extensions/")

    # --- the allowlist join reads settings, not comments --------------------
    import importlib.util
    spec = importlib.util.spec_from_file_location("exp_join", HERE / "test_expectations_are_real_prefs.py")
    join = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(join)
    names = join.cfg_pref_names('// lockPref("commented.line", false);\n/* defaultPref("commented.block", 1); */\n'
                                'lockPref("real.pref", true);\ndefaultPref("real.url", "https://x.example/a//b");\n')
    check(names == {"real.pref", "real.url"}, f"a commented-out lockPref/defaultPref is not a setting ({sorted(names)})")

    # --- the shipped expectations -----------------------------------------
    shipped = json.loads((HERE / "expect-preview.json").read_text())
    n, pr = mp.validate_expectations(shipped)
    check(n > 20 and not pr, f"the shipped expect-preview.json is a valid, non-trivial expectation set ({n} assertions, {pr})")
    upstream = (ROOT / "VERSION").read_text().strip().split("-")[0]
    check(shipped.get("appinfo", {}).get("version") == upstream,
          f"the shipped appinfo pin ({shipped.get('appinfo')}) follows VERSION ({upstream})")

    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
