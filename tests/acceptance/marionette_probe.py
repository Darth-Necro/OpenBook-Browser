#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Chrome-privileged runtime probe for a BUILT OpenBook candidate.

Why this exists
---------------
Every OpenBook audit round so far asserted the hardening layer from STATIC
files: "openbook.cfg contains lockPref(...)", "policies.json sets X". None of
that proves the shipped browser applies any of it. Reading the profile's
prefs.js does not prove it either: user.js values are merged into the user
branch whether or not a pref is locked, so their presence says nothing.

This probe answers the only question that matters — *what does the running
browser actually think* — by speaking the Marionette protocol (the same
protocol geckodriver uses, shipped in release Firefox) and evaluating
privileged JavaScript inside the browser:

  * Services.prefs.getBoolPref / getIntPref / getStringPref  -> effective value
  * Services.prefs.prefIsLocked                              -> really locked?
  * AddonManager.getAllAddons()                              -> installed,
    enabled, signedState and location of every add-on, including whether the
    first-party XPIs in the application scope actually activated
  * Services.policies.status / getActivePolicies             -> enterprise
    policy engine actually consumed distribution/policies.json

It is dependency-free (stdlib sockets + json) so it runs on a bare build host
or inside the packaging container with no pip install.

Usage
-----
    marionette_probe.py --binary <install>/openbook [--profile DIR]
                        [--expect FILE] [--json OUT] [--timeout SECONDS]

Exit codes: 0 all expectations met AND at least one was evaluated against the
browser this run launched; 1 an expectation FAILED; 2 usage, including an
expectations file with no assertions, an unknown key or a wrongly-typed value
(an empty expectation set used to exit 0: "0 ok, 0 failed"); 3 the browser could
not be started, something else already owned the Marionette port, the launched
browser was not the one that answered, or Marionette never answered (BLOCKED -
never reported as a pass). `--diagnostic` dumps what the browser reports without
expectations and exits 3: a dump is not a verification.

`--expect FILE` is a JSON document:

    {"locked_bools": {"toolkit.telemetry.enabled": false, ...},
     "locked_ints":  {"network.trr.mode": 2},
     "locked_strings": {"app.normandy.api_url": ""},
     "default_bools": {"privacy.resistFingerprinting": true},
     "addons_enabled": ["proxy-manager@openbook.browser"],
     "policies_active": ["DisableTelemetry"],
     "appinfo": {"version": "162.0.1"}}

`locked_*` requires BOTH the effective value AND prefIsLocked()==true.
`default_*` requires the effective value but explicitly tolerates an unlocked
pref (a documented user-changeable default).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_BLOCKED = 0, 1, 2, 3


class MarionetteError(RuntimeError):
    pass


class Marionette:
    """Minimal Marionette client (protocol level 3).

    Framing is `<byte-length>:<json>`; commands are [0, id, name, params] and
    responses [1, id, error, result].
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 2828, timeout: float = 90.0):
        self.host, self.port, self.timeout = host, port, timeout
        self.sock: socket.socket | None = None
        self._buf = b""
        self._id = 0

    # -- framing ---------------------------------------------------------
    def _recv_raw(self) -> dict:
        assert self.sock is not None
        while b":" not in self._buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise MarionetteError("connection closed while reading length")
            self._buf += chunk
        length_str, _, rest = self._buf.partition(b":")
        try:
            length = int(length_str)
        except ValueError as exc:
            raise MarionetteError(f"bad frame length {length_str!r}") from exc
        while len(rest) < length:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise MarionetteError("connection closed mid-frame")
            rest += chunk
        payload, self._buf = rest[:length], rest[length:]
        return json.loads(payload.decode("utf-8"))

    def connect(self, deadline: float, alive=None) -> dict:
        """`alive` (optional) reports whether the browser WE launched is still
        running: a connection accepted after it died came from something else."""
        last: Exception | None = None
        while time.time() < deadline:
            if alive is not None and not alive():
                raise MarionetteError("the browser this run launched exited before Marionette answered")
            try:
                self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
                self.sock.settimeout(self.timeout)
                return self._recv_raw()  # server handshake
            except OSError as exc:  # not listening yet
                last = exc
                time.sleep(0.5)
        raise MarionetteError(f"Marionette did not accept a connection: {last}")

    def command(self, name: str, params: dict | None = None):
        assert self.sock is not None
        self._id += 1
        msg = json.dumps([0, self._id, name, params or {}]).encode("utf-8")
        self.sock.sendall(str(len(msg)).encode("ascii") + b":" + msg)
        while True:
            frame = self._recv_raw()
            if not isinstance(frame, list) or len(frame) < 4:
                continue  # async event, ignore
            _kind, msgid, error, result = frame[0], frame[1], frame[2], frame[3]
            if msgid != self._id:
                continue
            if error:
                raise MarionetteError(f"{name}: {error}")
            return result

    def close(self) -> None:
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


# Privileged script evaluated inside the browser. Returns one JSON-able object.
PROBE_SCRIPT = r"""
const { AddonManager } = ChromeUtils.importESModule("resource://gre/modules/AddonManager.sys.mjs");
const prefNames = arguments[0];
// Marionette async scripts resolve through the LAST argument, not by returning
// a promise (a returned promise is ignored and the call hits the script timeout).
const resolve = arguments[arguments.length - 1];
const out = { prefs: {}, addons: [], policies: null, appinfo: {}, autoconfig: {} };

for (const name of prefNames) {
  let entry = { exists: false, locked: false, value: null, type: null,
                hasUserValue: null };
  try {
    const t = Services.prefs.getPrefType(name);
    entry.exists = t !== Services.prefs.PREF_INVALID;
    if (entry.exists) {
      entry.locked = Services.prefs.prefIsLocked(name);
      entry.hasUserValue = Services.prefs.prefHasUserValue(name);
      const def = Services.prefs.getDefaultBranch("");
      if (t === Services.prefs.PREF_BOOL) {
        entry.type = "bool"; entry.value = Services.prefs.getBoolPref(name);
        try { entry.defaultValue = def.getBoolPref(name); } catch (e) { entry.defaultValue = "<none>"; }
      } else if (t === Services.prefs.PREF_INT) {
        entry.type = "int"; entry.value = Services.prefs.getIntPref(name);
        try { entry.defaultValue = def.getIntPref(name); } catch (e) { entry.defaultValue = "<none>"; }
      } else {
        entry.type = "string"; entry.value = Services.prefs.getStringPref(name);
        try { entry.defaultValue = def.getStringPref(name); } catch (e) { entry.defaultValue = "<none>"; }
      }
    }
  } catch (e) { entry.error = String(e); }
  out.prefs[name] = entry;
}

try {
  out.appinfo = {
    name: Services.appinfo.name, vendor: Services.appinfo.vendor,
    version: Services.appinfo.version, appBuildID: Services.appinfo.appBuildID,
    ID: Services.appinfo.ID, remotingName: Services.appinfo.remotingName,
  };
} catch (e) { out.appinfo = { error: String(e) }; }

// Did the AutoConfig layer actually run? general.config.filename is set by the
// packaged defaults/pref/autoconfig.js; a value here means the loader pref was
// read, and a locked pref from the .cfg means the .cfg itself executed.
try {
  out.autoconfig = {
    configFilename: Services.prefs.getCharPref("general.config.filename", ""),
    sandboxEnabled: Services.prefs.getBoolPref("general.config.sandbox_enabled", true),
  };
} catch (e) { out.autoconfig = { error: String(e) }; }

// The directories the add-on manager actually scans. XREAddonAppDir is the
// APPLICATION scope root: Firefox looks for <XREAddonAppDir>/extensions/<id>.xpi.
// Asking the browser beats reasoning about the packaged layout.
out.dirs = {};
for (const [label, key] of [["addonAppDir", "XREAddonAppDir"], ["appDir", "XCurProcD"],
                            ["greDir", "GreD"], ["profile", "ProfD"],
                            ["appDist", "XREAppDist"], ["appFeatures", "XREAppFeat"]]) {
  try { out.dirs[label] = Services.dirsvc.get(key, Ci.nsIFile).path; }
  catch (e) { out.dirs[label] = "<" + String(e).slice(0, 60) + ">"; }
}
try {
  const d = Services.dirsvc.get("XREAddonAppDir", Ci.nsIFile);
  d.append("extensions");
  out.dirs.scanDir = d.path;
  out.dirs.scanDirExists = d.exists();
  out.dirs.scanDirEntries = [];
  if (d.exists() && d.isDirectory()) {
    for (const e of d.directoryEntries) { out.dirs.scanDirEntries.push(e.leafName); }
  }
} catch (e) { out.dirs.scanDirError = String(e); }

try {
  out.policies = {
    status: Services.policies ? Services.policies.status : null,
    active: Services.policies && Services.policies.getActivePolicies
      ? Object.keys(Services.policies.getActivePolicies() || {}) : null,
  };
} catch (e) { out.policies = { error: String(e) }; }

const tryInstall = arguments[1];
AddonManager.getAllAddons().then(addons => {
  out.addons = addons.map(a => ({
    id: a.id, version: a.version, type: a.type, isActive: a.isActive,
    userDisabled: a.userDisabled, appDisabled: a.appDisabled,
    signedState: a.signedState, scope: a.scope, isPrivileged: a.isPrivileged,
    isBuiltin: a.isBuiltin, locationName: a.locationName ?? null,
  }));
  if (!tryInstall) { resolve(out); return; }
  // Diagnose WHY a first-party XPI does not activate: ask the add-on manager to
  // install it and report the exact failure instead of guessing from silence.
  const f = Services.dirsvc.get("TmpD", Ci.nsIFile).constructor
    ? Cc["@mozilla.org/file/local;1"].createInstance(Ci.nsIFile) : null;
  f.initWithPath(tryInstall);
  AddonManager.getInstallForFile(f).then(inst => {
    if (!inst) { out.installProbe = { error: "getInstallForFile returned null" }; resolve(out); return; }
    out.installProbe = {
      state: inst.state, error: inst.error,
      addon: inst.addon ? { id: inst.addon.id, appDisabled: inst.addon.appDisabled,
                            signedState: inst.addon.signedState,
                            manifestVersion: inst.addon.manifestVersion ?? null } : null,
    };
    const listener = {
      onInstallEnded(i, a) { out.installProbe.result = "ended"; out.installProbe.installedId = a && a.id; resolve(out); },
      onInstallFailed(i) { out.installProbe.result = "failed"; out.installProbe.failError = i.error; resolve(out); },
      onDownloadFailed(i) { out.installProbe.result = "download-failed"; out.installProbe.failError = i.error; resolve(out); },
    };
    inst.addListener(listener);
    try { inst.install(); } catch (e) { out.installProbe.throw = String(e); resolve(out); }
    setTimeout(() => { out.installProbe.result = out.installProbe.result || "timeout"; resolve(out); }, 15000);
  }, e => { out.installProbe = { getInstallError: String(e) }; resolve(out); });
}, e => { out.addonsError = String(e); resolve(out); });
"""


PREF_SECTIONS = {"locked_bools": bool, "locked_ints": int, "locked_strings": str,
                 "default_bools": bool, "default_ints": int}
LIST_SECTIONS = ("addons_enabled", "policies_active")
APPINFO_KEYS = ("name", "vendor", "version", "appBuildID", "ID", "remotingName")


def validate_expectations(expect) -> tuple[int, list[str]]:
    """(number of assertions, problems). An expectation file that asserts nothing,
    names a section this probe does not know (a typo silently drops a whole check),
    or gives a value of the wrong type is refused BEFORE a browser is launched."""
    if not isinstance(expect, dict):
        return 0, ["the expectations file is not a JSON object"]
    problems: list[str] = []
    n = 0
    known = set(PREF_SECTIONS) | set(LIST_SECTIONS) | {"appinfo", "probe_prefs"}
    for key in expect:
        if not key.startswith("_") and key not in known:
            problems.append(f"unknown expectation section {key!r} (known: {sorted(known)})")
    for sec, typ in PREF_SECTIONS.items():
        v = expect.get(sec)
        if v is None:
            continue
        if not isinstance(v, dict):
            problems.append(f"{sec} must be an object of pref name -> value")
            continue
        for name, want in v.items():
            if type(want) is not typ:
                problems.append(f"{sec}.{name}: expected a {typ.__name__}, got {type(want).__name__} {want!r}")
            n += 1
    for sec in LIST_SECTIONS:
        v = expect.get(sec)
        if v is None:
            continue
        if not isinstance(v, list) or not all(isinstance(x, str) and x for x in v):
            problems.append(f"{sec} must be a list of non-empty strings")
            continue
        n += len(v)
    ai = expect.get("appinfo")
    if ai is not None:
        if not isinstance(ai, dict) or not ai or set(ai) - set(APPINFO_KEYS) or not all(isinstance(x, str) and x for x in ai.values()):
            problems.append(f"appinfo must be a non-empty object over {APPINFO_KEYS} with non-empty string values")
        else:
            n += len(ai)
    if n == 0 and not problems:
        problems.append("the expectations assert nothing (no pref, add-on, policy or appinfo entry): "
                        "an empty set would 'pass' without checking the browser")
    return n, problems


def port_in_use(port: int, host: str = "127.0.0.1") -> bool:
    """Is something ALREADY listening on the Marionette port? If so, whatever answers
    is not the browser this run is about to launch."""
    try:
        with socket.create_connection((host, port), timeout=1.0):
            return True
    except OSError:
        return False


def launch(binary: Path, profile: Path, port: int, log: Path) -> subprocess.Popen:
    env = dict(os.environ)
    env["MOZ_MARIONETTE"] = "1"
    env.setdefault("MOZ_HEADLESS", "1")
    # Firefox 162 gates chrome-context automation behind the ENVIRONMENT VARIABLE
    # MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1 (assert.hasSystemAccess). The command-line
    # flag `-remote-allow-system-access` does not exist in 162: the browser prints
    # "unrecognized command line flag" and Marionette:SetContext then refuses with
    # "System access is required" (observed on the 162.0 candidate; stream F5).
    # This only affects THIS probe launch.
    env["MOZ_REMOTE_ALLOW_SYSTEM_ACCESS"] = "1"
    # Marionette applies remote/shared/RecommendedPreferences.sys.mjs to the
    # default branch unless remote.prefs.recommended is false. That list rewrites
    # prefs this probe judges (browser.safebrowsing.*.enabled=false,
    # extensions.update.enabled=false, services.settings.server=<dummy data: URL>,
    # extensions.update.url=<dummy>, ...): the probe would then report the
    # automation's values, not the shipped product's. Turn it off, always.
    # The port is ALWAYS written (the old code skipped 2828 and never passed a
    # non-default --port unless it differed, which the browser then ignored).
    with (profile / "user.js").open("a", encoding="utf-8") as fh:
        fh.write(f'user_pref("marionette.port", {port});\n')
        fh.write('user_pref("remote.prefs.recommended", false);\n')
    cmd = [str(binary), "-marionette",
           "-headless", "-no-remote", "-profile", str(profile), "about:blank"]
    return subprocess.Popen(cmd, env=env, stdout=log.open("wb"),
                            stderr=subprocess.STDOUT)


# Set (true) by Marionette once RecommendedPreferences rewrote default-branch prefs.
AUTOMATION_PREF = "remote.prefs.recommended.applied"


def evaluate(expect: dict, data: dict) -> tuple[list[str], list[str]]:
    ok: list[str] = []
    bad: list[str] = []

    # Contamination guard: if the automation's recommended prefs were applied, every
    # value below is the harness's, not the product's, so nothing may pass.
    applied = (data.get("prefs") or {}).get(AUTOMATION_PREF) or {}
    if applied.get("exists") and applied.get("value") is True:
        bad.append(f"{AUTOMATION_PREF} is true: Marionette rewrote default-branch prefs "
                   f"(safebrowsing, extensions.update, services.settings.server, ...) so the "
                   f"values below describe the automation, not the shipped browser")

    def pref_check(name, want, must_lock: bool, kind: str):
        e = data["prefs"].get(name) or {}
        if not e.get("exists"):
            bad.append(f"{kind} {name}: pref does not exist in the running browser")
            return
        got = e.get("value")
        # Python says 1 == True: an int pref holding 1 must NOT satisfy a bool
        # expectation. Compare the reported pref TYPE and the Python type as well.
        want_type = {bool: "bool", int: "int", str: "string"}[type(want)]
        if e.get("type") != want_type or type(got) is not type(want):
            bad.append(f"{kind} {name}: the pref is a {e.get('type')} holding {got!r}, expected a {want_type} {want!r}")
            return
        if got != want:
            bad.append(f"{kind} {name}: effective value {got!r}, expected {want!r}")
            return
        if must_lock and not e.get("locked"):
            bad.append(f"{kind} {name}: value correct but NOT LOCKED (a user or a "
                       f"page-triggered write can change it)")
            return
        ok.append(f"{kind} {name} = {got!r}" + (" (locked)" if e.get("locked") else ""))

    for name, want in (expect.get("locked_bools") or {}).items():
        pref_check(name, want, True, "locked-bool")
    for name, want in (expect.get("locked_ints") or {}).items():
        pref_check(name, want, True, "locked-int")
    for name, want in (expect.get("locked_strings") or {}).items():
        pref_check(name, want, True, "locked-string")
    for name, want in (expect.get("default_bools") or {}).items():
        pref_check(name, want, False, "default-bool")
    for name, want in (expect.get("default_ints") or {}).items():
        pref_check(name, want, False, "default-int")

    by_id = {a["id"]: a for a in data.get("addons", [])}
    for addon_id in expect.get("addons_enabled") or []:
        a = by_id.get(addon_id)
        if a is None:
            bad.append(f"addon {addon_id}: NOT INSTALLED in the running browser "
                       f"({len(by_id)} add-ons present)")
        elif not a.get("isActive"):
            bad.append(f"addon {addon_id}: installed but NOT ACTIVE "
                       f"(appDisabled={a.get('appDisabled')} "
                       f"userDisabled={a.get('userDisabled')} "
                       f"signedState={a.get('signedState')})")
        else:
            ok.append(f"addon {addon_id} active (scope={a.get('scope')} "
                      f"signedState={a.get('signedState')})")

    ai = expect.get("appinfo") or {}
    got_ai = data.get("appinfo") or {}
    if ai and (not got_ai or "error" in got_ai or not got_ai.get("version")):
        bad.append(f"appinfo: the browser reported no usable application info ({got_ai!r}): "
                   f"the answer may not come from a real browser")
    else:
        for k, want in ai.items():
            if got_ai.get(k) != want:
                bad.append(f"appinfo {k}: the running browser reports {got_ai.get(k)!r}, expected {want!r} "
                           f"(is this the candidate under test?)")
            else:
                ok.append(f"appinfo {k} = {want!r}")

    active = (data.get("policies") or {}).get("active")
    for pol in expect.get("policies_active") or []:
        if active is None:
            bad.append(f"policy {pol}: the policy engine reported no active policies")
        elif pol not in active:
            bad.append(f"policy {pol}: not active (active: {sorted(active)[:8]})")
        else:
            ok.append(f"policy {pol} active")
    return ok, bad


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Chrome-privileged runtime probe of a built OpenBook")
    ap.add_argument("--binary", required=True)
    ap.add_argument("--profile", default="")
    ap.add_argument("--expect", default="")
    ap.add_argument("--json", default="")
    ap.add_argument("--port", type=int, default=2828)
    ap.add_argument("--try-install", default="",
                    help="diagnose a non-activating XPI: ask the add-on manager to "
                         "install this file and report its exact error")
    ap.add_argument("--timeout", type=float, default=120.0)
    ap.add_argument("--diagnostic", action="store_true",
                    help="dump what the browser reports without expectations; exits 3, never 0")
    args = ap.parse_args(argv)

    binary = Path(args.binary)
    if not binary.is_file() or not os.access(binary, os.X_OK):
        print(f"BLOCKED: not an executable browser binary: {binary}", file=sys.stderr)
        return EXIT_BLOCKED

    if not args.expect and not args.diagnostic:
        print("USAGE: --expect FILE is required (or --diagnostic for a dump that is not a verification)",
              file=sys.stderr)
        return EXIT_USAGE
    try:
        expect = json.loads(Path(args.expect).read_text()) if args.expect else {}
    except (OSError, ValueError) as exc:
        print(f"USAGE: cannot read the expectations {args.expect}: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if not args.diagnostic:
        n_checks, problems = validate_expectations(expect)
        if problems:
            for pr in problems:
                print(f"USAGE: {pr}", file=sys.stderr)
            return EXIT_USAGE
    pref_names = sorted({
        *(expect.get("locked_bools") or {}), *(expect.get("locked_ints") or {}),
        *(expect.get("locked_strings") or {}), *(expect.get("default_bools") or {}),
        *(expect.get("default_ints") or {}), *(expect.get("probe_prefs") or []),
        AUTOMATION_PREF,
    })
    if port_in_use(args.port):
        print(f"BLOCKED: something is already listening on 127.0.0.1:{args.port}. Whatever answered "
              f"would not be the browser this run launches, so nothing would be verified.", file=sys.stderr)
        return EXIT_BLOCKED

    tmp = None
    profile = Path(args.profile) if args.profile else None
    if profile is None:
        tmp = tempfile.mkdtemp(prefix="openbook-probe-")
        profile = Path(tmp)
    log = Path(tempfile.mkstemp(prefix="openbook-probe-", suffix=".log")[1])

    proc = launch(binary, profile, args.port, log)
    client = Marionette(port=args.port, timeout=args.timeout)
    data: dict = {}
    try:
        deadline = time.time() + args.timeout
        client.connect(deadline, alive=lambda: proc.poll() is None)
        client.command("WebDriver:NewSession", {"capabilities": {}})
        client.command("Marionette:SetContext", {"value": "chrome"})
        client.command("WebDriver:SetTimeouts",
                       {"script": int(args.timeout * 1000), "pageLoad": 60000, "implicit": 0})
        data = client.command("WebDriver:ExecuteAsyncScript", {
            "script": PROBE_SCRIPT, "args": [pref_names, args.try_install or None],
            "sandbox": "system", "scriptTimeout": int(args.timeout * 1000),
        })
        if isinstance(data, dict) and "value" in data and isinstance(data["value"], dict):
            data = data["value"]
        if not isinstance(data, dict) or not isinstance(data.get("prefs"), dict):
            raise MarionetteError(f"the probe script returned no pref report: {str(data)[:200]!r}")
        if proc.poll() is not None:
            raise MarionetteError(f"the browser this run launched exited ({proc.returncode}) while it was "
                                  f"being probed: the answer cannot be attributed to it")
    except (MarionetteError, OSError) as exc:
        print(f"BLOCKED: Marionette probe failed: {exc}", file=sys.stderr)
        print(f"browser log: {log}", file=sys.stderr)
        sys.stderr.write(log.read_text(errors="replace")[-3000:])
        return EXIT_BLOCKED
    finally:
        client.close()
        proc.terminate()
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()

    if args.json:
        Path(args.json).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")

    ok, bad = evaluate(expect, data)
    if args.diagnostic:
        print("DIAGNOSTIC dump only: no expectation was evaluated; this is NOT a verification (exit 3)")
    elif not ok and not bad:
        bad.append("no expectation was evaluated")      # unreachable past validate_expectations; belt and braces
    app = data.get("appinfo", {})
    print(f"browser: name={app.get('name')} vendor={app.get('vendor')} "
          f"version={app.get('version')} buildID={app.get('appBuildID')} "
          f"remoting={app.get('remotingName')}")
    ac = data.get("autoconfig", {})
    print(f"autoconfig: general.config.filename={ac.get('configFilename')!r}")
    print(f"add-ons present: {len(data.get('addons', []))}")
    for line in ok:
        print(f"  ok   {line}")
    for line in bad:
        print(f"  FAIL {line}")
    print(f"{len(ok)} ok, {len(bad)} failed")
    if tmp:
        shutil.rmtree(tmp, ignore_errors=True)
    if args.diagnostic:
        return EXIT_BLOCKED
    return EXIT_FAIL if bad else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
