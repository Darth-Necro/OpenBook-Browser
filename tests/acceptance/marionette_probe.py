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

Exit codes: 0 all expectations met; 1 an expectation FAILED; 2 usage;
3 the browser could not be started or Marionette never answered (BLOCKED —
never reported as a pass).

`--expect FILE` is a JSON document:

    {"locked_bools": {"toolkit.telemetry.enabled": false, ...},
     "locked_ints":  {"network.trr.mode": 2},
     "locked_strings": {"app.normandy.api_url": ""},
     "default_bools": {"privacy.resistFingerprinting": true},
     "addons_enabled": ["proxy-manager@openbook.browser"],
     "policies_active": ["DisableTelemetry"]}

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

    def connect(self, deadline: float) -> dict:
        last: Exception | None = None
        while time.time() < deadline:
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


def launch(binary: Path, profile: Path, port: int, log: Path) -> subprocess.Popen:
    env = dict(os.environ)
    env["MOZ_MARIONETTE"] = "1"
    env.setdefault("MOZ_HEADLESS", "1")
    # Firefox gates chrome-context automation behind an explicit opt-in
    # (assert.hasSystemAccess); without it Marionette:SetContext refuses with
    # "System access is required". 156 took the opt-in as the command-line flag
    # -remote-allow-system-access; 162 no longer recognizes that flag and reads
    # the MOZ_REMOTE_ALLOW_SYSTEM_ACCESS environment variable instead (observed
    # on the built 162.0 candidate). It only affects THIS probe launch.
    env["MOZ_REMOTE_ALLOW_SYSTEM_ACCESS"] = "1"
    cmd = [str(binary), "-marionette",
           "-headless", "-no-remote", "-profile", str(profile), "about:blank"]
    return subprocess.Popen(cmd, env=env, stdout=log.open("wb"),
                            stderr=subprocess.STDOUT)


def evaluate(expect: dict, data: dict) -> tuple[list[str], list[str]]:
    ok: list[str] = []
    bad: list[str] = []

    def pref_check(name, want, must_lock: bool, kind: str):
        e = data["prefs"].get(name) or {}
        if not e.get("exists"):
            bad.append(f"{kind} {name}: pref does not exist in the running browser")
            return
        got = e.get("value")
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
    args = ap.parse_args(argv)

    binary = Path(args.binary)
    if not binary.is_file() or not os.access(binary, os.X_OK):
        print(f"BLOCKED: not an executable browser binary: {binary}", file=sys.stderr)
        return EXIT_BLOCKED

    expect = json.loads(Path(args.expect).read_text()) if args.expect else {}
    pref_names = sorted({
        *(expect.get("locked_bools") or {}), *(expect.get("locked_ints") or {}),
        *(expect.get("locked_strings") or {}), *(expect.get("default_bools") or {}),
        *(expect.get("default_ints") or {}), *(expect.get("probe_prefs") or []),
    })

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
        client.connect(deadline)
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
    return EXIT_FAIL if bad else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
