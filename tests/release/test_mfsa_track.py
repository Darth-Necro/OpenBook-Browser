#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Regression: ci/mfsa-track.sh must keep failure classes distinguishable.

Original defect (reproduced on b660a8d): the fetch helper set FETCH_RC inside a
$(...) subshell, so the caller always saw 0. A local curl stub returning
timeout code 28 made `--check-pin` exit 3 and print "schema drift" instead of
the documented network SKIP (exit 0). Every case below uses a deterministic
local curl stub on PATH; nothing touches the network and the Firefox pin is
passed with --pin so the repository pin is not read or changed.

Documented contract (ci/mfsa-track.sh header):
  0 OK / graceful no-network skip   1 pin not current   2 usage
  3 data retrieved but unparseable  4 HTTP error / feed moved
"""
from __future__ import annotations

import datetime
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ci" / "mfsa-track.sh"
PIN_FILE = ROOT / "build" / "scripts" / "fetch-verify-upstream.sh"

# A curl stand-in. For every (-o DEST, URL) pair it looks for
# $STUB_DIR/<url with non-alnum -> _>.rc (exit with that code) or .body (copy to
# DEST). Anything unscripted exits 99 so an unexpected request is a loud failure.
STUB = r"""#!/bin/sh
dest=""
rc_all=0
while [ $# -gt 0 ]; do
  case "$1" in
    -o) dest="$2"; shift 2 ;;
    https://*)
      key=$(printf '%s' "$1" | sed 's/[^A-Za-z0-9]/_/g')
      echo "$1" >> "$STUB_DIR/requests.log"
      if [ -f "$STUB_DIR/$key.rc" ]; then rc_all=$(cat "$STUB_DIR/$key.rc"); [ "$rc_all" -ne 0 ] && exit "$rc_all"
      elif [ -f "$STUB_DIR/$key.body" ]; then cp "$STUB_DIR/$key.body" "$dest"
      else exit 99; fi
      dest=""; shift ;;
    *) shift ;;
  esac
done
exit 0
"""

checks = 0
failures: list[str] = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    if not cond:
        failures.append(msg)
        print(f"  FAIL: {msg}")
    else:
        print(f"  ok: {msg}")


def key(url: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "_", url)


PD = "https://product-details.mozilla.org/1.0/firefox_versions.json"
API = "https://api.github.com/repos/mozilla/foundation-security-advisories/contents/announce"
YEAR = datetime.datetime.now(datetime.timezone.utc).year


def run(stub_dir: Path, args: list[str], *, no_curl: bool = False, env_extra: dict | None = None) -> subprocess.CompletedProcess:
    bindir = stub_dir / "bin"
    bindir.mkdir(exist_ok=True)
    if no_curl:
        # A PATH that has every tool the script needs EXCEPT curl.
        for tool in ("bash", "sed", "head", "mktemp", "rm", "date", "cat", "dirname", "basename", "python3", "env"):
            real = shutil.which(tool)
            if real and not (bindir / tool).exists():
                (bindir / tool).symlink_to(real)
        env = dict(os.environ, PATH=str(bindir), STUB_DIR=str(stub_dir), TMPDIR=str(stub_dir))
    else:
        curl = bindir / "curl"
        if not curl.exists():
            curl.write_text(STUB)
            curl.chmod(0o755)
        env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}", STUB_DIR=str(stub_dir), TMPDIR=str(stub_dir))
    env.pop("GITHUB_TOKEN", None)
    env.pop("OPENBOOK_MFSA_RELEASE", None)
    env.update(env_extra or {})
    return subprocess.run([str(SCRIPT), *args], env=env, capture_output=True, text=True, timeout=60)


def case(name, scripted: dict[str, str | int], args, want_rc, want_text, forbid_text=()):
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        for url, v in scripted.items():
            if isinstance(v, int):
                (d / f"{key(url)}.rc").write_text(str(v))
            else:
                (d / f"{key(url)}.body").write_text(v)
        r = run(d, args)
        out = r.stdout + r.stderr
        print(f"-- {name}: expected exit {want_rc}, observed exit {r.returncode}")
        for line in out.strip().splitlines()[-3:]:
            print(f"     | {line}")
        check(r.returncode == want_rc, f"{name}: exit {want_rc} (observed {r.returncode})")
        check(re.search(want_text, out) is not None, f"{name}: diagnostic /{want_text}/")
        for f in forbid_text:
            check(re.search(f, out) is None, f"{name}: must NOT say /{f}/")
        return r


def main() -> int:
    pin_before = PIN_FILE.read_bytes()
    cp = ["--check-pin", "--pin", "156.0"]
    # ---- the original defect: every network-failure code must be a SKIP -----
    for code in (6, 7, 28):
        case(f"check-pin network curl={code}", {PD: code}, cp, 0, r"network unavailable \(curl exit %d\).*|SKIP: no verdict" % code,
             forbid_text=(r"schema drift", r"PASS"))
    # ---- HTTP / other transport errors are findings, not skips --------------
    case("check-pin HTTP error (curl 22)", {PD: 22}, cp, 4, r"answered with an error \(curl exit 22\)", forbid_text=(r"schema drift", r"SKIP"))
    case("check-pin TLS failure (curl 35)", {PD: 35}, cp, 4, r"curl exit 35", forbid_text=(r"SKIP",))
    # ---- data arrived but is wrong: exit 3, with distinct diagnostics -------
    case("check-pin invalid JSON", {PD: "<html>not json"}, cp, 3, r"not valid JSON", forbid_text=(r"SKIP",))
    case("check-pin JSON not an object", {PD: "[1,2]"}, cp, 3, r"not a JSON object")
    case("check-pin missing version field", {PD: '{"LATEST_THUNDERBIRD_VERSION":"1"}'}, cp, 3, r"no LATEST_FIREFOX_VERSION")
    case("check-pin empty version field", {PD: '{"LATEST_FIREFOX_VERSION":""}'}, cp, 3, r"no LATEST_FIREFOX_VERSION")
    # ---- verdicts -----------------------------------------------------------
    case("check-pin stale pin", {PD: '{"LATEST_FIREFOX_VERSION":"157.0"}'}, cp, 1, r"PIN NOT CURRENT: pinned 156\.0, upstream stable 157\.0", forbid_text=(r"PASS",))
    case("check-pin current pin", {PD: '{"LATEST_FIREFOX_VERSION":"156.0"}'}, cp, 0, r"PASS: the pin \(156\.0\) IS the current", forbid_text=(r"NOT CURRENT", r"SKIP"))
    case("usage error", {}, ["--bogus"], 2, r"unknown argument")

    # ---- report mode call sites (the same helper) ---------------------------
    rep = ["--pin", "156.0", "--years", "1"]
    lst = f"{API}/{YEAR}"
    case("report network curl=28 on listing", {lst: 28}, rep, 0, r"network unavailable \(curl exit 28\)", forbid_text=(r"schema",))
    case("report listing HTTP error", {lst: 22}, rep, 4, r"ZERO mfsa", forbid_text=(r"SKIP",))
    case("report listing invalid JSON", {lst: "<html>"}, rep, 3, r"not a JSON array", forbid_text=(r"SKIP",))
    case("report listing JSON object, not array", {lst: "{}"}, rep, 3, r"not a JSON array")
    case("report empty listing", {lst: "[]"}, rep, 4, r"ZERO mfsa")
    body_url = "https://raw.example/mfsa9999-01.yml"
    listing = f'[{{"name":"mfsa9999-01.yml","download_url":"{body_url}"}}]'
    good = "announced: 'Jan 1, 2030'\nimpact: high\ntitle: Test\nfixed_in:\n- Firefox 157\nadvisories:\n  CVE-2030-0001:\n    title: x\n"
    case("report advisory newer than pin", {lst: listing, body_url: good}, rep, 0, r"mfsa9999-01", forbid_text=(r"SKIP",))
    case("report bodies network drop", {lst: listing, body_url: 28}, rep, 0, r"network dropped while fetching advisory bodies \(curl exit 28\)")
    case("report bodies unparseable (no fixed_in)", {lst: listing, body_url: "title: nothing useful\n"}, rep, 3, r"NONE had a parseable")

    # ---- RELEASE MODE never skips: "could not look" is not a verdict --------
    for code in (6, 7, 28):
        case(f"release check-pin network curl={code}", {PD: code}, cp + ["--release"], 5,
             r"RELEASE MODE: no verdict", forbid_text=(r"SKIP", r"PASS"))
        case(f"release report listing network curl={code}", {lst: code}, rep + ["--release"], 5,
             r"RELEASE MODE: no verdict", forbid_text=(r"SKIP",))
    case("release report bodies network drop", {lst: listing, body_url: 28}, rep + ["--release"], 5, r"RELEASE MODE")
    case("release mode still passes a current pin", {PD: '{"LATEST_FIREFOX_VERSION":"156.0"}'}, cp + ["--release"], 0, r"PASS")
    case("release mode still fails a stale pin", {PD: '{"LATEST_FIREFOX_VERSION":"157.0"}'}, cp + ["--release"], 1, r"PIN NOT CURRENT")
    case("release mode keeps HTTP errors at 4", {PD: 22}, cp + ["--release"], 4, r"answered with an error")
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        r = run(d, cp, no_curl=True)
        check(r.returncode == 0 and "curl not found" in r.stderr, f"no curl, advisory mode: SKIP exit 0 (rc={r.returncode})")
        r = run(d, cp + ["--release"], no_curl=True)
        check(r.returncode == 5 and "curl is not installed" in r.stderr, f"no curl, release mode: exit 5 (rc={r.returncode}: {r.stderr[-200:]})")
        r = run(d, cp, no_curl=True, env_extra={"OPENBOOK_MFSA_RELEASE": "1"})
        check(r.returncode == 5, f"OPENBOOK_MFSA_RELEASE=1 selects release mode (rc={r.returncode})")

    # ---- a fresh result BOUND to the pin ------------------------------------
    import json as _json, datetime as _dt
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        (d / f"{key(PD)}.body").write_text('{"LATEST_FIREFOX_VERSION":"156.0"}')
        res = d / "res.json"
        r = run(d, cp + ["--release", "--result-out", str(res)])
        rec = _json.loads(res.read_text()) if res.exists() else {}
        check(r.returncode == 0 and rec.get("status") == "PASS" and rec.get("pin") == "156.0"
              and len(rec.get("index_sha256", "")) == 64 and rec.get("manifest_kind") == "openbook-pin-currency",
              f"--result-out records pin, latest, status, time and the index hash ({rec})")
        v = lambda f, *a: run(d, ["--verify-result", str(f), *a])
        r = v(res, "--pin", "156.0")
        check(r.returncode == 0 and "verified" in r.stdout, f"a fresh PASS for this pin verifies ({r.stdout.strip()[-80:]})")
        r = v(res, "--pin", "157.0")
        check(r.returncode == 1 and "this checkout pins" in r.stderr, "a PASS for a DIFFERENT pin is refused")
        old = dict(rec, checked_at=(_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ"))
        (d / "old.json").write_text(_json.dumps(old))
        r = v(d / "old.json", "--pin", "156.0")
        check(r.returncode == 1 and "old" in r.stderr, "a stale result is refused")
        r = v(d / "old.json", "--pin", "156.0", "--max-age", "999999")
        check(r.returncode == 0, "the age limit is the caller's, explicit")
        fut = dict(rec, checked_at=(_dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ"))
        (d / "fut.json").write_text(_json.dumps(fut))
        check(v(d / "fut.json", "--pin", "156.0").returncode == 1, "a result from the future is refused")
        (d / "fail.json").write_text(_json.dumps(dict(rec, status="FAIL", latest="157.0")))
        check(v(d / "fail.json", "--pin", "156.0").returncode == 1, "a FAIL result is refused")
        (d / "kind.json").write_text(_json.dumps(dict(rec, manifest_kind="other")))
        check(v(d / "kind.json", "--pin", "156.0").returncode == 1, "a file of another kind is refused")
        (d / "junk.json").write_text("not json")
        check(v(d / "junk.json", "--pin", "156.0").returncode == 1, "an unreadable file is refused")
        check(v(d / "absent.json", "--pin", "156.0").returncode == 1, "a missing file is refused")
        # stale pin -> result says FAIL and verify refuses it
        (d / f"{key(PD)}.body").write_text('{"LATEST_FIREFOX_VERSION":"157.0"}')
        res2 = d / "res2.json"
        r = run(d, cp + ["--release", "--result-out", str(res2)])
        check(r.returncode == 1 and _json.loads(res2.read_text())["status"] == "FAIL"
              and v(res2, "--pin", "156.0").returncode == 1, "a stale-pin check records FAIL, and the FAIL cannot be verified")

    # ---- the pin must not have been touched by running the tests ------------
    check(PIN_FILE.read_bytes() == pin_before, "the Firefox pin file is byte-identical after the run")
    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
