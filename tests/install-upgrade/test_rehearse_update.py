#!/usr/bin/env python3
"""rehearse-update.py against LOCAL fixture packages only (no browser, no network, no real key).

The probe is a FIXTURE stand-in for the installed browser; a PASS here proves the rehearsal's
mechanics (signed staging repo, identity, refusals, upgrade, state comparison), not that a built
OpenBook starts on an old profile. Exit 77 when this host cannot run the isolation (not root,
no unshare/overlayfs/chroot/gpg/dpkg-deb)."""
import hashlib, json, os, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "build" / "scripts" / "rehearse-update.py"
checks = 0
failures = []


def check(ok, msg):
    global checks
    checks += 1
    print(("  ok: " if ok else "  FAIL: ") + msg)
    if not ok:
        failures.append(msg)


def mkdeb(base, version, probe_ok=True, nonce_ok=True):
    pk = base / f"pk-{version}"
    (pk / "DEBIAN").mkdir(parents=True)
    (pk / "usr/lib/openbook").mkdir(parents=True)
    (pk / "DEBIAN/control").write_text(f"Package: openbook\nVersion: {version}\nArchitecture: amd64\n"
                                       "Maintainer: t <t@invalid>\nDescription: fixture\n")
    (pk / "DEBIAN/postinst").write_text("#!/bin/sh\nexit 0\n"); (pk / "DEBIAN/postinst").chmod(0o755)
    (pk / "usr/lib/openbook/VERSION").write_text(version + "\n")
    probe = pk / "usr/lib/openbook/probe"
    probe.write_text('#!/bin/sh\np="$OPENBOOK_REHEARSAL_PROFILE"; [ -f "$p/prefs.js" ] || exit 3\n'
                     + ('' if probe_ok else '[ "$(cat /usr/lib/openbook/VERSION)" = 1.0-1 ] || { echo "{\\"addons\\": []}" > "$p/extensions.json"; }\n')
                     + ('n="$OPENBOOK_REHEARSAL_NONCE"\n' if nonce_ok else 'n=replayed-nonce\n')
                     + 'printf \'OPENBOOK-STATE {"browser_started": true, "version": "%s", "nonce": "%s", "extensions": %s, "protection": %s}\\n\' '
                     '"$(cat /usr/lib/openbook/VERSION)" "$n" "$(cat $p/extensions.json)" "$(cat $p/openbook-protection-state.json)"\n')
    probe.chmod(0o755)
    out = base / f"openbook_{version}_amd64.deb"
    subprocess.run(["dpkg-deb", "--root-owner-group", "-b", str(pk), str(out)], check=True, capture_output=True)
    return out


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def run(*args):
    flag = [] if "--no-risk-flag" in args else ["--i-accept-host-risk"]
    args = [a for a in args if a != "--no-risk-flag"]
    r = subprocess.run([sys.executable, "-I", str(TOOL), *flag, *args], capture_output=True, text=True, timeout=900)
    return r


def main():
    for tool in ("unshare", "chroot", "gpg", "dpkg-deb"):
        if not shutil.which(tool):
            print(f"SKIP: {tool} missing"); return 77
    if os.geteuid() != 0:
        print("SKIP: needs root for namespaces"); return 77
    with tempfile.TemporaryDirectory(prefix="reh-test-") as t:
        base = Path(t)
        n, n1 = mkdeb(base, "1.0-1"), mkdeb(base, "1.0-2")
        probe = "/usr/lib/openbook/probe"

        # usage / identity failures need no isolation
        r = run("--from-deb", str(base / "nope.deb"), "--to-deb", str(n1), "--out-dir", str(base / "o0"))
        check(r.returncode not in (0, 77), f"a missing from-deb is a failure, not PASS/BLOCKED (rc {r.returncode})")
        r = run("--from-deb", str(n1), "--to-deb", str(n1), "--out-dir", str(base / "o1"), "--restart-probe", probe)
        check(r.returncode == 1 and not (base / "o1/update-rehearsal.json").exists()
              or (base / "o1/update-rehearsal.json").exists() and json.loads((base / "o1/update-rehearsal.json").read_text())["status"] != "PASS",
              f"N == N+1 is never PASS (rc {r.returncode})")
        r = run("--from-deb", str(n), "--to-deb", str(n1), "--out-dir", str(base / "o2"), "--restart-probe", probe,
                "--expect-to-sha256", "0" * 64)
        rec = base / "o2/update-rehearsal.json"
        check(r.returncode != 0 and (not rec.exists() or json.loads(rec.read_text())["status"] != "PASS"),
              f"a candidate hash that is not the expected one is refused (rc {r.returncode})")

        # BLOCKED, never PASS, when no probe observes the restarted state
        r = run("--from-deb", str(n), "--to-deb", str(n1), "--out-dir", str(base / "o3"))
        if r.returncode == 77 and not (base / "o3/update-rehearsal.json").exists():
            print("SKIP: isolation unavailable here:", (r.stdout + r.stderr).strip()[-200:]); return 77
        d = json.loads((base / "o3/update-rehearsal.json").read_text())
        check(r.returncode == 77 and d["status"] == "BLOCKED", f"no restart probe -> BLOCKED/77 (rc {r.returncode}, {d['status']})")
        check(d["restart_probe_passed"] is None and d["profile_preserved"] is not True or d["restart_probe_passed"] is None,
              "unobserved restart state is recorded as not observed, not as true")

        # R3-04: no explicit host-risk acceptance -> nothing runs (no record, no maintainer script)
        r = run("--from-deb", str(n), "--to-deb", str(n1), "--out-dir", str(base / "o3b"), "--restart-probe", probe, "--no-risk-flag")
        check(r.returncode == 2 and not (base / "o3b/update-rehearsal.json").exists() and "i-accept-host-risk" in r.stderr,
              f"without --i-accept-host-risk the tool refuses to run (rc {r.returncode}) and writes no record")

        # R3-04: a probe is only believed under the contract; a trivial one-liner leaves the run BLOCKED
        for label, probe_arg in (("a shell one-liner", "python3 -c \"print('OPENBOOK-STATE {}')\""),
                                 ("a path outside the package", "/bin/true"),
                                 ("a path with an argument", probe + " --fake")):
            r = run("--from-deb", str(n), "--to-deb", str(n1), "--out-dir", str(base / "o3c"), "--restart-probe", probe_arg)
            rec = base / "o3c/update-rehearsal.json"
            d = json.loads(rec.read_text()) if rec.exists() else {}
            check(r.returncode == 77 and d.get("status") == "BLOCKED" and d.get("restart_probe_verified") is False
                  and d.get("restart_probe_passed") is None and any("probe-unverified" in b for b in d.get("blocked_reasons", [])),
                  f"{label} as --restart-probe is BLOCKED probe-unverified, never PASS (rc {r.returncode}, {d.get('status')})")
        replay = mkdeb(base, "1.0-4", nonce_ok=False)
        r = run("--from-deb", str(n), "--to-deb", str(replay), "--out-dir", str(base / "o3d"), "--restart-probe", probe)
        d = json.loads((base / "o3d/update-rehearsal.json").read_text())
        check(r.returncode == 77 and d["restart_probe_verified"] is False,
              f"a probe that does not echo this run's nonce is probe-unverified (rc {r.returncode})")

        # positive control
        r = run("--from-deb", str(n), "--to-deb", str(n1), "--out-dir", str(base / "o4"), "--restart-probe", probe,
                "--expect-from-sha256", sha(n), "--expect-to-sha256", sha(n1))
        d = json.loads((base / "o4/update-rehearsal.json").read_text())
        check(r.returncode == 0 and d["status"] == "PASS", f"fixture N -> N+1 with a probe: PASS (rc {r.returncode})")
        check(d["from"]["sha256"] == sha(n) and d["to"]["sha256"] == sha(n1), "record binds the exact N and N+1 hashes")
        check(all(d[k] is True for k in ("unsigned_package_refused", "wrong_key_refused", "tampered_package_refused",
                                        "downgrade_refused", "profile_preserved", "interrupted_upgrade_recovered")),
              "refusals, downgrade, profile preservation and interrupted-upgrade recovery observed")
        check(d["log_sha256"] == sha(base / "o4" / d["log"]), "the log is hash-bound to the record")
        check(d["result_class"] == "staging-rehearsal-NOT-ISOLATED" and d["host_risk_accepted"] is True
              and d["restart_probe_verified"] is True and d["schema_version"] == 3 and d["isolation"].startswith("NONE"),
              "the record states it is NOT isolated and that the probe was verified")
        check(not Path("/usr/lib/openbook").exists(), "the host /usr was not touched")

        # a probe that sees the upgrade damage the profile is a FAIL
        bad2 = mkdeb(base, "1.0-3", probe_ok=False)
        r = run("--from-deb", str(n), "--to-deb", str(bad2), "--out-dir", str(base / "o5"), "--restart-probe", probe)
        d = json.loads((base / "o5/update-rehearsal.json").read_text())
        check(r.returncode == 1 and d["status"] == "FAIL" and d["extension_state_preserved"] is False,
              f"an upgrade whose restart loses extension state is FAIL (rc {r.returncode}, {d['status']})")
    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
