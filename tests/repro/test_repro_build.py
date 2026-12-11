#!/usr/bin/env python3
"""repro-build.sh: argument handling and failure modes ONLY.

The full Firefox build is NOT RUN here (hours, 30 GB, 8 GB RAM). Nothing in this
file claims a build or a reproducible match; tool shims below only make `command -v`
succeed so the argument/refusal paths can be reached."""
import json, os, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "build/scripts/repro-build.sh"
checks = 0; failures = []


def check(ok, msg):
    global checks
    checks += 1
    print(("  ok: " if ok else "  FAIL: ") + msg)
    if not ok: failures.append(msg)


def run(args, env=None):
    e = dict(os.environ); e.pop("OPENBOOK_UPSTREAM_GPG_KEYRING", None); e.pop("SOURCE_DATE_EPOCH", None)
    e.update(env or {})
    return subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True, env=e, timeout=120)


def main():
    if os.uname().machine != "x86_64" or os.uname().sysname != "Linux":
        print("SKIP: x86_64 Linux only"); return 77
    with tempfile.TemporaryDirectory(prefix="repro-test-") as t:
        t = Path(t)
        shims = t / "bin"; shims.mkdir()
        for tool in ("cargo", "rustc", "clang"):
            if not shutil.which(tool):
                (shims / tool).write_text(f"#!/bin/sh\necho '{tool} 0.0 (test shim)'\n"); (shims / tool).chmod(0o755)
        env = {"PATH": f"{os.environ['PATH']}:{shims}"}
        w, o = t / "w", t / "o"
        base = ["--workdir", str(w), "--out", str(o)]

        r = run(["--help"], env); check(r.returncode == 0 and "--source-date-epoch" in r.stdout, "--help documents the epoch flag")
        check(run([], env).returncode == 2, "no arguments: usage error (2)")
        r = run(["--out", str(o), "--source-date-epoch", "1"], env); check(r.returncode == 2 and "--workdir" in r.stderr, "missing --workdir refused")
        r = run(["--workdir", str(w), "--source-date-epoch", "1"], env); check(r.returncode == 2 and "--out" in r.stderr, "missing --out refused")
        r = run(base, env); check(r.returncode == 2 and "no default" in r.stderr, "no --source-date-epoch: refused, there is no default epoch")
        for bad in ("abc", "-5", "1.5", ""):
            r = run([*base, "--source-date-epoch", bad], env)
            check(r.returncode == 2, f"epoch {bad!r} refused (rc {r.returncode})")
        check(run([*base, "--source-date-epoch", "1", "--target", "win-x64"], env).returncode == 2, "unsupported target refused")
        check(run([*base, "--source-date-epoch", "1", "--jobs", "0"], env).returncode == 2, "--jobs 0 refused")
        check(run([*base, "--source-date-epoch", "1", "--bogus"], env).returncode == 2, "unknown flag refused")
        check(run(["--workdir", "rel", "--out", str(o), "--source-date-epoch", "1"], env).returncode == 2, "relative workdir refused")
        check(run(["--workdir", str(t / "x"), "--out", str(t / "x" / "in"), "--source-date-epoch", "1"], env).returncode == 2, "out inside workdir refused")
        r = run([*base, "--source-date-epoch", "1", "--compare-with", str(t / "nope")], env)
        check(r.returncode == 2 and not o.exists(), "a missing --compare-with is refused before anything is created")
        stale = t / "stale"; stale.mkdir(); (stale / "firefox-162.0").mkdir()
        r = run(["--workdir", str(stale), "--out", str(o), "--source-date-epoch", "1"], env)
        check(r.returncode == 2 and "not empty" in r.stderr, "a non-empty workdir (stale tree) is refused")

        # host/tool BLOCKED, never a pass: empty PATH minus the tools
        lean = t / "lean"; lean.mkdir()
        for f in Path("/usr/bin").iterdir():
            if f.name not in ("cargo", "rustc", "clang") and not (lean / f.name).exists():
                (lean / f.name).symlink_to(f)
        r = run([*base, "--source-date-epoch", "1"], {"PATH": str(lean)})
        check(r.returncode == 77 and "BLOCKED" in r.stderr, f"missing tools: BLOCKED/77 (rc {r.returncode})")
        # insufficient resources
        r = run([*base, "--source-date-epoch", "1", "--plan"], env)
        free = int(subprocess.run(["df", "-Pk", str(t)], capture_output=True, text=True).stdout.split("\n")[1].split()[3]) // 1048576
        if free < 30:
            check(r.returncode == 77 and "BLOCKED" in r.stderr, "too little disk: BLOCKED/77 unless --skip-resource-check")
        shutil.rmtree(o, ignore_errors=True); shutil.rmtree(w, ignore_errors=True)

        # plan: records the environment, fetches/builds nothing, claims nothing
        r = run([*base, "--source-date-epoch", "1700000000", "--plan", "--skip-resource-check"], env)
        rec = o / "repro-environment.json"
        check(r.returncode == 0 and rec.is_file(), f"--plan writes repro-environment.json (rc {r.returncode})")
        d = json.loads(rec.read_text())
        check(d["build_ran"] is False and "NO build" in d["claim"], "the plan record says no build ran")
        check(d["source_date_epoch"] == 1700000000 and d["locale"] == {"LC_ALL": "C.UTF-8", "LANG": "C.UTF-8", "TZ": "UTC"}, "epoch and locale/TZ recorded")
        check(d["arch"] == "x86_64" and d["resources"]["resource_check_skipped"] is True, "arch and the skipped resource check are recorded")
        check("apt_packages_unpinned_versions_recorded" in d and "RECORDED here, not pinned" in d["apt_note"], "mutable apt inputs are recorded and labelled unpinned")
        check("MATCH" not in r.stdout and not any(w.rglob("*")) if w.exists() else "MATCH" not in r.stdout, "plan never prints MATCH and fetches nothing")

        # a real run without the verification keyring is refused before any download
        shutil.rmtree(o, ignore_errors=True); shutil.rmtree(w, ignore_errors=True)
        r = run([*base, "--source-date-epoch", "1", "--skip-resource-check"], env)
        check(r.returncode == 2 and "OPENBOOK_UPSTREAM_GPG_KEYRING" in r.stderr and not (w / "upstream").exists(),
              "no upstream keyring: refused before any fetch")

    # Dockerfile wiring
    df = (ROOT / "build/docker/repro.Dockerfile").read_text()
    check("repro-build.sh" in df and "ENTRYPOINT" in df, "repro.Dockerfile's entry runs repro-build.sh (not an echo)")
    check("ENV SOURCE_DATE_EPOCH=0" not in df, "no silent default epoch in the image")
    check("145.0.2" not in df, "stale 145.0.2 reference removed from repro.Dockerfile")
    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
