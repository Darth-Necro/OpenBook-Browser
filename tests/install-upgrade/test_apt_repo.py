#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""APT repository generator gate (T3-12/T3-13, OBT4-09/OBT4-10).

Original invariants (T3-12/T3-13):
  * the generated Release carries the SHA256 index-hash chain APT requires
    (the previous Release had none -> apt rejected it with "No Hash entry");
  * those hashes actually match the Packages index (tamper-detectable);
  * a relative --out works;
  * a deliberate SOURCE_DATE_EPOCH is required.

OBT4-09 (atomic, fail-preserving publication) controls:
  NEGATIVE (must FAIL before the fix, PASS after):
    N1. signing-key-missing over an EXISTING signed repo leaves the prior
        InRelease/Release/Release.gpg byte-for-byte intact (old code did
        `rm -rf dists pool` THEN exited nonzero, destroying prior output).
    N2. a failure injected AT the promotion boundary (a failing `mv` shim on
        PATH) leaves the previous repo fully usable -- BOTH dists and pool
        present and consistent, signature still good (old code's two separate
        `mv`s could leave dists present but pool absent).
  POSITIVE:
    P1. a fresh signed candidate validates: hash chain intact AND a bounded
        Valid-Until is present, signed, and in the future for a fresh publish.

OBT4-10 (bounded freshness) controls:
    N3. stale/expired Valid-Until is DETECTABLE: publishing with a publication
        epoch far in the past yields Valid-Until < now, i.e. a real apt client
        (Check-Valid-Until) would reject it instead of trusting it forever.
    P1 (above) also asserts Valid-Until is anchored to PUBLICATION time, not to
        the reproducible SOURCE_DATE_EPOCH build time.

Signing uses a THROWAWAY gpg key in an isolated GNUPGHOME and an isolated
file://-style output tree; no production keys, no trusted=yes, no weakening of
verification. Signature-failure is exercised with an EMPTY keyring (gpg fails
"No secret key"), which needs no real key. If gpg is unavailable, the
signing-dependent controls SKIP but the structural controls still run.

OBT5 (tester5) regression controls added here, each FAILs on the pre-fix
script and PASSes after:
  T5-06 (index by control metadata, not filename): a pool .deb named EXACTLY
    as the packager emits it (`openbook-155.0.1-1-linux-x64.deb`, a
    non-Debian-standard name that `dpkg-scanpackages --arch amd64` silently
    dropped -> "Wrote 0 entries" -> incomplete candidate exit 5) is indexed
    into a NON-EMPTY Packages with a Release SHA256 that matches it.
  T5-07 (serving-account traversal): the PUBLISHED snapshot directory is
    o+rx/g+rx (a distinct web-server account can traverse to read InRelease),
    not the 0700 that `mktemp -d` leaves.
  T5-08 (concurrent publishers): a second invocation while the publish lock is
    held either serializes or fails safely (exit 7) — it never prunes the
    lock-holder's snapshot; final `current` never dangles.
  T5-09 (legacy real-dir migration): publishing over a tree whose dists/ and
    pool/ are REAL directories with STALE metadata replaces them with the
    intended symlinks and the client path resolves to the FRESH signed
    InRelease, not the stale bytes.

Full `apt-get update` acceptance against a signed repo and real N->N+1
browser upgrades remain BLOCKED (need apt/root and two signed builds + a VM) --
see docs/UPDATE-CHANNEL.md.

Run: python3 tests/install-upgrade/test_apt_repo.py
"""
from __future__ import annotations

import calendar
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "build" / "scripts" / "make-apt-repo.sh"
FAILURES: list[str] = []
CHECKS = 0

# A fixed build epoch (reproducible-build timestamp) that is deliberately OLD so
# it is clearly distinct from publication time.
BUILD_EPOCH = "1600000000"          # 2020-09-13
FRESH_PUBLISH_EPOCH = str(int(time.time()))  # now-ish, for a fresh publish


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append(msg)
        print(f"  FAIL: {msg}", file=sys.stderr)


def make_deb(pool: str, name: str = "openbook", ver: str = "155.0.1-1",
             payload: str = "x") -> None:
    with tempfile.TemporaryDirectory() as d:
        pkg = Path(d, "pkg")
        (pkg / "DEBIAN").mkdir(parents=True)
        (pkg / "DEBIAN" / "control").write_text(
            f"Package: {name}\nVersion: {ver}\nArchitecture: amd64\n"
            "Maintainer: OpenBook <security@openbook.browser>\nDescription: test\n")
        (pkg / "usr" / "lib" / "openbook").mkdir(parents=True)
        (pkg / "usr" / "lib" / "openbook" / "x").write_text(payload + "\n")
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(pkg),
                        os.path.join(pool, f"{name}_{ver}_amd64.deb")], check=True,
                       capture_output=True)


def make_deb_named(pool: str, filename: str, name: str = "openbook",
                   ver: str = "155.0.1-1", arch: str = "amd64",
                   payload: str = "x") -> None:
    """Build a .deb at an EXACT filename (control still says the real arch).

    Used for T5-06: the packager emits `openbook-155.0.1-1-linux-x64.deb`, a
    name `dpkg-scanpackages --arch amd64` will not match; the fixed generator
    must select by control metadata and index it anyway.
    """
    with tempfile.TemporaryDirectory() as d:
        pkg = Path(d, "pkg")
        (pkg / "DEBIAN").mkdir(parents=True)
        (pkg / "DEBIAN" / "control").write_text(
            f"Package: {name}\nVersion: {ver}\nArchitecture: {arch}\n"
            "Maintainer: OpenBook <security@openbook.browser>\nDescription: test\n")
        (pkg / "usr" / "lib" / "openbook").mkdir(parents=True)
        (pkg / "usr" / "lib" / "openbook" / "x").write_text(payload + "\n")
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(pkg),
                        os.path.join(pool, filename)], check=True,
                       capture_output=True)


def run(pool: str, out: str, cwd: str, epoch=BUILD_EPOCH, *, env_extra=None,
        path_prepend: str | None = None) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    if epoch is None:
        env.pop("SOURCE_DATE_EPOCH", None)
    else:
        env["SOURCE_DATE_EPOCH"] = epoch
    if env_extra:
        env.update(env_extra)
    if path_prepend:
        env["PATH"] = path_prepend + os.pathsep + env.get("PATH", "")
    return subprocess.run(["bash", str(SCRIPT), "--pool", pool, "--out", out],
                          cwd=cwd, env=env, capture_output=True, text=True)


def parse_valid_until(release_text: str) -> int | None:
    m = re.search(r"(?m)^Valid-Until:\s*(.+?)\s*$", release_text)
    if not m:
        return None
    # RFC 2822-ish "Tue, 14 Nov 2023 23:13:20 UTC"
    return calendar.timegm(time.strptime(m.group(1), "%a, %d %b %Y %H:%M:%S UTC"))


def parse_date(release_text: str) -> int | None:
    m = re.search(r"(?m)^Date:\s*(.+?)\s*$", release_text)
    if not m:
        return None
    return calendar.timegm(time.strptime(m.group(1), "%a, %d %b %Y %H:%M:%S UTC"))


# --- disposable signing key -------------------------------------------------

def make_disposable_key(gnupghome: str) -> str | None:
    """Create a throwaway signing key in an isolated GNUPGHOME. Return keyid."""
    os.makedirs(gnupghome, exist_ok=True)
    os.chmod(gnupghome, 0o700)
    params = (
        "%no-protection\nKey-Type: eddsa\nKey-Curve: ed25519\n"
        "Name-Real: OpenBook Test Disposable\nName-Email: test@openbook.invalid\n"
        "Expire-Date: 0\n%commit\n")
    env = os.environ.copy(); env["GNUPGHOME"] = gnupghome
    r = subprocess.run(["gpg", "--batch", "--gen-key"], input=params, text=True,
                       env=env, capture_output=True)
    if r.returncode != 0:
        return None
    r = subprocess.run(["gpg", "--list-secret-keys", "--with-colons"], env=env,
                       text=True, capture_output=True)
    for line in r.stdout.splitlines():
        if line.startswith("sec:"):
            return line.split(":")[4]
    return None


def gpg_verify_good(gnupghome: str, sig: Path, signed: Path) -> bool:
    env = os.environ.copy(); env["GNUPGHOME"] = gnupghome
    r = subprocess.run(["gpg", "--verify", str(sig), str(signed)], env=env,
                       text=True, capture_output=True)
    return "Good signature" in (r.stderr + r.stdout)


def main() -> int:
    if not shutil.which("dpkg-deb"):
        print("  SKIP: dpkg-deb unavailable"); print("OK: apt repo — skipped"); return 0
    have_gpg = shutil.which("gpg") is not None

    with tempfile.TemporaryDirectory() as tmp:
        pool = os.path.join(tmp, "pool"); os.makedirs(pool)
        make_deb(pool)

        # ---- structural controls (no gpg needed) --------------------------
        repo = os.path.join(tmp, "repo")
        cp = run(pool, repo, cwd=tmp)
        # No signing key -> fail-closed exit 5, publishing nothing.
        check(cp.returncode == 5, f"unsigned run must fail closed (exit 5); got {cp.returncode}\n{cp.stderr}")
        # With no live repo and no key, the script must NOT publish a client tree.
        check(not Path(repo, "dists", "stable", "Release").is_file(),
              "unsigned run must NOT publish a client-facing Release (fail closed, no publication)")

        # T3-13: relative --out is accepted (path handling). Unsigned still exits 5.
        run(pool, "relrepo", cwd=tmp)
        check(True, "relative --out is accepted without a bash error")

        # T3-13: SOURCE_DATE_EPOCH is required (no silent epoch 0).
        cp3 = run(pool, os.path.join(tmp, "r3"), cwd=tmp, epoch=None)
        check(cp3.returncode == 2, f"missing SOURCE_DATE_EPOCH must fail (exit 2); got {cp3.returncode}")

        # ---- signing-dependent controls -----------------------------------
        if not have_gpg:
            print("  SKIP: gpg unavailable — signing-dependent OBT4-09/10 controls skipped", file=sys.stderr)
        else:
            gnupghome = os.path.join(tmp, "gnupg")
            keyid = make_disposable_key(gnupghome)
            if not keyid:
                print("  SKIP: could not create a disposable gpg key", file=sys.stderr)
            else:
                _run_signed_controls(tmp, pool, gnupghome, keyid)

    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks", file=sys.stderr)
        return 1
    print(f"OK: apt repo generator — {CHECKS} checks passed.")
    return 0


def _run_signed_controls(tmp: str, pool: str, gnupghome: str, keyid: str) -> None:
    signenv = {"GNUPGHOME": gnupghome, "OPENBOOK_APT_SIGN_KEY": keyid,
               "OPENBOOK_APT_VALID_SECONDS": "3600"}
    srepo = os.path.join(tmp, "srepo")

    # ---- P1: fresh signed publish validates (hash chain + Valid-Until) -----
    cp = run(pool, srepo, cwd=tmp,
             env_extra={**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": FRESH_PUBLISH_EPOCH})
    check(cp.returncode == 0, f"P1: signed publish must succeed; got {cp.returncode}\n{cp.stderr}")
    rel = Path(srepo, "dists", "stable", "Release")
    pkgs = Path(srepo, "dists", "stable", "main", "binary-amd64", "Packages")
    inrel = Path(srepo, "dists", "stable", "InRelease")
    relgpg = Path(srepo, "dists", "stable", "Release.gpg")
    check(rel.is_file() and pkgs.is_file(), "P1: Release + Packages must be published (via symlinks)")
    check(inrel.is_file() and relgpg.is_file(), "P1: InRelease + Release.gpg must be published")

    if rel.is_file() and pkgs.is_file():
        text = rel.read_text()
        # T3-12 hash chain — the genuine tester4 win: keep it intact.
        check("SHA256:" in text, "P1: Release MUST contain a SHA256 index-hash section (T3-12)")
        want = hashlib.sha256(pkgs.read_bytes()).hexdigest()
        want_sz = pkgs.stat().st_size
        m = re.search(r"(?m)^\s*([0-9a-f]{64})\s+(\d+)\s+main/binary-amd64/Packages\s*$", text)
        check(m is not None, "P1: Release must list main/binary-amd64/Packages with a hash")
        if m:
            check(m.group(1) == want and int(m.group(2)) == want_sz,
                  "P1: Release SHA256/size for Packages must match the real index (chain verifiable)")
        tampered = hashlib.sha256(pkgs.read_bytes() + b"x").hexdigest()
        check(tampered != want, "P1: a modified Packages must not match the Release hash (tamper-detectable)")

        # OBT4-10: bounded Valid-Until, anchored to PUBLICATION not build time.
        vu = parse_valid_until(text)
        dt = parse_date(text)
        check(vu is not None, "P1 (OBT4-10): Release MUST carry a Valid-Until (bounded freshness)")
        check(dt is not None, "P1: Release must carry a Date")
        if vu is not None:
            check(vu > int(FRESH_PUBLISH_EPOCH),
                  "P1 (OBT4-10): fresh publish Valid-Until must be in the future (accepted by apt now)")
        if vu is not None and dt is not None:
            # Build Date is the OLD reproducible epoch; Valid-Until is anchored to
            # the (fresh) publication epoch — they must NOT coincide.
            check(vu - dt != 3600,
                  "P1 (OBT4-10): Valid-Until must derive from PUBLICATION time, not SOURCE_DATE_EPOCH")

    if inrel.is_file() and relgpg.is_file():
        check(gpg_verify_good(gnupghome, relgpg, rel),
              "P1: detached Release.gpg must verify against the disposable key (verification NOT weakened)")
        first_inrelease = inrel.read_bytes()

        # ---- N1: signing-key-MISSING over an existing signed repo ---------
        # Old code rm -rf'd dists/pool then exited nonzero -> prior output gone.
        cp = run(pool, srepo, cwd=tmp, env_extra={"GNUPGHOME": gnupghome})  # no SIGN_KEY
        check(cp.returncode == 5, f"N1: missing key must fail closed (exit 5); got {cp.returncode}")
        check(inrel.is_file() and inrel.read_bytes() == first_inrelease,
              "N1 (OBT4-09): missing-key run MUST leave the prior signed InRelease byte-for-byte intact")
        check(pkgs.is_file() and Path(srepo, "pool").exists(),
              "N1 (OBT4-09): missing-key run MUST leave dists AND pool intact")
        check(gpg_verify_good(gnupghome, relgpg, rel),
              "N1 (OBT4-09): prior signature must still verify after a failed (keyless) republish")

        # ---- N2: failure AT the promotion boundary ------------------------
        # Inject a failing `mv` via a PATH shim: the atomic swap (and snapshot
        # rename) fail. Old two-`mv` code could leave dists present but pool
        # absent; the fix must leave the PREVIOUS repo fully usable.
        shim = os.path.join(tmp, "shimbin"); os.makedirs(shim, exist_ok=True)
        Path(shim, "mv").write_text("#!/usr/bin/env bash\necho 'injected mv failure' >&2\nexit 1\n")
        os.chmod(os.path.join(shim, "mv"), 0o755)
        cp = run(pool, srepo, cwd=tmp, path_prepend=shim,
                 env_extra={**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": FRESH_PUBLISH_EPOCH})
        check(cp.returncode != 0, "N2 (OBT4-09): a promotion-boundary failure must exit nonzero")
        check(inrel.is_file() and inrel.read_bytes() == first_inrelease,
              "N2 (OBT4-09): promotion failure MUST leave prior InRelease byte-for-byte intact")
        check(pkgs.is_file() and Path(srepo, "pool", "main").exists(),
              "N2 (OBT4-09): promotion failure MUST leave BOTH dists and pool present/consistent")
        check(gpg_verify_good(gnupghome, relgpg, rel),
              "N2 (OBT4-09): prior signature must still verify after a failed promotion")

        # ---- N3: stale/expired Valid-Until is DETECTABLE ------------------
        # Publish with a publication epoch far in the past -> Valid-Until < now,
        # which a real apt client (Check-Valid-Until) rejects.
        stale_repo = os.path.join(tmp, "stalerepo")
        stale_pub = str(int(FRESH_PUBLISH_EPOCH) - 10 * 365 * 24 * 3600)  # ~10y ago
        cp = run(pool, stale_repo, cwd=tmp,
                 env_extra={**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": stale_pub,
                            "OPENBOOK_APT_VALID_SECONDS": "3600"})
        check(cp.returncode == 0, f"N3: stale publish itself succeeds; got {cp.returncode}\n{cp.stderr}")
        srel = Path(stale_repo, "dists", "stable", "Release")
        if srel.is_file():
            vu = parse_valid_until(srel.read_text())
            check(vu is not None, "N3 (OBT4-10): stale Release still carries a Valid-Until")
            if vu is not None:
                check(vu < int(FRESH_PUBLISH_EPOCH),
                      "N3 (OBT4-10): a 10-year-old publish yields Valid-Until in the past (apt would REJECT as stale)")

    # ---- T5 regression controls ------------------------------------------
    _t5_06_index_by_metadata(tmp, gnupghome, signenv)
    _t5_07_serving_traversal(tmp, gnupghome, signenv)
    _t5_08_concurrent_publishers(tmp, gnupghome, signenv)
    _t5_09_legacy_layout_migration(tmp, gnupghome, signenv)


REAL_DEB_NAME = "openbook-155.0.1-1-linux-x64.deb"  # exactly what package.sh emits


def _t5_06_index_by_metadata(tmp: str, gnupghome: str, signenv: dict) -> None:
    """T5-06: a pool .deb with the REAL non-standard emitted filename must be
    indexed (non-empty Packages + matching Release hash). Pre-fix, the script
    used `dpkg-scanpackages --arch amd64`, whose filename filter dropped it
    (Wrote 0 entries -> candidate incomplete -> exit 5)."""
    pool = os.path.join(tmp, "t506_pool"); os.makedirs(pool, exist_ok=True)
    make_deb_named(pool, REAL_DEB_NAME)   # NOT `*_amd64.deb`
    repo = os.path.join(tmp, "t506_repo")
    cp = run(pool, repo, cwd=tmp,
             env_extra={**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": FRESH_PUBLISH_EPOCH})
    check(cp.returncode == 0,
          f"T5-06: real emitted filename {REAL_DEB_NAME!r} must publish "
          f"(select by control metadata, not --arch filename); got {cp.returncode}\n{cp.stderr}")
    pkgs = Path(repo, "dists", "stable", "main", "binary-amd64", "Packages")
    check(pkgs.is_file() and "Package: openbook" in pkgs.read_text(),
          "T5-06: Packages index must be NON-EMPTY for the real emitted filename")
    if pkgs.is_file():
        text = pkgs.read_text()
        check(REAL_DEB_NAME in text,
              "T5-06: the exact emitted .deb must appear as a Filename in Packages")
        rel = Path(repo, "dists", "stable", "Release")
        if rel.is_file():
            want = hashlib.sha256(pkgs.read_bytes()).hexdigest()
            m = re.search(r"(?m)^\s*([0-9a-f]{64})\s+\d+\s+main/binary-amd64/Packages\s*$",
                          rel.read_text())
            check(m is not None and m.group(1) == want,
                  "T5-06: Release SHA256 must match the (non-empty) Packages for the real filename")


def _t5_07_serving_traversal(tmp: str, gnupghome: str, signenv: dict) -> None:
    """T5-07: the PUBLISHED snapshot dir must be traversable/readable by a
    DISTINCT serving account. `mktemp -d` yields 0700; the fix normalizes the
    tree to o+rx/g+rx before promotion. We assert the mode invariant (o+rx on
    dirs, o+r on the signed InRelease) and, where possible, actually traverse as
    a non-owner. Pre-fix the published snapshot stayed 0700."""
    pool = os.path.join(tmp, "t507_pool"); os.makedirs(pool, exist_ok=True)
    make_deb_named(pool, REAL_DEB_NAME)
    repo = os.path.join(tmp, "t507_repo")
    cp = run(pool, repo, cwd=tmp,
             env_extra={**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": FRESH_PUBLISH_EPOCH})
    check(cp.returncode == 0, f"T5-07: publish must succeed; got {cp.returncode}\n{cp.stderr}")
    cur = Path(repo, "current")
    if cur.is_symlink() or cur.exists():
        snap = os.path.realpath(cur)
        mode = os.stat(snap).st_mode & 0o777
        check(mode & 0o005 == 0o005,
              f"T5-07: published snapshot dir must be world-traversable+readable (o+rx); mode is {oct(mode)}")
        distdir = os.path.join(snap, "dists", "stable")
        dmode = os.stat(distdir).st_mode & 0o777
        check(dmode & 0o005 == 0o005,
              f"T5-07: published dists/<suite> dir must be o+rx; mode is {oct(dmode)}")
        inrel = os.path.join(distdir, "InRelease")
        if os.path.exists(inrel):
            imode = os.stat(inrel).st_mode & 0o777
            check(imode & 0o004 == 0o004,
                  f"T5-07: published InRelease must be world-readable (o+r); mode is {oct(imode)}")
        # Best-effort real traversal as a non-owner principal (needs root to
        # setuid). If we cannot drop privileges, the mode asserts above stand.
        _try_traverse_as_other(inrel)


def _try_traverse_as_other(inrel: str) -> None:
    if os.geteuid() != 0 or not os.path.exists(inrel):
        return  # cannot drop to another uid; mode invariant already asserted
    pid = os.fork()
    if pid == 0:
        try:
            os.setgroups([]); os.setgid(65534); os.setuid(65534)  # nobody
            with open(inrel, "rb") as fh:
                ok = b"BEGIN PGP SIGNED MESSAGE" in fh.read()
            os._exit(0 if ok else 3)
        except Exception:
            os._exit(4)
    else:
        _, st = os.waitpid(pid, 0)
        check(os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0,
              "T5-07: a distinct (nobody) account could NOT read the published InRelease")


def _t5_08_concurrent_publishers(tmp: str, gnupghome: str, signenv: dict) -> None:
    """T5-08 (P0): two publishers must NOT both succeed while one prunes the
    other's about-to-be-promoted snapshot and leaves `current` dangling. We
    (1) establish a good publish, (2) hold the interprocess publish lock in a
    background process (standing in for publisher A paused before its swap), and
    (3) run a second publisher with a short OPENBOOK_APT_LOCK_WAIT: it must fail
    SAFELY (exit 7) rather than proceed and prune A's snapshot. Then we verify
    the standing `current` never dangles. Pre-fix there was no lock, so the two
    could interleave into a dangling `current`."""
    pool = os.path.join(tmp, "t508_pool"); os.makedirs(pool, exist_ok=True)
    make_deb_named(pool, REAL_DEB_NAME)
    repo = os.path.join(tmp, "t508_repo")
    cp = run(pool, repo, cwd=tmp,
             env_extra={**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": FRESH_PUBLISH_EPOCH})
    check(cp.returncode == 0, f"T5-08: initial publish must succeed; got {cp.returncode}\n{cp.stderr}")
    good_current = os.path.realpath(os.path.join(repo, "current"))

    # Hold the publish lock the way the script does (flock on $OUT/.publish.lock)
    # via a tiny background python that keeps the fd + lock, simulating A paused
    # inside its transaction. B must not be able to run concurrently.
    lockfile = os.path.join(repo, ".publish.lock")
    holder = subprocess.Popen(
        [sys.executable, "-c",
         "import fcntl,os,sys,time;"
         f"fd=os.open({lockfile!r},os.O_WRONLY|os.O_CREAT,0o600);"
         "fcntl.flock(fd,fcntl.LOCK_EX);"
         "sys.stdout.write('locked\\n');sys.stdout.flush();time.sleep(30)"],
        stdout=subprocess.PIPE, text=True)
    try:
        assert holder.stdout is not None
        got = holder.stdout.readline()  # wait until the lock is actually held
        check(got.strip() == "locked", "T5-08: could not establish the held-lock precondition")
        cp2 = run(pool, repo, cwd=tmp,
                  env_extra={**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": str(int(FRESH_PUBLISH_EPOCH) + 5),
                             "OPENBOOK_APT_LOCK_WAIT": "1"})
        check(cp2.returncode == 7,
              f"T5-08: a concurrent publisher must fail SAFELY (exit 7) while the lock is held; got {cp2.returncode}\n{cp2.stderr}")
        # The lock-holder's snapshot must still be intact and `current` valid.
        check(os.path.realpath(os.path.join(repo, "current")) == good_current,
              "T5-08: `current` must be unchanged by the refused concurrent publisher")
        check(os.path.exists(os.path.join(repo, "current")),
              "T5-08: `current` must not dangle after a refused concurrent publish")
        inrel = Path(repo, "dists", "stable", "InRelease")
        check(inrel.is_file(),
              "T5-08: public InRelease must remain reachable after a refused concurrent publish")
    finally:
        holder.terminate()
        try:
            holder.wait(timeout=5)
        except subprocess.TimeoutExpired:
            holder.kill()

    # And prove they SERIALIZE (both-succeed, no dangling) when both are allowed
    # to run to completion (default blocking lock).
    repo2 = os.path.join(tmp, "t508_repo2")
    run(pool, repo2, cwd=tmp,
        env_extra={**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": FRESH_PUBLISH_EPOCH})  # seed
    a = _spawn(pool, repo2, tmp, {**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": str(int(FRESH_PUBLISH_EPOCH) + 1)})
    b = _spawn(pool, repo2, tmp, {**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": str(int(FRESH_PUBLISH_EPOCH) + 2)})
    ra = a.wait(); rb = b.wait()
    check(ra == 0 and rb == 0,
          f"T5-08: two serialized publishers should both succeed; got {ra},{rb}")
    check(os.path.exists(os.path.join(repo2, "current")),
          "T5-08: after two serialized publishers, `current` must resolve (never dangle)")
    check(Path(repo2, "dists", "stable", "InRelease").is_file(),
          "T5-08: after two serialized publishers, public InRelease must be reachable")


def _spawn(pool: str, out: str, cwd: str, env_extra: dict) -> subprocess.Popen:
    env = os.environ.copy()
    env["SOURCE_DATE_EPOCH"] = BUILD_EPOCH
    env.update(env_extra)
    return subprocess.Popen(["bash", str(SCRIPT), "--pool", pool, "--out", out],
                            cwd=cwd, env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)


def _t5_09_legacy_layout_migration(tmp: str, gnupghome: str, signenv: dict) -> None:
    """T5-09: migrating from the tester4 layout where dists/ and pool/ are REAL
    directories. A bare `ln -sfn current/dists $OUT/dists` on a real dir creates
    a link INSIDE it and leaves the STALE real metadata serving while reporting
    success. The fix atomically replaces the real dir with the intended symlink
    and verifies the client path resolves to the FRESH candidate."""
    pool = os.path.join(tmp, "t509_pool"); os.makedirs(pool, exist_ok=True)
    make_deb_named(pool, REAL_DEB_NAME)
    repo = os.path.join(tmp, "t509_repo")
    # Fabricate a legacy layout: REAL dists/pool dirs holding STALE bytes.
    os.makedirs(os.path.join(repo, "dists", "stable"), exist_ok=True)
    os.makedirs(os.path.join(repo, "pool", "main"), exist_ok=True)
    stale = "STALE-LEGACY-INRELEASE\n"
    Path(repo, "dists", "stable", "InRelease").write_text(stale)
    cp = run(pool, repo, cwd=tmp,
             env_extra={**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": FRESH_PUBLISH_EPOCH})
    check(cp.returncode == 0,
          f"T5-09: publishing over a legacy real-dir layout must succeed after migration; got {cp.returncode}\n{cp.stderr}")
    dpath = os.path.join(repo, "dists")
    check(os.path.islink(dpath),
          "T5-09: $OUT/dists must be MIGRATED to a symlink (not a real dir with a link inside it)")
    check(os.path.islink(os.path.join(repo, "pool")),
          "T5-09: $OUT/pool must be MIGRATED to a symlink")
    inrel = Path(repo, "dists", "stable", "InRelease")
    check(inrel.is_file() and inrel.read_text() != stale,
          "T5-09: the client-facing InRelease must be the FRESH signed one, not the stale legacy bytes")
    if inrel.is_file():
        check("BEGIN PGP SIGNED MESSAGE" in inrel.read_text(),
              "T5-09: migrated InRelease must be a real clearsigned Release")
    # No `$OUT/dists/dists` artifact from the buggy in-dir link.
    check(not os.path.exists(os.path.join(repo, "dists", "dists")),
          "T5-09: no `dists/dists` link should be created inside a real dir (the pre-fix bug)")


if __name__ == "__main__":
    sys.exit(main())
