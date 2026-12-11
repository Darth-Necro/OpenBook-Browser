#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""fetch-verify-upstream.sh: the verified source tree contains only verified bytes (F5).

Offline: a fake `curl` on PATH serves a fixture release directory, and a
throwaway gpg key stands in for Mozilla's. The compiled-in pin therefore does not
match the fixture key, so the positive cases use the (now loudly gated) pin
override, which is itself under test.

Cases (each negative case failed on the unmodified script):
  * a file planted in the destination firefox-<ver>/ before the run does not
    survive into a "Verified" tree (--reuse-existing refuses; no flag refuses);
  * an identical existing tree is accepted under --reuse-existing;
  * OPENBOOK_EXPECTED_KEY_FPRS alone is refused; with --allow-key-pin-override it
    is announced and recorded.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "build" / "scripts" / "fetch-verify-upstream.sh"
VER = "162.0"
checks = 0
failures: list[str] = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        failures.append(msg)


def main() -> int:
    for tool in ("gpg", "gpgv", "tar", "sha256sum"):
        if shutil.which(tool) is None:
            print(f"BLOCKED: {tool} unavailable; the fetch gate did not run (not a pass)")
            return 77
    with tempfile.TemporaryDirectory(prefix="ob-fetch-") as td:
        tmp = Path(td)
        home = tmp / "gnupg"; home.mkdir(mode=0o700)
        env0 = {**os.environ, "GNUPGHOME": str(home)}
        gpg = ["gpg", "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", ""]
        subprocess.run(gpg + ["--quick-gen-key", "Fixture Release <f@example.invalid>", "ed25519", "sign", "never"],
                       env=env0, capture_output=True, check=True)
        out = subprocess.run(["gpg", "--list-keys", "--with-colons"], env=env0, capture_output=True, text=True).stdout
        fpr = next(l.split(":")[9] for l in out.splitlines() if l.startswith("fpr:"))
        ring = tmp / "ring.gpg"
        ring.write_bytes(subprocess.run(["gpg", "--export", fpr], env=env0, capture_output=True).stdout)

        # fixture release directory served by the fake curl
        rel = tmp / "release" / "source"; rel.mkdir(parents=True)
        src = tmp / "srcfix" / f"firefox-{VER}"; (src / "browser").mkdir(parents=True)
        (src / "browser" / "real.cpp").write_text("int real;\n")
        tarball = rel / f"firefox-{VER}.source.tar.xz"
        with tarfile.open(tarball, "w:xz") as tf:
            tf.add(src, arcname=f"firefox-{VER}")
        sums = tmp / "release" / "SHA256SUMS"
        sums.write_text(f"{hashlib.sha256(tarball.read_bytes()).hexdigest()}  source/{tarball.name}\n")
        subprocess.run(gpg + ["--armor", "--detach-sign", "-u", fpr, "-o", str(tmp / "release" / "SHA256SUMS.asc"), str(sums)],
                       env=env0, capture_output=True, check=True)

        bindir = tmp / "bin"; bindir.mkdir()
        fake = bindir / "curl"
        fake.write_text(f"""#!/usr/bin/env bash
out=""; url=""
while [[ $# -gt 0 ]]; do case "$1" in --output) out="$2"; shift 2;; --*) shift;; -*) shift;; *) url="$1"; shift;; esac; done
case "$url" in
  */source/*) cp "{tmp}/release/source/$(basename "$url")" "$out" ;;
  *) cp "{tmp}/release/$(basename "$url")" "$out" ;;
esac
""")
        fake.chmod(0o755)

        def run(dest: Path, *flags: str, pin_env: bool = True) -> subprocess.CompletedProcess:
            env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}",
                   "OPENBOOK_UPSTREAM_GPG_KEYRING": str(ring)}
            env.pop("OPENBOOK_EXPECTED_KEY_FPRS", None)
            if pin_env:
                env["OPENBOOK_EXPECTED_KEY_FPRS"] = fpr
            return subprocess.run(["bash", str(SCRIPT), "--dest", str(dest), *flags],
                                  capture_output=True, text=True, env=env)

        # --- key pin override needs an explicit opt-in --------------------------
        d = tmp / "d-nooptin"
        cp = run(d)
        check(cp.returncode != 0 and not (d / f"firefox-{VER}").exists(),
              f"OPENBOOK_EXPECTED_KEY_FPRS without --allow-key-pin-override is REFUSED (rc={cp.returncode})")
        check("allow-key-pin-override" in cp.stderr, "the refusal names the required flag")

        # --- fresh destination: extracted, override announced and recorded ------
        d = tmp / "d-fresh"
        cp = run(d, "--allow-key-pin-override")
        check(cp.returncode == 0, f"a fresh destination verifies and extracts (rc={cp.returncode}: {cp.stderr[-200:]})")
        check((d / f"firefox-{VER}" / "browser" / "real.cpp").is_file(), "the verified source is present")
        check("OVERRIDDEN" in cp.stderr, "the pin override is announced loudly on stderr")
        check((d / ".openbook-key-pin-override").is_file()
              and fpr in (d / ".openbook-key-pin-override").read_text(), "the pin override is recorded in the destination")

        # --- the chain record: what was verified, in a form the build consumes ---
        sys.path.insert(0, str(ROOT / "build" / "scripts"))
        import source_chain as sc
        recp = d / ".openbook-upstream-record.json"
        check(recp.is_file(), "a verified run writes .openbook-upstream-record.json")
        rec = json.loads(recp.read_text())
        check(rec["archive_sha256"] == hashlib.sha256(tarball.read_bytes()).hexdigest(),
              "the record's archive digest is the digest of the verified tarball")
        check(rec["signer"]["primary_fpr"] == fpr.upper(), "the record carries the signer fingerprint from the gpgv status records")
        check(rec["pin_overridden"] is True and rec["accepted_pins"] == [fpr.upper()],
              "an overridden pin is recorded as overridden")
        check(any("OVERRIDDEN" in e for e in sc.upstream_record_errors(rec)),
              "a record of an overridden pin is not an approved signer (the build refuses to treat it as release-grade)")
        check(rec["extraction"]["tree_sha256"] == sc.tree_hash(str(d / f"firefox-{VER}"))[0],
              "the record's tree hash is the hash of the tree on disk")
        check(rec["sha256sums_sha256"] == hashlib.sha256(sums.read_bytes()).hexdigest(), "SHA256SUMS is hashed in the record")
        check(not (d / ".extract.leftover").exists() and not list(d.glob(".extract.*")), "no scratch extraction is left behind")
        dn = tmp / "d-noextract"
        cp = run(dn, "--allow-key-pin-override", "--no-extract")
        check(cp.returncode == 0 and json.loads((dn / ".openbook-upstream-record.json").read_text())["extraction"] is None,
              "--no-extract records no tree hash (so it cannot link a tree to the archive)")

        # --- planted file in a pre-existing tree --------------------------------
        d = tmp / "d-planted"
        (d / f"firefox-{VER}" / "browser").mkdir(parents=True)
        planted = d / f"firefox-{VER}" / "browser" / "planted_before_verify.cpp"
        planted.write_text("evil();\n")
        cp = run(d, "--allow-key-pin-override", "--reuse-existing")
        check(cp.returncode != 0, f"--reuse-existing with a planted file REFUSES (rc={cp.returncode})")
        check("Verified Firefox" not in cp.stdout, "no 'Verified' claim is printed over a tree with a planted file")
        d2 = tmp / "d-planted2"
        (d2 / f"firefox-{VER}").mkdir(parents=True)
        (d2 / f"firefox-{VER}" / "stale.cpp").write_text("x")
        cp = run(d2, "--allow-key-pin-override")
        check(cp.returncode != 0 and "Verified Firefox" not in cp.stdout,
              f"a non-empty pre-existing firefox-{VER}/ without --reuse-existing REFUSES (rc={cp.returncode})")

        # --- identical existing tree is accepted under --reuse-existing ---------
        d = tmp / "d-reuse"
        run(d, "--allow-key-pin-override")
        cp = run(d, "--allow-key-pin-override", "--reuse-existing")
        check(cp.returncode == 0, f"--reuse-existing over an identical tree is accepted (rc={cp.returncode}: {cp.stderr[-200:]})")
        (d / f"firefox-{VER}" / "browser" / "real.cpp").write_text("int tampered;\n")
        cp = run(d, "--allow-key-pin-override", "--reuse-existing")
        check(cp.returncode != 0, f"--reuse-existing over a MODIFIED tree REFUSES (rc={cp.returncode})")
        check(not (d / ".openbook-upstream-record.json").exists(),
              "a refused run removes the record: no record is left beside a tree that was not verified")
        check(not (tmp / "d-planted" / ".openbook-upstream-record.json").exists(),
              "no record exists next to a tree with a planted file")

        # --- M49: even an IDENTICAL existing tree is refused without --reuse-existing -------
        d = tmp / "d-ident-noflag"
        run(d, "--allow-key-pin-override")
        cp = run(d, "--allow-key-pin-override")
        check(cp.returncode != 0 and "already exists" in cp.stderr and "Verified Firefox" not in cp.stdout,
              f"an identical existing tree WITHOUT --reuse-existing is refused (rc={cp.returncode})")

        # --- R3-11: verify and extract the SAME bytes -----------------------------
        # A tar shim replaces the downloaded tarball in the destination the moment tar runs.
        evil_src = tmp / "evilfix" / f"firefox-{VER}"; (evil_src / "browser").mkdir(parents=True)
        (evil_src / "browser" / "real.cpp").write_text("int EVIL;\n")
        evil_tar = tmp / "evil.tar.xz"
        with tarfile.open(evil_tar, "w:xz") as tf:
            tf.add(evil_src, arcname=f"firefox-{VER}")
        shimdir = tmp / "shim"; shimdir.mkdir()
        d = tmp / "d-swap"
        (shimdir / "tar").write_text(f"#!/bin/sh\ncp '{evil_tar}' '{d}/firefox-{VER}.source.tar.xz' 2>/dev/null\n"
                                     f"exec {shutil.which('tar')} \"$@\"\n")
        (shimdir / "tar").chmod(0o755)
        env = {**os.environ, "PATH": f"{shimdir}:{bindir}:{os.environ['PATH']}", "OPENBOOK_UPSTREAM_GPG_KEYRING": str(ring),
               "OPENBOOK_EXPECTED_KEY_FPRS": fpr}
        cp = subprocess.run(["bash", str(SCRIPT), "--dest", str(d), "--allow-key-pin-override"], capture_output=True, text=True, env=env)
        real = d / f"firefox-{VER}" / "browser" / "real.cpp"
        check(cp.returncode == 0 and real.exists() and real.read_text() == "int real;\n",
              f"the tree is extracted from the verified bytes even if the downloaded file is swapped (rc={cp.returncode})")
        rec = json.loads((d / ".openbook-upstream-record.json").read_text()) if (d / ".openbook-upstream-record.json").exists() else {}
        check(rec.get("archive_sha256") == hashlib.sha256(tarball.read_bytes()).hexdigest(),
              "the record names the verified archive digest, not the swapped file's")

    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
