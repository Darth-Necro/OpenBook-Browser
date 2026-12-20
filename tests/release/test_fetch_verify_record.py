#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""fetch-verify-upstream.sh: pinned signer, clean extraction, verified record (review SI-1..SI-4).

Merge note: main's fetch test, kept as a second file next to test_fetch_verify_upstream.py. Both
suites exercise the same script. The one contract that differs is a RE-RUN over an existing
tree: main replaced it from the verified tarball; the branch's design (ADR-0044) REFUSES it
unless --reuse-existing finds it byte-identical, because silently rm -rf'ing a patched tree is
destructive and a refusal also keeps a planted file out of the verified tree. Check (d) below
asserts the refusal (the shared property: a planted file never survives into a "verified" tree).

No network: a `curl` shim on PATH serves locally built fixtures, and a THROWAWAY gpg key
signs them. The real Mozilla pin is never weakened for the test: the throwaway key is only
accepted through the explicit --allow-key-rotation path, and the default path must refuse it.

Run: python3 -I tests/release/test_fetch_verify_upstream.py
"""
from __future__ import annotations

import hashlib
import io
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
VER = "162.0.1"
NAME = f"firefox-{VER}.source.tar.xz"
FAILS: list[str] = []
N = 0


def expect(cond: bool, msg: str) -> None:
    global N
    N += 1
    if not cond:
        FAILS.append(msg)
        print("  FAIL:", msg)


def make_tarball(path: Path, entries: dict[str, bytes]) -> None:
    with tarfile.open(path, "w:xz") as tf:
        for name, data in entries.items():
            ti = tarfile.TarInfo(name); ti.size = len(data); ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))


def main() -> int:
    for tool in ("gpg", "gpgv", "tar", "curl"):
        if not shutil.which(tool):
            print(f"FAIL: required tool missing: {tool}")
            return 2
    with tempfile.TemporaryDirectory(prefix="obfv-") as td:
        t = Path(td)
        home = t / "gnupg"; home.mkdir(mode=0o700)
        env0 = {**os.environ, "GNUPGHOME": str(home)}
        gpg = ["gpg", "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", ""]
        subprocess.run(gpg + ["--quick-gen-key", "Test Signer <s@example.invalid>", "ed25519", "sign", "never"],
                       env=env0, check=True, capture_output=True)
        out = subprocess.run(gpg + ["--list-keys", "--with-colons"], env=env0, check=True, capture_output=True, text=True).stdout
        fpr = next(l.split(":")[9] for l in out.splitlines() if l.startswith("fpr:"))
        ring = t / "ring.gpg"
        ring.write_bytes(subprocess.run(gpg + ["--export", fpr], env=env0, check=True, capture_output=True).stdout)

        srv = t / "srv"; (srv).mkdir()

        def publish(entries: dict[str, bytes], *, tamper: bool = False) -> str:
            tb = srv / NAME
            make_tarball(tb, entries)
            sha = hashlib.sha256(tb.read_bytes()).hexdigest()
            sums = srv / "SHA256SUMS"
            sums.write_text(f"{sha}  source/{NAME}\n")
            sig = srv / "SHA256SUMS.asc"
            if sig.exists():
                sig.unlink()
            subprocess.run(gpg + ["-u", fpr + "!", "--armor", "--detach-sign", "-o", str(sig), str(sums)],
                           env=env0, check=True, capture_output=True)
            if tamper:
                tb.write_bytes(tb.read_bytes() + b"\0")
            return sha

        shim = t / "bin"; shim.mkdir()
        (shim / "curl").write_text(
            "#!/usr/bin/env bash\n"
            'out=""; url=""\n'
            'while [[ $# -gt 0 ]]; do case "$1" in --output) out="$2"; shift 2;; --*) shift;; -*) shift;; *) url="$1"; shift;; esac; done\n'
            f'cp "{srv}/$(basename "$url")" "$out"\n')
        os.chmod(shim / "curl", 0o755)

        def run(dest: Path, *args: str, extra_env: dict | None = None) -> subprocess.CompletedProcess:
            env = {k: v for k, v in os.environ.items() if k != "OPENBOOK_EXPECTED_KEY_FPRS"}
            env.update({"PATH": f"{shim}:{os.environ['PATH']}", "OPENBOOK_UPSTREAM_GPG_KEYRING": str(ring)})
            env.update(extra_env or {})
            return subprocess.run(["bash", str(SCRIPT), "--dest", str(dest), *args],
                                  capture_output=True, text=True, env=env)

        good = {f"firefox-{VER}/mach": b"#!/bin/sh\n", f"firefox-{VER}/README": b"x\n"}
        sha = publish(good)

        # a. the pin cannot be replaced by a bare environment variable
        d = t / "a"
        r = run(d, extra_env={"OPENBOOK_EXPECTED_KEY_FPRS": fpr})
        expect(r.returncode == 2 and "--allow-key-rotation" in r.stderr, f"env override without the flag must be refused, rc={r.returncode}")
        expect(not (d / ".openbook-verified.json").exists(), "a refused run writes no record")

        # b. the default pin (Mozilla) rejects a throwaway signer
        r = run(t / "b")
        expect(r.returncode == 5, f"a signer that is not the pinned Mozilla key must be REFUSED, rc={r.returncode}")
        expect(not (t / "b" / ".openbook-verified.json").exists(), "no record after a failed pin")

        # c. explicit rotation: succeeds and writes the record
        d = t / "c"
        r = run(d, "--allow-key-rotation", extra_env={"OPENBOOK_EXPECTED_KEY_FPRS": fpr})
        expect(r.returncode == 0, f"explicit key rotation must succeed: {r.stderr[-300:]}")
        rec = json.loads((d / ".openbook-verified.json").read_text()) if (d / ".openbook-verified.json").exists() else {}
        expect(rec.get("tarball_sha256") == sha and rec.get("signer_fingerprint") == fpr
               and rec.get("key_rotation") is True and rec.get("extracted_dir") == f"firefox-{VER}",
               f"the record binds tarball digest, signer, rotation flag and tree: {rec}")
        expect((d / f"firefox-{VER}" / "mach").is_file(), "the verified tree is extracted")

        # d. a dirty destination is never trusted: the re-run is REFUSED (ADR-0044), the planted
        #    file is not blessed, and no record vouches for the dirty tree.
        (d / f"firefox-{VER}" / "planted.txt").write_text("evil\n")
        r = run(d, "--allow-key-rotation", extra_env={"OPENBOOK_EXPECTED_KEY_FPRS": fpr})
        expect(r.returncode != 0 and "Verified Firefox" not in r.stdout,
               f"a re-run over a tree with a planted file must be refused, rc={r.returncode}")
        expect(not (d / ".openbook-verified.json").exists(), "no record is left beside the dirty tree")
        shutil.rmtree(d / f"firefox-{VER}")
        r = run(d, "--allow-key-rotation", extra_env={"OPENBOOK_EXPECTED_KEY_FPRS": fpr})
        expect(r.returncode == 0 and not (d / f"firefox-{VER}" / "planted.txt").exists(),
               "after removing the dirty tree the re-run extracts a clean one")
        expect(not list(d.glob(".extract.*")), "no staging directory is left behind")

        # e. a tampered tarball fails the checksum and REMOVES the stale record
        publish(good, tamper=True)
        r = run(d, "--allow-key-rotation", extra_env={"OPENBOOK_EXPECTED_KEY_FPRS": fpr})
        expect(r.returncode != 0, f"a tarball that does not match SHA256SUMS must be REFUSED, rc={r.returncode}")
        expect(not (d / ".openbook-verified.json").exists(), "a failed run must not leave the previous record vouching for new bytes")
        shutil.rmtree(d, ignore_errors=True)

        # f. more than one top-level entry is refused
        publish({f"firefox-{VER}/mach": b"x", "stray-file": b"y"})
        r = run(t / "f", "--allow-key-rotation", extra_env={"OPENBOOK_EXPECTED_KEY_FPRS": fpr})
        expect(r.returncode == 6, f"a tarball with a stray top-level entry must be REFUSED, rc={r.returncode}")
        expect(not (t / "f" / ".openbook-verified.json").exists(), "no record for a refused tree")

        # g. build.sh no longer honours an environment digest
        src = (ROOT / "build" / "scripts" / "build.sh").read_text()
        # Merge note: main asserted the variable's NAME is absent from build.sh. The branch's
        # build.sh (ADR-0044, tests/release/test_source_chain.py) still mentions it, but only as
        # a CROSS-CHECK that must agree with the verified record and is refused otherwise;
        # the attestation digest is never taken from it. That property is what is asserted.
        expect('UPSTREAM_DIGEST="${OPENBOOK_UPSTREAM_SHA256' not in src
               and "UPSTREAM_DIGEST=\"$OPENBOOK_UPSTREAM_SHA256" not in src
               and "disagrees with the digest fetch-verify-upstream.sh" in src,
               "build.sh must not take the attestation digest from OPENBOOK_UPSTREAM_SHA256 (cross-check only)")
        expect(".openbook-verified.json" in src, "build.sh reads the verified-upstream record")

    if FAILS:
        print(f"FAILED: {len(FAILS)} of {N} checks")
        return 1
    print(f"OK: fetch-verify-upstream - {N} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
