#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""sign.sh signs the build attestation without leaving an unsealed member in the tree it seals.

The build attestation lives INSIDE the tree it seals (<objdir>/dist/bin/
openbook-build-provenance.json) and is signed in place by build/scripts/sign.sh. The
seal covers every member of that tree except the attestation and its detached
.asc/.sig signature (build_provenance.SEAL_EXCLUSIONS). sign.sh also writes a
<artifact>.sha256 checksum sidecar for every Linux artifact, so signing the attestation
left `openbook-build-provenance.json.sha256` in the sealed tree and
`build_provenance.py --verify --root` then refused it ("UNEXPECTED member not covered by
the attestation"). package.sh runs exactly that verification before it packages a
release, so the first real candidate would have stopped after the compile, at the
packaging step the hosted workflow (ADR-0059) reaches last.

What is held here, each against the real scripts on a real signature:

  * signing the attestation writes the detached signature and NO .sha256 sidecar, and the
    signed tree verifies with no unexpected member;
  * NEGATIVE: a sidecar placed in the tree by hand is still refused (the seal was not
    widened to make this pass), and sign.sh with the fix removed reproduces the defect;
  * CONTROL: a downloadable archive still gets its .sha256 sidecar, with a relative name a
    downloader can check with `sha256sum -c`.

Exit 0 pass, 1 fail, 77 when gpg is missing and OPENBOOK_REQUIRE_TOOLS is not set
(CI sets it, so a missing tool is a failure there, never a skip).
Run: python3 tests/release/test_sign_attestation_sidecar.py
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SIGN = ROOT / "build/scripts/sign.sh"
PROV = ROOT / "build/scripts/build_provenance.py"
KEYGEN = ROOT / "ci/disposable-signing-key.sh"
REQUIRE_TOOLS = os.environ.get("OPENBOOK_REQUIRE_TOOLS") == "1"
ATT = "openbook-build-provenance.json"
VERSION, UPSTREAM = "162.0.1-1", "162.0.1"
checks = 0
failures: list[str] = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        failures.append(msg)


def run(cmd: list, env: dict | None = None, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, timeout=120,
                          env=env, cwd=str(cwd) if cwd else None)


def make_tree(dist: Path) -> None:
    """The smallest tree build_provenance.py will seal: the six core artifacts and one add-on."""
    (dist / "defaults/pref").mkdir(parents=True)
    (dist / "distribution").mkdir()
    (dist / "browser/extensions").mkdir(parents=True)
    (dist / "openbook").write_bytes(b"\x7fELF" + b"\x00" * 12)
    (dist / "openbook").chmod(0o755)
    (dist / "libxul.so").write_bytes(b"xul")
    (dist / "application.ini").write_text(f"[App]\nName=OpenBook\nVersion={UPSTREAM}\nBuildID=20260101000000\n")
    (dist / "defaults/pref/autoconfig.js").write_text('//c\npref("general.config.filename","openbook.cfg");\n')
    (dist / "openbook.cfg").write_text("//cfg\n")
    (dist / "distribution/policies.json").write_text('{"policies":{}}')
    (dist / "browser/extensions/proxy-manager@openbook.example.xpi").write_bytes(b"PK")


def verify(dist: Path, fpr: str, keyring: Path) -> tuple[int, str]:
    r = run([sys.executable, "-I", PROV, "--verify", "--root", dist, "--provenance", dist / ATT,
             "--version", VERSION, "--upstream-version", UPSTREAM,
             "--approved-key", fpr, "--approved-keyring", keyring])
    return r.returncode, r.stdout + r.stderr


def main() -> int:
    if shutil.which("gpg") is None:
        print("  FAIL: gpg is not installed" if REQUIRE_TOOLS else "SKIP: gpg is not installed (a missing tool is a failure under OPENBOOK_REQUIRE_TOOLS=1)")
        return 1 if REQUIRE_TOOLS else 77
    work = Path(tempfile.mkdtemp(prefix="obsig-"))
    try:
        gnupg, keyring = work / "gnupg", work / "keyring.gpg"
        kg = run(["bash", KEYGEN, "--gnupg-home", gnupg, "--keyring-out", keyring, "--label", "sidecar test"])
        fpr = kg.stdout.strip()
        check(kg.returncode == 0 and len(fpr) == 40, f"a disposable key was generated for the test (rc {kg.returncode}, {fpr!r})")
        if failures:
            return 1
        env = dict(os.environ, GNUPGHOME=str(gnupg), OPENBOOK_GPG_KEY_ID=fpr)

        def attested_tree(name: str) -> Path:
            dist = work / name
            make_tree(dist)
            e = run([sys.executable, "-I", PROV, "--emit", "--dist", dist, "--version", VERSION,
                     "--upstream-version", UPSTREAM, "--source-revision", "a" * 40, "--out", dist / ATT])
            check(e.returncode == 0 and (dist / ATT).is_file(), f"{name}: the attestation was emitted over the tree (rc {e.returncode})")
            return dist

        # --- the shipped sign.sh -----------------------------------------------------------
        dist = attested_tree("fixed")
        s = run(["bash", SIGN, "--target", "linux-x64", "--artifact", dist / ATT], env=env)
        check(s.returncode == 0, f"sign.sh signs the attestation (rc {s.returncode}: {(s.stdout + s.stderr)[-300:]})")
        check((dist / (ATT + ".asc")).is_file(), "the detached signature is written next to the attestation")
        check(not (dist / (ATT + ".sha256")).exists(),
              "NO .sha256 sidecar is written inside the sealed tree")
        rc, out = verify(dist, fpr, keyring)
        check("UNEXPECTED member" not in out,
              f"the signed tree has no unexpected member (verifier said: {[l for l in out.splitlines() if 'UNEXPECTED' in l]})")
        check("not authenticated" not in out and "signature" not in out.lower().replace("detached signature", ""),
              "the attestation's signature authenticates against the approved key")

        # --- NEGATIVE: the seal was not widened ----------------------------------------------
        (dist / (ATT + ".sha256")).write_text("deadbeef  " + ATT + "\n")
        rc, out = verify(dist, fpr, keyring)
        check(rc != 0 and "UNEXPECTED member not covered by the attestation: " + ATT + ".sha256" in out,
              f"a sidecar placed in the sealed tree is still refused (rc {rc})")

        # --- NEGATIVE: sign.sh with the fix removed reproduces the defect ----------------------
        mutated = work / "sign-prefix.sh"
        text = SIGN.read_text(encoding="utf-8")
        guard = '[[ "$artifact_name" == "openbook-build-provenance.json" ]] && is_attestation=1'
        check(text.count(guard) == 1, "the fix is one guard in sign.sh (the mutation below targets exactly it)")
        mutated.write_text(text.replace(guard, '[[ "$artifact_name" == "no-such-artifact" ]] && is_attestation=1', 1), encoding="utf-8")
        dist2 = attested_tree("prefix")
        s2 = run(["bash", mutated, "--target", "linux-x64", "--artifact", dist2 / ATT], env=env)
        check(s2.returncode == 0 and (dist2 / (ATT + ".sha256")).is_file(),
              "without the fix, sign.sh leaves the sidecar in the tree (the defect this test pins)")
        rc2, out2 = verify(dist2, fpr, keyring)
        check(rc2 != 0 and "UNEXPECTED member not covered by the attestation: " + ATT + ".sha256" in out2,
              "... and the verifier refuses that tree, which is where package.sh would have stopped")

        # --- CONTROL: a downloadable archive keeps its checksum sidecar -----------------------
        arch = work / "openbook-162.0.1-1.linux-x86_64.tar.xz"
        arch.write_bytes(b"archive bytes")
        s3 = run(["bash", SIGN, "--target", "linux-x64", "--artifact", arch], env=env)
        side = Path(str(arch) + ".sha256")
        want = f"{hashlib.sha256(b'archive bytes').hexdigest()}  {arch.name}\n"
        check(s3.returncode == 0 and side.is_file() and side.read_text() == want,
              f"an archive still gets a relative-name .sha256 sidecar (rc {s3.returncode}, {side.read_text() if side.is_file() else None!r})")
        check(Path(str(arch) + ".asc").is_file(), "... and its detached signature")
    finally:
        # gpg-agent for the throwaway home must not outlive the test
        run(["gpg-connect-agent", "--homedir", str(work / "gnupg"), "killagent", "/bye"])
        shutil.rmtree(work, ignore_errors=True)

    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
