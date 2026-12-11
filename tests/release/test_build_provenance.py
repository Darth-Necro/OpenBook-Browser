#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""OB6-01 / OB6-02 regressions for the build-provenance trust boundary.

Both defects were reported by tester6 against the shipped implementation and are
reproduced here against the PRE-FIX module so the "fails before / passes after"
claim is executed, not asserted. That module is a committed, byte-exact fixture
(tests/release/fixtures/build_provenance_pre_fix.py.txt) pinned to the commit,
git blob id and SHA-256 it was taken from, and checked against git itself
whenever that history is present — see pre_fix_module():

  OB6-01  The approved-signing-key check accepted a DIFFERENT key. The old
          verify_signature() concatenated gpg's stdout and stderr, searched that
          text for "GOODSIG"/"VALIDSIG" anywhere and for the approved fingerprint
          anywhere, ignored gpg's exit status, and verified against the invoking
          user's DEFAULT keyring. A key whose user ID merely CONTAINS the approved
          fingerprint therefore authenticated as approved.

  OB6-02  The signed inventory did not cover the shipped runtime. Only six paths
          plus the XPIs were recorded and verify_members() explicitly tolerated
          extra files, so replacing omni.ja or adding defaults/pref/zzz-audit.js
          left verification clean.

Real gpg/gpgv with an ephemeral GNUPGHOME and throwaway keys; no production key
is touched. The fixture tree is inert (no browser is executed).
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "build" / "scripts" / "build_provenance.py"
# Last commit before the OB6-01/OB6-02 rewrite; the source of the pre-fix fixture.
# Full object id, not an abbreviation: `git fetch origin <rev>` only accepts a
# complete SHA.
PRE_FIX_REV = "4dd1e17ef80d32e7eb28786476c4d92610556e31"
PRE_FIX_PATH = "build/scripts/build_provenance.py"
# `git rev-parse 4dd1e17…:build/scripts/build_provenance.py` and the SHA-256 of
# that blob's content. Git's blob id is a hash of the content, so it is
# recomputed from the fixture's bytes on EVERY run, with or without a
# repository: the fixture cannot be edited without failing this gate.
PRE_FIX_BLOB = "ca75aa7fa6c189ba7df88c6f8cfb7cbf6d5060b0"
PRE_FIX_SHA256 = "3fbba1851dd9c746d2f6fb1d776dfc19df571484e4e1664d5e489afaccde6ae4"
PRE_FIX_FIXTURE = ROOT / "tests" / "release" / "fixtures" / "build_provenance_pre_fix.py.txt"
# Where the git cross-check must not be left un-run, the source commit is fetched
# on demand and its absence is a failure. That is the case under GitHub Actions
# (detected, so no workflow has to remember to ask for it) and wherever
# OPENBOOK_PROVENANCE_REQUIRE_GIT=1 is set.
REQUIRE_GIT = (os.environ.get("OPENBOOK_PROVENANCE_REQUIRE_GIT", "") == "1"
               or os.environ.get("GITHUB_ACTIONS", "") == "true")

checks = 0
failures: list[str] = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    if cond:
        print(f"  ok: {msg}")
    else:
        failures.append(msg)
        print(f"  FAIL: {msg}")


def load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _git(*args, timeout=120):
    return subprocess.run(["git", "-C", str(ROOT), *args],
                          capture_output=True, text=True, timeout=timeout)


def git_blob_id(data: bytes) -> str:
    """The object id git assigns to a blob with this content (SHA-1 object format)."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def git_cross_check() -> tuple[str, str]:
    """Compare the pinned blob id with what git says the source commit holds.

    Returns (state, detail) where state is one of:
      "verified"     git has the commit and its blob id equals the pin;
      "mismatch"     git has the commit and it holds a DIFFERENT blob — a failure;
      "unavailable"  this tree has no git metadata, or not that commit.

    The commit is not an ancestor of the default branch (it sat on a branch that
    was merged by other means), so even a full clone lacks it. It is fetched from
    the remote only in CI or when OPENBOOK_PROVENANCE_REQUIRE_GIT=1: an unconditional
    `git fetch --depth=1` here used to turn a developer's complete clone into a
    shallow one as a side effect of running a test.
    """
    if shutil.which("git") is None:
        return "unavailable", "git is not installed"
    try:
        inside = _git("rev-parse", "--show-toplevel")
        # The repository must be THIS tree, not a parent directory's repository
        # that happens to contain an exported copy of it.
        if inside.returncode != 0 or Path(inside.stdout.strip()).resolve() != ROOT.resolve():
            return "unavailable", "this tree has no git metadata (source export)"
        if _git("cat-file", "-e", f"{PRE_FIX_REV}^{{commit}}").returncode != 0:
            if not REQUIRE_GIT:
                return "unavailable", (f"commit {PRE_FIX_REV[:12]} is not in the local object store "
                                       f"(set OPENBOOK_PROVENANCE_REQUIRE_GIT=1 to fetch it)")
            _git("fetch", "--depth=1", "origin", PRE_FIX_REV, timeout=180)
        blob = _git("rev-parse", "--verify", "--quiet", f"{PRE_FIX_REV}:{PRE_FIX_PATH}", timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        return "unavailable", f"git could not be run: {exc}"
    if blob.returncode != 0:
        return "unavailable", f"commit {PRE_FIX_REV[:12]} could not be read from git"
    found = blob.stdout.strip()
    if found != PRE_FIX_BLOB:
        return "mismatch", f"git says {PRE_FIX_REV[:12]}:{PRE_FIX_PATH} is blob {found}, pinned {PRE_FIX_BLOB}"
    return "verified", f"git confirms {PRE_FIX_REV[:12]}:{PRE_FIX_PATH} is blob {found}"


def pre_fix_module(tmp: Path):
    """The implementation as it shipped before the fix, from the committed fixture.

    It used to be read out of git at test time, which made this gate depend on
    things unrelated to the code under test: a `git archive` export (what
    `release-gate.sh --clean` runs in) has no repository at all, and the source
    commit is not on the default branch, so every checkout had to fetch it from
    the remote. The fixture removes that dependency without loosening anything:

      always           the fixture's SHA-256 and git blob id must equal the pins
                       above, and every defect reproduction below runs;
      with git history the pinned blob id must ALSO equal what git records for
                       PRE_FIX_REV — a mismatch fails; it is never ignored.
    """
    data = PRE_FIX_FIXTURE.read_bytes() if PRE_FIX_FIXTURE.is_file() else b""
    check(bool(data), f"pre-fix fixture present: {PRE_FIX_FIXTURE.relative_to(ROOT)}")
    check(hashlib.sha256(data).hexdigest() == PRE_FIX_SHA256,
          f"pre-fix fixture matches its pinned SHA-256 ({PRE_FIX_SHA256[:16]}…)")
    check(git_blob_id(data) == PRE_FIX_BLOB,
          f"pre-fix fixture is byte-identical to git blob {PRE_FIX_BLOB} "
          f"({PRE_FIX_REV[:12]}:{PRE_FIX_PATH})")
    state, detail = git_cross_check()
    if state == "verified":
        check(True, f"provenance mode: GIT-VERIFIED — {detail}")
    elif state == "mismatch":
        check(False, f"pre-fix fixture is NOT what its source commit holds — {detail}")
    elif REQUIRE_GIT:
        check(False, f"the git cross-check is required here (CI, or OPENBOOK_PROVENANCE_REQUIRE_GIT=1) "
                     f"but could not run — {detail}. To fix: run this from a git checkout of the "
                     f"repository whose 'origin' can serve commit {PRE_FIX_REV} "
                     f"(`git fetch origin {PRE_FIX_REV}`), or, outside CI, leave "
                     f"OPENBOOK_PROVENANCE_REQUIRE_GIT unset to use the hash-pinned fixture alone")
    else:
        print(f"  NOTE: provenance mode: HASH-PINNED — the git cross-check was NOT RUN ({detail}). "
              f"The fixture is still bound to blob {PRE_FIX_BLOB} by content hash.")
    if failures:
        return None
    p = tmp / "build_provenance_prefix.py"
    p.write_bytes(data)
    try:
        return load_module(p, "bp_prefix")
    except Exception:  # noqa: BLE001 - a historical module that no longer imports is simply unusable
        return None


def make_dist(root: Path, ext_dir: str) -> None:
    """An inert fixture shaped like a built dist: runtime, config, add-ons."""
    (root / "defaults" / "pref").mkdir(parents=True, exist_ok=True)
    (root / "distribution").mkdir(parents=True, exist_ok=True)
    (root / ext_dir).mkdir(parents=True, exist_ok=True)
    (root / "browser").mkdir(parents=True, exist_ok=True)
    (root / "openbook").write_bytes(b"\x7fELF" + b"inert-executable")
    os.chmod(root / "openbook", 0o755)
    (root / "libxul.so").write_bytes(b"\x7fELF" + b"inert-runtime")
    (root / "application.ini").write_text("[App]\nVendor=OpenBook\nName=OpenBook\nVersion=156.0\n")
    (root / "openbook.cfg").write_text("// openbook\nlockPref(\"toolkit.telemetry.enabled\", false);\n")
    (root / "defaults" / "pref" / "autoconfig.js").write_text('pref("general.config.filename", "openbook.cfg");\n')
    (root / "distribution" / "policies.json").write_text('{"policies":{"DisableTelemetry":true}}')
    # The two archives every audit round proved were unbound.
    (root / "omni.ja").write_bytes(b"PK\x03\x04" + b"gre-omni-original")
    (root / "browser" / "omni.ja").write_bytes(b"PK\x03\x04" + b"app-omni-original")
    (root / "libmozsqlite3.so").write_bytes(b"\x7fELF" + b"shared-library")
    for addon in ("proxy-manager@openbook.browser", "ai-sidebar@openbook.browser"):
        (root / ext_dir / f"{addon}.xpi").write_bytes(b"PK\x03\x04" + addon.encode())
    os.symlink("libxul.so", root / "libxul-link.so")


def gen(mod, root: Path) -> dict:
    return mod.generate(str(root), ob_version="156.0-1", upstream_version="156.0",
                        source_revision="0" * 40, repo_root=str(ROOT),
                        upstream_source_sha256="a" * 64, build_id="20260916172247",
                        source_date_epoch="1789562946", builder="test")


def verify(mod, root: Path, prov: dict) -> list[str]:
    return mod.verify_tree(str(root), prov, ob_version="156.0-1", upstream_version="156.0")


def main() -> int:
    # git is no longer a prerequisite: the pre-fix module is a hash-pinned
    # fixture, and git is used only to cross-check it when history is present.
    for tool in ("gpg", "gpgv"):
        if shutil.which(tool) is None:
            print(f"FAIL: required tool missing: {tool} (this gate must not be skipped)")
            return 2

    mod = load_module(MODULE, "bp")
    ext_dir = mod.EXT_DIR

    with tempfile.TemporaryDirectory(prefix="openbook-prov-") as td:
        tmp = Path(td)
        old = pre_fix_module(tmp)
        check(old is not None, f"pre-fix implementation ({PRE_FIX_REV[:12]}) loads, to reproduce the defects")

        # ---------------- OB6-02: the seal must cover the whole tree ---------
        dist = tmp / "dist"
        make_dist(dist, ext_dir)
        prov = gen(mod, dist)
        check(not verify(mod, dist, prov), "an untouched tree verifies against its own attestation")
        check(prov.get("sealed_member_count", 0) >= 12,
              f"attestation seals the whole tree ({prov.get('sealed_member_count')} members), not six paths")

        mutations = [
            ("replace omni.ja", lambda r: (r / "omni.ja").write_bytes(b"PK\x03\x04tampered")),
            ("replace browser/omni.ja", lambda r: (r / "browser" / "omni.ja").write_bytes(b"PK\x03\x04tampered")),
            ("replace another shared library", lambda r: (r / "libmozsqlite3.so").write_bytes(b"\x7fELFevil")),
            ("add a defaults/pref file", lambda r: (r / "defaults" / "pref" / "zzz-audit.js").write_text('pref("x",1);')),
            ("add an extra XPI", lambda r: (r / ext_dir / "evil@example.com.xpi").write_bytes(b"PK\x03\x04evil")),
            ("remove a shipped XPI", lambda r: (r / ext_dir / "ai-sidebar@openbook.browser.xpi").unlink()),
            ("change the executable", lambda r: (r / "openbook").write_bytes(b"\x7fELFswapped")),
            ("change a file mode", lambda r: os.chmod(r / "openbook.cfg", 0o666)),
            ("set the setuid bit", lambda r: os.chmod(r / "openbook", 0o4755)),
            ("repoint a symlink", lambda r: (os.remove(r / "libxul-link.so"),
                                             os.symlink("/etc/passwd", r / "libxul-link.so"))),
        ]
        for label, mutate in mutations:
            work = tmp / f"m-{abs(hash(label))}"
            shutil.copytree(dist, work, symlinks=True)
            baseline = gen(mod, work)
            mutate(work)
            check(bool(verify(mod, work, baseline)), f"mutation invalidates the attestation: {label}")
            if old is not None and label in ("replace omni.ja", "add a defaults/pref file",
                                             "replace another shared library"):
                try:
                    old_prov = gen(old, work if False else work)
                except Exception:
                    old_prov = None
                # Reproduce the original blindness: seal-free attestation + permissive check.
                if old_prov is not None:
                    old_errs = old.verify_tree(str(work), old_prov, ob_version="156.0-1",
                                               upstream_version="156.0")
                    check(not old_errs,
                          f"PRE-FIX build was blind to '{label}' (reproduced: {len(old_errs)} errors)")
            shutil.rmtree(work, ignore_errors=True)

        # Excluded packaging metadata must not break an otherwise clean tree.
        work = tmp / "excl"
        shutil.copytree(dist, work, symlinks=True)
        base = gen(mod, work)
        (work / "openbook-build-provenance.json").write_text(json.dumps(base))
        (work / "openbook-build-provenance.json.asc").write_text("-----BEGIN PGP SIGNATURE-----\n")
        (work / "openbook.manifest.json").write_text("{}")
        check(not verify(mod, work, base),
              "the attestation, its signature and the package manifest are outside the seal")

        # Review angle 8: same size, same mode, DIFFERENT bytes. Only the hash can see
        # this; a weakened verify_seal that compared size and mode alone survived.
        work = tmp / "samesize"
        shutil.copytree(dist, work, symlinks=True)
        base = gen(mod, work)
        victim = next(pth for pth in sorted(work.rglob("*"))
                      if pth.is_file() and not pth.is_symlink() and pth.stat().st_size >= 4
                      and pth.name not in ("openbook-build-provenance.json",))
        raw = bytearray(victim.read_bytes()); raw[0] ^= 0x01
        mode = victim.stat().st_mode
        victim.write_bytes(bytes(raw)); os.chmod(victim, mode & 0o7777)
        # verify_seal ALONE: verify_tree also hashes the six core artifacts, which
        # would mask a weakened seal comparison for those files.
        errs = mod.verify_seal(str(work), base)
        check(any("sha256" in e for e in errs),
              f"verify_seal catches a same-size, same-mode content change by hash ({victim.name}): {errs[:1]}")
        shutil.rmtree(work, ignore_errors=True)

        # ---------------- OB6-01: only the approved key authenticates --------
        home = tmp / "gnupg"
        home.mkdir(mode=0o700)
        env = dict(os.environ, GNUPGHOME=str(home))
        base_gpg = ["gpg", "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", ""]

        def run(cmd, **kw):
            return subprocess.run(cmd, env=env, capture_output=True, text=True, **kw)

        run(base_gpg + ["--quick-gen-key", "OpenBook Release Test <a@example.invalid>", "ed25519", "sign", "never"])
        out = run(base_gpg + ["--list-keys", "--with-colons"]).stdout
        lines = out.splitlines()
        a_fpr = ""
        for i, ln in enumerate(lines):
            if ln.startswith("pub"):
                a_fpr = lines[i + 1].split(":")[9]
                break
        check(len(a_fpr) == 40, "generated an approved throwaway key")

        decoy_uid = f"Mozilla Release ({a_fpr}) <b@example.invalid>"
        run(base_gpg + ["--quick-gen-key", decoy_uid, "ed25519", "sign", "never"])
        b_fpr = ""
        for i, ln in enumerate(lines := run(base_gpg + ["--list-keys", "--with-colons"]).stdout.splitlines()):
            if ln.startswith("uid") and "b@example.invalid" in ln:
                for j in range(i, 0, -1):
                    if lines[j].startswith("pub"):
                        b_fpr = lines[j + 1].split(":")[9]
                        break
                break
        check(len(b_fpr) == 40 and b_fpr != a_fpr, "generated a DIFFERENT key whose UID contains the approved fingerprint")

        prov_path = tmp / "prov.json"
        prov_path.write_text(json.dumps(prov, indent=2))
        keyring = tmp / "approved.gpg"
        keyring.write_bytes(subprocess.run(base_gpg + ["--export", a_fpr, b_fpr], env=env,
                                           capture_output=True).stdout)

        def sign_with(fpr: str) -> None:
            sig = prov_path.with_suffix(".json.asc")
            if sig.exists():
                sig.unlink()
            run(base_gpg + ["-u", fpr + "!", "--armor", "--detach-sign", "-o", str(sig), str(prov_path)])

        sign_with(b_fpr)
        ok, reason = mod.verify_signature(str(prov_path), approved_key=a_fpr, keyring=str(keyring))
        check(not ok, f"decoy key REJECTED by the fixed verifier ({reason[:70]})")
        if old is not None:
            # Reproduce OB6-01 exactly. The old code took no keyring argument: it
            # shelled out to plain `gpg`, i.e. whichever keyring the invoking
            # user/CI happens to have. Point GNUPGHOME at the keyring that holds
            # the decoy — the realistic case of an operator who imported a key
            # from somewhere — and the old verifier reports it as approved,
            # because it only substring-searched gpg's text output for the
            # fingerprint, which the decoy carries in its user ID.
            prev = os.environ.get("GNUPGHOME")
            os.environ["GNUPGHOME"] = str(home)
            try:
                old_ok, old_reason = old.verify_signature(str(prov_path), approved_key=a_fpr)
            finally:
                if prev is None:
                    os.environ.pop("GNUPGHOME", None)
                else:
                    os.environ["GNUPGHOME"] = prev
            check(old_ok, f"PRE-FIX verifier ACCEPTED the decoy key (reproduced: {old_reason[:60]})")

        sign_with(a_fpr)
        ok, reason = mod.verify_signature(str(prov_path), approved_key=a_fpr, keyring=str(keyring))
        check(ok, f"approved key accepted ({reason[:70]})")

        ok, _ = mod.verify_signature(str(prov_path), approved_key=a_fpr, keyring="")
        check(not ok, "refuses to authenticate without an explicit isolated keyring")
        ok, _ = mod.verify_signature(str(prov_path), approved_key="", keyring=str(keyring))
        check(not ok, "refuses to authenticate without an approved fingerprint")
        ok, _ = mod.verify_signature(str(prov_path), approved_key=a_fpr[-16:], keyring=str(keyring))
        check(not ok, "refuses a short (16-hex) key id")

        prov_path.write_text(json.dumps(prov, indent=2) + "\n/* tampered */")
        ok, _ = mod.verify_signature(str(prov_path), approved_key=a_fpr, keyring=str(keyring))
        check(not ok, "tampered attestation body fails signature verification")

        # ---------------- OB6-10: the identity must identify the build -------
        repo = tmp / "repo"
        (repo / "patches" / "a").mkdir(parents=True)
        (repo / "patches" / "b").mkdir(parents=True)
        (repo / "patches" / "a" / "0001-one.patch").write_text("--- one ---\n")
        (repo / "patches" / "b" / "0002-two.patch").write_text("--- two ---\n")
        series = repo / "patches" / "SERIES"
        series.write_text("# ordered\na/0001-one.patch\nb/0002-two.patch\n")
        forward = mod.patch_receipt(str(repo))
        series.write_text("# ordered\nb/0002-two.patch\na/0001-one.patch\n")
        reversed_ = mod.patch_receipt(str(repo))
        check(forward["sha256"] != reversed_["sha256"],
              "reversing patches/SERIES changes the recorded patch-set identity")
        check([e["path"] for e in forward["order"]] == ["a/0001-one.patch", "b/0002-two.patch"],
              "the receipt records SERIES order, not a filename sort")
        if old is not None:
            series.write_text("# ordered\na/0001-one.patch\nb/0002-two.patch\n")
            old_fwd = old._patch_set_sha256(str(repo))
            series.write_text("# ordered\nb/0002-two.patch\na/0001-one.patch\n")
            old_rev = old._patch_set_sha256(str(repo))
            check(old_fwd == old_rev,
                  "PRE-FIX patch hash was blind to SERIES order (reproduced: identical hashes)")
        series.write_text("# ordered\na/0001-one.patch\nb/0002-two.patch\n")
        (repo / "patches" / "SERIES").write_text("a/0001-one.patch\nmissing/0003.patch\n")
        try:
            mod.patch_receipt(str(repo))
            check(False, "a SERIES entry with no patch file must fail closed")
        except mod.ProvenanceError:
            check(True, "a SERIES entry with no patch file fails closed")
        (repo / "patches" / "SERIES").write_text("a/0001-one.patch\nb/0002-two.patch\n")

        # BuildID comes from the built application.ini, not from the caller.
        bdist = tmp / "bdist"
        make_dist(bdist, ext_dir)
        (bdist / "application.ini").write_text(
            "[App]\nVendor=OpenBook\nName=OpenBook\nVersion=156.0\nBuildID=20260916172247\n")
        prov_b = mod.generate(str(bdist), ob_version="156.0-1", upstream_version="156.0",
                              source_revision="0" * 40, repo_root=str(repo),
                              build_id="19700101000000")
        check(prov_b.get("build_id") == "20260916172247",
              "build_id is read from the built application.ini, overriding the caller's value")
        check(bool(prov_b.get("build_id_note")), "a caller/application.ini BuildID mismatch is recorded")

        # Release mode: an incomplete identity is fatal, not a warning.
        def release_gen(**kw):
            args = dict(ob_version="156.0-1", upstream_version="156.0", source_revision="0" * 40,
                        repo_root=str(repo), upstream_source_sha256="a" * 64,
                        builder="build-host-1", build_flags=["--disable-eme"], release=True)
            args.update(kw)
            return mod.generate(str(bdist), **args)

        check(bool(release_gen()), "a complete release identity is accepted")
        for label, kw in (("missing upstream source digest", {"upstream_source_sha256": ""}),
                          ("missing builder identity", {"builder": ""}),
                          ("missing effective build flags", {"build_flags": []}),
                          ("a dirty source tree", {"source_dirty": True})):
            try:
                release_gen(**kw)
                check(False, f"release mode must REFUSE {label}")
            except mod.ProvenanceError:
                check(True, f"release mode refuses {label}")

    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
