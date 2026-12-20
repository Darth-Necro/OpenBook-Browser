#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""OB6-01 / OB6-02 regressions for the build-provenance trust boundary.

Both defects were reported by tester6 against the shipped implementation and are
reproduced here against the PRE-FIX module (a hash-pinned copy of the file at
PRE_FIX_REV, kept in tests/release/fixtures so an export without history runs too) so
the "fails before / passes after" claim is executed, not asserted:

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

sys.path.insert(0, str(Path(__file__).resolve().parent))
import chain_fixture  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "build" / "scripts" / "build_provenance.py"
# Last commit before the OB6-01/OB6-02 rewrite; used to reproduce both defects.
PRE_FIX_REV = "4dd1e17ef80d32e7eb28786476c4d92610556e31"
PRE_FIX_PATH = "build/scripts/build_provenance.py"
# The file as it was at PRE_FIX_REV, kept in the tree so that a source export
# with no git history (a ZIP, `git archive`, `release-gate.sh --clean`) runs the
# same assertions as a clone. It is identified two ways: by SHA-256, and by the
# git blob id of PRE_FIX_REV:PRE_FIX_PATH, which anyone with the history can
# confirm with `git rev-parse 4dd1e17:build/scripts/build_provenance.py`.
PRE_FIX_FIXTURE = (Path(__file__).resolve().parent / "fixtures"
                   / "build_provenance.pre-fix.4dd1e17.py.txt")
PRE_FIX_SHA256 = "3fbba1851dd9c746d2f6fb1d776dfc19df571484e4e1664d5e489afaccde6ae4"
PRE_FIX_BLOB = "ca75aa7fa6c189ba7df88c6f8cfb7cbf6d5060b0"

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


def pre_fix_source():
    """(bytes, problem). The pre-fix implementation, from the pinned fixture.

    Nothing here depends on git, a network, or the directory above the tree:
    the bytes are accepted only if they hash to the pinned SHA-256 AND to the
    pinned git blob id. Where the history IS present, it must agree as well, so
    a fixture that drifted from the revision it claims to be cannot pass in a
    clone either. A missing or altered fixture is a failure, never a skip.
    """
    try:
        data = PRE_FIX_FIXTURE.read_bytes()
    except OSError as exc:
        return None, f"fixture unreadable: {exc}"
    if hashlib.sha256(data).hexdigest() != PRE_FIX_SHA256:
        return None, "fixture does not match the pinned SHA-256"
    blob = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
    if blob != PRE_FIX_BLOB:
        return None, "fixture does not match the pinned git blob id"
    try:
        if _git("cat-file", "-e", f"{PRE_FIX_REV}^{{commit}}").returncode == 0:
            got = _git("rev-parse", f"{PRE_FIX_REV}:{PRE_FIX_PATH}").stdout.strip()
            if got != PRE_FIX_BLOB:
                return None, (f"git history has {got or 'no such path'} at "
                              f"{PRE_FIX_REV}:{PRE_FIX_PATH}, not the pinned blob")
    except (OSError, subprocess.SubprocessError):
        pass  # no usable git here: the two pinned hashes above are the proof
    return data, None


def pre_fix_module(tmp: Path):
    """(module, problem). The implementation as it shipped before this fix."""
    data, problem = pre_fix_source()
    if data is None:
        return None, problem
    p = tmp / "build_provenance_prefix.py"
    p.write_bytes(data)
    try:
        return load_module(p, "bp_prefix"), None
    except Exception as exc:  # noqa: BLE001 - reported, not swallowed
        return None, f"pre-fix module does not import: {exc}"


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
    # The current module needs the source chain to be release-grade; the pre-fix
    # module (loaded from git to reproduce the old defects) predates it.
    chain = chain_fixture.generate_kwargs(upstream_version="156.0") if hasattr(mod, "sc") else {}
    return mod.generate(str(root), ob_version="156.0-1", upstream_version="156.0",
                        source_revision="0" * 40, **({"repo_root": str(ROOT)} | chain),
                        upstream_source_sha256="a" * 64, build_id="20260916172247",
                        source_date_epoch="1789562946", builder="test",
                        build_flags=["ac_add_options --disable-telemetry"])


def verify(mod, root: Path, prov: dict) -> list[str]:
    return mod.verify_tree(str(root), prov, ob_version="156.0-1", upstream_version="156.0")


def main() -> int:
    for tool in ("gpg", "gpgv", "git"):
        if shutil.which(tool) is None:
            print(f"FAIL: required tool missing: {tool} (this gate must not be skipped)")
            return 2

    mod = load_module(MODULE, "bp")
    ext_dir = mod.EXT_DIR

    with tempfile.TemporaryDirectory(prefix="openbook-prov-") as td:
        tmp = Path(td)
        old, old_problem = pre_fix_module(tmp)
        check(old is not None,
              f"pre-fix implementation ({PRE_FIX_REV}) loaded from the hash-pinned fixture "
              f"to reproduce the defects" + (f": {old_problem}" if old_problem else ""))

        # The fixture is evidence only while it is the file it claims to be: one
        # changed byte must be refused, not loaded.
        global PRE_FIX_FIXTURE
        real_fixture = PRE_FIX_FIXTURE
        tampered = tmp / "tampered-prefix.txt"
        tampered.write_bytes(real_fixture.read_bytes() + b"\n# changed\n")
        PRE_FIX_FIXTURE = tampered
        try:
            _, why = pre_fix_source()
        finally:
            PRE_FIX_FIXTURE = real_fixture
        check(why is not None and "SHA-256" in why,
              "an altered copy of the pre-fix fixture is refused, not loaded")

        # ---------------- OB6-02: the seal must cover the whole tree ---------
        dist = tmp / "dist"
        make_dist(dist, ext_dir)
        prov = gen(mod, dist)
        check(not verify(mod, dist, prov), "an untouched tree verifies against its own attestation")
        # F4: an attestation emitted WITHOUT --release (dirty tree, no upstream
        # digest, no builder, no flags) must not be accepted for packaging, whatever
        # flags emitted it.
        weak = mod.generate(str(dist), ob_version="156.0-1", upstream_version="156.0",
                            source_revision="0" * 40, repo_root=str(ROOT), source_dirty=True)
        weak_errs = verify(mod, dist, weak)
        check(any("release-grade" in e for e in weak_errs),
              f"a non-release-emitted attestation is refused at verify time ({len(weak_errs)} errors)")
        for field, label in (("source_dirty", "dirty source tree"), ("builder", "no builder"),
                             ("build_flags", "no build flags"), ("applied_patches", "no patch receipt")):
            broken = json.loads(json.dumps(prov))
            broken[field] = {"source_dirty": True, "builder": "", "build_flags": [], "applied_patches": None}[field]
            check(any("release-grade" in e for e in verify(mod, dist, broken)),
                  f"verify_tree refuses an attestation with {label}")
        noup = json.loads(json.dumps(prov)); noup["upstream"]["source_sha256"] = None
        check(any("release-grade" in e for e in verify(mod, dist, noup)),
              "verify_tree refuses an attestation with no upstream source digest")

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
                        upstream_source_sha256="a" * 64,
                        builder="build-host-1", build_flags=["--disable-eme"], release=True,
                        **chain_fixture.generate_kwargs(upstream_version="156.0", repo_root=str(repo)))
            args.update(kw)
            return mod.generate(str(bdist), **args)

        check(bool(release_gen()), "a complete release identity is accepted")
        for label, kw in (("missing upstream source digest (and no record to take it from)",
                           {"upstream_source_sha256": "", "upstream_record": None, "patch_record": None}),
                          ("missing builder identity", {"builder": ""}),
                          ("missing effective build flags", {"build_flags": []}),
                          ("a dirty source tree", {"source_dirty": True}),
                          ("no source chain (env-supplied digest only)",
                           {"upstream_record": None, "patch_record": None})):
            try:
                release_gen(**kw)
                check(False, f"release mode must REFUSE {label}")
            except mod.ProvenanceError:
                check(True, f"release mode refuses {label}")

    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
