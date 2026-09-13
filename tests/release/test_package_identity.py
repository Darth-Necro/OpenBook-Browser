#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Regression tests for package identity + provenance manifest (R4-03).

Fixtures are INERT: a top-level dir, a stub application.ini, and the three
privileged config files. They are NOT browsers — the audit is explicit that
real package evidence follows on a build host. These tests prove the identity
gate rejects the exact bypasses the audit found and that the manifest is always
valid JSON.

Cases: package_wrong_version, package_gzip_with_xz_name,
package_ambiguous_platform_name, package_invalid_manifest_filename,
package_wrong_binary_metadata, plus an end-to-end package.sh staging test
(fake mach) covering ambiguous output and post-build selection.

Run: python3 tests/release/test_package_identity.py
"""
from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "build" / "scripts"))

import package_manifest as pm  # noqa: E402

FAILURES: list[str] = []
CHECKS = 0

APP_INI = (b"[App]\nVendor=OpenBook\nName=OpenBook\nVersion=155.0.1\n"
           b"ID={c2e00de3-2c7b-4bfe-8a57-4c38e1b3a1a0}\nBuildID=20260904000000\n")
# Complete 64-byte ELF64 header, little-endian, ET_DYN, EM_X86_64 (PIE-like).
ELF_X86_64 = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8 + b"\x03\x00" + b"\x3e\x00" + b"\x00" * 44
# A real (if minimal) hardening layer: >=10 lockPref + the required markers.
HARDENED_CFG = (b"// openbook.cfg\n"
                + b"".join(b'lockPref("openbook.p%d", true);\n' % i for i in range(10))
                + b'lockPref("toolkit.telemetry.enabled", false);\n'
                + b'lockPref("network.trr.uri", "https://dns.quad9.net/dns-query");\n')
HARDENED_POLICIES = b'{"policies":{"DisableTelemetry":true}}\n'
INCLUDED_ADDONS = ["proxy-manager@openbook.browser", "ai-sidebar@openbook.browser"]


def make_xpi(addon_id: str) -> bytes:
    import io, zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("manifest.json", json.dumps(
            {"manifest_version": 2, "browser_specific_settings": {"gecko": {"id": addon_id}}}))
    return buf.getvalue()


def _expect(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append(msg)
        print(f"  FAIL: {msg}", file=sys.stderr)


def build_inert_archive(path: str, *, top="firefox", compression="xz",
                        app_version="155.0.1", uid=0, gid=0,
                        include_required=True) -> None:
    def add(tf, name, data=None, mode=0o644, isdir=False):
        ti = tarfile.TarInfo(name)
        ti.uid = uid
        ti.gid = gid
        if isdir:
            ti.type = tarfile.DIRTYPE
            ti.mode = 0o755
            tf.addfile(ti)
        else:
            ti.type = tarfile.REGTYPE
            ti.mode = mode
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))

    mode = {"xz": "w:xz", "gzip": "w:gz", "bzip2": "w:bz2"}[compression]
    with tarfile.open(path, mode) as tf:
        add(tf, top, isdir=True)
        ini = APP_INI.replace(b"155.0.1", app_version.encode())
        add(tf, f"{top}/application.ini", ini)
        # A positive-control payload carries a valid ELF x86-64 openbook binary
        # and the Gecko runtime. It is NOT a functioning browser (runtime BLOCKED)
        # but it passes the STATIC identity gate; negative fixtures below omit or
        # corrupt these to prove the gate rejects non-browsers.
        add(tf, f"{top}/{pm.APP_BINARY}", ELF_X86_64, mode=0o755)
        add(tf, f"{top}/{pm.GECKO_RUNTIME_FILE}", ELF_X86_64)  # ELF shared object
        if include_required:
            add(tf, f"{top}/openbook.cfg", HARDENED_CFG)
            add(tf, f"{top}/defaults", isdir=True)
            add(tf, f"{top}/defaults/pref", isdir=True)
            add(tf, f"{top}/defaults/pref/autoconfig.js", b"// loader\n")
            add(tf, f"{top}/distribution", isdir=True)
            add(tf, f"{top}/distribution/policies.json", HARDENED_POLICIES)
            # Included extension XPIs (the e2e path passes the real scope manifest).
            add(tf, f"{top}/distribution/extensions", isdir=True)
            for addon in INCLUDED_ADDONS:
                add(tf, f"{top}/distribution/extensions/{addon}.xpi", make_xpi(addon))


def run_manifest(archive: str, out: str, *, target="linux-x64",
                 version="155.0.1-1", upstream="155.0.1", release=True) -> int:
    argv = ["--archive", archive, "--target", target, "--format", "tar.xz",
            "--version", version, "--upstream-version", upstream, "--out", out,
            "--release" if release else "--dev"]
    if release:
        argv += ["--source-revision", "testrev0000"]  # release requires provenance (T3-07)
    return pm.main(argv)


# --- identity cases ----------------------------------------------------------
def test_valid_positive_control() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-155.0.1.en-US.linux-x86_64.tar.xz")
        out = os.path.join(d, "m.json")
        build_inert_archive(arc)
        rc = run_manifest(arc, out)
        _expect(rc == 0, f"valid inert package must PASS, got rc={rc}")
        if rc == 0:
            m = json.loads(Path(out).read_text())
            _expect(m["content_sha256"] and len(m["content_sha256"]) == 64,
                    "manifest must record a 64-hex content_sha256")
            _expect(m["binary_target"]["application_ini_version"] == "155.0.1",
                    "manifest must record application.ini version")
            _expect(m["upstream"]["version"] == "155.0.1", "manifest upstream version")
            _expect(m["classification"] == "release", "release classification")


def test_wrong_version() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "openbook-145.0.2-1.en-US.linux-x86_64.tar.xz")
        out = os.path.join(d, "m.json")
        build_inert_archive(arc, app_version="155.0.1")  # name says 145.0.2
        rc = run_manifest(arc, out)
        _expect(rc == pm.EXIT_VIOLATION, f"wrong-version name must be REJECTED, got rc={rc}")
        _expect(not os.path.exists(out), "no manifest should be written on rejection")


def test_gzip_with_xz_name() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-155.0.1.en-US.linux-x86_64.tar.xz")
        out = os.path.join(d, "m.json")
        build_inert_archive(arc, compression="gzip")  # gzip bytes, .tar.xz name
        rc = run_manifest(arc, out)
        _expect(rc == pm.EXIT_VIOLATION, f"gzip renamed .tar.xz must be REJECTED, got rc={rc}")


def test_ambiguous_platform_name() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "openbook-155.0.1.win64.linux-x86_64.tar.xz")
        out = os.path.join(d, "m.json")
        build_inert_archive(arc)
        rc = run_manifest(arc, out)
        _expect(rc == pm.EXIT_VIOLATION, f"name with both win64 and linux-x86_64 must be REJECTED, got rc={rc}")


def test_wrong_binary_metadata() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-155.0.1.en-US.linux-x86_64.tar.xz")
        out = os.path.join(d, "m.json")
        build_inert_archive(arc, app_version="145.0.2")  # inside says wrong version
        rc = run_manifest(arc, out)
        _expect(rc == pm.EXIT_VIOLATION, f"wrong application.ini version must be REJECTED, got rc={rc}")


def test_missing_application_ini_rejected() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-155.0.1.en-US.linux-x86_64.tar.xz")
        out = os.path.join(d, "m.json")
        # build without application.ini
        with tarfile.open(arc, "w:xz") as tf:
            for nm, isdir in [("firefox", True), ("firefox/openbook.cfg", False)]:
                ti = tarfile.TarInfo(nm)
                ti.uid = ti.gid = 0
                if isdir:
                    ti.type = tarfile.DIRTYPE; ti.mode = 0o755; tf.addfile(ti)
                else:
                    ti.type = tarfile.REGTYPE; ti.mode = 0o644; ti.size = 2; tf.addfile(ti, io.BytesIO(b"//"))
        rc = run_manifest(arc, out)
        _expect(rc == pm.EXIT_VIOLATION, f"archive without application.ini must be REJECTED, got rc={rc}")


def test_invalid_manifest_filename_serializer_safe() -> None:
    # A filename with quotes/newlines does NOT match the exact contract, so it is
    # rejected before any manifest is written (no invalid JSON emitted).
    with tempfile.TemporaryDirectory() as d:
        nasty = 'evil"\n{"linux-x86_64":155.0.1}.tar.xz'
        arc = os.path.join(d, nasty)
        out = os.path.join(d, "m.json")
        build_inert_archive(arc)
        rc = run_manifest(arc, out)
        _expect(rc == pm.EXIT_VIOLATION, f"filename with quotes/newlines must be REJECTED, got rc={rc}")
    # And independently: the serializer NEVER emits invalid JSON even if a field
    # contains quotes/newlines (the old heredoc did). Prove round-trip safety.
    tricky = {"archive": 'a"b\nc\\d', "content_sha256": "x"}
    text = json.dumps(tricky, indent=2)
    reparsed = json.loads(text)
    _expect(reparsed["archive"] == 'a"b\nc\\d',
            "json.dumps/loads must round-trip quotes/newlines/backslashes safely")


def test_scope_manifest_identity_recorded() -> None:
    with tempfile.TemporaryDirectory() as d:
        scope = os.path.join(d, "scope.json")
        Path(scope).write_text(json.dumps({"preview": {"id": "linux-x64-preview"}}))
        arc = os.path.join(d, "firefox-155.0.1.en-US.linux-x86_64.tar.xz")
        out = os.path.join(d, "m.json")
        build_inert_archive(arc)
        rc = pm.main(["--archive", arc, "--target", "linux-x64", "--format", "tar.xz",
                      "--version", "155.0.1-1", "--upstream-version", "155.0.1",
                      "--scope-manifest", scope, "--out", out, "--release", "--source-revision", "testrev0000"])
        _expect(rc == 0, f"valid package with scope manifest must PASS, got rc={rc}")
        if rc == 0:
            m = json.loads(Path(out).read_text())
            _expect(m["scope_manifest"] and m["scope_manifest"]["id"] == "linux-x64-preview",
                    "scope-manifest identity must be recorded in the package manifest")
            _expect(len(m["scope_manifest"]["sha256"]) == 64, "scope-manifest hash recorded")


# --- end-to-end package.sh staging (fake mach) -------------------------------
def _make_fake_source(d: str, produce_archives: list[tuple[str, str]]) -> str:
    """Create a fake built source tree whose ./mach 'package' drops the given
    prebuilt archives into obj-openbook-linux-x64/dist/. Returns source dir."""
    src = os.path.join(d, "src")
    objdist = os.path.join(src, "obj-openbook-linux-x64", "dist")
    distbin = os.path.join(objdist, "bin")
    os.makedirs(os.path.join(distbin, "defaults", "pref"))
    os.makedirs(os.path.join(distbin, "distribution"))
    Path(distbin, "openbook.cfg").write_text("// cfg\n")
    Path(distbin, "defaults", "pref", "autoconfig.js").write_text("// loader\n")
    Path(distbin, "distribution", "policies.json").write_text("{}\n")
    # stage prebuilt archives in a holding dir the fake mach copies from
    hold = os.path.join(d, "hold")
    os.makedirs(hold)
    copies = []
    for name, comp in produce_archives:
        p = os.path.join(hold, name)
        build_inert_archive(p, compression=comp)
        copies.append(name)
    mach = os.path.join(src, "mach")
    copy_lines = "\n".join(
        f'cp "$HOLD/{n}" "$DIST/{n}"' for n in copies
    )
    Path(mach).write_text(
        "#!/usr/bin/env bash\nset -e\n"
        f'HOLD="{hold}"\nDIST="{objdist}"\n'
        'if [[ "$1" == "package" ]]; then\n'
        f"{copy_lines}\n"
        "fi\n"
    )
    os.chmod(mach, os.stat(mach).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return src


def _run_package_sh(src: str) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    # Provide provenance explicitly so the release path works from a git-less
    # source tarball (a released .zip has no .git); real build hosts set this or
    # have git. Without it a --release manifest is correctly refused (T3-07).
    env["OPENBOOK_SOURCE_REVISION"] = "testrev0000"
    return subprocess.run(
        ["bash", str(ROOT / "build" / "scripts" / "package.sh"),
         "--source", src, "--target", "linux-x64", "--format", "tar.xz"],
        capture_output=True, text=True, env=env,
    )


def test_e2e_package_sh_valid() -> None:
    with tempfile.TemporaryDirectory() as d:
        src = _make_fake_source(d, [("firefox-155.0.1.en-US.linux-x86_64.tar.xz", "xz")])
        cp = _run_package_sh(src)
        _expect(cp.returncode == 0, f"package.sh must succeed on a valid inert build; rc={cp.returncode}\n{cp.stderr}")
        man = os.path.join(src, "obj-openbook-linux-x64", "dist",
                           "firefox-155.0.1.en-US.linux-x86_64.manifest.json")
        _expect(os.path.exists(man), "package.sh must write the provenance manifest")
        if os.path.exists(man):
            m = json.loads(Path(man).read_text())
            _expect(m["version"] == "155.0.1-1", "manifest carries OpenBook version")
            _expect(m["content_sha256"] and len(m["content_sha256"]) == 64, "manifest carries content hash")


def test_e2e_package_sh_gzip_renamed_rejected() -> None:
    with tempfile.TemporaryDirectory() as d:
        src = _make_fake_source(d, [("firefox-155.0.1.en-US.linux-x86_64.tar.xz", "gzip")])
        cp = _run_package_sh(src)
        _expect(cp.returncode != 0, "package.sh must FAIL on a gzip stream renamed .tar.xz")


def test_e2e_package_sh_ambiguous_output_rejected() -> None:
    with tempfile.TemporaryDirectory() as d:
        src = _make_fake_source(d, [
            ("firefox-155.0.1.en-US.linux-x86_64.tar.xz", "xz"),
            ("firefox-155.0.1.de.linux-x86_64.tar.xz", "xz"),
        ])
        cp = _run_package_sh(src)
        _expect(cp.returncode != 0, "package.sh must FAIL on ambiguous (multiple fresh) output")


# --- red-team regressions (workflow-confirmed bypasses) ----------------------
def test_required_file_symlink_rejected() -> None:
    # #4: a required file that is a SYMLINK escaping the tree must NOT satisfy
    # the identity gate (type confusion).
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-155.0.1.en-US.linux-x86_64.tar.xz")
        out = os.path.join(d, "m.json")
        with tarfile.open(arc, "w:xz") as tf:
            for nm in ["firefox", "firefox/defaults", "firefox/defaults/pref", "firefox/distribution"]:
                ti = tarfile.TarInfo(nm); ti.type = tarfile.DIRTYPE; ti.mode = 0o755; ti.uid = ti.gid = 0
                tf.addfile(ti)
            ai = tarfile.TarInfo("firefox/application.ini"); ai.type = tarfile.REGTYPE
            ai.mode = 0o644; ai.size = len(APP_INI); ai.uid = ai.gid = 0
            tf.addfile(ai, io.BytesIO(APP_INI))
            # openbook.cfg as a SYMLINK to /etc/evil (absolute escape)
            sl = tarfile.TarInfo("firefox/openbook.cfg"); sl.type = tarfile.SYMTYPE
            sl.linkname = "/etc/evil"; sl.uid = sl.gid = 0; tf.addfile(sl)
            for r in ["defaults/pref/autoconfig.js", "distribution/policies.json"]:
                ti = tarfile.TarInfo(f"firefox/{r}"); ti.type = tarfile.REGTYPE; ti.mode = 0o644
                ti.size = 2; ti.uid = ti.gid = 0; tf.addfile(ti, io.BytesIO(b"//"))
        rc = run_manifest(arc, out)
        _expect(rc == pm.EXIT_VIOLATION, f"symlink required file must be REJECTED, got rc={rc}")


def test_foreign_4th_component_version_rejected() -> None:
    # #5: name token 155.0.1.5 must not pass for upstream 155.0.1.
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-155.0.1.5.en-US.linux-x86_64.tar.xz")
        out = os.path.join(d, "m.json")
        build_inert_archive(arc, app_version="155.0.1")
        rc = run_manifest(arc, out)
        _expect(rc == pm.EXIT_VIOLATION, f"foreign 4th-component version must be REJECTED, got rc={rc}")


def test_wrong_patch_two_component_upstream_rejected() -> None:
    # #6: upstream pinned 155.0, name says 155.0.99 (different patch) -> reject.
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-155.0.99.en-US.linux-x86_64.tar.xz")
        out = os.path.join(d, "m.json")
        build_inert_archive(arc, app_version="155.0", top="firefox")
        rc = run_manifest(arc, out, upstream="155.0")
        _expect(rc == pm.EXIT_VIOLATION, f"wrong patch vs 2-component upstream must be REJECTED, got rc={rc}")


def test_macos_name_with_synonym_accepted() -> None:
    # #7: a legitimate macOS artifact named with 'macos' must NOT be wrongly
    # rejected as a competing marker.
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-155.0.1.en-US.macos.tar.xz")
        out = os.path.join(d, "m.json")
        build_inert_archive(arc)
        rc = pm.main(["--archive", arc, "--target", "macos-universal", "--format", "tar.xz",
                      "--version", "155.0.1-1", "--upstream-version", "155.0.1", "--out", out, "--release", "--source-revision", "testrev0000"])
        _expect(rc == 0, f"macos-universal artifact named 'macos' must PASS, got rc={rc}")


def test_decoy_application_ini_rejected() -> None:
    # #8: a second application.ini with a wrong version must not be picked.
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-155.0.1.en-US.linux-x86_64.tar.xz")
        out = os.path.join(d, "m.json")
        with tarfile.open(arc, "w:xz") as tf:
            for nm in ["firefox", "firefox/defaults", "firefox/defaults/pref", "firefox/distribution", "firefox/browser"]:
                ti = tarfile.TarInfo(nm); ti.type = tarfile.DIRTYPE; ti.mode = 0o755; ti.uid = ti.gid = 0
                tf.addfile(ti)
            # canonical application.ini (correct version)
            good = APP_INI
            ai = tarfile.TarInfo("firefox/application.ini"); ai.type = tarfile.REGTYPE
            ai.mode = 0o644; ai.size = len(good); ai.uid = ai.gid = 0; tf.addfile(ai, io.BytesIO(good))
            # decoy application.ini elsewhere, LATER in order, wrong version
            bad = APP_INI.replace(b"155.0.1", b"145.0.2")
            di = tarfile.TarInfo("firefox/browser/application.ini"); di.type = tarfile.REGTYPE
            di.mode = 0o644; di.size = len(bad); di.uid = di.gid = 0; tf.addfile(di, io.BytesIO(bad))
            for r in ["openbook.cfg", "defaults/pref/autoconfig.js", "distribution/policies.json"]:
                ti = tarfile.TarInfo(f"firefox/{r}"); ti.type = tarfile.REGTYPE; ti.mode = 0o644
                ti.size = 2; ti.uid = ti.gid = 0; tf.addfile(ti, io.BytesIO(b"//"))
        rc = run_manifest(arc, out)
        _expect(rc == pm.EXIT_VIOLATION, f"decoy application.ini must be REJECTED, got rc={rc}")


def test_multistream_xz_rejected() -> None:
    # #9: a concatenated second xz stream (hidden payload) must be rejected.
    with tempfile.TemporaryDirectory() as d:
        good = os.path.join(d, "good.tar.xz")
        build_inert_archive(good)
        extra = os.path.join(d, "extra.tar.xz")
        with tarfile.open(extra, "w:xz") as tf:
            ti = tarfile.TarInfo("firefox/evil"); ti.type = tarfile.REGTYPE; ti.mode = 0o4755
            ti.size = 3; ti.uid = ti.gid = 0; tf.addfile(ti, io.BytesIO(b"ELF"))
        arc = os.path.join(d, "firefox-155.0.1.en-US.linux-x86_64.tar.xz")
        with open(arc, "wb") as o:
            o.write(open(good, "rb").read()); o.write(open(extra, "rb").read())
        out = os.path.join(d, "m.json")
        rc = run_manifest(arc, out)
        _expect(rc == pm.EXIT_VIOLATION, f"multi-stream xz must be REJECTED, got rc={rc}")


# --- payload-identity regressions (T2-05/06 + T3-04/05/06/07/08) -------------
def _build_custom(path, *, top="firefox", binary=ELF_X86_64, binary_kind="file",
                  binary_mode=0o755, libxul_data=ELF_X86_64, app_ini=APP_INI,
                  cfg=HARDENED_CFG, policies=HARDENED_POLICIES, xpis=None):
    with tarfile.open(path, "w:xz") as tf:
        def add(name, data=None, mode=0o644, isdir=False, kind="file"):
            ti = tarfile.TarInfo(name); ti.uid = ti.gid = 0
            if isdir:
                ti.type = tarfile.DIRTYPE; ti.mode = 0o755; tf.addfile(ti)
            elif kind == "symlink":
                ti.type = tarfile.SYMTYPE; ti.linkname = "/bin/sh"; tf.addfile(ti)
            else:
                ti.type = tarfile.REGTYPE; ti.mode = mode; ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
        # Baseline is FULLY VALID; each negative test overrides exactly one thing.
        add(top, isdir=True)
        add(f"{top}/application.ini", app_ini)
        if binary is not None:
            add(f"{top}/{pm.APP_BINARY}", binary, mode=binary_mode, kind=binary_kind)
        if libxul_data is not None:
            add(f"{top}/{pm.GECKO_RUNTIME_FILE}", libxul_data)
        add(f"{top}/openbook.cfg", cfg)
        add(f"{top}/defaults", isdir=True); add(f"{top}/defaults/pref", isdir=True)
        add(f"{top}/defaults/pref/autoconfig.js", b"//")
        add(f"{top}/distribution", isdir=True); add(f"{top}/distribution/policies.json", policies)
        if xpis is not None:
            add(f"{top}/distribution/extensions", isdir=True)
            for addon, data in xpis:
                add(f"{top}/distribution/extensions/{addon}.xpi", data)


def _reject_custom(**kw) -> bool:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-155.0.1.en-US.linux-x86_64.tar.xz")
        _build_custom(arc, **kw)
        return run_manifest(arc, os.path.join(d, "m.json")) == pm.EXIT_VIOLATION


SCOPE = str(ROOT / "release" / "scope-manifest.json")


def _run_scoped(arc: str, out: str) -> int:
    return pm.main(["--archive", arc, "--target", "linux-x64", "--format", "tar.xz",
                    "--version", "155.0.1-1", "--upstream-version", "155.0.1",
                    "--scope-manifest", SCOPE, "--out", out, "--release",
                    "--source-revision", "deadbeef"])


def test_t3_et_rel_object_rejected() -> None:
    et_rel = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8 + b"\x01\x00" + b"\x3e\x00" + b"\x00" * 44
    _expect(_reject_custom(binary=et_rel), "ET_REL relocatable object must be REJECTED (T3-04)")


def test_t3_truncated_elf_rejected() -> None:
    _expect(_reject_custom(binary=b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 12),
            "truncated 20-byte ELF header must be REJECTED (T3-04)")


def test_t3_empty_libxul_rejected() -> None:
    _expect(_reject_custom(libxul_data=b""), "empty libxul.so must be REJECTED (T3-04)")
    _expect(_reject_custom(libxul_data=b"not elf\n"), "non-ELF libxul.so must be REJECTED")


def test_t3_binary_missing_exec_bit_rejected() -> None:
    _expect(_reject_custom(binary_mode=0o644), "browser binary without exec bit must be REJECTED (T3-06)")


def test_t3_wrong_app_id_rejected() -> None:
    wrong = b"[App]\nVendor=OpenBook\nName=OpenBook\nVersion=155.0.1\nID={dead}\nBuildID=20260904000000\n"
    _expect(_reject_custom(app_ini=wrong), "wrong application ID must be REJECTED (T3-04)")


def test_t3_bad_build_id_rejected() -> None:
    wrong = (b"[App]\nVendor=OpenBook\nName=OpenBook\nVersion=155.0.1\n"
             b"ID={c2e00de3-2c7b-4bfe-8a57-4c38e1b3a1a0}\nBuildID=nonsense\n")
    _expect(_reject_custom(app_ini=wrong), "non-14-digit BuildID must be REJECTED (T3-04)")


def test_t3_comment_only_cfg_rejected() -> None:
    _expect(_reject_custom(cfg=b"// placeholder\n"), "comment-only openbook.cfg must be REJECTED (T3-04)")


def test_t3_empty_policies_rejected() -> None:
    _expect(_reject_custom(policies=b"{}\n"), "empty policies.json must be REJECTED (T3-04)")


def test_t3_openbook_root_accepted() -> None:
    # T3-05: a brand-consistent 'openbook/' root must NOT be mistaken for the
    # 'openbook/openbook' executable.
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "openbook-155.0.1.en-US.linux-x86_64.tar.xz")
        build_inert_archive(arc, top="openbook")
        rc = run_manifest(arc, os.path.join(d, "m.json"))
        _expect(rc == 0, f"openbook/ root layout must PASS, got rc={rc}")


def test_t3_wrong_build_suffix_rejected() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "openbook-155.0.1-999.en-US.linux-x86_64.tar.xz")
        build_inert_archive(arc, top="openbook")
        rc = run_manifest(arc, os.path.join(d, "m.json"))  # --version 155.0.1-1
        _expect(rc == pm.EXIT_VIOLATION, f"OpenBook build 155.0.1-999 must be REJECTED, got rc={rc}")


def test_t3_release_requires_provenance() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-155.0.1.en-US.linux-x86_64.tar.xz")
        build_inert_archive(arc)
        rc = pm.main(["--archive", arc, "--target", "linux-x64", "--format", "tar.xz",
                      "--version", "155.0.1-1", "--upstream-version", "155.0.1",
                      "--out", os.path.join(d, "m.json"), "--release"])  # no --source-revision
        _expect(rc == pm.EXIT_VIOLATION, "release manifest without provenance must be REJECTED (T3-07)")


def test_t3_scoped_valid_accepted() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-155.0.1.en-US.linux-x86_64.tar.xz")
        build_inert_archive(arc)
        _expect(_run_scoped(arc, os.path.join(d, "m.json")) == 0, "valid scoped archive must PASS")


def test_t3_scoped_invalid_xpi_rejected() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-155.0.1.en-US.linux-x86_64.tar.xz")
        _build_custom(arc, xpis=[("proxy-manager@openbook.browser", b"not a zip"),
                                 ("ai-sidebar@openbook.browser", make_xpi("ai-sidebar@openbook.browser"))])
        _expect(_run_scoped(arc, os.path.join(d, "m.json")) == pm.EXIT_VIOLATION,
                "a 14-byte non-ZIP XPI must be REJECTED under scope (T3-04)")


def test_t3_scoped_missing_included_rejected() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-155.0.1.en-US.linux-x86_64.tar.xz")
        _build_custom(arc, xpis=[("ai-sidebar@openbook.browser", make_xpi("ai-sidebar@openbook.browser"))])
        _expect(_run_scoped(arc, os.path.join(d, "m.json")) == pm.EXIT_VIOLATION,
                "missing included proxy-manager XPI must be REJECTED (T3-08)")


def test_t3_scoped_excluded_present_rejected() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-155.0.1.en-US.linux-x86_64.tar.xz")
        _build_custom(arc, xpis=[
            ("proxy-manager@openbook.browser", make_xpi("proxy-manager@openbook.browser")),
            ("ai-sidebar@openbook.browser", make_xpi("ai-sidebar@openbook.browser")),
            ("vault-ui@openbook.browser", make_xpi("vault-ui@openbook.browser"))])
        _expect(_run_scoped(arc, os.path.join(d, "m.json")) == pm.EXIT_VIOLATION,
                "excluded vault-ui XPI must be REJECTED under scope (T3-08)")


def test_shell_stub_binary_rejected() -> None:
    _expect(_reject_custom(binary=b"#!/bin/sh\nexit 0\n"), "shell-script openbook stub must be REJECTED")


def test_pe_mz_binary_rejected() -> None:
    _expect(_reject_custom(binary=b"MZ\x90\x00" + b"\x00" * 60), "Windows PE (MZ) binary must be REJECTED")


def test_32bit_elf_rejected() -> None:
    elf32 = b"\x7fELF\x01\x01\x01\x00" + b"\x00" * 8 + b"\x02\x00" + b"\x03\x00" + b"\x00" * 40
    _expect(_reject_custom(binary=elf32), "32-bit ELF must be REJECTED for linux-x64")


def test_symlink_binary_rejected() -> None:
    _expect(_reject_custom(binary=b"x", binary_kind="symlink"), "symlink openbook binary must be REJECTED")


def test_missing_binary_rejected() -> None:
    _expect(_reject_custom(binary=None), "missing openbook binary must be REJECTED")


def test_missing_libxul_rejected() -> None:
    _expect(_reject_custom(libxul_data=None), "missing Gecko runtime (libxul.so) must be REJECTED")


_ID_BUILD = b"ID={c2e00de3-2c7b-4bfe-8a57-4c38e1b3a1a0}\nBuildID=20260904000000\n"


def test_wrong_app_name_rejected() -> None:
    wrong = b"[App]\nVendor=OpenBook\nName=Firefox\nVersion=155.0.1\n" + _ID_BUILD
    _expect(_reject_custom(app_ini=wrong), "wrong application Name must be REJECTED")


def test_wrong_app_vendor_rejected() -> None:
    wrong = b"[App]\nVendor=Mozilla\nName=OpenBook\nVersion=155.0.1\n" + _ID_BUILD
    _expect(_reject_custom(app_ini=wrong), "wrong application Vendor must be REJECTED")


def test_linux_i686_name_rejected() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-155.0.1.en-US.linux-i686.tar.xz")
        build_inert_archive(arc)  # valid payload, but 32-bit-arch NAME for a linux-x64 target
        _expect(run_manifest(arc, os.path.join(d, "m.json")) == pm.EXIT_VIOLATION,
                "linux-i686 name must be REJECTED for target linux-x64")


def main() -> int:
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for t in tests:
        t()
    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks across {len(tests)} tests", file=sys.stderr)
        return 1
    print(f"OK: package identity — {CHECKS} checks across {len(tests)} tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
