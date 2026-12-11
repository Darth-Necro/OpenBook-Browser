#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Linux .deb packaging gate (CTL-1 / proposal §5).

Builds a .deb from an INERT stub payload (a fake mach + a fake `openbook`
binary + the three privileged config files) under fakeroot, so the staged tree
is root-owned and the §11 permission verification + dpkg-deb build actually run.
This proves the packaging RECIPE + staging + perms integration; it is NOT a real
browser (real-browser .deb is a build-host gate — see the evidence manifest).

Run: python3 tests/install-upgrade/test_deb_build.py
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "build" / "scripts"))
import build_provenance as bp  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "release"))
import chain_fixture  # noqa: E402
HAVE_GPG = shutil.which("gpg") is not None
FAILURES: list[str] = []
CHECKS = 0


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append(msg)
        print(f"  FAIL: {msg}", file=sys.stderr)


def _valid_elf(e_type: int = 3, e_entry: int = 0x1000) -> bytes:
    """Structurally-valid ELF64 x86-64: complete header + one in-bounds program
    header. Real loadable ELF, still not a browser (the point of OBT4-01)."""
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    hdr = e_ident + struct.pack("<HHIQQQIHHHHHH", e_type, 0x3E, 1, e_entry, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    return hdr + b"\x00" * 56


ELF_X86_64 = _valid_elf()
APP_INI = (b"[App]\nVendor=OpenBook\nName=OpenBook\nVersion=162.0\n"
           b"ID={ec8030f7-c20a-464f-9b0e-13a3a9e97384}\nBuildID=20260904000000\n")
# The real AutoConfig loader — ACTIVE statements, not a comment (OBT4-02).
REAL_LOADER = (b'pref("general.config.filename", "openbook.cfg");\n'
               b'pref("general.config.obscure_value", 0);\n')
HARDENED_CFG = (b"// openbook.cfg\n"
                + b"".join(b'lockPref("openbook.p%d", true);\n' % i for i in range(10))
                + b'lockPref("toolkit.telemetry.enabled", false);\n'
                + b'lockPref("network.trr.uri", "https://dns.quad9.net/dns-query");\n')
HARDENED_POLICIES = b'{"policies":{"DisableTelemetry":true}}\n'
INCLUDED_XPIS = ["proxy-manager@openbook.browser", "ai-sidebar@openbook.browser"]


def _make_xpi(addon_id: str) -> bytes:
    import io, json as _json, zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("manifest.json", _json.dumps({
            "manifest_version": 2, "name": "OpenBook " + addon_id, "version": "0.1.0",
            "browser_specific_settings": {"gecko": {"id": addon_id}},
            "background": {"scripts": ["bg.js"]}}))
        zf.writestr("bg.js", "globalThis.__openbook_ready = true;\n")  # real (non-comment) code
    return buf.getvalue()


def make_fake_source(d: str, *, binary=ELF_X86_64, libxul=True, app_ini=APP_INI,
                     cfg=HARDENED_CFG, policies=HARDENED_POLICIES,
                     include_exts=True, extra_files=None) -> str:
    """Stage a fake built dist. Defaults to a VALID payload (real ELF x86-64
    openbook, ELF Gecko runtime, correct application.ini, hardened cfg/policies,
    real included extension XPIs). Knobs let negatives corrupt exactly one thing."""
    src = os.path.join(d, "src")
    distbin = os.path.join(src, "obj-openbook-linux-x64", "dist", "bin")
    os.makedirs(os.path.join(distbin, "defaults", "pref"))
    os.makedirs(os.path.join(distbin, "distribution"), exist_ok=True)
    os.makedirs(os.path.join(distbin, *bp.EXT_DIR.split("/")), exist_ok=True)
    Path(distbin, "openbook.cfg").write_bytes(cfg)
    Path(distbin, "defaults", "pref", "autoconfig.js").write_bytes(REAL_LOADER)
    Path(distbin, "distribution", "policies.json").write_bytes(policies)
    Path(distbin, "application.ini").write_bytes(app_ini)
    if binary is not None:
        ob = Path(distbin, "openbook")
        ob.write_bytes(binary)
        os.chmod(ob, 0o755)
    if libxul:
        Path(distbin, "libxul.so").write_bytes(ELF_X86_64)  # real ELF shared object
    if include_exts:
        for addon in INCLUDED_XPIS:
            # The APPLICATION add-on scope from the scope manifest
            # (browser/extensions), not the profile-scope distribution path.
            xpi = Path(distbin, *bp.EXT_DIR.split("/"), addon + ".xpi")
            xpi.parent.mkdir(parents=True, exist_ok=True)
            xpi.write_bytes(_make_xpi(addon))
    for rel, data in (extra_files or {}).items():
        p = Path(distbin, rel); p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data if isinstance(data, bytes) else data.encode())
    mach = Path(src, "mach")
    mach.write_text("#!/usr/bin/env bash\nexit 0\n")  # deb path doesn't need a tar
    os.chmod(mach, os.stat(mach).st_mode | stat.S_IXUSR)
    return src


def _emit_and_sign(src: str, env: dict) -> None:
    """Model build.sh + sign.sh: emit the build attestation over dist/bin and
    detach-sign it with a disposable gpg key, so the release .deb path can reach
    a VERIFIED release (T5-01). Sets OPENBOOK_PROVENANCE_PUBKEY, OPENBOOK_PROVENANCE_KEYRING and GNUPGHOME."""
    distbin = os.path.join(src, "obj-openbook-linux-x64", "dist", "bin")
    prov = os.path.join(distbin, "openbook-build-provenance.json")
    try:
        p = bp.generate(distbin, ob_version="162.0-1", upstream_version="162.0",
                        source_revision="testrev0000",
                        # release-grade identity (F4 + source chain): package.sh refuses an
                        # attestation that does not identify the source, the builder and the flags
                        **chain_fixture.generate_kwargs(), builder="test-builder",
                        build_flags=["ac_add_options --disable-telemetry"])
    except bp.ProvenanceError:
        # An intentionally-incomplete negative dist cannot produce an attestation;
        # leave it unsigned so package.sh correctly refuses the release.
        return
    Path(prov).write_text(json.dumps(p))
    gnupghome = os.path.join(src, ".gnupg")
    os.makedirs(gnupghome, mode=0o700, exist_ok=True)
    genv = {**os.environ, "GNUPGHOME": gnupghome}
    subprocess.run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
                    "--quick-generate-key", "OpenBook Test Key", "default", "default", "0"],
                   env=genv, capture_output=True)
    r = subprocess.run(["gpg", "--list-keys", "--with-colons"], env=genv, capture_output=True, text=True)
    fpr = next((ln.split(":")[9] for ln in r.stdout.splitlines() if ln.startswith("fpr:")), "")
    # OB6-01: the packager authenticates against an EXPLICIT isolated keyring.
    keyring = os.path.join(src, "approved-keys.gpg")
    with open(keyring, "wb") as kh:
        kh.write(subprocess.run(["gpg", "--export", fpr], env=genv, capture_output=True).stdout)
    env["OPENBOOK_PROVENANCE_KEYRING"] = keyring
    subprocess.run(["gpg", "--batch", "--yes", "--armor", "--detach-sign", "-o", prov + ".asc", prov],
                   env=genv, capture_output=True)
    env["OPENBOOK_PROVENANCE_PUBKEY"] = fpr
    env["GNUPGHOME"] = gnupghome


def run_pkg(src: str, use_fakeroot: bool) -> subprocess.CompletedProcess:
    cmd = ["build/scripts/package.sh", "--source", src, "--target", "linux-x64", "--format", "deb"]
    if use_fakeroot:
        cmd = ["fakeroot"] + cmd
    env = os.environ.copy()
    # Provide the source revision explicitly so the release .deb path works from a
    # git-less source tarball (a released/tester .zip has no .git).
    env["OPENBOOK_SOURCE_REVISION"] = "testrev0000"
    # Emit + sign the build attestation (build.sh + sign.sh) so the release path
    # reaches its intended payload/scope checks (T5-01). gpg-gated by callers.
    _emit_and_sign(src, env)
    return subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, env=env)


def test_deb_build_under_fakeroot() -> None:
    if not shutil.which("fakeroot"):
        print("  SKIP: fakeroot not available")
        return
    if not shutil.which("dpkg-deb"):
        print("  SKIP: dpkg-deb not available")
        return
    with tempfile.TemporaryDirectory() as d:
        src = make_fake_source(d)
        cp = run_pkg(src, use_fakeroot=True)
        check(cp.returncode == 0, f"deb build must succeed under fakeroot; rc={cp.returncode}\n{cp.stderr}")
        deb = Path(src, "obj-openbook-linux-x64", "dist", "openbook-162.0-1-linux-x64.deb")
        check(deb.exists(), "the .deb artifact must be produced")
        if not deb.exists():
            return
        # Contents + ownership
        contents = subprocess.run(["dpkg-deb", "--contents", str(deb)], capture_output=True, text=True).stdout
        for needle in ("./usr/lib/openbook/openbook.cfg", "./usr/bin/openbook",
                       "./usr/share/applications/openbook.desktop",
                       "./usr/share/icons/hicolor/scalable/apps/openbook.svg"):
            check(needle in contents, f".deb must contain {needle}")
        # privileged file recorded root/root
        for line in contents.splitlines():
            if line.endswith("./usr/lib/openbook/openbook.cfg"):
                check("root/root" in line or "0/0" in line,
                      f"openbook.cfg must be root-owned in the .deb: {line}")
        # control metadata
        info = subprocess.run(["dpkg-deb", "--field", str(deb), "Package", "Version", "Architecture"],
                              capture_output=True, text=True).stdout
        check("openbook" in info and "162.0-1" in info and "amd64" in info,
              f".deb control metadata wrong: {info!r}")
        # provenance manifest
        man = Path(str(deb)[:-4] + ".manifest.json")
        check(man.exists(), "deb provenance manifest must be written")
        if man.exists():
            m = json.loads(man.read_text())
            check(m.get("format") == "deb" and len(m.get("content_sha256", "")) == 64,
                  "deb manifest must record format + content hash")


def test_deb_build_without_privilege_fails_closed() -> None:
    # As an ordinary user WITHOUT fakeroot, the chown to root:0 must fail and the
    # recipe must abort (you cannot honestly build a root-owned package).
    if os.geteuid() == 0:
        print("  SKIP: running as real root")
        return
    with tempfile.TemporaryDirectory() as d:
        src = make_fake_source(d)
        cp = run_pkg(src, use_fakeroot=False)
        check(cp.returncode != 0, "deb build without root/fakeroot must fail closed")
        check("fakeroot" in cp.stderr or "chown" in cp.stderr,
              "failure must point the maintainer at fakeroot/root")


def _deb_build_should_fail(label: str, **kw) -> None:
    if not (shutil.which("fakeroot") and shutil.which("dpkg-deb")):
        print(f"  SKIP ({label}): fakeroot/dpkg-deb unavailable"); return
    with tempfile.TemporaryDirectory() as d:
        src = make_fake_source(d, **kw)
        cp = run_pkg(src, use_fakeroot=True)
        check(cp.returncode != 0, f".deb build must FAIL for: {label}\n{cp.stderr[-400:]}")
        deb = Path(src, "obj-openbook-linux-x64", "dist", "openbook-162.0-1-linux-x64.deb")
        check(not deb.exists(), f"no .deb artifact should be produced for: {label}")


def test_deb_rejects_shell_stub_binary() -> None:
    _deb_build_should_fail("shell-script openbook stub", binary=b"#!/bin/sh\nexit 0\n")


def test_deb_rejects_missing_libxul() -> None:
    _deb_build_should_fail("missing Gecko runtime", libxul=False)


def test_deb_rejects_wrong_product_identity() -> None:
    _deb_build_should_fail("wrong application Name",
                           app_ini=b"[App]\nVendor=OpenBook\nName=Firefox\nVersion=162.0\n")


def test_deb_rejects_missing_included_extension() -> None:
    _deb_build_should_fail("missing included proxy/ai XPIs", include_exts=False)


def test_deb_rejects_excluded_vault_leak() -> None:
    # Poison the dist with excluded vault artifacts (T2-09): must be rejected.
    _deb_build_should_fail(
        "excluded vault-host + vault-ui.xpi leaked into dist",
        extra_files={
            "openbook-vault-host": ELF_X86_64,
            f"{bp.EXT_DIR}/vault-ui@openbook.browser.xpi": b"PK\x03\x04",
        },
    )


def test_deb_rejects_setuid_payload_file() -> None:
    # A root-owned setuid extra file (T2-07) must be rejected by --full perms.
    if not (shutil.which("fakeroot") and shutil.which("dpkg-deb")):
        print("  SKIP: fakeroot/dpkg-deb unavailable"); return
    with tempfile.TemporaryDirectory() as d:
        src = make_fake_source(d, extra_files={"suspicious": b"x"})
        # make it setuid after staging by injecting via extra? The recipe chmod -R
        # go-w won't clear setuid; but we need the staged file setuid. Simulate a
        # setuid file the recipe copies: set it here; cp -a preserves mode.
        os.chmod(os.path.join(src, "obj-openbook-linux-x64", "dist", "bin", "suspicious"), 0o4755)
        cp = run_pkg(src, use_fakeroot=True)
        check(cp.returncode != 0, f".deb build must FAIL for a setuid payload file\n{cp.stderr[-400:]}")


_SKIPS = 0
_real_print = print


def print(*args, **kw):  # noqa: A001 - counts SKIP lines so a skipped suite cannot print OK
    global _SKIPS
    if args and isinstance(args[0], str) and args[0].lstrip().startswith("SKIP"):
        _SKIPS += 1
    _real_print(*args, **kw)


def main() -> int:
    for fn in [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]:
        fn()
    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks", file=sys.stderr)
        return 1
    if CHECKS == 0 or _SKIPS:
        # c3631cd review: this suite printed "OK ... 0 checks passed" and exited 0
        # when fakeroot/dpkg-deb were missing. A suite that skipped is NOT a pass.
        print(f"BLOCKED: .deb packaging recipe — {CHECKS} checks executed, {_SKIPS} skipped "
              "(fakeroot/dpkg-deb unavailable or running as root); not a pass", file=sys.stderr)
        return 77
    print(f"OK: .deb packaging recipe — {CHECKS} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
