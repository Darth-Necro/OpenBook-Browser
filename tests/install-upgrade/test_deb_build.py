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

import contextlib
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
import deb_binding as db  # noqa: E402
import deb_depends as dd  # noqa: E402
import verify_icons as vi  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "release"))
import chain_fixture  # noqa: E402
HAVE_GPG = shutil.which("gpg") is not None
FAILURES: list[str] = []
CHECKS = 0


REQUIRE_TOOLS = os.environ.get("OPENBOOK_REQUIRE_TOOLS") == "1"


def skip_tool(reason: str) -> None:
    """A missing tool is a SKIP on a developer machine and a FAILURE in CI, where
    OPENBOOK_REQUIRE_TOOLS=1: a gate that silently did not run proves nothing."""
    if REQUIRE_TOOLS:
        check(False, f"{reason} (OPENBOOK_REQUIRE_TOOLS=1: a missing tool is a failure, not a skip)")
    else:
        print(f"  SKIP: {reason}")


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


def _elf_hash(name: str) -> int:
    h = 0
    for c in name.encode():
        h = ((h << 4) + c) & 0xFFFFFFFF
        g = h & 0xF0000000
        if g:
            h ^= g >> 24
        h &= ~g & 0xFFFFFFFF
    return h


def _dyn_elf(needed=(), verneed=None, soname=None, e_type: int = 3, e_entry: int = 0x1000) -> bytes:
    """A structurally valid ELF64 x86-64 image WITH a PT_LOAD and a PT_DYNAMIC segment:
    DT_NEEDED entries, an optional DT_SONAME and DT_VERNEED symbol-version needs, laid out
    the way a linker lays them out. This is what the packager reads to DERIVE the .deb
    Depends (build/scripts/deb_depends.py); `_valid_elf` has no dynamic section at all."""
    verneed = verneed or {}
    tab = bytearray(b"\0")
    offs: dict[str, int] = {}

    def S(s: str) -> int:
        if s not in offs:
            offs[s] = len(tab)
            tab.extend(s.encode() + b"\0")
        return offs[s]

    dyn = [(1, S(n)) for n in needed]                                  # DT_NEEDED
    if soname:
        dyn.append((14, S(soname)))                                    # DT_SONAME
    vn = bytearray()
    libs = list(verneed.items())
    for i, (lib, versions) in enumerate(libs):
        nxt = 0 if i == len(libs) - 1 else 16 + 16 * len(versions)
        vn += struct.pack("<HHIII", 1, len(versions), S(lib), 16, nxt)
        for j, v in enumerate(versions):
            vn += struct.pack("<IHHII", _elf_hash(v), 0, 2 + j, S(v), 0 if j == len(versions) - 1 else 16)
    n_dyn = len(dyn) + 2 + (2 if verneed else 0) + 1
    dyn_off = 64 + 2 * 56
    str_off = dyn_off + 16 * n_dyn
    vn_off = (str_off + len(tab) + 7) & ~7
    total = vn_off + len(vn)
    dyn += [(5, str_off), (10, len(tab))]                              # DT_STRTAB, DT_STRSZ (vaddr == file offset)
    if verneed:
        dyn += [(0x6FFFFFFE, vn_off), (0x6FFFFFFF, len(libs))]         # DT_VERNEED, DT_VERNEEDNUM
    dyn.append((0, 0))
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    hdr = e_ident + struct.pack("<HHIQQQIHHHHHH", e_type, 0x3E, 1, e_entry, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    ph = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, total, total, 0x1000)                      # PT_LOAD
    ph += struct.pack("<IIQQQQQQ", 2, 6, dyn_off, dyn_off, dyn_off, 16 * n_dyn, 16 * n_dyn, 8)  # PT_DYNAMIC
    body = b"".join(struct.pack("<qQ", t, v) for t, v in dyn) + bytes(tab)
    return hdr + ph + body + b"\x00" * (vn_off - str_off - len(tab)) + bytes(vn)


# A fake payload shaped like the real one: the launcher binary links the C++ runtime, libxul.so
# links the GTK/X11/ALSA/D-Bus stack, and the private libraries it ships (libnspr4.so, libmozgtk.so)
# are provided by the payload itself, so they must NOT turn into package dependencies.
_GLIBC_NEEDS = {"libc.so.6": ("GLIBC_2.2.5", "GLIBC_2.17", "GLIBC_PRIVATE")}
OPENBOOK_ELF = _dyn_elf(
    needed=("libstdc++.so.6", "libgcc_s.so.1", "libm.so.6", "libc.so.6"),
    verneed={**_GLIBC_NEEDS, "libstdc++.so.6": ("GLIBCXX_3.4", "GLIBCXX_3.4.21", "CXXABI_1.3")})
LIBXUL_NEEDED = ("libnspr4.so", "libmozgtk.so", "libgtk-3.so.0", "libgdk-3.so.0", "libX11.so.6", "libX11-xcb.so.1",
                 "libxcb.so.1", "libXext.so.6", "libasound.so.2", "libdbus-1.so.3", "libglib-2.0.so.0",
                 "libgobject-2.0.so.0", "libgio-2.0.so.0", "libpango-1.0.so.0", "libpangocairo-1.0.so.0",
                 "libcairo.so.2", "libgdk_pixbuf-2.0.so.0", "libfreetype.so.6", "libfontconfig.so.1",
                 "libstdc++.so.6", "libgcc_s.so.1", "libm.so.6", "libdl.so.2", "libpthread.so.0", "libc.so.6")
LIBXUL_ELF = _dyn_elf(
    needed=LIBXUL_NEEDED,
    verneed={"libc.so.6": ("GLIBC_2.2.5", "GLIBC_2.34", "GLIBC_2.38"),
             "libstdc++.so.6": ("GLIBCXX_3.4.19", "GLIBCXX_3.4.32", "CXXABI_1.3.13")})
LIBNSPR4_ELF = _dyn_elf(needed=("libc.so.6",), soname="libnspr4.so", verneed={"libc.so.6": ("GLIBC_2.2.5",)})
LIBMOZGTK_ELF = _dyn_elf(needed=("libgtk-3.so.0", "libc.so.6"), soname="libmozgtk.so")
# What the fixture payload needs from the distribution, derived by hand from the lists above.
FIXTURE_DEPENDS = (
    "libasound2t64 | libasound2, libc6 (>= 2.38), libcairo2, libdbus-1-3, libfontconfig1, libfreetype6, "
    "libgcc-s1, libgdk-pixbuf-2.0-0 | libgdk-pixbuf2.0-0, libglib2.0-0t64 | libglib2.0-0, "
    "libgtk-3-0t64 | libgtk-3-0, libpango-1.0-0, libpangocairo-1.0-0, libstdc++6 (>= 13.1), libx11-6, "
    "libx11-xcb1, libxcb1, libxext6")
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


def make_fake_source(d: str, *, binary=OPENBOOK_ELF, libxul=True, app_ini=APP_INI,
                     cfg=HARDENED_CFG, policies=HARDENED_POLICIES,
                     include_exts=True, extra_files=None, real_shape_links=False,
                     ship_escaping_link=False) -> str:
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
        # libxul=True: the real-shaped Gecko runtime; bytes: a caller-chosen one (e.g. an unreviewed library need)
        Path(distbin, "libxul.so").write_bytes(LIBXUL_ELF if libxul is True else libxul)
        # the private libraries libxul links, shipped beside it, like the real payload
        Path(distbin, "libnspr4.so").write_bytes(LIBNSPR4_ELF)
        Path(distbin, "libmozgtk.so").write_bytes(LIBMOZGTK_ELF)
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
    # The .deb is staged from the archive `mach package` produced (F4), so the fake
    # mach must produce one the way the real one does: a DEREFERENCED copy (-h) of
    # dist/bin under a single `openbook/` directory, owned 0/0, without the build's
    # attestation files (they sit beside the payload, they are not part of it).
    if real_shape_links:
        # The shape of the REAL 162.0 build output (Stream F, F4): files that `mach package`
        # dereferences are absolute symlinks into the build host (application.ini's sibling,
        # a library under ~/.mozbuild, channel-prefs.js), and a relative link escapes the root.
        host = os.path.join(d, "buildhost")
        os.makedirs(host, exist_ok=True)
        Path(host, "libonnxruntime.so").write_bytes(_dyn_elf(needed=("libc.so.6", "libm.so.6"), soname="libonnxruntime.so",
                                                              verneed={"libc.so.6": ("GLIBC_2.2.5",)}))
        Path(host, "channel-prefs.js").write_bytes(b'pref("app.update.channel", "release");\n')
        Path(host, "dependentlibs.list").write_bytes(b"libxul.so\n")
        os.symlink(os.path.join(host, "libonnxruntime.so"), os.path.join(distbin, "libonnxruntime.so"))
        os.symlink(os.path.join(host, "channel-prefs.js"), os.path.join(distbin, "defaults", "pref", "channel-prefs.js"))
        os.symlink(os.path.join(host, "dependentlibs.list"), os.path.join(distbin, "dependentlibs.list"))
        Path(src, "obj-openbook-linux-x64", "tools", "power").mkdir(parents=True)
        Path(src, "obj-openbook-linux-x64", "tools", "power", "rapl").write_bytes(b"#!/bin/sh\n")
        os.symlink("../../tools/power/rapl", os.path.join(distbin, "rapl"))
    # `mach package` does not ship rapl (the real archive has no such member); a test can force it to.
    exclude_rapl = "" if ship_escaping_link else '--exclude=bin/rapl '
    mach = Path(src, "mach")
    mach.write_text(
        "#!/usr/bin/env bash\nset -e\n"
        'd="$(cd "$(dirname "$0")" && pwd)/obj-openbook-linux-x64/dist"\n'
        f'tar --owner=0 --group=0 --numeric-owner -hcJ {exclude_rapl}--exclude="openbook-build-provenance.json*" '
        '--transform "s,^bin,openbook," -C "$d" -f "$d/openbook-162.0.en-US.linux-x86_64.tar.xz" bin\n')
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
                        # build.sh always attests the epoch it built under; package.sh
                        # stamps the archive the .deb is staged from with it (ADR-0056)
                        source_date_epoch="1789562946",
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
    # Release packaging signs the post-packaging inventory with the approved key.
    env["OPENBOOK_GPG_KEY_ID"] = fpr
    env["GNUPGHOME"] = gnupghome


def run_pkg(src: str, use_fakeroot: bool, extra_env: dict | None = None, extra_args: tuple = ()) -> subprocess.CompletedProcess:
    cmd = ["build/scripts/package.sh", "--source", src, "--target", "linux-x64", "--format", "deb", *extra_args]
    if use_fakeroot:
        cmd = ["fakeroot"] + cmd
    env = os.environ.copy()
    # Provide the source revision explicitly so the release .deb path works from a
    # git-less source tarball (a released/tester .zip has no .git).
    env["OPENBOOK_SOURCE_REVISION"] = "testrev0000"
    # Emit + sign the build attestation (build.sh + sign.sh) so the release path
    # reaches its intended payload/scope checks (T5-01). gpg-gated by callers.
    _emit_and_sign(src, env)
    env.update(extra_env or {})
    return subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, env=env)


def test_deb_build_under_fakeroot() -> None:
    if not shutil.which("fakeroot"):
        skip_tool("fakeroot not available")
        return
    if not shutil.which("dpkg-deb"):
        skip_tool("dpkg-deb not available")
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


def _deb_field(deb: Path, field: str) -> str:
    return subprocess.run(["dpkg-deb", "--show", f"--showformat=${{{field}}}", str(deb)],
                          capture_output=True, text=True).stdout.strip()


def test_deb_depends_are_derived_from_the_payload() -> None:
    # The control Depends used to be a hand-written six-entry list that left out libasound2 and
    # libx11-xcb1 (libxul.so links both) and named libdbus-glib-1-2 and fontconfig, which nothing
    # needs. In a clean Ubuntu 24.04 that installs a browser that dies at load time, and a person
    # using a graphical installer cannot repair it. Now it is read from the staged ELF files.
    if not (shutil.which("fakeroot") and shutil.which("dpkg-deb")):
        skip_tool("fakeroot/dpkg-deb unavailable"); return
    with tempfile.TemporaryDirectory() as d:
        src = make_fake_source(d)
        cp = run_pkg(src, use_fakeroot=True)
        check(cp.returncode == 0, f"deb build for the Depends check must succeed: {cp.stderr[-400:]}")
        deb = Path(src, "obj-openbook-linux-x64", "dist", "openbook-162.0-1-linux-x64.deb")
        if not deb.exists():
            check(False, "the .deb must be produced for the Depends check"); return
        dep = _deb_field(deb, "Depends")
        check(dep == FIXTURE_DEPENDS, f"Depends must be exactly what the payload needs:\n  got      {dep}\n  expected {FIXTURE_DEPENDS}")
        entries = [e.strip() for e in dep.split(",")]
        check("libasound2t64 | libasound2" in entries, "libasound.so.2 (libxul.so) is a dependency, named so Ubuntu 24.04's t64 package AND older releases resolve")
        check("libx11-xcb1" in entries, "libX11-xcb.so.1 (libxul.so) is a dependency")
        check("libgtk-3-0t64 | libgtk-3-0" in entries, "the GTK stack is named with its t64 alternative")
        check(not any(e.startswith(("libdbus-glib", "fontconfig")) for e in entries),
              "nothing pulls libdbus-glib-1-2 or fontconfig: no ELF file needs them")
        check(not any(e.startswith(("libnspr4", "libmozgtk")) for e in entries),
              "libraries the payload ships itself are not dependencies")
        check(any(e.startswith("libc6 (>= ") for e in entries) and any(e.startswith("libstdc++6 (>= ") for e in entries),
              "libc6 and libstdc++6 carry the minimum versions the payload's symbol versions require")
        check(("Depends: " + FIXTURE_DEPENDS) in subprocess.run(
            ["dpkg-deb", "--field", str(deb), "Package", "Depends"], capture_output=True, text=True).stdout.splitlines(),
              "dpkg-deb --field reads the same single-line Depends back")


def test_deb_refuses_a_library_need_nobody_reviewed() -> None:
    # A soname that is not in the reviewed table must stop the build (exit 6), not be dropped:
    # dropping it would ship a package whose browser fails to start on the user's machine.
    if not (shutil.which("fakeroot") and shutil.which("dpkg-deb")):
        skip_tool("fakeroot/dpkg-deb unavailable"); return
    mystery = _dyn_elf(needed=LIBXUL_NEEDED + ("libmystery.so.9",),
                       verneed={"libc.so.6": ("GLIBC_2.2.5",), "libstdc++.so.6": ("GLIBCXX_3.4",)})
    with tempfile.TemporaryDirectory() as d:
        src = make_fake_source(d, libxul=mystery)
        cp = run_pkg(src, use_fakeroot=True)
        check(cp.returncode == 6, f"an unreviewed library need must exit 6, got rc={cp.returncode}\n{cp.stderr[-400:]}")
        check("libmystery.so.9" in cp.stderr and "deb_depends" in cp.stderr, "the refusal names the library and the table to extend")
        check(not Path(src, "obj-openbook-linux-x64", "dist", "openbook-162.0-1-linux-x64.deb").exists(),
              "no .deb is produced when Depends cannot be derived")


def _write_tree(root: str, files: dict[str, bytes]) -> str:
    for rel, data in files.items():
        p = Path(root, rel); p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(data)
    return root


def test_deb_depends_deriver_unit() -> None:
    with tempfile.TemporaryDirectory() as d:
        # the fixture payload as a whole
        r = dd.derive(_write_tree(os.path.join(d, "a"), {"openbook": OPENBOOK_ELF, "libxul.so": LIBXUL_ELF,
                                                         "libnspr4.so": LIBNSPR4_ELF, "libmozgtk.so": LIBMOZGTK_ELF}))
        check(not r.errors and ", ".join(r.depends) == FIXTURE_DEPENDS, f"fixture payload derives the hand-computed list: {r.errors} {r.depends}")
        # a library is provided by its DT_SONAME even when the file has another name
        r = dd.derive(_write_tree(os.path.join(d, "b"), {
            "openbook": _dyn_elf(needed=("libc.so.6", "libbar.so.2"), verneed={"libc.so.6": ("GLIBC_2.2.5",)}),
            "libfoo.so.1": _dyn_elf(needed=("libc.so.6",), soname="libbar.so.2")}))
        check(not r.errors and r.depends == ["libc6 (>= 2.2.5)"], f"a needed soname the payload provides is not a package: {r.errors} {r.depends}")
        # unreviewed soname: refused, and the message says where to add it
        r = dd.derive(_write_tree(os.path.join(d, "c"), {"openbook": _dyn_elf(needed=("libc.so.6", "libwat.so.3"))}))
        check(len(r.errors) == 1 and "libwat.so.3" in r.errors[0] and "deb_depends.py" in r.errors[0], f"unreviewed soname refused: {r.errors}")
        # glibc / libstdc++ bounds are the maximum over every file and every version node
        r = dd.derive(_write_tree(os.path.join(d, "e"), {
            "openbook": _dyn_elf(needed=("libc.so.6", "libstdc++.so.6"), verneed={
                "libc.so.6": ("GLIBC_2.2.5", "GLIBC_2.31", "GLIBC_PRIVATE"), "libstdc++.so.6": ("GLIBCXX_3.4.19", "CXXABI_1.3.13")}),
            "libx.so": _dyn_elf(needed=("libc.so.6",), soname="libx.so", verneed={"libc.so.6": ("GLIBC_2.9", "GLIBC_2.38")})}))
        check(r.depends == ["libc6 (>= 2.38)", "libstdc++6 (>= 11)"], f"bounds are the maxima (GLIBC_PRIVATE ignored): {r.depends}")
        # a libstdc++ version node the table does not know is refused rather than guessed
        r = dd.derive(_write_tree(os.path.join(d, "f"), {"openbook": _dyn_elf(
            needed=("libc.so.6", "libstdc++.so.6"), verneed={"libstdc++.so.6": ("GLIBCXX_3.4.99",)})}))
        check(any("GLIBCXX_3.4.99" in e for e in r.errors), f"unknown libstdc++ node refused: {r.errors}")
        # glibc symbol versions requested from a NON-glibc library are not glibc bounds
        r = dd.derive(_write_tree(os.path.join(d, "g"), {"openbook": _dyn_elf(
            needed=("libc.so.6", "libm.so.6"), verneed={"libc.so.6": ("GLIBC_2.5",), "libglib-2.0.so.0": ("GLIBC_2.99",)})}))
        check("libc6 (>= 2.5)" in r.depends, f"only glibc's own sonames set the libc6 bound: {r.depends}")
        # static executables, text files and symlinks (never followed out of the root) contribute nothing
        outside = os.path.join(d, "outside"); Path(outside).write_bytes(_dyn_elf(needed=("libc.so.6", "libevil.so.1")))
        t = _write_tree(os.path.join(d, "h"), {"openbook": _dyn_elf(needed=("libc.so.6",)), "static": ELF_X86_64, "README": b"hello\n"})
        os.symlink(outside, os.path.join(t, "escape"))
        r = dd.derive(t)
        check(not r.errors and r.depends == ["libc6"], f"static ELF, text and symlinks ignored: {r.errors} {r.depends}")
        # nothing to derive from, or no glibc at all: refused
        check(dd.derive(_write_tree(os.path.join(d, "i"), {"README": b"x"})).errors, "a tree without any ELF file is refused")
        check(dd.derive(_write_tree(os.path.join(d, "j"), {"openbook": ELF_X86_64})).errors, "a payload that does not link glibc is refused")
        # corrupt images are refused (exit 6 through main), never half-read
        bad = _dyn_elf(needed=("libc.so.6", "libstdc++.so.6"), verneed={"libc.so.6": ("GLIBC_2.2.5",)})
        for label, blob in (("truncated file", bad[:200]),
                            ("string offset past the table", bad[:176] + struct.pack("<qQ", 1, 0xFFFFFF) + bad[192:])):
            t = _write_tree(os.path.join(d, "k-" + label.split()[0]), {"openbook": blob})
            cp = subprocess.run([sys.executable, "-I", str(ROOT / "build" / "scripts" / "deb_depends.py"), "--root", t],
                                capture_output=True, text=True)
            check(cp.returncode == 6 and not cp.stdout, f"corrupt ELF ({label}) is refused with exit 6 and prints no Depends: rc={cp.returncode} {cp.stderr[-200:]}")


# The external libraries Mozilla's own firefox-162.0 linux-x86_64 build links (readelf -d over every
# ELF file of the official .deb payload), and the Depends of that same .deb (names only).
MOZILLA_162_SONAMES = (
    "libasound.so.2", "libatk-1.0.so.0", "libcairo-gobject.so.2", "libcairo.so.2", "libdbus-1.so.3",
    "libfontconfig.so.1", "libfreetype.so.6", "libgcc_s.so.1", "libgdk-3.so.0", "libgdk_pixbuf-2.0.so.0",
    "libgio-2.0.so.0", "libglib-2.0.so.0", "libgobject-2.0.so.0", "libgtk-3.so.0", "libpango-1.0.so.0",
    "libpangocairo-1.0.so.0", "libstdc++.so.6", "libX11-xcb.so.1", "libX11.so.6", "libxcb-shm.so.0", "libxcb.so.1",
    "libXcomposite.so.1", "libXcursor.so.1", "libXdamage.so.1", "libXext.so.6", "libXfixes.so.3", "libXi.so.6",
    "libXrandr.so.2", "libXrender.so.1", "libc.so.6", "libm.so.6", "libdl.so.2", "libpthread.so.0", "librt.so.1",
    "libresolv.so.2", "ld-linux-x86-64.so.2")
MOZILLA_162_CONTROL = {
    "libasound2", "libatk1.0-0", "libc6", "libcairo-gobject2", "libcairo2", "libdbus-1-3", "libfontconfig1", "libfreetype6",
    "libgcc1", "libgdk-pixbuf2.0-0", "libglib2.0-0", "libgtk-3-0", "libpango-1.0-0", "libpangocairo-1.0-0", "libstdc++6",
    "libx11-6", "libx11-xcb1", "libxcb-shm0", "libxcb1", "libxcomposite1", "libxcursor1", "libxdamage1", "libxext6",
    "libxfixes3", "libxi6", "libxrandr2", "libxrender1"}


def test_deb_depends_table_matches_the_vendor_list_for_firefox_162() -> None:
    # The reviewed table must give, for the libraries Mozilla's own Firefox 162 build links, the same
    # packages Mozilla's own .deb depends on, modulo the renames since it was written: libgcc1 ->
    # libgcc-s1, libgdk-pixbuf2.0-0 -> libgdk-pixbuf-2.0-0, and the 64-bit time_t "t64" packages of
    # Ubuntu 24.04 / Debian 13 (which only Provide the old name). A hand-checked cross-reference.
    with tempfile.TemporaryDirectory() as d:
        r = dd.derive(_write_tree(d, {"libxul.so": _dyn_elf(needed=MOZILLA_162_SONAMES)}))
        check(not r.errors, f"every library Firefox 162 links is in the reviewed table: {r.errors}")
        produced = {a.strip() for dep in r.depends for a in dep.split(" (")[0].split("|")}
        renames = {"libgcc1": {"libgcc-s1"}, "libgdk-pixbuf2.0-0": {"libgdk-pixbuf-2.0-0"}}
        for name in sorted(MOZILLA_162_CONTROL):
            acceptable = {name, name + "t64"} | renames.get(name, set())
            check(acceptable & produced, f"Mozilla's Depends names {name}: the table must produce it or its renamed successor ({sorted(produced)})")
        known = set().union(*({n, n + "t64"} | renames.get(n, set()) for n in MOZILLA_162_CONTROL))
        check(produced <= known, f"the table adds nothing Mozilla's own list lacks for these libraries: {sorted(produced - known)}")


_DEFAULT_DEB: dict[str, Path] = {}


def _default_deb() -> Path | None:
    """The .deb package.sh builds from the default fixture, built once per run and kept until exit."""
    if "deb" not in _DEFAULT_DEB:
        import atexit
        td = tempfile.TemporaryDirectory()
        atexit.register(td.cleanup)
        src = make_fake_source(td.name)
        cp = run_pkg(src, use_fakeroot=True)
        deb = Path(src, "obj-openbook-linux-x64", "dist", "openbook-162.0-1-linux-x64.deb")
        if cp.returncode != 0 or not deb.exists():
            check(False, f"the default fixture .deb must build for the maintainer-script checks: {cp.stderr[-300:]}")
            return None
        _DEFAULT_DEB["deb"] = deb
    return _DEFAULT_DEB["deb"]


def _run_maint_script(script: Path, args: list[str], stubs: dict[str, int]) -> tuple[int, list[str]]:
    """Run a maintainer script under /bin/sh with a PATH that holds ONLY recording stubs.
    `stubs` maps command name -> exit status. Returns (exit status, the calls the stubs saw)."""
    with tempfile.TemporaryDirectory() as d:
        bindir = Path(d, "bin"); bindir.mkdir()
        log = Path(d, "calls.log")
        for name, rc in stubs.items():
            stub = bindir / name
            stub.write_text(f'#!/bin/sh\necho "{name} $*" >> "{log}"\nexit {rc}\n')
            stub.chmod(0o755)
        cp = subprocess.run(["/bin/sh", str(script), *args], env={"PATH": str(bindir), "HOME": d, "LC_ALL": "C"},
                            capture_output=True, text=True)
        return cp.returncode, (log.read_text().splitlines() if log.exists() else [])


def test_deb_maintainer_scripts_refresh_caches_and_touch_nothing_else() -> None:
    # Requirement 2 + 4: install must make the app-menu entry appear, uninstall must make it go away,
    # and neither may launch the browser or change the user's default browser.
    if not (shutil.which("fakeroot") and shutil.which("dpkg-deb")):
        skip_tool("fakeroot/dpkg-deb unavailable"); return
    deb = _default_deb()
    if deb is None:
        return
    control, data, _ = db.read_deb(str(deb))
    check(sorted(k for k in control if k) == ["control", "postinst", "postrm", "prerm"],
          f"the control tarball holds exactly control, postinst, postrm, prerm: {sorted(control)}")
    check(db.policy_problems(control, data) == [], f"the real package passes the deb policy (root-owned, executable scripts): {db.policy_problems(control, data)}")
    check(not any(m.startswith(("etc", "usr/sbin", "lib")) for m in data), "no etc/, usr/sbin or lib/ member (no conffiles, cron, alternatives, systemd)")
    with tempfile.TemporaryDirectory() as d:
        ctl = Path(d, "DEBIAN")
        subprocess.run(["dpkg-deb", "-e", str(deb), str(ctl)], check=True, capture_output=True)
        pi, pr, po = (ctl / "postinst"), (ctl / "prerm"), (ctl / "postrm")
        text = {n: (ctl / n).read_text() if (ctl / n).exists() else "" for n in ("postinst", "prerm", "postrm")}
        for n, t in text.items():
            check(subprocess.run(["/bin/sh", "-n", str(ctl / n)], capture_output=True).returncode == 0, f"{n} is valid sh")
            check(t.startswith("#!/bin/sh\n") and "set -e" in t, f"{n} is a POSIX sh script under set -e")
            for banned in ("update-alternatives", "x-www-browser", "gnome-www-browser", "www-browser", "xdg-settings", "xdg-mime",
                           "mimeapps", "gsettings", "gconftool", "$HOME", "~/", "/home", "/root", "rm -", "curl", "wget", "openbook",
                           "su ", "sudo", "pkexec", "runuser"):
                check(banned not in t, f"{n} must not mention {banned!r}: it never touches the default browser, a home or the browser")
        both = {"update-desktop-database": 0, "update-icon-caches": 0, "gtk-update-icon-cache": 0}
        want = ["update-desktop-database -q /usr/share/applications", "update-icon-caches /usr/share/icons/hicolor"]
        # install: configure refreshes both caches (Debian's update-icon-caches preferred over the raw tool)
        rc, calls = _run_maint_script(pi, ["configure"], both)
        check(rc == 0 and calls == want, f"postinst configure refreshes the desktop database and the hicolor cache: rc={rc} {calls}")
        rc, calls = _run_maint_script(pi, ["configure", "1.0"], {"update-desktop-database": 0, "gtk-update-icon-cache": 0})
        check(rc == 0 and calls == ["update-desktop-database -q /usr/share/applications", "gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor"],
              f"without update-icon-caches it falls back to gtk-update-icon-cache: rc={rc} {calls}")
        rc, calls = _run_maint_script(pi, ["configure"], {})
        check(rc == 0 and calls == [], f"a system without any helper (container, chroot) still installs: rc={rc} {calls}")
        rc, calls = _run_maint_script(pi, ["configure"], {"update-desktop-database": 1, "update-icon-caches": 2})
        check(rc == 0 and len(calls) == 2, f"a failing helper never fails the install: rc={rc} {calls}")
        for act in ("abort-upgrade", "abort-remove", "abort-deconfigure", "triggered"):
            rc, calls = _run_maint_script(pi, [act], both)
            check(rc == 0 and calls == [], f"postinst {act} does nothing: rc={rc} {calls}")
        # removal: the same refresh, AFTER the files are gone, so the menu entry and mimeinfo.cache line vanish
        for act in ("remove", "purge", "disappear"):
            rc, calls = _run_maint_script(po, [act], both)
            check(rc == 0 and calls == want, f"postrm {act} refreshes the caches: rc={rc} {calls}")
        for act in ("upgrade", "failed-upgrade", "abort-install", "abort-upgrade"):
            rc, calls = _run_maint_script(po, [act, "1.0"], both)
            check(rc == 0 and calls == [], f"postrm {act} does nothing (the new version's postinst refreshes): rc={rc} {calls}")
        rc, calls = _run_maint_script(po, ["remove"], {})
        check(rc == 0 and calls == [], f"postrm without helpers still removes: rc={rc} {calls}")
        rc, calls = _run_maint_script(po, ["purge"], {"update-desktop-database": 1, "update-icon-caches": 1})
        check(rc == 0, f"a failing helper never fails the removal: rc={rc}")
        rc, calls = _run_maint_script(pr, ["remove"], both)
        check(rc == 0 and calls == [], f"prerm does nothing: rc={rc} {calls}")
        # with every default-browser / launch command present, none is ever called
        poison = {**both, **{c: 99 for c in ("update-alternatives", "xdg-settings", "xdg-mime", "gsettings", "openbook", "xdg-open",
                                             "x-www-browser", "sensible-browser", "firefox", "dbus-send", "su", "sudo", "runuser")}}
        for script, act in ((pi, "configure"), (po, "remove"), (po, "purge"), (pr, "remove")):
            rc, calls = _run_maint_script(script, [act], poison)
            check(rc == 0 and all(c.split()[0] in both for c in calls),
                  f"{script.name} {act} calls only the cache helpers, never a default-browser or launch command: rc={rc} {calls}")




RASTERIZERS = ("rsvg-convert", "inkscape", "convert")


def _have_rasterizer() -> bool:
    return any(shutil.which(r) for r in RASTERIZERS)


@contextlib.contextmanager
def path_without(*names: str):
    """A PATH directory holding a symlink to every executable on the current PATH except `names`.

    The system directories are searched first, whatever order the caller's PATH has: a session wrapper
    may put a shim ahead of /usr/bin (a hosted root shell puts an `rm` stand-in there that execs "the next
    rm on PATH"; linked on its own it finds none and prints "rm: command not found").
    """
    system = [p for p in ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")]
    order = system + [p for p in os.environ.get("PATH", "").split(":") if p not in system]
    with tempfile.TemporaryDirectory(prefix="ob-path-") as d:
        seen: set[str] = set()
        for pd in order:
            if not pd or not os.path.isdir(pd):
                continue
            for n in os.listdir(pd):
                full = os.path.join(pd, n)
                if n in names or n in seen or not os.path.isfile(full) or not os.access(full, os.X_OK):
                    continue
                try:
                    os.symlink(full, os.path.join(d, n)); seen.add(n)
                except OSError:
                    pass
        yield d


def _png(size: int, *, truncate: bool = False) -> bytes:
    import zlib

    def chunk(t: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + t + body + struct.pack(">I", zlib.crc32(t + body))
    rows = b"".join(b"\x00" + b"\x2f\x6d\xf0" * size for _ in range(size))
    data = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))
    return data[:-12] if truncate else data


GOOD_SVG = (b'<?xml version="1.0" encoding="UTF-8"?>\n<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">'
            b'<defs><linearGradient id="a"><stop offset="0" stop-color="#fff"/></linearGradient></defs>'
            b'<rect width="512" height="512" fill="url(#a)"/></svg>\n')


def _icon_tree(root: str, *, svg: bytes | None = GOOD_SVG, sizes=vi.SIZES, **bad) -> str:
    if svg is not None:
        Path(root, "hicolor/scalable/apps").mkdir(parents=True, exist_ok=True)
        Path(root, "hicolor/scalable/apps/openbook.svg").write_bytes(svg)
    for s_ in sizes:
        d = Path(root, f"hicolor/{s_}x{s_}/apps"); d.mkdir(parents=True, exist_ok=True)
        d.joinpath("openbook.png").write_bytes(bad.get(str(s_)) if str(s_) in bad else _png(s_))
    return root


def test_icon_verifier_unit() -> None:
    gen = (ROOT / "build" / "scripts" / "generate-icons.sh").read_text()
    m = __import__("re").search(r"^LINUX_SIZES=\(([0-9 ]+)\)", gen, __import__("re").M)
    check(m is not None and tuple(int(x) for x in m.group(1).split()) == vi.SIZES,
          f"verify_icons.SIZES equals LINUX_SIZES in generate-icons.sh: {m.group(1) if m else None} vs {vi.SIZES}")
    with tempfile.TemporaryDirectory() as d:
        check(vi.tree_problems(_icon_tree(os.path.join(d, "ok"))) == [], "a complete, correct set passes")
        t = _icon_tree(os.path.join(d, "missing"), sizes=[s_ for s_ in vi.SIZES if s_ != 48])
        p = vi.tree_problems(t)
        check(len(p) == 1 and "48x48" in p[0], f"a missing size is named: {p}")
        check(vi.tree_problems(t, require_png=False) == [], "--svg-only (developer build) accepts a missing PNG set")
        p = vi.tree_problems(_icon_tree(os.path.join(d, "svgonly"), sizes=[]))
        check(len(p) == len(vi.SIZES), f"a release build with the SVG alone fails every size: {len(p)}")
        p = vi.tree_problems(_icon_tree(os.path.join(d, "wrong"), **{"64": _png(32)}))
        check(len(p) == 1 and "is 32x32, expected 64x64" in p[0], f"a PNG of the wrong size is refused: {p}")
        p = vi.tree_problems(_icon_tree(os.path.join(d, "trunc"), **{"128": _png(128, truncate=True)}))
        check(len(p) == 1 and "truncated" in p[0], f"a truncated PNG is refused: {p}")
        p = vi.tree_problems(_icon_tree(os.path.join(d, "junk"), **{"16": b"not a png at all" * 20}))
        check(len(p) == 1 and "not a PNG" in p[0], f"a non-PNG file is refused: {p}")
        p = vi.tree_problems(_icon_tree(os.path.join(d, "empty"), **{"22": b""}))
        check(len(p) == 1 and "implausible size" in p[0], f"an empty file is refused: {p}")
        check(vi.tree_problems(_icon_tree(os.path.join(d, "badpng"), **{"22": b""}), require_png=False),
              "a broken PNG is refused even under --svg-only (only an ABSENT one is tolerated)")
        t = _icon_tree(os.path.join(d, "link"))
        os.remove(os.path.join(t, "hicolor/32x32/apps/openbook.png")); os.symlink("../../48x48/apps/openbook.png", os.path.join(t, "hicolor/32x32/apps/openbook.png"))
        p = vi.tree_problems(t)
        check(len(p) == 1 and "not a regular file" in p[0], f"a symlinked icon is refused: {p}")
        for label, svg in (
                ("a script", GOOD_SVG.replace(b"</svg>", b"<script>alert(1)</script></svg>")),
                ("a DOCTYPE", b'<!DOCTYPE svg [<!ENTITY x "y">]>' + GOOD_SVG),
                ("an external image", GOOD_SVG.replace(b"</svg>", b'<image href="http://example.invalid/t.png"/></svg>')),
                ("an external href", GOOD_SVG.replace(b"<rect", b'<use xlink:href="https://example.invalid/a.svg#b"/><rect')),
                ("an external url()", GOOD_SVG.replace(b"url(#a)", b"url(http://example.invalid/x)")),
                ("an event handler", GOOD_SVG.replace(b"<rect ", b'<rect onload="x()" ')),
                ("a foreignObject", GOOD_SVG.replace(b"</svg>", b"<foreignObject/></svg>")),
                ("not XML", b"<svg xmlns='http://www.w3.org/2000/svg'><rect></svg>"),
                ("another root element", b"<html xmlns='http://www.w3.org/1999/xhtml'/>")):
            p = vi.tree_problems(_icon_tree(os.path.join(d, "svg-" + label.replace(" ", "-")), svg=svg))
            check(len(p) == 1 and "openbook.svg" in p[0], f"an SVG with {label} is refused: {p}")
        check(vi.tree_problems(_icon_tree(os.path.join(d, "nosvg"), svg=None)), "a missing SVG is refused")
        real = (ROOT / "branding" / "openbook" / "content" / "icon.svg").read_bytes()
        check(vi.tree_problems(_icon_tree(os.path.join(d, "realsvg"), svg=real)) == [], "the real branding icon.svg is inert and well-formed")
        cp = subprocess.run([sys.executable, "-I", str(ROOT / "build/scripts/verify_icons.py"), "--root", os.path.join(d, "ok")],
                            capture_output=True, text=True)
        check(cp.returncode == 0 and "OK" in cp.stdout, f"CLI: complete set exits 0: {cp.stderr[-200:]}")
        cp = subprocess.run([sys.executable, "-I", str(ROOT / "build/scripts/verify_icons.py"), "--root", os.path.join(d, "missing")],
                            capture_output=True, text=True)
        check(cp.returncode == 1 and "48x48" in cp.stderr, f"CLI: a missing size exits 1 and names it: rc={cp.returncode}")
        cp = subprocess.run([sys.executable, "-I", str(ROOT / "build/scripts/verify_icons.py"), "--root", os.path.join(d, "nope")],
                            capture_output=True, text=True)
        check(cp.returncode == 3, f"CLI: an absent directory exits 3: rc={cp.returncode}")


def test_generate_icons_fails_closed_without_writing_a_partial_tree() -> None:
    with path_without(*RASTERIZERS) as p, tempfile.TemporaryDirectory() as out:
        cp = subprocess.run([str(ROOT / "build/scripts/generate-icons.sh"), "--out", out, "--linux"], capture_output=True, text=True,
                            env={**os.environ, "PATH": p})
        check(cp.returncode == 4 and "NOT RUN" in cp.stderr, f"no rasterizer: exit 4 and NOT RUN, not success: rc={cp.returncode} {cp.stderr[-200:]}")
        check(not os.listdir(out), f"nothing is written (no scalable-only hicolor tree): {os.listdir(out)}")


def _need_build_tools() -> bool:
    if not (shutil.which("fakeroot") and shutil.which("dpkg-deb")):
        skip_tool("fakeroot/dpkg-deb unavailable")
        return False
    return True


def test_deb_ships_every_hicolor_size_and_exactly_one_menu_entry() -> None:
    # Requirement 2: ONE app-menu entry with the OpenBook icon, and the icon resolves from hicolor.
    if not _need_build_tools():
        return
    deb = _default_deb()
    if deb is None:
        return
    lines = _deb_contents(deb)
    names = [ln.split()[-1] for ln in lines if not ln.startswith("l")]
    for sz in vi.SIZES:
        check(f"./usr/share/icons/hicolor/{sz}x{sz}/apps/openbook.png" in names, f"the .deb ships the {sz}x{sz} icon")
    check("./usr/share/icons/hicolor/scalable/apps/openbook.svg" in names, "the .deb ships the scalable icon")
    apps = [n for n in names if n.startswith("./usr/share/applications/") and not n.endswith("/")]
    check(apps == ["./usr/share/applications/openbook.desktop"], f"exactly one desktop entry ships: {apps}")
    icons = [n for n in names if n.startswith("./usr/share/icons/") and not n.endswith("/")]
    check(len(icons) == len(vi.SIZES) + 1, f"nothing but those ten icon files ships under usr/share/icons: {len(icons)}")
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["dpkg-deb", "-x", str(deb), d], check=True, capture_output=True)
        check(vi.tree_problems(os.path.join(d, "usr/share/icons")) == [], f"the icons in the built .deb verify: {vi.tree_problems(os.path.join(d, 'usr/share/icons'))}")
        check(Path(d, "usr/share/icons/hicolor/scalable/apps/openbook.svg").read_bytes() == (ROOT / "branding/openbook/content/icon.svg").read_bytes(),
              "the scalable icon is the branding master, byte for byte")
        desk = Path(d, "usr/share/applications/openbook.desktop").read_text()
        check("\nIcon=openbook\n" in desk, "the desktop entry names the icon by theme name, which the files above provide")


def test_deb_release_build_refuses_without_a_rasterizer_and_dev_says_so() -> None:
    if not _need_build_tools():
        return
    with path_without(*RASTERIZERS) as p:
        with tempfile.TemporaryDirectory() as d:
            src = make_fake_source(d)
            cp = run_pkg(src, use_fakeroot=True, extra_env={"PATH": p})
            check(cp.returncode == 4, f"a release build without a rasterizer exits 4, rc={cp.returncode}\n{cp.stderr[-300:]}")
            check("PNG icon set" in cp.stderr and "librsvg2-bin" in cp.stderr, "it says what to install")
            check(not Path(src, "obj-openbook-linux-x64", "dist", "openbook-162.0-1-linux-x64.deb").exists(), "no .deb is produced")
        with tempfile.TemporaryDirectory() as d:
            src = make_fake_source(d)
            cp = run_pkg(src, use_fakeroot=True, extra_env={"PATH": p}, extra_args=("--dev",))
            deb = Path(src, "obj-openbook-linux-x64", "dist", "openbook-162.0-1-linux-x64.deb")
            check(cp.returncode == 0 and deb.exists(), f"--dev still builds without a rasterizer: rc={cp.returncode}\n{cp.stderr[-300:]}")
            check("WARNING" in cp.stderr and "PNG sizes NOT RUN" in cp.stderr and "release build refuses" in cp.stderr, "and says so loudly")
            if deb.exists():
                names = [ln.split()[-1] for ln in _deb_contents(deb)]
                check("./usr/share/icons/hicolor/scalable/apps/openbook.svg" in names and not any(n.endswith(".png") for n in names),
                      "the developer package carries the SVG and no half-written PNG set")


def test_deb_refuses_a_rasterizer_that_writes_bad_images() -> None:
    if not _need_build_tools() or not shutil.which("rsvg-convert"):
        if shutil.which("fakeroot"):
            skip_tool("rsvg-convert unavailable for the wrong-size case")
        return
    real = shutil.which("rsvg-convert")
    for label, body in (
            ("garbage", 'echo "not an image" > "$out"'),
            ("the wrong size", f'exec {real} -w 16 -h 16 "$in" -o "$out"'),
            ("an empty file", ': > "$out"')):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as stubs:
            stub = Path(stubs, "rsvg-convert")
            stub.write_text('#!/bin/sh\nout=""; in=""\nwhile [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift 2;; -w|-h) shift 2;; *) in="$1"; shift;; esac; done\n'
                            + body + "\n")
            stub.chmod(0o755)
            src = make_fake_source(d)
            cp = run_pkg(src, use_fakeroot=True, extra_env={"PATH": stubs + ":" + os.environ["PATH"]})
            check(cp.returncode == 6 and "verify_icons" in cp.stderr, f"a rasterizer writing {label} is refused (exit 6): rc={cp.returncode}\n{cp.stderr[-300:]}")
            check(not Path(src, "obj-openbook-linux-x64", "dist", "openbook-162.0-1-linux-x64.deb").exists(), f"no .deb for {label}")



def test_installed_launcher_names_itself_to_gecko_and_stays_verbatim() -> None:
    # The launcher the .deb ships (extracted from the package) hands Gecko the path the desktop
    # entry runs, so "is OpenBook the default browser" and "Make default" use openbook.desktop
    # instead of writing a second hidden entry; and it still passes arguments untouched.
    if not _need_build_tools():
        return
    deb = _default_deb()
    if deb is None:
        return
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["dpkg-deb", "-x", str(deb), d], check=True, capture_output=True)
        launcher = Path(d, "usr/bin/openbook")
        check(launcher.read_bytes() == (ROOT / "packaging/linux/openbook-launcher.sh").read_bytes(), "/usr/bin/openbook is the repository launcher, byte for byte")
        fake = Path(d, "fake-openbook")
        fake.write_text('#!/bin/bash\nprintf "%s\\0" "$@" > "$OB_OUT"\nprintf "%s" "${MOZ_APP_LAUNCHER-<unset>}" > "$OB_OUT.launcher"\n')
        fake.chmod(0o755)
        args = ["https://example.com/a?b=1&c=2", "-new-tab", "weird 'quoted' \"arg\" $HOME `id`", "/tmp/x y.html"]
        for label, extra, want in (("default", {}, "/usr/bin/openbook"), ("an existing value wins", {"MOZ_APP_LAUNCHER": "/opt/x/openbook"}, "/opt/x/openbook")):
            out = Path(d, "out-" + label.split()[0])
            env = {k: v for k, v in os.environ.items() if k != "MOZ_APP_LAUNCHER"}
            env.update({"OPENBOOK_BIN_OVERRIDE": str(fake), "OB_OUT": str(out), **extra})
            if os.geteuid() == 0:
                env["OPENBOOK_ALLOW_ROOT"] = "1"
            cp = subprocess.run(["bash", str(launcher), *args], env=env, capture_output=True, text=True)
            check(cp.returncode == 0, f"[{label}] launcher runs the fake browser: rc={cp.returncode} {cp.stderr[-200:]}")
            got = [a.decode() for a in out.read_bytes().split(b"\0")[:-1]] if out.exists() else None
            check(got == args, f"[{label}] arguments are passed verbatim: {got}")
            check(Path(str(out) + ".launcher").read_text() == want, f"[{label}] MOZ_APP_LAUNCHER is {want!r}: {Path(str(out) + '.launcher').read_text() if Path(str(out) + '.launcher').exists() else None}")
        check(Path(d, "usr/share/applications/openbook.desktop").read_text().count("Exec=/usr/bin/openbook ") == 3,
              "every Exec line of the desktop entry runs /usr/bin/openbook, the path MOZ_APP_LAUNCHER names")


def _deb_contents(deb: Path) -> list[str]:
    return subprocess.run(["dpkg-deb", "--contents", str(deb)], capture_output=True, text=True).stdout.splitlines()


def test_deb_stages_the_packaged_tree_not_the_raw_dist() -> None:
    # F4: the raw dist/bin has absolute build-host symlinks, a symlinked channel-prefs.js and a
    # link escaping the root. The .deb must ship what `mach package` packaged (links dereferenced).
    if not (shutil.which("fakeroot") and shutil.which("dpkg-deb")):
        print("  SKIP: fakeroot/dpkg-deb unavailable"); return
    with tempfile.TemporaryDirectory() as d:
        src = make_fake_source(d, real_shape_links=True)
        cp = run_pkg(src, use_fakeroot=True)
        check(cp.returncode == 0, f"release .deb from a real-shaped build tree must succeed; rc={cp.returncode}\n{cp.stderr[-600:]}")
        deb = Path(src, "obj-openbook-linux-x64", "dist", "openbook-162.0-1-linux-x64.deb")
        if not deb.exists():
            check(False, "the .deb must be produced from a real-shaped build tree"); return
        lines = _deb_contents(deb)
        check(not [ln for ln in lines if ln.startswith("l")], "the .deb contains no symlinks at all")
        check(any(ln.endswith("./usr/lib/openbook/libonnxruntime.so") and ln.startswith("-") for ln in lines),
              "a link the build had (libonnxruntime.so) ships as a regular file")
        check(any(ln.endswith("./usr/lib/openbook/defaults/pref/channel-prefs.js") and ln.startswith("-") for ln in lines),
              "channel-prefs.js ships as a regular file")
        check(not any("rapl" in ln for ln in lines), "the escaping rapl link is not shipped")
        check(not any("openbook-build-provenance" in ln for ln in lines), "the attestation is not part of the payload")
        # the permission verifier accepts the produced package itself
        pv = subprocess.run([sys.executable, "-I", str(ROOT / "build" / "scripts" / "verify_release_permissions.py"),
                             "--archive", str(deb), "--full"], capture_output=True, text=True, cwd="/")
        check(pv.returncode == 0, f"verify_release_permissions --archive <deb> --full accepts it: {pv.stderr[-300:]}")
        man = json.loads(Path(str(deb)[:-4] + ".manifest.json").read_text())
        check(man["source_revision"] == "testrev0000" and man["classification"] == "release",
              "release manifest names the ATTESTED source revision")
        # R3-01: the deb is bound member for member by a SIGNED deb inventory + the signed archive inventory
        dist = deb.parent
        dinv = deb.with_name(deb.name[:-4] + ".deb-inventory.json")
        arcinv = [p for p in dist.glob("*.packageseal.json")]
        bprov = man.get("build_provenance", {})
        check(dinv.is_file() and Path(str(dinv) + ".asc").is_file() and len(arcinv) == 1,
              "package.sh emits and SIGNS a deb inventory next to the .deb (archive inventory also present)")
        check(dinv.is_file() and bprov.get("deb_inventory_sha256") == __import__("hashlib").sha256(dinv.read_bytes()).hexdigest()
              and arcinv and bprov.get("package_inventory_sha256") == __import__("hashlib").sha256(arcinv[0].read_bytes()).hexdigest(),
              "the manifest names both signed inventories by hash")
        if dinv.is_file() and arcinv:
            gh = str(Path(src, ".gnupg"))
            fpr = next(ln.split(":")[9] for ln in subprocess.run(["gpg", "--list-keys", "--with-colons"], capture_output=True, text=True,
                                                               env={**os.environ, "GNUPGHOME": gh}).stdout.splitlines() if ln.startswith("fpr:"))
            vr = subprocess.run([sys.executable, "-I", str(ROOT / "build/scripts/deb_binding.py"), "--verify", "--deb", str(deb),
                                 "--package-inventory", str(arcinv[0]), "--provenance", str(dist / "bin/openbook-build-provenance.json"),
                                 "--deb-inventory", str(dinv), "--approved-key", fpr,
                                 "--approved-keyring", str(Path(src, "approved-keys.gpg"))], capture_output=True, text=True, cwd="/")
            check(vr.returncode == 0, f"deb_binding.py --verify accepts the package.sh output with its signed inventories: {vr.stderr[-300:]}")


def test_deb_source_revision_comes_from_the_attestation() -> None:
    if not (shutil.which("fakeroot") and shutil.which("dpkg-deb")):
        print("  SKIP: fakeroot/dpkg-deb unavailable"); return
    with tempfile.TemporaryDirectory() as d:
        src = make_fake_source(d)
        cp = run_pkg(src, use_fakeroot=True, extra_env={"OPENBOOK_SOURCE_REVISION": "7471e027deadbeef"})
        check(cp.returncode != 0 and "source_revision" in cp.stderr,
              f"a release .deb refuses an explicit revision that differs from the attested one\n{cp.stderr[-300:]}")
        deb = Path(src, "obj-openbook-linux-x64", "dist", "openbook-162.0-1-linux-x64.deb")
        check(not deb.exists(), "no .deb is produced for a revision mismatch")
    with tempfile.TemporaryDirectory() as d:
        src = make_fake_source(d)
        env = {k: v for k, v in os.environ.items()}
        # no explicit revision: git HEAD of the repo must NOT be used; the attested one is
        cmd = ["fakeroot", "build/scripts/package.sh", "--source", src, "--target", "linux-x64", "--format", "deb"]
        env.pop("OPENBOOK_SOURCE_REVISION", None)
        _emit_and_sign(src, env)
        cp = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, env=env)
        check(cp.returncode == 0, f"release .deb without an explicit revision succeeds from the attestation: {cp.stderr[-300:]}")
        deb = Path(src, "obj-openbook-linux-x64", "dist", "openbook-162.0-1-linux-x64.deb")
        mpath = Path(str(deb)[:-4] + ".manifest.json")
        check(deb.exists() and mpath.exists(), "the .deb and its manifest are produced")
        if deb.exists() and mpath.exists():
            man = json.loads(mpath.read_text())
            check(man["source_revision"] == "testrev0000", f"manifest revision is the attested one, not git HEAD: {man['source_revision']}")


def test_deb_refuses_a_packaged_escaping_link_copy() -> None:
    # If the packager shipped a dereferenced copy of a link that escapes the root, the seal refuses it.
    _deb_build_should_fail("a dereferenced copy of an escaping link in the packaged archive",
                           real_shape_links=True, ship_escaping_link=True)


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
        skip_tool(f"({label}) fakeroot/dpkg-deb unavailable"); return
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
        skip_tool("fakeroot/dpkg-deb unavailable"); return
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


PURE_TESTS = ("test_deb_depends_deriver_unit", "test_deb_depends_table_matches_the_vendor_list_for_firefox_162",
              "test_icon_verifier_unit", "test_generate_icons_fails_closed_without_writing_a_partial_tree")


def main() -> int:
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    if not _have_rasterizer():
        # A release .deb refuses to build without the PNG icon set, so no build-based test can run here.
        skip_tool("no SVG rasterizer (rsvg-convert, inkscape or ImageMagick convert): a release .deb build exits 4 without one")
        tests = [t for t in tests if t.__name__ in PURE_TESTS]
    for fn in tests:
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
