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

import hashlib
import io
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "build" / "scripts"))

import package_manifest as pm  # noqa: E402
import build_provenance as bp  # noqa: E402

FAILURES: list[str] = []
CHECKS = 0

APP_INI = (b"[App]\nVendor=OpenBook\nName=OpenBook\nVersion=162.0\n"
           b"ID={ec8030f7-c20a-464f-9b0e-13a3a9e97384}\nBuildID=20260904000000\n")


DEFAULT_BUILD_ID = "a6369699b8d954c054a622d548ad7382c7be2c05"


def _valid_elf(e_type: int = 3, e_entry: int = 0x1000, *,
               build_id: str | None = DEFAULT_BUILD_ID, debug_padding: int = 0) -> bytes:
    """A STRUCTURALLY-valid ELF64 x86-64 image: complete header + one in-bounds
    program header. This is a real loadable ELF (passes elf_reason) but still not
    a functioning browser — that is exactly the point: structural validity alone
    must NOT promote it; the build-provenance match is the identity anchor.

    Carries a real PT_NOTE GNU build-id, because a build attestation now binds
    the STRIPPED members of the package by build-id rather than by sha256 (the
    packager strips them, so their hashes legitimately change). `debug_padding`
    models the bytes `strip` removes: same build-id, different sha256 and size —
    the case the binding has to keep ACCEPTING.

    build_id=None models a binary with no note at all (a foreign ELF).
    """
    note = b""
    if build_id is not None:
        desc = bytes.fromhex(build_id)
        note = (struct.pack("<III", 4, len(desc), 3) + b"GNU\x00" + desc
                + b"\x00" * ((-len(desc)) % 4))
    note_off = 64 + 56
    phdr = struct.pack("<IIQQQQQQ", 4 if note else 0, 4, note_off, 0, 0,
                       len(note), len(note), 4)
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    hdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        e_type,   # e_type (2=EXEC, 3=DYN)
        0x3E,     # e_machine EM_X86_64
        1,        # e_version
        e_entry,  # e_entry
        64,       # e_phoff (program headers start right after the 64-byte header)
        0,        # e_shoff
        0,        # e_flags
        64,       # e_ehsize
        56,       # e_phentsize
        1,        # e_phnum
        0,        # e_shentsize
        0,        # e_shnum
        0,        # e_shstrndx
    )
    return hdr + phdr + note + b"\xcc" * debug_padding


# The canonical, structurally-valid runtime artifacts a positive-control fixture
# ships. The build-provenance we generate for the release path records THESE
# bytes, so the honest fixture matches its own build record.
ELF_X86_64 = _valid_elf()
# The exact bypass the tester4 audit used: 64 well-formed ELF header bytes with
# ZERO program headers and no entry point. A real header, not a browser.
ELF_STUB_64 = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8 + b"\x03\x00" + b"\x3e\x00" + b"\x00" * 44
# The real AutoConfig loader (defaults/pref/autoconfig.js) — ACTIVE statements,
# not a comment. A comment-only loader means openbook.cfg never loads (OBT4-02).
REAL_LOADER = (b'pref("general.config.filename", "openbook.cfg");\n'
               b'pref("general.config.obscure_value", 0);\n')
# A real (if minimal) hardening layer: >=10 lockPref + the required markers.
HARDENED_CFG = (b"// openbook.cfg\n"
                + b"".join(b'lockPref("openbook.p%d", true);\n' % i for i in range(10))
                + b'lockPref("toolkit.telemetry.enabled", false);\n'
                + b'lockPref("network.trr.uri", "https://dns.quad9.net/dns-query");\n')
HARDENED_POLICIES = b'{"policies":{"DisableTelemetry":true}}\n'
INCLUDED_ADDONS = ["proxy-manager@openbook.browser", "ai-sidebar@openbook.browser"]


def make_xpi(addon_id: str) -> bytes:
    """A valid, functioning WebExtension XPI: mandatory keys + gecko id + real
    declared code present."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("manifest.json", json.dumps({
            "manifest_version": 2,
            "name": "OpenBook " + addon_id,
            "version": "0.1.0",
            "browser_specific_settings": {"gecko": {"id": addon_id}},
            "background": {"scripts": ["bg.js"]},
        }))
        zf.writestr("bg.js", "globalThis.__openbook_ready = true;\n")  # real (non-comment) code
    return buf.getvalue()


import zipfile  # noqa: E402  (used by make_xpi and the bad-XPI helpers below)


def make_manifest_only_xpi(addon_id: str) -> bytes:
    """Valid mandatory keys + id, but NO code — not a functioning extension."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("manifest.json", json.dumps({
            "manifest_version": 2, "name": "x", "version": "0.1.0",
            "browser_specific_settings": {"gecko": {"id": addon_id}}}))
    return buf.getvalue()


def make_xpi_missing_keys(addon_id: str) -> bytes:
    """Right gecko id but missing mandatory name/version (OBT4-02)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("manifest.json", json.dumps({
            "manifest_version": 2,
            "browser_specific_settings": {"gecko": {"id": addon_id}},
            "background": {"scripts": ["bg.js"]}}))
        zf.writestr("bg.js", "// bg\n")
    return buf.getvalue()


def write_provenance(path: str, arc: str, *, version="162.0-1", upstream="162.0") -> str:
    """Emit a build attestation recording the hashes of the FULL security-relevant
    inventory that IS in `arc` (executable, runtime, app-ini, loader, cfg, policy,
    each XPI) — modelling the honest build that produced the archive. Missing
    artifacts hash the empty string so load() still parses (the identity/hash
    checks reject them first)."""
    core = dict(bp.CORE_ARTIFACTS)  # role -> rel
    rel_bytes: dict[str, bytes] = {rel: b"" for rel in core.values()}
    try:
        with tarfile.open(arc, "r:*") as tf:
            for ti in tf:
                if not ti.isreg():
                    continue
                rel = "/".join(ti.name.lstrip("./").rstrip("/").split("/")[1:])
                if rel in rel_bytes or rel.startswith(bp.EXT_DIR + "/"):
                    f = tf.extractfile(ti)
                    rel_bytes[rel] = f.read() if f else b""
    except (tarfile.TarError, OSError, EOFError):
        pass
    artifacts = {}
    for rel, b in rel_bytes.items():
        entry = {"sha256": hashlib.sha256(b).hexdigest(), "size": len(b), "role": "x"}
        bid = bp.elf_build_id(b)
        if bid:
            entry["gnu_build_id"] = bid
        artifacts[rel] = entry
    # OB6-02: an attestation without a sealed whole-tree inventory is refused by
    # load(). Seal every regular member of the archive this fixture describes, so
    # the fixture models an honest build rather than the old six-path record.
    sealed: dict[str, dict] = {}
    try:
        with tarfile.open(arc, "r:*") as tf:
            for ti in tf:
                rel = "/".join(ti.name.lstrip("./").rstrip("/").split("/")[1:])
                if not rel or bp._seal_excluded(rel):
                    continue
                if ti.isreg():
                    f = tf.extractfile(ti)
                    data = f.read() if f else b""
                    sealed[rel] = {"type": "file", "sha256": hashlib.sha256(data).hexdigest(),
                                   "size": len(data), "mode": ti.mode & 0o7777,
                                   "setuid": bool(ti.mode & 0o4000), "setgid": bool(ti.mode & 0o2000),
                                   "exec": bool(ti.mode & 0o111)}
                elif ti.isdir():
                    sealed[rel] = {"type": "dir", "mode": ti.mode & 0o7777}
                elif ti.issym():
                    sealed[rel] = {"type": "symlink", "target": ti.linkname, "mode": ti.mode & 0o7777}
    except (tarfile.TarError, OSError, EOFError):
        pass
    prov = {
        "manifest_kind": bp.PROVENANCE_KIND, "schema_version": bp.SCHEMA_VERSION,
        "openbook_build": version, "upstream": {"product": "firefox", "version": upstream, "source_sha256": None},
        "source_revision": "testrev0000", "artifacts": artifacts,
        "sealed_tree": sealed, "sealed_member_count": len(sealed),
    }
    Path(path).write_text(json.dumps(prov))
    return path


def _expect(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append(msg)
        print(f"  FAIL: {msg}", file=sys.stderr)


def build_inert_archive(path: str, *, top="firefox", compression="xz",
                        app_version="162.0", uid=0, gid=0,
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
        ini = APP_INI.replace(b"162.0", app_version.encode())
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
            add(tf, f"{top}/defaults/pref/autoconfig.js", REAL_LOADER)
            add(tf, f"{top}/distribution", isdir=True)
            add(tf, f"{top}/distribution/policies.json", HARDENED_POLICIES)
            # Included extension XPIs (the e2e path passes the real scope manifest).
            add(tf, f"{top}/{bp.EXT_DIR}", isdir=True)
            for addon in INCLUDED_ADDONS:
                add(tf, f"{top}/{bp.EXT_DIR}/{addon}.xpi", make_xpi(addon))


# --- throwaway release key + package-seal signing ------------------------------
# package_manifest.py authenticates the attestation AND the package seal itself
# (review finding 3): no bare --provenance-verified flag exists any more. Tests sign
# with an ephemeral key in an isolated keyring; no production key is ever involved.
_KEY: dict = {}


def _gpg_key() -> dict:
    if _KEY:
        return _KEY
    import atexit
    home = tempfile.mkdtemp(prefix="obpi-gnupg-")
    os.chmod(home, 0o700)
    atexit.register(shutil.rmtree, home, True)
    base = ["gpg", "--homedir", home, "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", ""]
    subprocess.run(base + ["--quick-gen-key", "OpenBook Test Release <t@example.invalid>", "ed25519", "sign", "never"],
                   check=True, capture_output=True)
    out = subprocess.run(base + ["--list-keys", "--with-colons"], check=True, capture_output=True, text=True).stdout
    fpr = next(l.split(":")[9] for l in out.splitlines() if l.startswith("fpr:"))
    ring = os.path.join(home, "approved.gpg")
    with open(ring, "wb") as fh:
        fh.write(subprocess.run(base + ["--export", fpr], check=True, capture_output=True).stdout)
    _KEY.update(base=base, fpr=fpr, ring=ring)
    return _KEY


def sign_file(path: str) -> None:
    k = _gpg_key()
    if os.path.exists(path + ".asc"):
        os.unlink(path + ".asc")
    subprocess.run(k["base"] + ["-u", k["fpr"] + "!", "--armor", "--detach-sign", "-o", path + ".asc", path],
                   check=True, capture_output=True)


def auth_args(archive: str, prov: str, *, sign_prov: bool = True, sign_seal: bool = True) -> list[str]:
    """Seal the FINAL archive against `prov`, sign both, and return the manifest args.
    Call AFTER the attestation is in its final form."""
    k = _gpg_key()
    seal_path = prov + ".packageseal.json"
    seal = bp.build_package_seal(archive, prov)
    with open(seal_path, "w", encoding="utf-8") as fh:
        json.dump(seal, fh, sort_keys=True)
    if sign_prov:
        sign_file(prov)
    if sign_seal:
        sign_file(seal_path)
    return ["--build-provenance", prov, "--package-seal", seal_path,
            "--approved-key", k["fpr"], "--approved-keyring", k["ring"]]


def run_manifest(archive: str, out: str, *, target="linux-x64",
                 version="162.0-1", upstream="162.0", release=True,
                 provenance=True) -> int:
    argv = ["--archive", archive, "--target", target, "--format", "tar.xz",
            "--version", version, "--upstream-version", upstream, "--out", out,
            "--release" if release else "--dev"]
    if release:
        argv += ["--source-revision", "testrev0000"]  # release requires provenance (T3-07)
        if provenance:
            prov = write_provenance(out + ".prov.json", archive, version=version, upstream=upstream)
            argv += auth_args(archive, prov)
    return pm.main(argv)


# --- identity cases ----------------------------------------------------------
def test_valid_positive_control() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        out = os.path.join(d, "m.json")
        build_inert_archive(arc)
        rc = run_manifest(arc, out)
        _expect(rc == 0, f"valid inert package must PASS, got rc={rc}")
        if rc == 0:
            m = json.loads(Path(out).read_text())
            _expect(m["content_sha256"] and len(m["content_sha256"]) == 64,
                    "manifest must record a 64-hex content_sha256")
            _expect(m["binary_target"]["application_ini_version"] == "162.0",
                    "manifest must record application.ini version")
            _expect(m["upstream"]["version"] == "162.0", "manifest upstream version")
            _expect(m["classification"] == "release", "release classification")


def test_wrong_version() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "openbook-145.0.2-1.en-US.linux-x86_64.tar.xz")
        out = os.path.join(d, "m.json")
        build_inert_archive(arc, app_version="162.0")  # name says 145.0.2
        rc = run_manifest(arc, out)
        _expect(rc == pm.EXIT_VIOLATION, f"wrong-version name must be REJECTED, got rc={rc}")
        _expect(not os.path.exists(out), "no manifest should be written on rejection")


def test_gzip_with_xz_name() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        out = os.path.join(d, "m.json")
        build_inert_archive(arc, compression="gzip")  # gzip bytes, .tar.xz name
        rc = run_manifest(arc, out)
        _expect(rc == pm.EXIT_VIOLATION, f"gzip renamed .tar.xz must be REJECTED, got rc={rc}")


def test_ambiguous_platform_name() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "openbook-162.0.win64.linux-x86_64.tar.xz")
        out = os.path.join(d, "m.json")
        build_inert_archive(arc)
        rc = run_manifest(arc, out)
        _expect(rc == pm.EXIT_VIOLATION, f"name with both win64 and linux-x86_64 must be REJECTED, got rc={rc}")


def test_wrong_binary_metadata() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        out = os.path.join(d, "m.json")
        build_inert_archive(arc, app_version="145.0.2")  # inside says wrong version
        rc = run_manifest(arc, out)
        _expect(rc == pm.EXIT_VIOLATION, f"wrong application.ini version must be REJECTED, got rc={rc}")


def test_missing_application_ini_rejected() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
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
        nasty = 'evil"\n{"linux-x86_64":162.0}.tar.xz'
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
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        out = os.path.join(d, "m.json")
        build_inert_archive(arc)
        rc = pm.main(["--archive", arc, "--target", "linux-x64", "--format", "tar.xz",
                      "--version", "162.0-1", "--upstream-version", "162.0",
                      "--scope-manifest", scope, "--out", out, "--release", "--source-revision", "testrev0000",
                      *auth_args(arc, write_provenance(out + ".prov.json", arc))])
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
    os.makedirs(os.path.join(distbin, "distribution", "extensions"))
    # The dist is the build output package.sh emits build-provenance from — it
    # MUST contain the same runtime artifacts the archive ships (openbook,
    # libxul.so, application.ini) so the recorded hashes match, plus the real
    # hardening layer + active loader.
    Path(distbin, "openbook").write_bytes(ELF_X86_64); os.chmod(os.path.join(distbin, "openbook"), 0o755)
    Path(distbin, "libxul.so").write_bytes(ELF_X86_64)
    Path(distbin, "application.ini").write_bytes(APP_INI)
    Path(distbin, "openbook.cfg").write_bytes(HARDENED_CFG)
    Path(distbin, "defaults", "pref", "autoconfig.js").write_bytes(REAL_LOADER)
    Path(distbin, "distribution", "policies.json").write_bytes(HARDENED_POLICIES)
    for _addon in INCLUDED_ADDONS:
        Path(distbin, "distribution", "extensions", _addon + ".xpi").write_bytes(make_xpi(_addon))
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


HAVE_GPG = shutil.which("gpg") is not None


def _emit_and_sign(src: str):
    """Model build.sh + sign.sh: emit the build attestation into dist/bin and,
    with a DISPOSABLE gpg key, detach-sign it. Returns (gnupghome, keyid) or
    (None, None) when gpg is unavailable. This is what lets package.sh reach a
    VERIFIED release — an unsigned attestation stays developer-only (T5-01)."""
    distbin = os.path.join(src, "obj-openbook-linux-x64", "dist", "bin")
    prov = os.path.join(distbin, "openbook-build-provenance.json")
    p = bp.generate(distbin, ob_version="162.0-1", upstream_version="162.0",
                    source_revision="testrev0000", repo_root=str(ROOT))
    Path(prov).write_text(json.dumps(p))
    if not HAVE_GPG:
        return None, None
    gnupghome = os.path.join(src, ".gnupg")
    os.makedirs(gnupghome, mode=0o700, exist_ok=True)
    env = {**os.environ, "GNUPGHOME": gnupghome}
    subprocess.run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
                    "--quick-generate-key", "OpenBook Test Key", "default", "default", "0"],
                   env=env, capture_output=True)
    r = subprocess.run(["gpg", "--list-keys", "--with-colons"], env=env, capture_output=True, text=True)
    fpr = next((ln.split(":")[9] for ln in r.stdout.splitlines() if ln.startswith("fpr:")), "")
    subprocess.run(["gpg", "--batch", "--yes", "--armor", "--detach-sign", "-o", prov + ".asc", prov],
                   env=env, capture_output=True)
    # OB6-01: the packager authenticates against an EXPLICIT isolated keyring, so
    # a decoy key sitting in the invoking user's default keyring cannot qualify.
    keyring = os.path.join(src, "approved-keys.gpg")
    exported = subprocess.run(["gpg", "--export", fpr], env=env, capture_output=True)
    Path(keyring).write_bytes(exported.stdout)
    return gnupghome, fpr


def _run_package_sh(src: str) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["OPENBOOK_SOURCE_REVISION"] = "testrev0000"
    gnupghome, keyid = _emit_and_sign(src)
    if keyid:
        env["OPENBOOK_PROVENANCE_PUBKEY"] = keyid
        env["OPENBOOK_PROVENANCE_KEYRING"] = os.path.join(src, "approved-keys.gpg")
        env["GNUPGHOME"] = gnupghome
    return subprocess.run(
        ["bash", str(ROOT / "build" / "scripts" / "package.sh"),
         "--source", src, "--target", "linux-x64", "--format", "tar.xz"],
        capture_output=True, text=True, env=env,
    )


def test_e2e_package_sh_valid() -> None:
    # Release is a TWO-STEP flow (review finding 3): package.sh builds the archive and
    # its package seal, then stops (exit 7) until the seal is signed by the release
    # key; package_manifest.py --release then authenticates attestation + seal and
    # checks every shipped member against the seal.
    if not HAVE_GPG:
        print("  SKIP: gpg unavailable — cannot authenticate the build attestation for a release e2e")
        return
    with tempfile.TemporaryDirectory() as d:
        src = _make_fake_source(d, [("firefox-162.0.en-US.linux-x86_64.tar.xz", "xz")])
        cp = _run_package_sh(src)
        _expect(cp.returncode == 7,
                f"package.sh must stop at exit 7 awaiting the signed package seal; rc={cp.returncode}\n{cp.stderr}")
        _expect("seal is not signed" in cp.stderr, "package.sh must say the seal needs signing")
        dist = os.path.join(src, "obj-openbook-linux-x64", "dist")
        arc = os.path.join(dist, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        seal = arc + ".packageseal.json"
        man = os.path.join(dist, "firefox-162.0.en-US.linux-x86_64.manifest.json")
        _expect(os.path.exists(seal), "package.sh must write the package seal")
        _expect(not os.path.exists(man), "no release manifest may exist before the seal is signed")
        gh = os.path.join(src, ".gnupg")
        env = {**os.environ, "GNUPGHOME": gh,
               "OPENBOOK_PROVENANCE_PUBKEY": _read_fpr(gh),
               "OPENBOOK_PROVENANCE_KEYRING": os.path.join(src, "approved-keys.gpg")}
        subprocess.run(["gpg", "--batch", "--yes", "--armor", "--detach-sign", "-o", seal + ".asc", seal],
                       env=env, capture_output=True, check=True)
        prov = os.path.join(dist, "bin", "openbook-build-provenance.json")
        r = subprocess.run([sys.executable, "-I", str(ROOT / "build" / "scripts" / "package_manifest.py"),
                            "--archive", arc, "--target", "linux-x64", "--format", "tar.xz",
                            "--version", "162.0-1", "--upstream-version", "162.0",
                            "--build-provenance", prov, "--package-seal", seal,
                            "--release", "--out", man], capture_output=True, text=True, env=env)
        _expect(r.returncode == 0, f"release manifest must be produced from a signed seal; rc={r.returncode}\n{r.stderr[-1500:]}")
        if os.path.exists(man):
            m = json.loads(Path(man).read_text())
            _expect(m["version"] == "162.0-1", "manifest carries OpenBook version")
            _expect(m["content_sha256"] and len(m["content_sha256"]) == 64, "manifest carries content hash")
            _expect(m["build_provenance"]["verified"] is True and m["build_provenance"]["package_sealed"] is True,
                    "release manifest must record an authenticated, sealed package")


def _read_fpr(gnupghome: str) -> str:
    r = subprocess.run(["gpg", "--list-keys", "--with-colons"], env={**os.environ, "GNUPGHOME": gnupghome},
                       capture_output=True, text=True)
    return next((ln.split(":")[9] for ln in r.stdout.splitlines() if ln.startswith("fpr:")), "")


def test_e2e_package_sh_unsigned_attestation_refused() -> None:
    # T5-01: an UNSIGNED attestation (no approved key) must NOT yield a release —
    # package.sh refuses and points at signing. Do NOT set OPENBOOK_PROVENANCE_PUBKEY.
    with tempfile.TemporaryDirectory() as d:
        src = _make_fake_source(d, [("firefox-162.0.en-US.linux-x86_64.tar.xz", "xz")])
        # emit the attestation but do NOT sign / authenticate it
        _emit_and_sign(src)
        env = os.environ.copy()
        env["OPENBOOK_SOURCE_REVISION"] = "testrev0000"
        env.pop("OPENBOOK_PROVENANCE_PUBKEY", None)
        cp = subprocess.run(["bash", str(ROOT / "build" / "scripts" / "package.sh"),
                             "--source", src, "--target", "linux-x64", "--format", "tar.xz"],
                            capture_output=True, text=True, env=env)
        _expect(cp.returncode != 0, "release with an UNSIGNED attestation must be REFUSED (T5-01)")
        _expect("attestation" in cp.stderr.lower() or "signed" in cp.stderr.lower(),
                "failure must point at the missing authenticated attestation")


def test_e2e_package_sh_gzip_renamed_rejected() -> None:
    with tempfile.TemporaryDirectory() as d:
        src = _make_fake_source(d, [("firefox-162.0.en-US.linux-x86_64.tar.xz", "gzip")])
        cp = _run_package_sh(src)
        _expect(cp.returncode != 0, "package.sh must FAIL on a gzip stream renamed .tar.xz")


def test_e2e_package_sh_ambiguous_output_rejected() -> None:
    with tempfile.TemporaryDirectory() as d:
        src = _make_fake_source(d, [
            ("firefox-162.0.en-US.linux-x86_64.tar.xz", "xz"),
            ("firefox-162.0.de.linux-x86_64.tar.xz", "xz"),
        ])
        cp = _run_package_sh(src)
        _expect(cp.returncode != 0, "package.sh must FAIL on ambiguous (multiple fresh) output")


# --- red-team regressions (workflow-confirmed bypasses) ----------------------
def test_required_file_symlink_rejected() -> None:
    # #4: a required file that is a SYMLINK escaping the tree must NOT satisfy
    # the identity gate (type confusion).
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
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
    # #5: name token 162.0.5 must not pass for upstream 162.0.
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.5.en-US.linux-x86_64.tar.xz")
        out = os.path.join(d, "m.json")
        build_inert_archive(arc, app_version="162.0")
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
        arc = os.path.join(d, "firefox-162.0.en-US.macos.tar.xz")
        out = os.path.join(d, "m.json")
        build_inert_archive(arc)
        rc = pm.main(["--archive", arc, "--target", "macos-universal", "--format", "tar.xz",
                      "--version", "162.0-1", "--upstream-version", "162.0", "--out", out, "--release", "--source-revision", "testrev0000",
                      *auth_args(arc, write_provenance(out + ".prov.json", arc))])
        _expect(rc == 0, f"macos-universal artifact named 'macos' must PASS, got rc={rc}")


def test_decoy_application_ini_rejected() -> None:
    # #8: a second application.ini with a wrong version must not be picked.
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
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
            bad = APP_INI.replace(b"162.0", b"145.0.2")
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
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        with open(arc, "wb") as o:
            o.write(open(good, "rb").read()); o.write(open(extra, "rb").read())
        out = os.path.join(d, "m.json")
        rc = run_manifest(arc, out)
        _expect(rc == pm.EXIT_VIOLATION, f"multi-stream xz must be REJECTED, got rc={rc}")


# --- payload-identity regressions (T2-05/06 + T3-04/05/06/07/08) -------------
def _build_custom(path, *, top="firefox", binary=ELF_X86_64, binary_kind="file",
                  binary_mode=0o755, libxul_data=ELF_X86_64, app_ini=APP_INI,
                  cfg=HARDENED_CFG, loader=REAL_LOADER, policies=HARDENED_POLICIES,
                  xpis=None, ext_dir=bp.EXT_DIR):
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
        add(f"{top}/defaults/pref/autoconfig.js", loader)
        add(f"{top}/distribution", isdir=True); add(f"{top}/distribution/policies.json", policies)
        if xpis is not None:
            add(f"{top}/{ext_dir}", isdir=True)
            for addon, data in xpis:
                add(f"{top}/{ext_dir}/{addon}.xpi", data)


def _reject_custom(**kw) -> bool:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        _build_custom(arc, **kw)
        return run_manifest(arc, os.path.join(d, "m.json")) == pm.EXIT_VIOLATION


SCOPE = str(ROOT / "release" / "scope-manifest.json")


def _run_scoped(arc: str, out: str) -> int:
    prov = write_provenance(out + ".prov.json", arc)
    return pm.main(["--archive", arc, "--target", "linux-x64", "--format", "tar.xz",
                    "--version", "162.0-1", "--upstream-version", "162.0",
                    "--scope-manifest", SCOPE, "--out", out, "--release",
                    "--source-revision", "testrev0000", *auth_args(arc, prov)])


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
    wrong = b"[App]\nVendor=OpenBook\nName=OpenBook\nVersion=162.0\nID={dead}\nBuildID=20260904000000\n"
    _expect(_reject_custom(app_ini=wrong), "wrong application ID must be REJECTED (T3-04)")


def test_t3_bad_build_id_rejected() -> None:
    wrong = (b"[App]\nVendor=OpenBook\nName=OpenBook\nVersion=162.0\n"
             b"ID={ec8030f7-c20a-464f-9b0e-13a3a9e97384}\nBuildID=nonsense\n")
    _expect(_reject_custom(app_ini=wrong), "non-14-digit BuildID must be REJECTED (T3-04)")


def test_t3_comment_only_cfg_rejected() -> None:
    _expect(_reject_custom(cfg=b"// placeholder\n"), "comment-only openbook.cfg must be REJECTED (T3-04)")


def test_t3_empty_policies_rejected() -> None:
    _expect(_reject_custom(policies=b"{}\n"), "empty policies.json must be REJECTED (T3-04)")


def test_t3_openbook_root_accepted() -> None:
    # T3-05: a brand-consistent 'openbook/' root must NOT be mistaken for the
    # 'openbook/openbook' executable.
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "openbook-162.0.en-US.linux-x86_64.tar.xz")
        build_inert_archive(arc, top="openbook")
        rc = run_manifest(arc, os.path.join(d, "m.json"))
        _expect(rc == 0, f"openbook/ root layout must PASS, got rc={rc}")


def test_t3_wrong_build_suffix_rejected() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "openbook-162.0-999.en-US.linux-x86_64.tar.xz")
        build_inert_archive(arc, top="openbook")
        rc = run_manifest(arc, os.path.join(d, "m.json"))  # --version 162.0-1
        _expect(rc == pm.EXIT_VIOLATION, f"OpenBook build 162.0-999 must be REJECTED, got rc={rc}")


def test_t3_release_requires_provenance() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        build_inert_archive(arc)
        rc = pm.main(["--archive", arc, "--target", "linux-x64", "--format", "tar.xz",
                      "--version", "162.0-1", "--upstream-version", "162.0",
                      "--out", os.path.join(d, "m.json"), "--release"])  # no --source-revision
        _expect(rc == pm.EXIT_VIOLATION, "release manifest without provenance must be REJECTED (T3-07)")


def test_t3_scoped_valid_accepted() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        build_inert_archive(arc)
        _expect(_run_scoped(arc, os.path.join(d, "m.json")) == 0, "valid scoped archive must PASS")


def test_t3_scoped_invalid_xpi_rejected() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        _build_custom(arc, xpis=[("proxy-manager@openbook.browser", b"not a zip"),
                                 ("ai-sidebar@openbook.browser", make_xpi("ai-sidebar@openbook.browser"))])
        _expect(_run_scoped(arc, os.path.join(d, "m.json")) == pm.EXIT_VIOLATION,
                "a 14-byte non-ZIP XPI must be REJECTED under scope (T3-04)")


def test_t3_scoped_missing_included_rejected() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        _build_custom(arc, xpis=[("ai-sidebar@openbook.browser", make_xpi("ai-sidebar@openbook.browser"))])
        _expect(_run_scoped(arc, os.path.join(d, "m.json")) == pm.EXIT_VIOLATION,
                "missing included proxy-manager XPI must be REJECTED (T3-08)")


def test_t3_scoped_excluded_present_rejected() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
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


_ID_BUILD = b"ID={ec8030f7-c20a-464f-9b0e-13a3a9e97384}\nBuildID=20260904000000\n"


def test_wrong_app_name_rejected() -> None:
    wrong = b"[App]\nVendor=OpenBook\nName=Firefox\nVersion=162.0\n" + _ID_BUILD
    _expect(_reject_custom(app_ini=wrong), "wrong application Name must be REJECTED")


def test_wrong_app_vendor_rejected() -> None:
    wrong = b"[App]\nVendor=Mozilla\nName=OpenBook\nVersion=162.0\n" + _ID_BUILD
    _expect(_reject_custom(app_ini=wrong), "wrong application Vendor must be REJECTED")


def test_linux_i686_name_rejected() -> None:
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-i686.tar.xz")
        build_inert_archive(arc)  # valid payload, but 32-bit-arch NAME for a linux-x64 target
        _expect(run_manifest(arc, os.path.join(d, "m.json")) == pm.EXIT_VIOLATION,
                "linux-i686 name must be REJECTED for target linux-x64")


# --- OBT4 payload-identity regressions ---------------------------------------
def test_obt4_64byte_elf_stub_rejected() -> None:
    # OBT4-01: 64 well-formed ELF header bytes with zero program headers is the
    # exact bypass the auditor promoted. It must be REJECTED (no loadable image).
    _expect(_reject_custom(binary=ELF_STUB_64), "64-byte ELF-looking stub must be REJECTED (OBT4-01)")
    _expect(_reject_custom(libxul_data=ELF_STUB_64), "64-byte ELF-looking libxul stub must be REJECTED (OBT4-01)")


def test_obt4_release_requires_build_provenance() -> None:
    # OBT4-01: a release manifest with a source revision but NO build-provenance
    # cannot bind the shipped bytes to a verified build — refuse it.
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        build_inert_archive(arc)
        rc = run_manifest(arc, os.path.join(d, "m.json"), provenance=False)
        _expect(rc == pm.EXIT_VIOLATION, f"release without --build-provenance must be REJECTED (OBT4-01), got rc={rc}")


def test_obt4_binary_not_matching_provenance_rejected() -> None:
    # OBT4-01: a structurally-valid but UNRELATED ELF (models a renamed
    # /usr/bin/true) whose bytes do not match the recorded build must be
    # REJECTED — structural validity is not identity.
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        # ship a DIFFERENT valid ELF than the canonical one the attestation records
        _build_custom(arc, binary=_valid_elf(e_type=2, e_entry=0x4444))
        prov = write_provenance(os.path.join(d, "prov.json"), arc)  # records shipped bytes...
        # ...then tamper the recorded openbook hash so the shipped binary no longer
        # matches the attestation (models a renamed /usr/bin/true vs the real build).
        pj = json.loads(Path(prov).read_text())
        pj["artifacts"]["openbook"]["sha256"] = hashlib.sha256(b"a-different-approved-build").hexdigest()
        Path(prov).write_text(json.dumps(pj))
        # The attestation describes the APPROVED build: a different sha256 AND a
        # different build-id. Tampering the hash alone no longer models this,
        # because the packager strips the launcher and therefore binds it by
        # build-id — see the OB6-02 cases below.
        pj["artifacts"]["openbook"]["gnu_build_id"] = "bb" * 20
        Path(prov).write_text(json.dumps(pj))
        rc = pm.main(["--archive", arc, "--target", "linux-x64", "--format", "tar.xz",
                      "--version", "162.0-1", "--upstream-version", "162.0",
                      "--out", os.path.join(d, "m.json"), "--release",
                      "--source-revision", "testrev0000", *auth_args(arc, prov)])
        _expect(rc == pm.EXIT_VIOLATION, f"binary not matching build-provenance must be REJECTED (OBT4-01), got rc={rc}")


def _prov_for_unstripped(d: str, arc: str, unstripped: dict) -> str:
    """Attestation describing the UNSTRIPPED build outputs for `arc`.

    Models the real pipeline: build_provenance.py seals <objdir>/dist/bin BEFORE
    `mach package` strips the launcher and libxul.so, so the attestation records
    larger files with different hashes but the SAME build-ids.
    """
    prov = write_provenance(os.path.join(d, "prov.json"), arc)
    pj = json.loads(Path(prov).read_text())
    for rel, data in unstripped.items():
        pj["artifacts"][rel] = {"sha256": hashlib.sha256(data).hexdigest(),
                                "size": len(data), "role": "x",
                                "gnu_build_id": bp.elf_build_id(data)}
    Path(prov).write_text(json.dumps(pj))
    return prov


def _run_with_prov(d: str, arc: str, prov: str) -> int:
    return pm.main(["--archive", arc, "--target", "linux-x64", "--format", "tar.xz",
                    "--version", "162.0-1", "--upstream-version", "162.0",
                    "--out", os.path.join(d, "m.json"), "--release",
                    "--source-revision", "testrev0000", *auth_args(arc, prov)])


def test_ob602_stripped_binary_is_accepted_by_build_id() -> None:
    # OB6-02: THE case the build-id binding exists to allow. The shipped launcher
    # and libxul.so are the attested ones with their debug bytes removed: sha256
    # and size both differ, the build-id does not. This must PASS — if it does
    # not, the packager cannot certify a correctly packaged browser at all.
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        _build_custom(arc)  # ships the stripped (no-padding) fixture
        unstripped = {"openbook": _valid_elf(debug_padding=4096),
                      pm.GECKO_RUNTIME_FILE: _valid_elf(debug_padding=8192)}
        shipped_sha = hashlib.sha256(ELF_X86_64).hexdigest()
        _expect(hashlib.sha256(unstripped["openbook"]).hexdigest() != shipped_sha,
                "fixture sanity: the unstripped attested binary must differ from the shipped one")
        _expect(bp.elf_build_id(unstripped["openbook"]) == bp.elf_build_id(ELF_X86_64),
                "fixture sanity: stripping must preserve the build-id")
        rc = _run_with_prov(d, arc, _prov_for_unstripped(d, arc, unstripped))
        _expect(rc == 0, f"a stripped-but-attested binary must be ACCEPTED (OB6-02), got rc={rc}")


def test_ob602_shipped_binary_without_build_id_rejected() -> None:
    # A foreign ELF carrying no note at all must not pass by having nothing to
    # compare. Absence is never consent.
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        _build_custom(arc, binary=_valid_elf(e_type=2, e_entry=0x4444, build_id=None))
        unstripped = {"openbook": _valid_elf(debug_padding=4096)}
        rc = _run_with_prov(d, arc, _prov_for_unstripped(d, arc, unstripped))
        _expect(rc == pm.EXIT_VIOLATION,
                f"a shipped binary with NO build-id must be REJECTED (OB6-02), got rc={rc}")


def test_ob602_attestation_without_build_id_rejected() -> None:
    # An attestation from a build_provenance.py that does not record build-ids
    # cannot bind a stripped member to anything. Refuse rather than exempt it —
    # exempting it was the original defect.
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        _build_custom(arc)
        prov = write_provenance(os.path.join(d, "prov.json"), arc)
        pj = json.loads(Path(prov).read_text())
        for rel in ("openbook", pm.GECKO_RUNTIME_FILE):
            pj["artifacts"][rel].pop("gnu_build_id", None)
        Path(prov).write_text(json.dumps(pj))
        rc = _run_with_prov(d, arc, prov)
        _expect(rc == pm.EXIT_VIOLATION,
                f"an attestation with no gnu_build_id for a stripped member must be REJECTED, got rc={rc}")


def test_ob602_libxul_swapped_rejected() -> None:
    # The Gecko runtime is where a swap would actually matter: it is the browser.
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        _build_custom(arc, libxul_data=_valid_elf(build_id="cd" * 20))
        unstripped = {pm.GECKO_RUNTIME_FILE: _valid_elf(debug_padding=8192)}
        rc = _run_with_prov(d, arc, _prov_for_unstripped(d, arc, unstripped))
        _expect(rc == pm.EXIT_VIOLATION,
                f"a libxul.so with a foreign build-id must be REJECTED (OB6-02), got rc={rc}")


def test_t5_release_requires_authenticated_attestation() -> None:
    # T5-01: hash-binding alone (an UNSIGNED attestation, no signature)
    # must NOT yield a release manifest — an unsigned record is developer-only.
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        build_inert_archive(arc)
        prov = write_provenance(os.path.join(d, "prov.json"), arc)
        rc = pm.main(["--archive", arc, "--target", "linux-x64", "--format", "tar.xz",
                      "--version", "162.0-1", "--upstream-version", "162.0",
                      "--out", os.path.join(d, "m.json"), "--release",
                      "--source-revision", "testrev0000", "--build-provenance", prov])  # no seal, no signature
        _expect(rc == pm.EXIT_VIOLATION, f"release with an UNAUTHENTICATED attestation must be REJECTED (T5-01), got rc={rc}")


def test_obt4_commented_out_cfg_rejected() -> None:
    # OBT4-02: hardening wrapped entirely in a block comment still "contains"
    # lockPref markers but is inert — must be REJECTED.
    commented = b"/*\n" + HARDENED_CFG + b"\n*/\n"
    _expect(_reject_custom(cfg=commented), "block-commented openbook.cfg must be REJECTED (OBT4-02)")


def test_obt4_comment_only_loader_rejected() -> None:
    # OBT4-02: a comment-only AutoConfig loader means openbook.cfg never loads.
    commented = b"// " + REAL_LOADER.replace(b"\n", b"\n// ")
    _expect(_reject_custom(loader=commented), "comment-only autoconfig.js loader must be REJECTED (OBT4-02)")
    _expect(_reject_custom(loader=b"// nothing here\n"), "empty/comment loader must be REJECTED (OBT4-02)")


def test_obt4_xpi_missing_mandatory_keys_rejected() -> None:
    # OBT4-02: an XPI with the right id but missing name/version is not valid.
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        _build_custom(arc, xpis=[
            ("proxy-manager@openbook.browser", make_xpi_missing_keys("proxy-manager@openbook.browser")),
            ("ai-sidebar@openbook.browser", make_xpi("ai-sidebar@openbook.browser"))])
        _expect(_run_scoped(arc, os.path.join(d, "m.json")) == pm.EXIT_VIOLATION,
                "XPI missing mandatory name/version must be REJECTED (OBT4-02)")


def test_obt4_manifest_only_xpi_rejected() -> None:
    # OBT4-02: a ZIP with only manifest.json (no code) is not a functioning ext.
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        _build_custom(arc, xpis=[
            ("proxy-manager@openbook.browser", make_manifest_only_xpi("proxy-manager@openbook.browser")),
            ("ai-sidebar@openbook.browser", make_xpi("ai-sidebar@openbook.browser"))])
        _expect(_run_scoped(arc, os.path.join(d, "m.json")) == pm.EXIT_VIOLATION,
                "manifest-only XPI (no code) must be REJECTED (OBT4-02)")


def test_obt4_included_xpi_wrong_location_rejected() -> None:
    # OBT4-04: a required XPI moved out of the canonical app-scope dir (e.g. into
    # unused-xpis/) must NOT satisfy scope.
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        _build_custom(arc, ext_dir="unused-xpis", xpis=[
            ("proxy-manager@openbook.browser", make_xpi("proxy-manager@openbook.browser")),
            ("ai-sidebar@openbook.browser", make_xpi("ai-sidebar@openbook.browser"))])
        _expect(_run_scoped(arc, os.path.join(d, "m.json")) == pm.EXIT_VIOLATION,
                "included XPI outside the canonical app-scope extension dir must be REJECTED (OBT4-04)")


def test_obt4_banned_native_in_tar_rejected() -> None:
    # OBT4-04: an EXCLUDED native-host artifact anywhere in the tar must be rejected.
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        with tarfile.open(arc, "w:xz") as tf:
            def add(name, data=b"x", mode=0o644, isdir=False):
                ti = tarfile.TarInfo(name); ti.uid = ti.gid = 0
                if isdir:
                    ti.type = tarfile.DIRTYPE; ti.mode = 0o755; tf.addfile(ti)
                else:
                    ti.type = tarfile.REGTYPE; ti.mode = mode; ti.size = len(data); tf.addfile(ti, io.BytesIO(data))
            add("firefox", isdir=True)
            add("firefox/application.ini", APP_INI)
            add("firefox/openbook", ELF_X86_64, mode=0o755)
            add("firefox/libxul.so", ELF_X86_64)
            add("firefox/openbook.cfg", HARDENED_CFG)
            add("firefox/defaults", isdir=True); add("firefox/defaults/pref", isdir=True)
            add("firefox/defaults/pref/autoconfig.js", REAL_LOADER)
            add("firefox/distribution", isdir=True)
            add("firefox/distribution/policies.json", HARDENED_POLICIES)
            # the excluded native host smuggled in, buried in a subdir
            add("firefox/lib", isdir=True)
            add("firefox/lib/openbook-vault-host", ELF_X86_64, mode=0o755)
        _expect(run_manifest(arc, os.path.join(d, "m.json")) == pm.EXIT_VIOLATION,
                "excluded native-host artifact in the tar must be REJECTED (OBT4-04)")


def test_obt4_root_owned_non_world_executable_rejected() -> None:
    # OBT4-05: a root-owned 0744 binary carries an exec bit but an ordinary user
    # cannot run it — must be REJECTED for a shared consumer install.
    _expect(_reject_custom(binary_mode=0o744), "root-owned 0744 (no world-exec) binary must be REJECTED (OBT4-05)")
    _expect(_reject_custom(binary_mode=0o700), "0700 (owner-only) binary must be REJECTED (OBT4-05)")


# --- package seal: the shipped archive is bound member for member (finding 3) -------
def _seal_release(d: str, arc: str, *, prov_edit=None, **auth_kw) -> int:
    prov = write_provenance(os.path.join(d, "prov.json"), arc)
    if prov_edit:
        pj = json.loads(Path(prov).read_text()); prov_edit(pj); Path(prov).write_text(json.dumps(pj))
    return pm.main(["--archive", arc, "--target", "linux-x64", "--format", "tar.xz",
                    "--version", "162.0-1", "--upstream-version", "162.0",
                    "--out", os.path.join(d, "m.json"), "--release",
                    *auth_args(arc, prov, **auth_kw)])


def _repacked(d: str, *, extra=(), binary=ELF_X86_64, libxul=ELF_X86_64) -> tuple[str, str]:
    """(honest archive, tampered archive): the tamper keeps every attested
    identity (same GNU build-id) but changes bytes or adds members."""
    good = os.path.join(d, "good", "firefox-162.0.en-US.linux-x86_64.tar.xz")
    os.makedirs(os.path.dirname(good))
    _build_custom(good, xpis=[(a, make_xpi(a)) for a in INCLUDED_ADDONS])
    bad = os.path.join(d, "bad", "firefox-162.0.en-US.linux-x86_64.tar.xz")
    os.makedirs(os.path.dirname(bad))
    _build_custom(bad, binary=binary, libxul_data=libxul, xpis=[(a, make_xpi(a)) for a in INCLUDED_ADDONS])
    if extra:
        with tarfile.open(bad, "r:xz") as src:
            members = [(m, src.extractfile(m).read() if m.isreg() else None) for m in src.getmembers()]
        with tarfile.open(bad, "w:xz") as dst:
            for m, data in members:
                dst.addfile(m, io.BytesIO(data) if data is not None else None)
            for name, data, mode in extra:
                ti = tarfile.TarInfo(name); ti.uid = ti.gid = 0; ti.mode = mode; ti.size = len(data)
                dst.addfile(ti, io.BytesIO(data))
    return good, bad


def test_seal_positive_control() -> None:
    with tempfile.TemporaryDirectory() as d:
        good, _ = _repacked(d)
        _expect(_seal_release(d, good) == 0, "an honestly sealed and signed archive must PASS")


def test_seal_same_build_id_different_bytes_rejected() -> None:
    # The review's headline defect: a repack whose launcher / libxul carry the SAME
    # GNU build-id but different code used to pass because only the build-id bound them.
    with tempfile.TemporaryDirectory() as d:
        good, bad = _repacked(d, binary=ELF_X86_64 + b"\x90" * 64, libxul=ELF_X86_64 + b"\xcc" * 64)
        prov = write_provenance(os.path.join(d, "prov.json"), good)
        args = auth_args(good, prov)  # seal + signatures describe the HONEST archive
        _expect(bp.elf_build_id(ELF_X86_64 + b"\x90" * 64) == bp.elf_build_id(ELF_X86_64),
                "fixture sanity: the tampered binary keeps the attested build-id")
        rc = pm.main(["--archive", bad, "--target", "linux-x64", "--format", "tar.xz",
                      "--version", "162.0-1", "--upstream-version", "162.0",
                      "--out", os.path.join(d, "m.json"), "--release", *args])
        _expect(rc == pm.EXIT_VIOLATION, f"same-build-id repack must be REJECTED by the package seal, got rc={rc}")


def test_seal_extra_members_rejected() -> None:
    for name, data, mode in [
        ("firefox/omni.ja", b"PK evil", 0o644),
        ("firefox/libnss3.so", ELF_X86_64, 0o755),
        ("firefox/defaults/pref/zzz-evil.js", b'pref("a.b", 1);', 0o644),
        ("firefox/evil-helper", b"#!/bin/sh\n", 0o755),
    ]:
        with tempfile.TemporaryDirectory() as d:
            good, bad = _repacked(d, extra=[(name, data, mode)])
            prov = write_provenance(os.path.join(d, "prov.json"), good)
            args = auth_args(good, prov)
            rc = pm.main(["--archive", bad, "--target", "linux-x64", "--format", "tar.xz",
                          "--version", "162.0-1", "--upstream-version", "162.0",
                          "--out", os.path.join(d, "m.json"), "--release", *args])
            _expect(rc == pm.EXIT_VIOLATION, f"extra member {name} must be REJECTED by the package seal, got rc={rc}")


def test_seal_unsigned_rejected() -> None:
    with tempfile.TemporaryDirectory() as d:
        good, _ = _repacked(d)
        _expect(_seal_release(d, good, sign_seal=False) == pm.EXIT_VIOLATION, "an UNSIGNED package seal must be REJECTED")
    with tempfile.TemporaryDirectory() as d:
        good, _ = _repacked(d)
        _expect(_seal_release(d, good, sign_prov=False) == pm.EXIT_VIOLATION, "an UNSIGNED attestation must be REJECTED")


def test_seal_pinned_to_other_attestation_rejected() -> None:
    with tempfile.TemporaryDirectory() as d:
        good, _ = _repacked(d)
        prov = write_provenance(os.path.join(d, "prov.json"), good)
        args = auth_args(good, prov)
        pj = json.loads(Path(prov).read_text()); pj["source_revision"] = "otherrev000"; Path(prov).write_text(json.dumps(pj))
        sign_file(prov)  # a validly signed but DIFFERENT attestation than the seal was cut from
        rc = pm.main(["--archive", good, "--target", "linux-x64", "--format", "tar.xz",
                      "--version", "162.0-1", "--upstream-version", "162.0",
                      "--out", os.path.join(d, "m.json"), "--release", *args])
        _expect(rc == pm.EXIT_VIOLATION, f"a seal cut from a different attestation must be REJECTED, got rc={rc}")


def test_seal_source_revision_contradiction_rejected() -> None:
    with tempfile.TemporaryDirectory() as d:
        good, _ = _repacked(d)
        prov = write_provenance(os.path.join(d, "prov.json"), good)
        rc = pm.main(["--archive", good, "--target", "linux-x64", "--format", "tar.xz",
                      "--version", "162.0-1", "--upstream-version", "162.0",
                      "--out", os.path.join(d, "m.json"), "--release",
                      "--source-revision", "deadbeef0000", *auth_args(good, prov)])
        _expect(rc == pm.EXIT_VIOLATION, f"--source-revision contradicting the attestation must be REJECTED, got rc={rc}")


def test_seal_derives_revision_from_attestation() -> None:
    with tempfile.TemporaryDirectory() as d:
        good, _ = _repacked(d)
        _expect(_seal_release(d, good) == 0, "release without --source-revision must derive it from the attestation")
        m = json.loads(Path(d, "m.json").read_text())
        _expect(m["source_revision"] == "testrev0000" and m["build_provenance"]["package_sealed"] is True,
                "manifest revision comes from the verified attestation and records the seal")


def test_xpi_wrong_gecko_id_rejected() -> None:
    # Review angle 8 survivor: a structurally valid XPI whose gecko id is not the one
    # its file name and the scope manifest promise must never ship as that add-on.
    for victim in INCLUDED_ADDONS:
        with tempfile.TemporaryDirectory() as d:
            arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
            _build_custom(arc, xpis=[(a, make_xpi("evil@example.invalid" if a == victim else a))
                                     for a in INCLUDED_ADDONS])
            rc = _run_scoped(arc, os.path.join(d, "m.json"))
            _expect(rc == pm.EXIT_VIOLATION, f"{victim}.xpi declaring a foreign gecko id must be REJECTED, got rc={rc}")
    with tempfile.TemporaryDirectory() as d:
        arc = os.path.join(d, "firefox-162.0.en-US.linux-x86_64.tar.xz")
        _build_custom(arc, xpis=[(a, make_xpi(a)) for a in INCLUDED_ADDONS])
        _expect(_run_scoped(arc, os.path.join(d, "m.json")) == 0, "control: correct gecko ids must PASS the same scoped release")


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
