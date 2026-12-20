#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook Browser — package identity validation + provenance manifest (R4-03).
#
# The previous package.sh checked only that the produced filename *contained* a
# platform substring, then wrote a manifest with a shell heredoc (no JSON
# escaping). That let through: a wrong-version archive, a gzip stream renamed to
# .tar.xz (tar auto-detects, so it "verified"), a name containing BOTH win64 and
# linux-x86_64, and a filename with quotes/newlines that produced INVALID JSON.
#
# This validator instead:
#   * detects the REAL compression from magic bytes (not the extension),
#   * enforces an EXACT expected-artifact contract on the name (arch marker
#     present, no competing platform marker, expected upstream version present,
#     no foreign version token),
#   * reads archive metadata WITHOUT extracting to confirm the binary target
#     (application.ini Version) and the required privileged files, and
#   * emits the provenance manifest through json.dumps (correct escaping) and
#     re-parses it before success. Downstream/signing binds to content_sha256.
#
# Exit codes: 0 ok; 2 usage; 3 archive missing/unreadable; 6 identity/content
# violation (matches package.sh's "packaging step failed" code).
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tarfile
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from verify_release_permissions import xz_multistream_reason  # noqa: E402
import build_provenance as bp  # noqa: E402

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_MISSING = 3
EXIT_VIOLATION = 6

# The FULL set of naming markers each target legitimately uses, and the primary
# marker recorded in the manifest. The competing-marker check rejects a name
# that carries a marker belonging to a DIFFERENT target — but must NOT flag a
# same-target synonym (e.g. a macOS artifact named "...macos..."/"...darwin..."
# is fine; R4-03 red-team finding #7).
TARGET_MARKERS = {
    # linux-x64 is 64-bit x86 ONLY: linux-i686 (32-bit) is a DIFFERENT arch and
    # must be rejected for this target (T2-05).
    "linux-x64": {"linux-x86_64", "linux64"},
    "linux-i686": {"linux-i686", "linux32"},
    "win-x64": {"win64"},
    "win-x86": {"win32"},
    "macos-universal": {"mac", "macos", "darwin", "osx"},
}
ARCH_MARKERS = {  # primary marker recorded in the manifest
    "linux-x64": "linux-x86_64",
    "win-x64": "win64",
    "macos-universal": "mac",
}

# The branded product identity baked into application.ini (branding/openbook/
# mozconfig --with-app-basename / patches/branding/0003 MOZ_APP_VENDOR).
EXPECTED_APP_NAME = "OpenBook"
EXPECTED_APP_VENDOR = "OpenBook"
# MOZ_APP_ID deliberately stays Firefox's application ID (ADR-0025): Remote
# Settings blocklists, GMP and search metadata are filtered by application ID,
# and a private ID would silently switch those security services off. Product
# identity is asserted through Vendor/Name (OpenBook) + the sealed inventory.
EXPECTED_APP_ID = "{ec8030f7-c20a-464f-9b0e-13a3a9e97384}"
# The Gecko runtime shared library that a real Firefox/OpenBook build ships.
GECKO_RUNTIME_FILE = "libxul.so"
# The branded main executable (MOZ_APP_NAME).
APP_BINARY = "openbook"
# A real ELF64 header is 64 bytes; a 20-byte "ELF-looking" object is not a
# browser (T3-04). But 64 well-formed header bytes are ALSO not a browser
# (OBT4-01): the auditor promoted a 64-byte ELF-looking header with zero program
# headers and no entry point. elf_reason() therefore validates the ELF STRUCTURE
# over the WHOLE file (program-header table present and in-bounds, entry point
# for executables), not just the identifying header bytes. This is defense in
# depth; the actual product-identity anchor is the build-provenance hash match
# (build_provenance.py), which is what distinguishes the real build from any
# other structurally-valid ELF (a renamed /usr/bin/true).
ELF64_HEADER_LEN = 64
# Shipped extensions live at this canonical per-distribution install location; a
# required XPI at any OTHER path (e.g. unused-xpis/) does NOT satisfy scope
# (OBT4-04).
def _scope_extension_dir(default: str = "browser/extensions") -> str:
    """The application add-on directory, from release/scope-manifest.json
    (preview.install_root.extension_dir) — ONE source of truth shared with the
    packaging patch, build.sh and the scope gates. Runtime-verified as
    <install>/browser/extensions (XRE_ADDON_APP_DIR is the XUL app directory)."""
    try:
        import json as _json
        _scope = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..",
                               "release", "scope-manifest.json")
        with open(_scope, encoding="utf-8") as fh:
            return (_json.load(fh)["preview"]["install_root"].get("extension_dir") or default)
    except Exception:
        return default


EXT_DIR = _scope_extension_dir()
# Native-host artifacts that must NEVER appear in the preview payload (OBT4-04).
BANNED_NATIVE = {
    "openbook-vault-host", "openbook-vpn-helper",
    "org.openbook.vault_host.json", "org.openbook.vpn_helper.json",
}
BUILD_ID_RE = re.compile(r"^\d{14}$")


def elf_reason(data: bytes, *, allow_exec: bool = True, allow_dyn: bool = True) -> str | None:
    """Return a rejection reason if `data` (the COMPLETE file bytes) is not a
    structurally-valid ELF64 x86-64 loadable image, else None.

    Beyond the identifying header (magic / class / endianness / machine / type)
    this parses the ELF header fields and requires a real, in-bounds program
    header table and — for an executable — a non-null entry point. A 64-byte
    "ELF-looking" stub has e_phnum==0 / e_phoff==0 and is rejected here (OBT4-01),
    as is any file whose PH/SH tables claim to extend past its end."""
    if len(data) < ELF64_HEADER_LEN:
        return "truncated ELF header (<64 bytes)"
    if data[:4] != b"\x7fELF":
        return "not an ELF image (bad magic)"
    if data[4] != 2 or data[5] != 1:
        return "not a 64-bit little-endian ELF"
    if int.from_bytes(data[18:20], "little") != 0x3E:
        return "not EM_X86_64 (wrong architecture)"
    e_type = int.from_bytes(data[16:18], "little")  # 2=EXEC, 3=DYN, 1=REL
    if e_type == 2 and not allow_exec:
        return "ET_EXEC not allowed here"
    if e_type == 3 and not allow_dyn:
        return "ET_DYN not allowed here"
    if e_type not in (2, 3):
        return "ELF is not an executable or shared object (ET_REL/other)"
    e_entry = int.from_bytes(data[24:32], "little")
    e_phoff = int.from_bytes(data[32:40], "little")
    e_shoff = int.from_bytes(data[40:48], "little")
    e_phentsize = int.from_bytes(data[54:56], "little")
    e_phnum = int.from_bytes(data[56:58], "little")
    e_shentsize = int.from_bytes(data[58:60], "little")
    e_shnum = int.from_bytes(data[60:62], "little")
    size = len(data)
    if e_phnum == 0 or e_phoff == 0:
        return "ELF has no program headers — not a loadable image (inert stub)"
    if e_phentsize != 56:
        return f"ELF program-header entry size {e_phentsize} != 56 (corrupt/stub)"
    if e_phoff + e_phnum * e_phentsize > size:
        return "ELF program-header table extends past end of file (stub/truncated)"
    if e_shoff and (e_shoff + e_shnum * e_shentsize > size):
        return "ELF section-header table extends past end of file (stub/truncated)"
    if e_type == 2 and e_entry == 0:
        return "ET_EXEC has a null entry point (not a runnable executable)"
    return None


def is_elf_x86_64(header: bytes, *, allow_exec: bool = True, allow_dyn: bool = True) -> bool:
    """Back-compat header-only predicate (magic/class/machine/type). Prefer
    elf_reason() with the FULL file bytes for the structural checks."""
    return (len(header) >= ELF64_HEADER_LEN and header[:4] == b"\x7fELF"
            and header[4] == 2 and header[5] == 1
            and int.from_bytes(header[18:20], "little") == 0x3E
            and ((int.from_bytes(header[16:18], "little") == 2 and allow_exec)
                 or (int.from_bytes(header[16:18], "little") == 3 and allow_dyn)))


def _xpi_referenced_files(man: dict) -> set[str]:
    """The code/asset files a manifest declares as entry points. A real
    extension ships these; a manifest-only ZIP declares them but omits the
    files (OBT4-02)."""
    refs: set[str] = set()
    bg = man.get("background")
    if isinstance(bg, dict):
        for s in bg.get("scripts") or []:
            if isinstance(s, str):
                refs.add(s.lstrip("/"))
        sw = bg.get("service_worker")
        if isinstance(sw, str):
            refs.add(sw.lstrip("/"))
    for cs in man.get("content_scripts") or []:
        if isinstance(cs, dict):
            for key in ("js", "css"):
                for s in cs.get(key) or []:
                    if isinstance(s, str):
                        refs.add(s.lstrip("/"))
    return refs


def assert_xpi_bytes(data: bytes, addon_id: str) -> None:
    """A shipped extension must be a REAL, functioning WebExtension: a valid ZIP
    whose manifest declares the mandatory Mozilla keys (manifest_version, name,
    version) AND the expected add-on id, and which actually contains the code it
    declares. A ZIP carrying only a stub manifest with the right id is NOT a
    functioning extension (T3-04 / OBT4-02)."""
    import io
    import zipfile
    if data[:4] != b"PK\x03\x04":
        raise IdentityError(f"extension {addon_id}.xpi is not a ZIP (bad magic)")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = set(zf.namelist())
            if "manifest.json" not in names:
                raise IdentityError(f"extension {addon_id}.xpi has no manifest.json")
            man = json.loads(zf.read("manifest.json").decode("utf-8", "replace"))
    except (zipfile.BadZipFile, json.JSONDecodeError, OSError) as e:
        raise IdentityError(f"extension {addon_id}.xpi is not a valid XPI: {e}")
    if not isinstance(man, dict):
        raise IdentityError(f"extension {addon_id}.xpi manifest.json is not a JSON object")
    # Mandatory Mozilla manifest keys (OBT4-02).
    if man.get("manifest_version") not in (2, 3):
        raise IdentityError(f"extension {addon_id}.xpi manifest_version must be 2 or 3 (got {man.get('manifest_version')!r})")
    for key in ("name", "version"):
        v = man.get(key)
        if not isinstance(v, str) or not v.strip():
            raise IdentityError(f"extension {addon_id}.xpi manifest missing required '{key}'")
    got = (((man.get("browser_specific_settings") or man.get("applications") or {})
            .get("gecko") or {}).get("id"))
    if got != addon_id:
        raise IdentityError(f"extension XPI declares add-on id {got!r}, expected {addon_id!r}")
    # It must carry more than just the manifest, and every declared entry-point
    # file must actually be present — a manifest that references missing code is
    # not a shippable extension (OBT4-02).
    code_names = {n for n in names if not n.endswith("/") and n != "manifest.json"}
    if not code_names:
        raise IdentityError(f"extension {addon_id}.xpi contains only manifest.json (no code/assets)")
    referenced = _xpi_referenced_files(man)
    missing = sorted(r for r in referenced if r not in names)
    if missing:
        raise IdentityError(f"extension {addon_id}.xpi declares entry points that are absent from the package: {', '.join(missing)}")
    # Declared JS entry points must contain real code, not just comments — a
    # comment-only background script is not a functioning extension (T5-02).
    import io as _io
    import zipfile as _zipfile
    with _zipfile.ZipFile(_io.BytesIO(data)) as zf:
        for r in sorted(referenced):
            if r.endswith(".js"):
                body = zf.read(r).decode("utf-8", "replace")
                if not _strip_js_comments(body).strip():
                    raise IdentityError(f"extension {addon_id}.xpi entry point {r} is comment-only / empty (not functioning code)")


# --- comment stripping (defeats "wrap the hardening in a comment") -----------
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_LINE_COMMENT = re.compile(r"(?m)//.*$")


def _strip_js_comments(text: str) -> str:
    """Remove C-style block and // line comments. Not a full JS parser, but it
    defeats the OBT4-02 bypass where the entire hardening layer / loader is
    wrapped in a comment yet still 'contains' the marker substrings."""
    return _LINE_COMMENT.sub("", _BLOCK_COMMENT.sub("", text))


# A constant-false guard (`if (false) { ... }`, `if (0)`, `while (false)`) makes
# the enclosed statements dead — present in the file but never executed. It is
# the tester5 T5-02 bypass (hardening/loader wrapped in `if (false) {}`). No
# hardening file has a legitimate reason to gate its prefs on a constant false.
_DEAD_GUARD = re.compile(r"\b(?:if|while)\s*\(\s*(?:false|0|null|undefined|!\s*1|!\s*true)\s*\)")


def _reject_dead_code(active: str, what: str) -> None:
    if _DEAD_GUARD.search(active):
        raise IdentityError(f"{what} gates statements behind a constant-false guard (if(false)/while(0)) — the enclosed configuration is dead code and never executes (T5-02)")


# Minimal proof the hardening layer is REAL, not a comment-only / dead-code stub.
def assert_autoconfig_hardened(text: str) -> None:
    active = _strip_js_comments(text)
    _reject_dead_code(active, "openbook.cfg")
    if active.count("lockPref(") < 10 or "toolkit.telemetry.enabled" not in active \
            or "network.trr.uri" not in active:
        raise IdentityError("openbook.cfg is not the real hardening layer (comment-only / stub / too few active lockPref)")


def assert_autoconfig_loader(text: str) -> None:
    """defaults/pref/autoconfig.js must ACTIVELY register the AutoConfig loader,
    not merely mention it in a comment or a dead if(false) block — otherwise
    openbook.cfg never loads and 'hardening present' is a lie (OBT4-02/T5-02)."""
    active = _strip_js_comments(text)
    _reject_dead_code(active, "defaults/pref/autoconfig.js")
    if "general.config.filename" not in active or "general.config.obscure_value" not in active:
        raise IdentityError("defaults/pref/autoconfig.js does not register the AutoConfig loader (comment-only / stub) — openbook.cfg would never be read")


def assert_policies_hardened(text: str) -> None:
    try:
        pol = json.loads(text)
    except json.JSONDecodeError as e:
        raise IdentityError(f"policies.json is not valid JSON: {e}")
    p = pol.get("policies") if isinstance(pol, dict) else None
    if not isinstance(p, dict) or p.get("DisableTelemetry") is not True:
        raise IdentityError("policies.json is not the real enterprise policy (empty/stub)")


def _assert_ordinary_user_executable(mode: int, path: str) -> None:
    """The shipped browser binary must be launchable by an ORDINARY (non-root)
    user in a shared consumer install: world read + execute. A root-owned 0744
    (rwxr--r--) carries an exec bit but only root can run it — an ordinary user
    clicking the icon cannot (OBT4-05)."""
    if not (mode & 0o001):
        raise IdentityError(
            f"{path} is not executable by an ordinary user (mode={oct(mode)}) — "
            f"a shared consumer install must be world-executable; the user cannot launch it (OBT4-05)")
    if not (mode & 0o004):
        raise IdentityError(
            f"{path} is not readable by an ordinary user (mode={oct(mode)}) — cannot launch (OBT4-05)")

# magic bytes -> compression name
_MAGICS = [
    (b"\xfd7zXZ\x00", "xz"),
    (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"),
]
FORMAT_COMPRESSION = {"tar.xz": "xz", "tar.gz": "gzip", "tar.bz2": "bzip2"}

REQUIRED_FILES = ("openbook.cfg", "defaults/pref/autoconfig.js", "distribution/policies.json")
VERSION_TOKEN = re.compile(r"\d+\.\d+(?:\.\d+){0,2}")


class IdentityError(Exception):
    pass


def detect_compression(path: str) -> str:
    with open(path, "rb") as fh:
        head = fh.read(8)
    for magic, name in _MAGICS:
        if head.startswith(magic):
            return name
    return "unknown"


def _has_token(name: str, token: str) -> bool:
    # token surrounded by non-alphanumeric boundaries (so 156.0 does not match
    # inside 1156.0.01); '.' and '-' and '_' are separators in these names.
    return re.search(rf"(?<![0-9A-Za-z]){re.escape(token)}(?![0-9A-Za-z])", name) is not None


def validate_name(name: str, target: str, upstream_version: str, ob_version: str | None = None) -> None:
    # Strict charset: real mach-produced artifact names are [A-Za-z0-9._+-]. A
    # name with quotes/newlines/spaces/braces is not a legitimate artifact — and
    # rejecting it here is defense-in-depth on top of the JSON serializer (the
    # old heredoc manifest produced INVALID JSON for such names).
    if not re.fullmatch(r"[A-Za-z0-9._+-]+", name):
        raise IdentityError(
            f"archive name contains characters outside the allowed set [A-Za-z0-9._+-]: {name!r}"
        )
    if not name.endswith(".tar.xz"):
        raise IdentityError(f"archive name does not end with .tar.xz: {name!r}")
    my_markers = TARGET_MARKERS[target]
    # At least one of THIS target's markers must be present.
    if not any(_has_token(name, m) for m in my_markers):
        raise IdentityError(
            f"archive name lacks a platform marker for target {target} "
            f"(any of {sorted(my_markers)}): {name!r}"
        )
    # Reject a marker belonging to a DIFFERENT target (R4-03
    # package_ambiguous_platform_name) — but not a same-target synonym (#7).
    for other_target, markers in TARGET_MARKERS.items():
        if other_target == target:
            continue
        for tok in markers:
            if tok in my_markers:
                continue  # shared token — not a conflict
            if _has_token(name, tok):
                raise IdentityError(
                    f"archive name contains competing platform marker {tok!r} "
                    f"(belongs to target {other_target}, not {target}): {name!r}"
                )
    # Expected upstream version present (R4-03 package_wrong_version).
    if not _has_token(name, upstream_version):
        raise IdentityError(
            f"archive name does not contain expected upstream version {upstream_version!r}: {name!r}"
        )
    # No FOREIGN version token: every dotted-version token in the name must be
    # EXACTLY the upstream version. The old startswith/prefix allowance let a
    # 4th-component or wrong-patch token through (R4-03 red-team #5/#6).
    for m in VERSION_TOKEN.finditer(name):
        tok = m.group(0)
        if tok != upstream_version:
            raise IdentityError(
                f"archive name contains a foreign version token {tok!r} "
                f"(only the exact upstream {upstream_version!r} is allowed): {name!r}"
            )
    # OpenBook BUILD suffix (T3-07): if the name carries <upstream>-<N>, N must be
    # exactly this candidate's build number (e.g. 156.0-1, not 156.0-999).
    if ob_version:
        build_no = ob_version.rsplit("-", 1)[-1]
        for m in re.finditer(rf"(?<![0-9A-Za-z]){re.escape(upstream_version)}-(\d+)", name):
            if m.group(1) != build_no:
                raise IdentityError(
                    f"archive name has OpenBook build {upstream_version}-{m.group(1)} "
                    f"but this candidate is {ob_version}: {name!r}"
                )


def read_archive_identity(path: str, upstream_version: str, scope: dict | None = None,
                          *, build_prov: dict | None = None, ob_version: str | None = None,
                          package_inventory: dict | None = None,
                          provenance_path: str = "", build_root: str = "") -> dict:
    """Read metadata WITHOUT extracting; confirm the browser payload identity,
    runtime, hardening, permissions and scope. Same contract as verify_payload.py
    for an on-disk tree. When build_prov is given, the shipped openbook/libxul/
    application.ini bytes must hash-match the verified build (OBT4-01). Returns
    the content facts recorded in the manifest."""
    multi = xz_multistream_reason(path)
    if multi:
        raise IdentityError(multi)

    members: list[str] = []
    required_present: set[str] = set()
    tops: set[str] = set()
    app_ini_text: dict[str, str] = {}
    binary_data: bytes | None = None
    binary_mode = 0
    binary_nonreg = False
    libxul_data: bytes | None = None
    cfg_text: str | None = None
    loader_text: str | None = None
    policies_text: str | None = None
    cfg_raw: bytes = b""
    loader_raw: bytes = b""
    # The GRE omni.ja, kept so the AutoConfig loader can be read from inside it
    # when `mach package` has packed the loose defaults/pref/*.js away.
    omni_raw: bytes = b""
    app_omni_raw: bytes = b""   # browser/omni.ja
    policies_raw: bytes = b""
    app_ini_bytes: bytes = b""
    xpi_by_path: dict[str, bytes] = {}   # FULL rel path -> bytes (OBT4-04)
    xpi_seen: set[str] = set()           # every *.xpi basename present
    banned_present: list[str] = []       # excluded native artifacts anywhere (OBT4-04)
    try:
        with tarfile.open(path, mode="r:*") as tf:
            for ti in tf:
                nm = ti.name.lstrip("./").rstrip("/")
                if not nm:
                    continue
                members.append(nm)
                parts = nm.split("/")
                tops.add(parts[0])
                # rel is the path UNDER the single install root. The top-level
                # directory entry itself has rel "" — it must NOT be mistaken for
                # the <root>/openbook executable (T3-05).
                rel = "/".join(parts[1:])
                base = parts[-1]
                # An EXCLUDED native-host artifact must not appear anywhere in the
                # tree, whatever its path (OBT4-04). Basename match, like the
                # installed-tree validator.
                if base in BANNED_NATIVE:
                    banned_present.append(rel or nm)
                if rel in REQUIRED_FILES:
                    if ti.isreg():
                        required_present.add(rel)
                    else:
                        raise IdentityError(f"required file {rel!r} is not a regular file: {nm}")
                if rel == APP_BINARY:
                    if ti.isreg():
                        f = tf.extractfile(ti)
                        binary_data = f.read() if f is not None else b""
                        binary_mode = ti.mode & 0o7777
                    else:
                        binary_nonreg = True
                if rel == GECKO_RUNTIME_FILE and ti.isreg():
                    f = tf.extractfile(ti)
                    libxul_data = f.read() if f is not None else b""
                if rel == "openbook.cfg" and ti.isreg():
                    f = tf.extractfile(ti); cfg_raw = f.read() if f else b""; cfg_text = cfg_raw.decode("utf-8", "replace")
                if rel == "defaults/pref/autoconfig.js" and ti.isreg():
                    f = tf.extractfile(ti); loader_raw = f.read() if f else b""; loader_text = loader_raw.decode("utf-8", "replace")
                # `mach package` packs default pref files INTO the GRE omni.ja, so
                # a genuine Firefox package carries no loose
                # defaults/pref/autoconfig.js. Keep the archive member so the
                # loader can be read from inside it when the loose file is absent.
                if rel == "omni.ja" and ti.isreg():
                    f = tf.extractfile(ti); omni_raw = f.read() if f else b""
                if rel == "browser/omni.ja" and ti.isreg():
                    f = tf.extractfile(ti); app_omni_raw = f.read() if f else b""
                if rel == "distribution/policies.json" and ti.isreg():
                    f = tf.extractfile(ti); policies_raw = f.read() if f else b""; policies_text = policies_raw.decode("utf-8", "replace")
                # XPIs are indexed by FULL rel path — a required XPI moved out of
                # the canonical distribution/extensions/ dir must NOT satisfy scope
                # (OBT4-04). Basenames are still tracked for the excluded-ext check.
                if base.endswith(".xpi") and ti.isreg():
                    xpi_seen.add(base)
                    f = tf.extractfile(ti)
                    if f is not None:
                        xpi_by_path[rel] = f.read(8 << 20)
                if ti.isreg() and base == "application.ini":
                    f = tf.extractfile(ti)
                    if f is not None:
                        raw = f.read()
                        app_ini_text[nm] = raw[:65536].decode("utf-8", "replace")
                        if rel == "application.ini":
                            app_ini_bytes = raw
    except (tarfile.TarError, OSError, EOFError) as e:
        raise IdentityError(f"cannot read archive contents: {e}")

    if len(tops) != 1:
        raise IdentityError(f"archive must have exactly one top-level directory (found {sorted(tops)})")
    top = next(iter(tops))
    if banned_present:
        raise IdentityError(f"EXCLUDED native-host artifact present in archive: {', '.join(sorted(banned_present))}")

    # application.ini identity (canonical, no decoy).
    canonical = f"{top}/application.ini"
    extras = sorted(p for p in app_ini_text if p != canonical)
    if extras:
        raise IdentityError(f"unexpected extra application.ini present (possible decoy): {extras}")
    if canonical not in app_ini_text:
        raise IdentityError("no application.ini at the top-level app dir — not a browser payload.")
    ident = _parse_app_ini(app_ini_text[canonical])
    _assert_app_identity(ident, upstream_version)

    # Real, launchable, correctly-architected browser executable. elf_reason()
    # validates the WHOLE-file ELF structure (kills the 64-byte header stub).
    if binary_nonreg:
        raise IdentityError(f"{APP_BINARY} executable is not a regular file")
    if binary_data is None:
        raise IdentityError(f"no {top}/{APP_BINARY} executable — not a browser payload (inert/stub).")
    r = elf_reason(binary_data)
    if r:
        raise IdentityError(f"{APP_BINARY} is not a valid ELF x86-64 executable: {r}")
    _assert_ordinary_user_executable(binary_mode, f"{top}/{APP_BINARY}")

    # Gecko runtime must be a real, structurally-valid ELF shared object.
    if libxul_data is None:
        raise IdentityError(f"missing Gecko runtime {top}/{GECKO_RUNTIME_FILE} — not a functioning browser.")
    r = elf_reason(libxul_data, allow_exec=False)
    if r:
        raise IdentityError(f"{GECKO_RUNTIME_FILE} is not a valid ELF x86-64 shared object: {r}")

    # Hardening provenance: real cfg, an ACTIVE (non-commented) AutoConfig loader,
    # and a non-empty policy — none of them commented-out placeholders (OBT4-02).
    if cfg_text is None:
        raise IdentityError("openbook.cfg missing")
    assert_autoconfig_hardened(cfg_text)
    if loader_text is None and omni_raw:
        # Read it out of omni.ja. Verified against the real 156.0 package on
        # 2026-09-18: requiring a loose file rejected an otherwise correct
        # artifact. The loader is equally effective from inside omni.ja, and
        # omni.ja is covered by the same §11 permission and seal checks.
        try:
            import io as _io
            import zipfile as _zipfile
            with _zipfile.ZipFile(_io.BytesIO(omni_raw)) as _zf:
                loader_raw = _zf.read("defaults/pref/autoconfig.js")
                loader_text = loader_raw.decode("utf-8", "replace")
        except (KeyError, OSError, _zipfile.BadZipFile):
            loader_text = None
    if loader_text is None:
        raise IdentityError(
            "defaults/pref/autoconfig.js missing (not loose, and not inside omni.ja) — "
            "openbook.cfg would never be read")
    assert_autoconfig_loader(loader_text)
    if policies_text is None:
        raise IdentityError("distribution/policies.json missing")
    assert_policies_hardened(policies_text)

    # A required file may legitimately be PACKED INTO its container rather than
    # shipped loose — `mach package` puts default pref files inside the GRE
    # omni.ja — so membership is satisfied either by the loose path or by the
    # container that demonstrably holds it. The loader's CONTENTS were already
    # asserted above from wherever they were found, so this is a membership
    # check, not a weaker one.
    containerised = {"defaults/pref/autoconfig.js": bool(omni_raw) and loader_text is not None}
    missing = [r for r in REQUIRED_FILES
               if r not in required_present and not containerised.get(r, False)]
    if missing:
        raise IdentityError(
            f"required privileged files missing from archive: {', '.join(missing)} "
            f"(neither loose nor inside their container)")

    # Bind to the verified build: EVERY security-relevant shipped file (executable,
    # runtime, app-ini, loader, cfg, policy, and each extension XPI) must hash-match
    # the build attestation (T5-01/T5-02). The attestation is produced by the build
    # and consumed here — never regenerated from the candidate — and its signature
    # is verified separately (package.sh); this is the byte-binding half.
    binary_sha = hashlib.sha256(binary_data).hexdigest()
    libxul_sha = hashlib.sha256(libxul_data).hexdigest()
    appini_sha = hashlib.sha256(app_ini_bytes).hexdigest()
    diagnostics: list[str] = []
    inventory_bound = False
    if build_prov is not None:
        # WHERE THE ATTESTATION BINDS (OB6-02, remediation track B / F1).
        #
        # The attestation seals the BUILD OUTPUT (<objdir>/dist/bin) and
        # package.sh verifies that tree before `mach package`, which then
        # TRANSFORMS it (strips ELF files, packs chrome and default prefs into
        # omni.ja). Comparing the archive with the seal member for member
        # therefore cannot work, and comparing only six named members left every
        # other member unbound: an archive with a trojaned libnss3.so, a swapped
        # omni.ja and an extra defaults/pref/zz-evil.js was certified verified.
        #
        # The binding is now a per-member inventory of the archive computed AFTER
        # the transformations, inside the trusted packaging step and signed by the
        # approved key (build_provenance.build_package_inventory). Every archive
        # member must appear in it with the same bytes, and the inventory must in
        # turn be consistent with the signed seal (nothing may be present that the
        # build did not produce, apart from the few files `mach package` itself
        # generates). A release without a signed inventory is refused by
        # build_manifest().
        #
        # The GNU build-id that used to be the only binding for the stripped
        # launcher and libxul.so is an editable ELF note; it is now a diagnostic.
        STRIPPED_BY_PACKAGING = {APP_BINARY: binary_data, GECKO_RUNTIME_FILE: libxul_data}
        digests = {
            "application.ini": appini_sha,
            "openbook.cfg": hashlib.sha256(cfg_raw).hexdigest(),
            "distribution/policies.json": hashlib.sha256(policies_raw).hexdigest(),
            # Packed into omni.ja, but VERBATIM: the packed bytes hash equal to the
            # build-tree file (verified on the real package), so it binds normally.
            "defaults/pref/autoconfig.js": hashlib.sha256(loader_raw).hexdigest(),
        }
        for relpath, data in xpi_by_path.items():
            digests[relpath] = hashlib.sha256(data).hexdigest()
        try:
            bp.assert_identity(build_prov, ob_version=ob_version or "", upstream_version=upstream_version)
        except bp.ProvenanceError as e:
            raise IdentityError(str(e))
        attested = build_prov.get("artifacts") or {}
        # BUILD-ID IS A CROSS-CHECK, NOT THE BINDING. A GNU build-id is an editable
        # PT_NOTE: it was the sole binding for the two stripped files and an attacker
        # who copies the note passes it, so the binding is the signed per-member
        # inventory verified below. It is still compared: a build-id that is MISSING
        # on either side is reported as a diagnostic, one that CONTRADICTS the
        # attestation is refused.
        for rel, shipped_bytes in STRIPPED_BY_PACKAGING.items():
            meta = attested.get(rel)
            want = ((meta or {}).get("gnu_build_id") or "").lower()
            got = (bp.elf_build_id(shipped_bytes) or "").lower()
            if meta is None:
                diagnostics.append(f"{rel}: not recorded in the build attestation")
            elif not want or not got:
                diagnostics.append(f"{rel}: build-id unavailable (attested {want[:16] or '-'}, shipped {got[:16] or '-'})")
            elif got != want:
                # Two SIGNED documents disagree about the same launcher/runtime: `mach package`
                # strips but preserves the note, so there is no honest way to differ (main
                # ADR-0035 keeps the build-id as a cross-check; a contradiction is refused).
                raise IdentityError(f"{rel}: shipped build-id {got[:16]} contradicts the attested build-id "
                                    f"{want[:16]}: the shipped bytes are not the attested build")
        # EVERY archive member, after packaging's final transformations: nothing
        # may be in the archive that the signed build seal / signed inventory does
        # not account for (extra omni.ja, .so, defaults/pref/*.js ...).
        for _label, _raw, _prefix in (("omni.ja", omni_raw, ""), ("browser/omni.ja", app_omni_raw, "browser/")):
            if _raw:
                oerr = _check_omni_container(_raw, _prefix, build_prov, build_root=build_root)
                if oerr:
                    raise IdentityError(f"{_label} {oerr}")
        members_now, inv_problems = bp.archive_inventory(path)
        if inv_problems:
            raise IdentityError("archive cannot be inventoried honestly: " + "; ".join(inv_problems))
        if package_inventory is not None:
            ierrs, idiags = bp.verify_package_inventory(package_inventory, path, build_prov,
                                                         provenance_path=provenance_path)
            diagnostics.extend(idiags)
            if ierrs:
                raise IdentityError("archive does not match the signed package inventory: " + "; ".join(ierrs))
            inventory_bound = True
        else:
            cerrs, cdiags = bp.seal_consistency(members_now, build_prov)
            diagnostics.extend(cdiags)
            if cerrs:
                raise IdentityError("archive carries members the build attestation does not cover: "
                                    + "; ".join(cerrs))
        verbatim = {k: v for k, v in attested.items() if k not in STRIPPED_BY_PACKAGING}
        merr = bp.verify_members({"artifacts": verbatim}, digests)
        if merr:
            raise IdentityError("; ".join(merr))

    # Scope: INCLUDED extension XPIs present at the CANONICAL path + valid;
    # EXCLUDED components absent (T3-08 / OBT4-04).
    comps = (scope or {}).get("preview", {}).get("components") if scope else None
    if comps:
        excluded_ext = {c["addon_id"] for c in comps["excluded"] if c.get("kind") == "extension"}
        for c in comps["included"]:
            if c.get("kind") == "extension":
                canon = f"{EXT_DIR}/{c['addon_id']}.xpi"
                if canon not in xpi_by_path:
                    # Distinguish "somewhere else in the tree" from "absent" for a
                    # clearer message — either way it fails (OBT4-04).
                    elsewhere = [p for p in xpi_by_path if p.endswith(f"/{c['addon_id']}.xpi")]
                    if elsewhere:
                        raise IdentityError(f"INCLUDED extension XPI is not at the canonical path {canon} (found at {elsewhere[0]})")
                    raise IdentityError(f"missing INCLUDED extension XPI at {canon}")
                assert_xpi_bytes(xpi_by_path[canon], c["addon_id"])
        for fn in sorted(xpi_seen):
            if fn[:-4] in excluded_ext:
                raise IdentityError(f"EXCLUDED extension present in archive: {fn}")

    return {
        "application_ini_version": ident["Version"],
        "application_name": ident["Name"],
        "application_vendor": ident.get("Vendor", ""),
        "application_id": ident.get("ID", ""),
        "build_id": ident.get("BuildID", ""),
        "binary_format": "elf-x86-64",
        "binary_sha256": binary_sha,
        "gecko_runtime": GECKO_RUNTIME_FILE,
        "gecko_runtime_sha256": libxul_sha,
        "required_files_present": sorted(required_present),
        "entry_count": len(members),
        "build_provenance_verified": build_prov is not None,
        "package_inventory_bound": inventory_bound,
        "diagnostics": diagnostics,
    }


def _manifest_lines(data: bytes) -> list[str]:
    """The registration lines of a chrome/component manifest: comments and blank
    lines dropped, surrounding whitespace stripped. This is exactly what the
    packager keeps when it flattens manifests into an omni.ja."""
    out = []
    for ln in data.decode("utf-8", "strict").splitlines():
        t = ln.strip()
        if t and not t.startswith("#"):
            out.append(t)
    return out


# F1: `mach package` does not copy the loose manifests into omni.ja, it FLATTENS
# them (mozpack's omnijar formatter): every `<dir>/*.manifest` of the build tree
# (chrome/*.manifest, components/*.manifest) is merged into ONE
# `<dir>/<dir>.manifest` inside the container, and the container's root
# `chrome.manifest` is regenerated to reference only those merged files. So the
# omni entry `chrome.manifest` can never equal the loose `chrome.manifest` of
# the build, and neither the merged sub-manifests exist as loose files. The
# declared transformation, verified byte-for-byte here instead of exempted:
#   root:  "manifest <d>/<d>.manifest\n" for each directory <d> (sorted) that
#          holds at least one SEALED `<d>/*.manifest` file; and
#   merged <d>/<d>.manifest: the registration lines (comments/blank lines dropped)
#          of exactly the sealed `<d>/*.manifest` files, as a multiset (the
#          packager groups lines by directive, so their order differs).
# The sealed root manifest is the transformation's source: it must be a sealed
# file in the build, and, when the build tree is supplied, its lines must be
# exactly the `manifest <d>/<f>` references to the sealed `<d>/*.manifest`
# files. Without the build tree only the seal's names are available, so the
# root manifest is still verified byte-for-byte but the merged files are then
# bound by the signed package inventory and not re-derived.
OMNI_ROOT_MANIFEST = "chrome.manifest"


def _sealed_manifest_dirs(sealed: dict, prefix: str) -> dict[str, list[str]]:
    """{<d>: sorted [<f>.manifest ...]} for sealed `<prefix><d>/<f>.manifest` members
    (one directory level; the packager's own root manifests excluded)."""
    dirs: dict[str, list[str]] = {}
    for rel, meta in sealed.items():
        if not rel.startswith(prefix) or (meta or {}).get("type") not in ("file", "symlink"):
            continue
        parts = rel[len(prefix):].split("/")
        if len(parts) == 2 and parts[1].endswith(".manifest") and parts[1] != OMNI_ROOT_MANIFEST:
            dirs.setdefault(parts[0], []).append(parts[1])
    return {d: sorted(v) for d, v in sorted(dirs.items())}


def _sealed_content_sha(meta: dict) -> str | None:
    if meta.get("type") == "file":
        return meta.get("sha256")
    return (meta.get("resolved") or {}).get("sha256") if meta.get("type") == "symlink" else None


def _check_omni_manifests(zf, prefix: str, sealed: dict, build_root: str) -> str:
    import collections
    src = sealed.get(prefix + OMNI_ROOT_MANIFEST)
    if not src or src.get("type") not in ("file", "symlink"):
        return (f"has a {OMNI_ROOT_MANIFEST!r} but the build seal has no {prefix + OMNI_ROOT_MANIFEST!r} "
                f"to derive it from")
    dirs = _sealed_manifest_dirs(sealed, prefix)
    want_root = "".join(f"manifest {d}/{d}.manifest\n" for d in dirs).encode()
    got_root = zf.read(OMNI_ROOT_MANIFEST)
    if got_root != want_root:
        return (f"entry {OMNI_ROOT_MANIFEST!r} is not the flattened form of the sealed manifests: "
                f"expected {want_root!r}, found {got_root[:200]!r}")
    names = set(zf.namelist())
    for d in dirs:
        if f"{d}/{d}.manifest" not in names:
            return f"entry {OMNI_ROOT_MANIFEST!r} references {d}/{d}.manifest, which the container does not hold"
    if not build_root:
        return ""

    def read_sealed(rel: str) -> bytes | str:
        meta = sealed[rel]
        path = os.path.join(build_root, rel)
        try:
            data = open(path, "rb").read()
        except OSError as e:
            return f"cannot read sealed {rel!r} from the build tree: {e}"
        if hashlib.sha256(data).hexdigest() != _sealed_content_sha(meta):
            return f"build-tree {rel!r} does not match the seal; refusing to derive the expected manifest from it"
        return data

    loose_root = read_sealed(prefix + OMNI_ROOT_MANIFEST)
    if isinstance(loose_root, str):
        return loose_root
    want_refs = collections.Counter(f"manifest {d}/{f}" for d, fs in dirs.items() for f in fs)
    if collections.Counter(_manifest_lines(loose_root)) != want_refs:
        return (f"the sealed {prefix + OMNI_ROOT_MANIFEST!r} does not reference exactly the sealed "
                f"<dir>/*.manifest files, so the flattening cannot be attributed to it")
    for d, fs in dirs.items():
        expected: list[str] = []
        for f in fs:
            data = read_sealed(f"{prefix}{d}/{f}")
            if isinstance(data, str):
                return data
            expected += _manifest_lines(data)
        got = _manifest_lines(zf.read(f"{d}/{d}.manifest"))
        if collections.Counter(got) != collections.Counter(expected):
            extra = sorted((collections.Counter(got) - collections.Counter(expected)).elements())[:3]
            missing = sorted((collections.Counter(expected) - collections.Counter(got)).elements())[:3]
            return (f"merged {d}/{d}.manifest differs from the sealed {d}/*.manifest registrations "
                    f"(extra {extra!r}, missing {missing!r})")
    return ""


def _check_omni_container(raw: bytes, prefix: str, build_prov: dict, build_root: str = "") -> str:
    """An omni.ja is generated by `mach package`, so it is not in the build seal.
    It must still be a real zip container, and any entry that DOES have a loose
    counterpart in the sealed build tree must carry exactly the sealed bytes (so
    the AutoConfig loader cannot be swapped for a different one inside it). The one
    entry the packager regenerates, the root `chrome.manifest`, is checked against
    its declared transformation of the sealed manifests (see above), never skipped.
    Returns "" when acceptable, else the reason."""
    import io as _io
    import zipfile as _zipfile
    sealed = build_prov.get("sealed_tree") or {}
    try:
        with _zipfile.ZipFile(_io.BytesIO(raw)) as zf:
            names = zf.namelist()
            if len(names) != len(set(names)):
                return "has duplicate entries (a later entry would shadow an earlier one)"
            for info in zf.infolist():
                if info.is_dir():
                    continue
                if info.filename == OMNI_ROOT_MANIFEST:
                    merr = _check_omni_manifests(zf, prefix, sealed, build_root)
                    if merr:
                        return merr
                    continue
                counterpart = sealed.get(prefix + info.filename)
                if counterpart and counterpart.get("type") == "file":
                    if hashlib.sha256(zf.read(info)).hexdigest() != counterpart.get("sha256"):
                        return (f"entry {info.filename!r} differs from the sealed build file "
                                f"{prefix + info.filename!r}")
    except (_zipfile.BadZipFile, OSError, RuntimeError, UnicodeDecodeError) as e:
        return f"is not a valid zip container: {e}"
    return ""


def _parse_app_ini(text: str) -> dict:
    """Parse application.ini [App] Name/Vendor/Version/ID/BuildID."""
    fields = {}
    for key in ("Name", "Vendor", "Version", "ID", "BuildID"):
        m = re.search(rf"(?mi)^\s*{key}\s*=\s*(.+?)\s*$", text)
        if m:
            fields[key] = m.group(1).strip()
    return fields


def _assert_app_identity(ident: dict, upstream_version: str) -> None:
    if ident.get("Version") != upstream_version:
        raise IdentityError(
            f"application.ini Version {ident.get('Version')!r} != expected upstream "
            f"{upstream_version!r} (wrong binary target)"
        )
    if ident.get("Name") != EXPECTED_APP_NAME:
        raise IdentityError(
            f"application.ini Name {ident.get('Name')!r} != {EXPECTED_APP_NAME!r} (wrong product)"
        )
    if ident.get("Vendor") != EXPECTED_APP_VENDOR:
        raise IdentityError(
            f"application.ini Vendor {ident.get('Vendor')!r} != {EXPECTED_APP_VENDOR!r} (wrong product)"
        )
    if ident.get("ID") != EXPECTED_APP_ID:
        raise IdentityError(
            f"application.ini ID {ident.get('ID')!r} != expected {EXPECTED_APP_ID!r} (T3-04 wrong app ID)"
        )
    bid = ident.get("BuildID", "")
    if not BUILD_ID_RE.match(bid):
        raise IdentityError(f"application.ini BuildID {bid!r} is not a 14-digit build id (T3-04)")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def scope_identity(scope_path: str | None) -> dict | None:
    if not scope_path:
        return None
    if not os.path.isfile(scope_path):
        raise IdentityError(f"scope manifest not found: {scope_path}")
    with open(scope_path, "rb") as fh:
        data = fh.read()
    try:
        obj = json.loads(data)
    except json.JSONDecodeError as e:
        raise IdentityError(f"scope manifest is not valid JSON: {e}")
    return {
        "path": os.path.basename(scope_path),
        "id": (obj.get("preview", {}) or {}).get("id") if isinstance(obj, dict) else None,
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def build_manifest(args) -> dict:
    path = args.archive
    fmt = args.format
    # 1. real compression
    comp = detect_compression(path)
    want_comp = FORMAT_COMPRESSION.get(fmt)
    if want_comp is None:
        raise IdentityError(f"unsupported --format {fmt!r}")
    if comp != want_comp:
        raise IdentityError(
            f"real compression is {comp!r} but --format {fmt} requires {want_comp!r} "
            "(renamed/mislabeled archive)"
        )
    # 2. exact name contract (incl. the OpenBook build suffix — T3-07)
    name = os.path.basename(path)
    validate_name(name, args.target, args.upstream_version, args.version)
    # 3b. release candidates MUST bind to a verified build (OBT4-01): a
    # build-provenance manifest whose recorded hashes match the shipped bytes.
    # Without it, any structurally-valid ELF (a renamed system binary) would be
    # accepted as "the browser". Dev/test packages may omit it (dev_only=true,
    # never promotable).
    build_prov = None
    if getattr(args, "build_provenance", ""):
        build_prov = bp.load(args.build_provenance)
    elif args.release:
        raise IdentityError("release packaging requires --build-provenance (a signed build-output hash manifest) so the shipped binary is bound to the verified build (OBT4-01); refusing to certify unverified bytes as the browser")
    # 3a. release candidates MUST carry provenance — never default it to null (T3-07).
    # The revision is the one the ATTESTATION records (the source the binary was built
    # from). A caller-supplied --source-revision (package.sh passes the repo HEAD at
    # packaging time) that disagrees is REFUSED rather than recorded: the real 162.0
    # build was attested at 704446c but packaged from a checkout at 7471e02, and the
    # manifest then named a revision the bytes were not built from.
    source_revision = args.source_revision or ""
    if build_prov is not None:
        attested_rev = build_prov.get("source_revision") or ""
        if source_revision and attested_rev and source_revision != attested_rev:
            raise IdentityError(f"--source-revision {source_revision[:12]!r} != the build attestation's "
                                f"source_revision {attested_rev[:12]!r}; a manifest must name the revision "
                                f"the shipped bytes were built from")
        source_revision = attested_rev or source_revision
    if args.release and not source_revision:
        raise IdentityError("release manifest requires a source revision (provenance); refusing null for a promotable candidate")
    # AUTHENTICATION (one trust chain). The attestation's detached signature is
    # verified HERE, in this process, against the approved key in an isolated
    # keyring; there is no caller-supplied "already verified" flag (main ADR-0035:
    # `--provenance-verified` was removed because anything could pass it). The
    # post-packaging package seal (= the signed package inventory, 3d below) is
    # authenticated the same way, is pinned to this attestation's sha256, and must
    # match the archive member for member. Hash-binding alone (matching a
    # possibly-unsigned record) is not origin proof: the tester5 circularity (T5-01).
    approved_key = getattr(args, "approved_key", "") or os.environ.get("OPENBOOK_PROVENANCE_PUBKEY", "")
    approved_ring = getattr(args, "approved_keyring", "") or os.environ.get("OPENBOOK_PROVENANCE_KEYRING", "")
    att_authenticated = False
    att_why = "no build attestation supplied"
    if build_prov is not None:
        att_authenticated, att_why = bp.verify_signature(args.build_provenance, approved_key=approved_key,
                                                         keyring=approved_ring)
    if args.release and not att_authenticated:
        raise IdentityError(
            "release requires an AUTHENTICATED build attestation: its signature must verify against the "
            f"approved key in the isolated keyring ({att_why}). An unsigned or self-generated record is "
            "developer-only, never a promotable release (T5-01).")
    # 3c. content identity + runtime + hardening + scope, no extraction to disk
    scope_obj = None
    if args.scope_manifest:
        if not os.path.isfile(args.scope_manifest):
            raise IdentityError(f"scope manifest not found: {args.scope_manifest}")
        scope_obj = json.loads(open(args.scope_manifest, encoding="utf-8").read())
    # 3d. the post-transformation member inventory, SIGNED by the approved key.
    # Release candidates require it; its signature is verified HERE against the
    # explicit isolated keyring rather than trusted from a caller flag.
    inventory = None
    inventory_sig = None
    if getattr(args, "package_inventory", ""):
        if not build_prov:
            raise IdentityError("--package-inventory requires --build-provenance")
        try:
            inventory = json.loads(open(args.package_inventory, encoding="utf-8").read())
        except (OSError, json.JSONDecodeError) as e:
            raise IdentityError(f"package inventory unreadable: {e}")
        ok, reason = bp.verify_signature(args.package_inventory, approved_key=approved_key,
                                         keyring=approved_ring)
        if not ok:
            raise IdentityError(f"package inventory signature not authenticated: {reason}")
        inventory_sig = reason
    elif args.release:
        raise IdentityError("release requires --package-seal (alias --package-inventory): a SIGNED inventory of "
                            "every member of the FINAL archive computed after packaging's transformations, so "
                            "no member (extra omni.ja, .so, defaults/pref/*.js) escapes the attestation and a "
                            "GNU build-id no longer stands in for the other members (F1; main review finding 3). "
                            "Produce it with build_provenance.py --seal-package and sign it with sign.sh.")
    content = read_archive_identity(path, args.upstream_version, scope_obj,
                                    build_prov=build_prov, ob_version=args.version,
                                    package_inventory=inventory,
                                    provenance_path=getattr(args, "build_provenance", "") or "",
                                    build_root=getattr(args, "build_root", "") or "")
    authenticated = bool(att_authenticated and inventory is not None and inventory_sig)
    # The upstream archive digest is the attestation's (it embeds the record the fetch
    # step verified). package.sh never passed --upstream-digest, so every descriptor
    # said `"source_digest": null` next to an attestation that named the archive. An
    # explicit value that disagrees with the attestation is refused, like a revision.
    att_digest = str(((build_prov or {}).get("upstream") or {}).get("source_sha256") or "").lower()
    upstream_digest = (args.upstream_digest or "").lower()
    if upstream_digest and att_digest and upstream_digest != att_digest:
        raise IdentityError(f"--upstream-digest {upstream_digest[:12]}… differs from the build attestation's "
                            f"upstream.source_sha256 {att_digest[:12]}…")
    upstream_digest = upstream_digest or att_digest
    # 4. content hash (downstream/signing binds to THIS)
    digest = sha256_file(path)
    scope = scope_identity(args.scope_manifest)

    manifest = {
        "manifest_kind": "openbook-package-manifest",
        "schema_version": 1,
        "format": fmt,
        "target": args.target,
        "archive": name,
        "version": args.version,
        "upstream": {
            "product": "firefox",
            "version": args.upstream_version,
            "source_digest": upstream_digest or None,
        },
        "source_revision": source_revision or None,
        "binary_target": {
            "expected_arch": ARCH_MARKERS[args.target],
            "application_ini_version": content["application_ini_version"],
            "openbook_sha256": content.get("binary_sha256"),
            "gecko_runtime_sha256": content.get("gecko_runtime_sha256"),
        },
        "content_sha256": digest,
        "required_files_present": content["required_files_present"],
        "entry_count": content["entry_count"],
        "scope_manifest": scope,
        "build_provenance": {
            "hash_bound": content.get("build_provenance_verified", False),
            "authenticated_signature": authenticated,
            "verified": authenticated,
            "package_sealed": inventory is not None and build_prov is not None,
            "source_revision": (build_prov or {}).get("source_revision") if build_prov else None,
            "attestation_sha256": (sha256_file(args.build_provenance) if build_prov else None),
            "package_inventory_bound": bool(content.get("package_inventory_bound")),
            "package_inventory_sha256": (sha256_file(args.package_inventory) if inventory else None),
            "package_inventory_signature": inventory_sig,
            "member_count": content["entry_count"],
            "diagnostics": content.get("diagnostics", []),
        },
        "classification": "release" if args.release else "developer-preview",
        "dev_only": (not args.release),
        "generated_by": "package_manifest.py",
    }
    return manifest


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="package_manifest", description="Validate package identity and emit a provenance manifest (R4-03).")
    p.add_argument("--archive", required=True)
    p.add_argument("--target", required=True, choices=sorted(ARCH_MARKERS))
    p.add_argument("--format", default="tar.xz")
    p.add_argument("--version", required=True, help="OpenBook build version, e.g. 156.0-1")
    p.add_argument("--upstream-version", required=True, help="pinned Firefox version, e.g. 156.0")
    p.add_argument("--upstream-digest", default="", help="Firefox source tarball SHA-256 (optional)")
    p.add_argument("--source-revision", default="", help="git revision of this repo (optional)")
    p.add_argument("--build-provenance", default="", help="path to the build-provenance attestation (build_provenance.py). REQUIRED for --release: binds shipped bytes to the build (OBT4-01/T5-01).")
    p.add_argument("--package-inventory", "--package-seal", dest="package_inventory", default="", help="SIGNED post-packaging inventory of the FINAL archive = the package seal (build_provenance.py --emit-package-inventory / --seal-package + sign.sh). REQUIRED for --release: binds every shipped member, not just two build-ids (F1).")
    p.add_argument("--approved-key", default=os.environ.get("OPENBOOK_PROVENANCE_PUBKEY", ""), help="approved signing key fingerprint that must have signed the inventory")
    p.add_argument("--approved-keyring", default=os.environ.get("OPENBOOK_PROVENANCE_KEYRING", ""), help="ISOLATED keyring holding only approved keys")
    p.add_argument("--build-root", default="", help="the verified build tree (<objdir>/dist/bin). Optional: lets the omni.ja manifest flattening be re-derived byte-for-byte from the sealed source files instead of bound by the signed inventory alone (F1).")
    p.add_argument("--scope-manifest", default="", help="path to release/scope-manifest.json (optional)")
    p.add_argument("--out", default="", help="manifest output path (default: <archive>.manifest.json)")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--release", action="store_true", help="mark classification=release, dev_only=false")
    mode.add_argument("--dev", action="store_true", help="mark classification=developer-preview, dev_only=true")
    try:
        args = p.parse_args(argv)
    except SystemExit:
        return EXIT_USAGE

    if not os.path.isfile(args.archive):
        print(f"package_manifest: archive not found: {args.archive}", file=sys.stderr)
        return EXIT_MISSING

    try:
        manifest = build_manifest(args)
    except IdentityError as e:
        print(f"package_manifest: IDENTITY VIOLATION — {e}", file=sys.stderr)
        return EXIT_VIOLATION

    # Serialize with json.dumps (correct escaping even for quotes/newlines in any
    # field) and re-parse to guarantee the manifest is valid before success.
    text = json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False)
    try:
        json.loads(text)
    except json.JSONDecodeError as e:  # pragma: no cover — json.dumps output is always valid
        print(f"package_manifest: internal error — generated manifest is not valid JSON: {e}", file=sys.stderr)
        return EXIT_VIOLATION

    out = args.out or (args.archive[: -len(".tar.xz")] + ".manifest.json" if args.archive.endswith(".tar.xz") else args.archive + ".manifest.json")
    # atomic write
    d = os.path.dirname(os.path.abspath(out)) or "."
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".manifest.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        os.replace(tmp, out)
    except OSError as e:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        print(f"package_manifest: cannot write manifest {out}: {e}", file=sys.stderr)
        return EXIT_VIOLATION

    print(f"package_manifest: OK — {name_of(args.archive)} identity verified; "
          f"manifest {out} (content_sha256={manifest['content_sha256']})")
    return EXIT_OK


def name_of(p: str) -> str:
    return os.path.basename(p)


if __name__ == "__main__":
    sys.exit(main())
