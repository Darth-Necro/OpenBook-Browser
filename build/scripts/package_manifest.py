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
# configure.sh: MOZ_APP_DISPLAYNAME / MOZ_APP_VENDOR / MOZ_APP_ID).
EXPECTED_APP_NAME = "OpenBook"
EXPECTED_APP_VENDOR = "OpenBook"
EXPECTED_APP_ID = "{c2e00de3-2c7b-4bfe-8a57-4c38e1b3a1a0}"
# The Gecko runtime shared library that a real Firefox/OpenBook build ships.
GECKO_RUNTIME_FILE = "libxul.so"
# The branded main executable (MOZ_APP_NAME).
APP_BINARY = "openbook"
# A real ELF64 header is 64 bytes; a 20-byte "ELF-looking" object is not a
# browser (T3-04).
ELF64_HEADER_LEN = 64
BUILD_ID_RE = re.compile(r"^\d{14}$")


def is_elf_x86_64(header: bytes, *, allow_exec: bool = True, allow_dyn: bool = True) -> bool:
    """True iff header is a complete ELF64, little-endian, EM_X86_64 image of an
    accepted type. Rejects a truncated header (<64 bytes) and ET_REL relocatable
    objects (T3-04): a browser binary is ET_EXEC/ET_DYN, a shared library ET_DYN."""
    if len(header) < ELF64_HEADER_LEN or header[:4] != b"\x7fELF":
        return False
    if header[4] != 2 or header[5] != 1:  # 64-bit, little-endian
        return False
    if int.from_bytes(header[18:20], "little") != 0x3E:  # EM_X86_64
        return False
    e_type = int.from_bytes(header[16:18], "little")  # 2=EXEC, 3=DYN, 1=REL
    if e_type == 2:
        return allow_exec
    if e_type == 3:
        return allow_dyn
    return False


def assert_xpi_bytes(data: bytes, addon_id: str) -> None:
    """A shipped extension must be a REAL ZIP whose manifest declares the
    expected add-on id (T3-04: a 14-byte text file is not an XPI)."""
    import io
    import zipfile
    if data[:4] != b"PK\x03\x04":
        raise IdentityError(f"extension {addon_id}.xpi is not a ZIP (bad magic)")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            if "manifest.json" not in zf.namelist():
                raise IdentityError(f"extension {addon_id}.xpi has no manifest.json")
            man = json.loads(zf.read("manifest.json").decode("utf-8", "replace"))
    except (zipfile.BadZipFile, json.JSONDecodeError, OSError) as e:
        raise IdentityError(f"extension {addon_id}.xpi is not a valid XPI: {e}")
    got = (((man.get("browser_specific_settings") or man.get("applications") or {})
            .get("gecko") or {}).get("id"))
    if got != addon_id:
        raise IdentityError(f"extension XPI declares add-on id {got!r}, expected {addon_id!r}")


# Minimal proof the hardening layer is REAL, not a comment-only placeholder / {}.
def assert_autoconfig_hardened(text: str) -> None:
    if text.count("lockPref(") < 10 or "toolkit.telemetry.enabled" not in text \
            or "network.trr.uri" not in text:
        raise IdentityError("openbook.cfg is not the real hardening layer (comment-only / stub)")


def assert_policies_hardened(text: str) -> None:
    try:
        pol = json.loads(text)
    except json.JSONDecodeError as e:
        raise IdentityError(f"policies.json is not valid JSON: {e}")
    p = pol.get("policies") if isinstance(pol, dict) else None
    if not isinstance(p, dict) or p.get("DisableTelemetry") is not True:
        raise IdentityError("policies.json is not the real enterprise policy (empty/stub)")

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
    # token surrounded by non-alphanumeric boundaries (so 155.0.1 does not match
    # inside 1155.0.11); '.' and '-' and '_' are separators in these names.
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
    # exactly this candidate's build number (e.g. 155.0.1-1, not 155.0.1-999).
    if ob_version:
        build_no = ob_version.rsplit("-", 1)[-1]
        for m in re.finditer(rf"(?<![0-9A-Za-z]){re.escape(upstream_version)}-(\d+)", name):
            if m.group(1) != build_no:
                raise IdentityError(
                    f"archive name has OpenBook build {upstream_version}-{m.group(1)} "
                    f"but this candidate is {ob_version}: {name!r}"
                )


def read_archive_identity(path: str, upstream_version: str, scope: dict | None = None) -> dict:
    """Read metadata WITHOUT extracting; confirm the browser payload identity,
    runtime, hardening, permissions and scope. Same contract as verify_payload.py
    for an on-disk tree. Returns the content facts recorded in the manifest."""
    multi = xz_multistream_reason(path)
    if multi:
        raise IdentityError(multi)

    members: list[str] = []
    required_present: set[str] = set()
    tops: set[str] = set()
    app_ini_text: dict[str, str] = {}
    binary_hdr: bytes | None = None
    binary_mode = 0
    binary_nonreg = False
    libxul_hdr: bytes | None = None
    cfg_text: str | None = None
    policies_text: str | None = None
    xpi_bytes: dict[str, bytes] = {}   # "<addon>.xpi" basename -> bytes
    xpi_seen: set[str] = set()          # every *.xpi basename present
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
                if rel in REQUIRED_FILES:
                    if ti.isreg():
                        required_present.add(rel)
                    else:
                        raise IdentityError(f"required file {rel!r} is not a regular file: {nm}")
                if rel == APP_BINARY:
                    if ti.isreg():
                        f = tf.extractfile(ti)
                        binary_hdr = f.read(ELF64_HEADER_LEN) if f is not None else b""
                        binary_mode = ti.mode & 0o7777
                    else:
                        binary_nonreg = True
                if rel == GECKO_RUNTIME_FILE and ti.isreg():
                    f = tf.extractfile(ti)
                    libxul_hdr = f.read(ELF64_HEADER_LEN) if f is not None else b""
                if rel == "openbook.cfg" and ti.isreg():
                    f = tf.extractfile(ti); cfg_text = f.read(1 << 20).decode("utf-8", "replace") if f else ""
                if rel == "distribution/policies.json" and ti.isreg():
                    f = tf.extractfile(ti); policies_text = f.read(1 << 20).decode("utf-8", "replace") if f else ""
                if base.endswith(".xpi") and ti.isreg():
                    xpi_seen.add(base)
                    f = tf.extractfile(ti)
                    if f is not None:
                        xpi_bytes[base] = f.read(8 << 20)
                if ti.isreg() and base == "application.ini":
                    f = tf.extractfile(ti)
                    if f is not None:
                        app_ini_text[nm] = f.read(65536).decode("utf-8", "replace")
    except (tarfile.TarError, OSError, EOFError) as e:
        raise IdentityError(f"cannot read archive contents: {e}")

    if len(tops) != 1:
        raise IdentityError(f"archive must have exactly one top-level directory (found {sorted(tops)})")
    top = next(iter(tops))

    # application.ini identity (canonical, no decoy).
    canonical = f"{top}/application.ini"
    extras = sorted(p for p in app_ini_text if p != canonical)
    if extras:
        raise IdentityError(f"unexpected extra application.ini present (possible decoy): {extras}")
    if canonical not in app_ini_text:
        raise IdentityError("no application.ini at the top-level app dir — not a browser payload.")
    ident = _parse_app_ini(app_ini_text[canonical])
    _assert_app_identity(ident, upstream_version)

    # Real, launchable, correctly-architected browser executable.
    if binary_nonreg:
        raise IdentityError(f"{APP_BINARY} executable is not a regular file")
    if binary_hdr is None:
        raise IdentityError(f"no {top}/{APP_BINARY} executable — not a browser payload (inert/stub).")
    if not is_elf_x86_64(binary_hdr):
        raise IdentityError(f"{APP_BINARY} is not a complete ELF x86-64 executable (stub / relocatable / PE / wrong arch).")
    if not (binary_mode & 0o111):
        raise IdentityError(f"{APP_BINARY} has no executable bit (mode={oct(binary_mode)}) — cannot launch (T3-06).")

    # Gecko runtime must be a real, non-empty ELF shared object.
    if libxul_hdr is None:
        raise IdentityError(f"missing Gecko runtime {top}/{GECKO_RUNTIME_FILE} — not a functioning browser.")
    if not is_elf_x86_64(libxul_hdr, allow_exec=False):
        raise IdentityError(f"{GECKO_RUNTIME_FILE} is not a valid ELF x86-64 shared object (empty/corrupt).")

    # Hardening provenance: not a comment-only cfg or an empty policy.
    if cfg_text is None:
        raise IdentityError("openbook.cfg missing")
    assert_autoconfig_hardened(cfg_text)
    if policies_text is None:
        raise IdentityError("distribution/policies.json missing")
    assert_policies_hardened(policies_text)

    missing = [r for r in REQUIRED_FILES if r not in required_present]
    if missing:
        raise IdentityError(f"required privileged files missing from archive: {', '.join(missing)}")

    # Scope: INCLUDED extension XPIs present + valid; EXCLUDED components absent (T3-08).
    comps = (scope or {}).get("preview", {}).get("components") if scope else None
    if comps:
        excluded_ext = {c["addon_id"] for c in comps["excluded"] if c.get("kind") == "extension"}
        for c in comps["included"]:
            if c.get("kind") == "extension":
                fn = c["addon_id"] + ".xpi"
                if fn not in xpi_bytes:
                    raise IdentityError(f"missing INCLUDED extension XPI in archive: {fn}")
                assert_xpi_bytes(xpi_bytes[fn], c["addon_id"])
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
        "gecko_runtime": GECKO_RUNTIME_FILE,
        "required_files_present": sorted(required_present),
        "entry_count": len(members),
    }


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
    # 3. content identity + runtime + hardening + scope, no extraction to disk
    scope_obj = None
    if args.scope_manifest:
        if not os.path.isfile(args.scope_manifest):
            raise IdentityError(f"scope manifest not found: {args.scope_manifest}")
        scope_obj = json.loads(open(args.scope_manifest, encoding="utf-8").read())
    content = read_archive_identity(path, args.upstream_version, scope_obj)
    # 3b. release candidates MUST carry provenance — never default it to null (T3-07).
    if args.release and not args.source_revision:
        raise IdentityError("release manifest requires --source-revision (provenance); refusing null for a promotable candidate")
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
            "source_digest": args.upstream_digest or None,
        },
        "source_revision": args.source_revision or None,
        "binary_target": {
            "expected_arch": ARCH_MARKERS[args.target],
            "application_ini_version": content["application_ini_version"],
        },
        "content_sha256": digest,
        "required_files_present": content["required_files_present"],
        "entry_count": content["entry_count"],
        "scope_manifest": scope,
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
    p.add_argument("--version", required=True, help="OpenBook build version, e.g. 155.0.1-1")
    p.add_argument("--upstream-version", required=True, help="pinned Firefox version, e.g. 155.0.1")
    p.add_argument("--upstream-digest", default="", help="Firefox source tarball SHA-256 (optional)")
    p.add_argument("--source-revision", default="", help="git revision of this repo (optional)")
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
