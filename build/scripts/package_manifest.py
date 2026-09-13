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
    "linux-x64": {"linux-x86_64", "linux-i686"},
    "win-x64": {"win64", "win32"},
    "macos-universal": {"mac", "macos", "darwin", "osx"},
}
ARCH_MARKERS = {  # primary marker recorded in the manifest
    "linux-x64": "linux-x86_64",
    "win-x64": "win64",
    "macos-universal": "mac",
}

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


def validate_name(name: str, target: str, upstream_version: str) -> None:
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


def read_archive_identity(path: str, upstream_version: str) -> dict:
    """Read metadata WITHOUT extracting; confirm the binary target + required
    files. Returns a dict of the content facts recorded in the manifest."""
    # A concatenated second xz stream is never read by tarfile but IS unpacked by
    # `tar xf` — reject it (R4-03 red-team #9).
    multi = xz_multistream_reason(path)
    if multi:
        raise IdentityError(multi)

    members: list[str] = []
    required_present: set[str] = set()
    tops: set[str] = set()
    app_inis: dict[str, str] = {}  # normalized path -> Version
    try:
        with tarfile.open(path, mode="r:*") as tf:
            for ti in tf:
                nm = ti.name.lstrip("./").rstrip("/")
                if not nm:
                    continue
                members.append(nm)
                parts = nm.split("/")
                tops.add(parts[0])
                rel = "/".join(parts[1:]) if len(parts) > 1 else parts[0]
                # A required file must be a REGULAR file, never a symlink/hardlink
                # (R4-03 red-team #4: a symlink named openbook.cfg escaping the
                # tree must NOT satisfy the identity gate).
                if rel in REQUIRED_FILES:
                    if ti.isreg():
                        required_present.add(rel)
                    else:
                        raise IdentityError(
                            f"required file {rel!r} is not a regular file (type-confusion): {nm}"
                        )
                if ti.isreg() and os.path.basename(nm) == "application.ini":
                    f = tf.extractfile(ti)  # reads bytes in-memory; not written to disk
                    if f is not None:
                        text = f.read(65536).decode("utf-8", "replace")
                        m = re.search(r"(?mi)^\s*Version\s*=\s*(.+?)\s*$", text)
                        if m:
                            app_inis[nm] = m.group(1).strip()
    except (tarfile.TarError, OSError, EOFError) as e:
        raise IdentityError(f"cannot read archive contents: {e}")

    # Exactly one top-level install dir.
    if len(tops) != 1:
        raise IdentityError(
            f"archive must have exactly one top-level directory (found {sorted(tops)})"
        )
    top = next(iter(tops))

    # application.ini must be at the CANONICAL <top>/application.ini, and there
    # must be no OTHER application.ini (a decoy elsewhere, relying on tar member
    # order, must not be picked — R4-03 red-team #8).
    canonical = f"{top}/application.ini"
    extras = sorted(p for p in app_inis if p != canonical)
    if extras:
        raise IdentityError(f"unexpected extra application.ini present (possible decoy): {extras}")
    if canonical not in app_inis:
        raise IdentityError(
            "no application.ini at the top-level app dir — not a browser package "
            "(inert/renamed payload). A real Firefox package ships <top>/application.ini."
        )
    app_ini_version = app_inis[canonical]
    if app_ini_version != upstream_version:
        raise IdentityError(
            f"application.ini Version {app_ini_version!r} != expected upstream {upstream_version!r} "
            "(wrong binary target)"
        )
    missing = [r for r in REQUIRED_FILES if r not in required_present]
    if missing:
        raise IdentityError(f"required privileged files missing from archive: {', '.join(missing)}")
    return {
        "application_ini_version": app_ini_version,
        "required_files_present": sorted(required_present),
        "entry_count": len(members),
    }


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
    # 2. exact name contract
    name = os.path.basename(path)
    validate_name(name, args.target, args.upstream_version)
    # 3. content identity (binary target + required files), no extraction to disk
    content = read_archive_identity(path, args.upstream_version)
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
