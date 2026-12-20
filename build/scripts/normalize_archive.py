#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Rewrite a `mach package` .tar.xz so that its bytes depend only on its content.

ADR-0056. `mach package` writes each tar member with the wall-clock time of the
packaging run and in directory-listing order, so two packaging runs over the
same files give two different archives, and therefore two different candidate
hashes, seals and descriptors. This tool rewrites the archive in place:

  * every member's mtime becomes --mtime (SOURCE_DATE_EPOCH);
  * members are written in byte order of their names (a directory still comes
    before what it contains, because its name is a prefix of theirs);
  * the tar container is GNU format with no pax headers;
  * the compressor is one fixed, single-threaded xz invocation, with XZ_DEFAULTS
    and XZ_OPT removed from its environment.

Everything a later check judges is copied verbatim and NEVER repaired: member
names, types, link targets, modes (setuid/setgid and write bits included),
numeric uid/gid, uname/gname, sizes and file bytes, duplicates included. A
member this tool cannot reproduce exactly (a sparse file, an extended attribute
held in a pax record) stops it. Before the original is replaced, the rewritten archive is read back
and its member list, in the shape above with a SHA-256 per file, must equal the
original's as a multiset.

The output is a function of the member list, --mtime and the xz program: the
same xz version is part of the build environment, like the compiler.

Usage:
  normalize_archive.py --archive FILE.tar.xz --mtime SECONDS [--out FILE]

Exit codes: 0 rewritten; 1 the archive cannot be normalised (nothing replaced);
2 usage error.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

PROG = "normalize_archive.py"
XZ_MAGIC = b"\xfd7zXZ\x00"
# One fixed invocation. Preset 6 is what `mach package` itself uses (8 MiB
# dictionary); --threads=1 because the multi-threaded encoder splits the stream
# into blocks and its output differs from the single-threaded one.
XZ_ARGS = ["--format=xz", "--check=crc64", "-6", "--threads=1", "--compress", "--stdout"]
# Member types tarfile re-emits exactly from the header fields copied below.
COPYABLE = (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE, tarfile.SYMTYPE,
            tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.FIFOTYPE)
# pax records whose value tarfile has already put into the header fields that are
# copied (or, for the three times, deliberately replaced). Anything else, an
# extended attribute such as a file capability for one, is not silently dropped.
PAX_IN_HEADER = frozenset({"path", "linkpath", "size", "uid", "gid", "uname", "gname",
                           "mtime", "atime", "ctime"})
MAX_MTIME = 0o77777777777  # the 11 octal digits of a ustar/GNU header


class NormalizeError(Exception):
    pass


def _clean_env() -> dict:
    env = dict(os.environ)
    for k in ("XZ_DEFAULTS", "XZ_OPT"):
        env.pop(k, None)
    return env


def _run_xz(args: list, stdin, stdout) -> None:
    r = subprocess.run(["xz", *args], stdin=stdin, stdout=stdout, stderr=subprocess.PIPE, env=_clean_env())
    if r.returncode != 0:
        raise NormalizeError(f"xz {' '.join(args)} failed (rc={r.returncode}): "
                             f"{r.stderr.decode('utf-8', 'replace').strip()[-300:]}")


def _describe(tf: tarfile.TarFile, ti: tarfile.TarInfo) -> tuple:
    """What must survive the rewrite, for one member."""
    digest = ""
    if ti.isreg():
        h = hashlib.sha256()
        fh = tf.extractfile(ti)
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
        digest = h.hexdigest()
    return (ti.name, ti.type, ti.mode, ti.uid, ti.gid, ti.uname, ti.gname,
            ti.size if ti.isreg() else 0, ti.linkname, ti.devmajor, ti.devminor, digest)


def _listing(tar_path: str) -> list:
    with tarfile.open(tar_path, mode="r:") as tf:
        return sorted(_describe(tf, ti) for ti in tf)


def normalize(archive: str, mtime: int, out: str) -> dict:
    if shutil.which("xz") is None:
        raise NormalizeError("xz not found (install xz-utils)")
    with open(archive, "rb") as f:
        if f.read(len(XZ_MAGIC)) != XZ_MAGIC:
            raise NormalizeError(f"{archive} is not an xz stream (magic bytes): refusing to rewrite it")
    out_dir = os.path.dirname(os.path.abspath(out))
    # The scratch directory sits next to the output so the final rename is atomic.
    # Its name does not end in .tar.xz, so no packaging step can select it.
    work = tempfile.mkdtemp(prefix=".openbook-normalize.", dir=out_dir)
    try:
        src_tar = os.path.join(work, "source.tar")
        with open(archive, "rb") as fin, open(src_tar, "wb") as fout:
            _run_xz(["--decompress", "--stdout"], fin, fout)

        new_tar = os.path.join(work, "normalized.tar")
        try:
            with tarfile.open(src_tar, mode="r:") as src:
                members = src.getmembers()
                for ti in members:
                    if ti.type not in COPYABLE:
                        raise NormalizeError(f"member {ti.name!r} has tar type {ti.type!r}, which cannot be "
                                             f"copied exactly: refusing to rewrite the archive")
                    extra = sorted(set(ti.pax_headers) - PAX_IN_HEADER)
                    if extra:
                        raise NormalizeError(f"member {ti.name!r} carries pax attributes {extra} that a "
                                             f"GNU header cannot hold: refusing to drop them")
                # sorted() is stable: members that share a name keep their order, so
                # a duplicate stays a duplicate for the checks that refuse it.
                order = sorted(members, key=lambda t: t.name.encode("utf-8", "surrogateescape"))
                with tarfile.open(new_tar, mode="w:", format=tarfile.GNU_FORMAT) as dst:
                    for ti in order:
                        ti.mtime = mtime
                        ti.pax_headers = {}
                        dst.addfile(ti, src.extractfile(ti) if ti.isreg() else None)
        except (tarfile.TarError, OSError, EOFError, ValueError) as e:
            raise NormalizeError(f"cannot rewrite {archive}: {e}") from e

        before = _listing(src_tar)
        after = _listing(new_tar)
        if before != after:
            raise NormalizeError("the rewritten archive does not carry exactly the original members "
                                 f"({len(before)} before, {len(after)} after): nothing replaced")
        with tarfile.open(new_tar, mode="r:") as tf:
            stray = [ti.name for ti in tf if ti.mtime != mtime]
        if stray:
            raise NormalizeError(f"{len(stray)} members did not take mtime {mtime}: {stray[:3]}")

        new_xz = os.path.join(work, "normalized.tar.xz.part")
        with open(new_tar, "rb") as fin, open(new_xz, "wb") as fout:
            _run_xz(XZ_ARGS, fin, fout)
        h = hashlib.sha256()
        with open(new_xz, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        os.chmod(new_xz, 0o644)
        os.replace(new_xz, out)
        return {"members": len(after), "mtime": mtime, "sha256": h.hexdigest()}
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main(argv: list | None = None) -> int:
    p = argparse.ArgumentParser(prog=PROG, description=__doc__.splitlines()[0])
    p.add_argument("--archive", required=True, help="the .tar.xz to rewrite")
    p.add_argument("--mtime", required=True, help="seconds since the epoch for every member (SOURCE_DATE_EPOCH)")
    p.add_argument("--out", default="", help="write here instead of replacing --archive")
    args = p.parse_args(argv)
    if not (args.mtime.isascii() and args.mtime.isdigit() and len(args.mtime) <= 12):
        print(f"{PROG}: --mtime must be a non-negative integer of seconds (got {args.mtime!r})", file=sys.stderr)
        return 2
    mtime = int(args.mtime)
    if mtime > MAX_MTIME:
        print(f"{PROG}: --mtime {mtime} does not fit a tar header", file=sys.stderr)
        return 2
    if not os.path.isfile(args.archive) or os.path.islink(args.archive):
        print(f"{PROG}: --archive must be an existing regular file: {args.archive}", file=sys.stderr)
        return 1
    try:
        res = normalize(args.archive, mtime, args.out or args.archive)
    except NormalizeError as e:
        print(f"{PROG}: error: {e}", file=sys.stderr)
        return 1
    xz_version = subprocess.run(["xz", "--version"], capture_output=True, text=True).stdout.splitlines()[:1]
    print(f"{PROG}: {res['members']} members, mtime {res['mtime']}, order by name, "
          f"xz {' '.join(XZ_ARGS[:4])} ({(xz_version or ['unknown'])[0]}); sha256 {res['sha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
