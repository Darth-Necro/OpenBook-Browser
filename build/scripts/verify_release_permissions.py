#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook Browser — release permissions verification (Build Plan §11; R4-01/R4-02).
#
# Asserts that the privileged files OpenBook ships (the AutoConfig loader,
# `openbook.cfg`, the enterprise `policies.json`, every `defaults/pref/*.js`
# override, and any retained native-messaging host binary/manifest) are:
#
#   * regular files (never a symlink, hardlink, FIFO, device, or directory),
#   * root-owned (uid 0 / gid 0),
#   * not group- or other-writable,
#   * located at their EXACT expected relative path under ONE install root, and
#   * reachable only through a chain of root-owned, non-writable, non-symlink
#     ancestor directories.
#
# WHY A STRUCTURED MODEL (R4-01/R4-02): the previous shell implementation parsed
# the human-readable `tar -tvf` listing with awk. That listing is ambiguous —
# a symlink entry appends " -> target" to the name, GNU tar appends "/" to
# directory names, and a "shared first path component" is not the same as "one
# install root". Those ambiguities let unsafe layouts pass. This module instead
# reads STRUCTURED metadata (tarfile's TarInfo for archives; os.lstat for an
# installed tree) into a single Inventory model and applies one set of rules to
# both. Crafted archives are NEVER extracted — only their metadata is read.
#
# A Debian package is handled the same way: its filesystem archive (the
# data.tar.* member of the ar container) is read member by member and the
# ownership, mode, type and layout RECORDED in it are judged. A .deb is never
# unpacked to look at the result — an unprivileged extraction owns every file as
# the extracting user and so says nothing about what dpkg will install as root.
#
# Usage:
#   verify_release_permissions.py --archive FILE.tar.{xz,bz2,gz}
#   verify_release_permissions.py --archive FILE.deb
#   verify_release_permissions.py --root DIR
#
# Exit codes (kept compatible with the previous shell gate):
#   0  ok
#   2  usage error
#   3  missing required file / unreadable archive
#   5  ownership / mode / type / layout violation
from __future__ import annotations

import argparse
import bz2
import gzip
import io
import lzma
import os
import shutil
import stat
import subprocess
import sys
import tarfile
from dataclasses import dataclass, field
from typing import Iterable, Optional

# --- exit codes --------------------------------------------------------------
EXIT_OK = 0
EXIT_USAGE = 2
EXIT_MISSING = 3
EXIT_VIOLATION = 5

# --- the invariant install layout -------------------------------------------
# Relative to the single install root, these three privileged files MUST exist
# at EXACTLY these positions. A file with the right basename at a different
# relative position (e.g. openbook/a/openbook.cfg when the root is "openbook")
# does NOT satisfy the requirement — that is the R4-01 "same top root, different
# installs" bypass.
REQUIRED_RELPATHS = (
    "openbook.cfg",
    "defaults/pref/autoconfig.js",
    "distribution/policies.json",
)
# `mach package` packs default pref files INTO the GRE omni.ja rather than
# shipping them loose, so a genuine Firefox package has no loose
# defaults/pref/autoconfig.js. Verified on the real 156.0 package on 2026-09-18:
# the loader is present inside openbook/omni.ja with the correct contents, and
# requiring it as a loose file failed every honest package.
#
# These entries may therefore live inside their container instead; when they do,
# the CONTAINER must itself be privileged (root-owned, not user-writable), which
# is the property that actually matters — a writable omni.ja is exactly as
# dangerous as a writable loose pref file.
CONTAINERISED_RELPATHS = {
    "defaults/pref/autoconfig.js": "omni.ja",
}
# Every JS file under defaults/pref is privileged: any writable one overrides
# the AutoConfig loader and subverts hardening. Enumerated generically (R4-02),
# not by a fixed basename list.
PREF_DIR = "defaults/pref"
# Retained native-messaging hosts, if a build ships them, are privileged too.
# (The linux-x64 hardening preview ships none; handled generically so a future
# build that retains one is still gated.)
NATIVE_HOST_BINARIES = ("openbook-vault-host", "openbook-vpn-helper")


def _is_native_host_manifest(basename: str) -> bool:
    return basename.startswith("org.openbook.") and basename.endswith(".json")


def _is_native_host_binary(basename: str) -> bool:
    return basename in NATIVE_HOST_BINARIES


# --- entry / inventory model -------------------------------------------------
# One normalized entry regardless of whether it came from a tar listing or a
# walked directory tree. This is the single source of truth the rules run on.
@dataclass(frozen=True)
class Entry:
    # Normalized, root-relative POSIX path components (never absolute, never
    # containing "." or ".."). Empty tuple == the install root itself.
    parts: tuple[str, ...]
    kind: str  # "file" | "dir" | "symlink" | "hardlink" | "fifo" | "dev" | "other"
    mode: int  # permission bits only (0o7777 masked)
    uid: int
    gid: int
    linkname: str = ""

    @property
    def path(self) -> str:
        return "/".join(self.parts)

    @property
    def group_or_other_writable(self) -> bool:
        return bool(self.mode & 0o022)


class PathError(ValueError):
    """A path could not be safely normalized (absolute / traversal / empty)."""


def normalize_path(raw: str) -> tuple[str, ...]:
    """Normalize an archive/tree path to safe root-relative components.

    Rejects absolute paths, traversal (`..`), and Windows-style separators that
    would smuggle an alternate hierarchy. A trailing slash (directory listing
    convention) is tolerated and stripped — the entry's *kind* comes from
    structured metadata, never from a trailing "/".
    """
    if raw is None:
        raise PathError("empty path")
    # Canonicalize separators: reject backslashes outright rather than guess.
    if "\\" in raw:
        raise PathError(f"backslash in path component: {raw!r}")
    if raw.startswith("/"):
        raise PathError(f"absolute path not allowed: {raw!r}")
    parts: list[str] = []
    for comp in raw.split("/"):
        if comp in ("", "."):
            # collapse duplicate slashes / leading "./" / trailing "/"
            continue
        if comp == "..":
            raise PathError(f"path traversal (..) not allowed: {raw!r}")
        parts.append(comp)
    return tuple(parts)


_TAR_KIND = {
    tarfile.REGTYPE: "file",
    tarfile.AREGTYPE: "file",
    tarfile.CONTTYPE: "file",
    tarfile.DIRTYPE: "dir",
    tarfile.SYMTYPE: "symlink",
    tarfile.LNKTYPE: "hardlink",
    tarfile.FIFOTYPE: "fifo",
    tarfile.CHRTYPE: "dev",
    tarfile.BLKTYPE: "dev",
}


@dataclass
class Inventory:
    """A normalized set of entries plus any structural problems found while
    building it (bad paths are structural violations, not silently dropped)."""

    entries: list[Entry] = field(default_factory=list)
    structural_errors: list[str] = field(default_factory=list)

    def by_path(self) -> dict[tuple[str, ...], list[Entry]]:
        d: dict[tuple[str, ...], list[Entry]] = {}
        for e in self.entries:
            d.setdefault(e.parts, []).append(e)
        return d


def xz_multistream_reason(path: str) -> Optional[str]:
    """Return a reason string if an .xz file has MORE than one stream / trailing
    bytes after the first stream, else None.

    tarfile ('r:*') reads only the FIRST xz stream, so a concatenated second xz
    stream (or appended tar) is never inspected by the metadata checks — yet
    `tar xf` at install time unpacks ALL of it. An attacker can hide a setuid
    binary in stream 2. We detect any trailing data and reject (R4-01 red-team
    finding #9). Only applies to xz (the shipped format); non-xz inputs return
    None here (uncompressed fixtures / other formats).
    """
    try:
        with open(path, "rb") as fh:
            if fh.read(6) != b"\xfd7zXZ\x00":
                return None  # not xz — nothing to check here
            fh.seek(0)
            dec = lzma.LZMADecompressor()
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                dec.decompress(chunk)
                if dec.eof:
                    # first stream finished; any leftover (buffered or still in
                    # the file) is a second stream / trailing garbage.
                    if dec.unused_data:
                        return "archive contains more than one xz stream (concatenated) — trailing data after the first stream is never inspected; refusing"
                    if fh.read(1):
                        return "archive has trailing bytes after the first xz stream — refusing (hidden second stream)"
                    return None
    except (lzma.LZMAError, OSError) as e:
        return f"cannot verify xz stream structure: {e}"
    return None


def _read_tar_members(inv: Inventory, **open_args) -> None:
    """Append one Entry per tar member to `inv`, from RECORDED metadata only."""
    try:
        with tarfile.open(**open_args) as tf:
            for ti in tf:
                try:
                    parts = normalize_path(ti.name)
                except PathError as e:
                    inv.structural_errors.append(str(e))
                    continue
                if not parts:
                    # an entry that normalizes to the root itself ("." or "/")
                    continue
                kind = _TAR_KIND.get(ti.type, "other")
                inv.entries.append(
                    Entry(
                        parts=parts,
                        kind=kind,
                        mode=ti.mode & 0o7777,
                        uid=ti.uid,
                        gid=ti.gid,
                        linkname=ti.linkname or "",
                    )
                )
    except (tarfile.TarError, OSError, EOFError) as e:
        inv.structural_errors.append(f"cannot read archive: {e}")


def inventory_from_archive(path: str) -> Inventory:
    """Read tar metadata WITHOUT extracting. Auto-detects xz/gz/bz2.

    Reading TarInfo is metadata-only: no member is ever written to disk, so a
    crafted archive (symlink escape, device node, etc.) is inspected safely.
    """
    inv = Inventory()
    multi = xz_multistream_reason(path)
    if multi:
        inv.structural_errors.append(multi)
        return inv
    # "r:*" transparently handles .xz/.gz/.bz2/uncompressed. We only read
    # members; nothing is extracted.
    _read_tar_members(inv, name=path, mode="r:*")
    return inv


# --- Debian packages ---------------------------------------------------------
AR_MAGIC = b"!<arch>\n"
# Where build/scripts/package.sh installs the browser inside the package. The
# privileged-file invariant is applied to THIS directory as the install root.
DEB_INSTALL_ROOT = ("usr", "lib", "openbook")
# Refuse to buffer an absurd member: the real package is a few hundred MB.
DEB_MAX_DATA_BYTES = 4 * 1024 * 1024 * 1024


class DebError(Exception):
    """The file is not a Debian package this tool can read."""


def is_deb(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(len(AR_MAGIC)) == AR_MAGIC
    except OSError:
        return False


def _deb_data_member(path: str) -> tuple[str, bytes]:
    """Return (member name, raw bytes) of the package's filesystem archive.

    A .deb is an `ar` archive: debian-binary, control.tar.*, data.tar.*. The
    container is parsed here with the standard library so that a malformed
    package is diagnosed precisely instead of surfacing as a tool error.
    """
    members: list[tuple[str, int, int]] = []  # name, offset, size
    with open(path, "rb") as fh:
        if fh.read(len(AR_MAGIC)) != AR_MAGIC:
            raise DebError("not an ar archive (bad magic)")
        total = os.fstat(fh.fileno()).st_size
        while True:
            header = fh.read(60)
            if not header:
                break
            if len(header) < 60:
                raise DebError("truncated ar member header")
            if header[58:60] != b"`\n":
                raise DebError("corrupt ar member header (bad terminator)")
            name = header[:16].decode("ascii", "replace").rstrip()
            if name.endswith("/"):
                name = name[:-1]
            try:
                size = int(header[48:58].decode("ascii").strip())
            except ValueError:
                raise DebError(f"corrupt ar member header (size of {name!r})") from None
            offset = fh.tell()
            if size < 0 or offset + size > total:
                raise DebError(f"ar member {name!r} runs past the end of the file (truncated package)")
            members.append((name, offset, size))
            fh.seek(offset + size + (size & 1))
        if not members or members[0][0] != "debian-binary":
            raise DebError("not a Debian package (first ar member is not debian-binary)")
        fh.seek(members[0][1])
        version = fh.read(members[0][2])
        if not version.startswith(b"2."):
            raise DebError(f"unsupported Debian package format version {version[:8]!r}")
        data = [m for m in members if m[0] == "data.tar" or m[0].startswith("data.tar.")]
        if len(data) != 1:
            raise DebError(f"expected exactly one data.tar member, found {len(data)} "
                           f"(members: {', '.join(m[0] for m in members)})")
        name, offset, size = data[0]
        if size > DEB_MAX_DATA_BYTES:
            raise DebError(f"{name} is implausibly large ({size} bytes)")
        fh.seek(offset)
        raw = fh.read(size)
        if len(raw) != size:
            raise DebError(f"short read of {name}")
        return name, raw


def _zstd_decompress(raw: bytes, deb_path: str) -> bytes:
    """Decompress a zstd data.tar. Python gained zstd in 3.14; before that the
    system tools dpkg itself relies on are used, and their failure is reported."""
    try:
        from compression import zstd  # type: ignore[import-not-found]
        return zstd.decompress(raw)
    except ImportError:
        pass
    attempts = []
    if shutil.which("zstd"):
        attempts.append((["zstd", "-dc"], raw))
    if shutil.which("dpkg-deb"):
        attempts.append((["dpkg-deb", "--fsys-tarfile", deb_path], None))
    if not attempts:
        raise DebError("data.tar.zst needs zstd support: install 'zstd' or 'dpkg' "
                       "(or run under Python >= 3.14)")
    errors = []
    for cmd, stdin in attempts:
        try:
            cp = subprocess.run(cmd, input=stdin, capture_output=True, timeout=600)
        except (OSError, subprocess.SubprocessError) as e:
            errors.append(f"{cmd[0]}: {e}")
            continue
        if cp.returncode == 0 and cp.stdout:
            return cp.stdout
        errors.append(f"{cmd[0]} exited {cp.returncode}: "
                      f"{cp.stderr.decode('utf-8', 'replace').strip()[:200]}")
    raise DebError("could not decompress data.tar.zst — " + "; ".join(errors))


def deb_data_tar_bytes(path: str) -> bytes:
    """The package's filesystem archive as an UNCOMPRESSED tar stream."""
    name, raw = _deb_data_member(path)
    try:
        if name == "data.tar":
            return raw
        if name == "data.tar.xz":
            dec = lzma.LZMADecompressor()
            out = dec.decompress(raw)
            if not dec.eof or dec.unused_data:
                # Same hidden-second-stream rule as for a .tar.xz (R4-01 #9).
                raise DebError("data.tar.xz is truncated or has data after its first xz stream")
            return out
        if name == "data.tar.gz":
            return gzip.decompress(raw)
        if name == "data.tar.bz2":
            return bz2.decompress(raw)
        if name == "data.tar.zst":
            return _zstd_decompress(raw, path)
    except (lzma.LZMAError, OSError, EOFError, ValueError) as e:
        raise DebError(f"{name} is corrupt: {e}") from None
    raise DebError(f"unsupported filesystem-archive compression: {name}")


def inventory_from_deb(path: str) -> Inventory:
    """Inventory of EVERYTHING the package installs, from recorded tar metadata."""
    inv = Inventory()
    try:
        data = deb_data_tar_bytes(path)
    except (DebError, OSError) as e:
        inv.structural_errors.append(f"cannot read archive: not a readable Debian package: {e}")
        return inv
    _read_tar_members(inv, fileobj=io.BytesIO(data), mode="r:")
    return inv


def validate_deb_inventory(inv: Inventory, *, full: bool = False) -> Result:
    """Apply the privileged-file invariant to a Debian package.

    Two checks, because a package is more than its install directory:

      1. the install tree at DEB_INSTALL_ROOT is validated by the SAME policy as
         a tarball (required files, privileged prefs, ancestors, link targets,
         and the whole payload when `full`), re-rooted so one model serves both;
      2. the rest of the package — the directories that lead to the install
         tree, the /usr/bin launcher, the desktop entry, the icons — is installed
         by dpkg as root with exactly the recorded owner and mode, so every
         entry must be root-owned, not group/other-writable, free of
         setuid/setgid, and not a special file; links must not point outside
         the package.
    """
    res = Result(ok=True)
    for err in inv.structural_errors:
        res.add(err)
    if not inv.entries:
        if res.ok:
            res.add("empty inventory — nothing to verify")
        return res
    n = len(DEB_INSTALL_ROOT)
    label = "/".join(DEB_INSTALL_ROOT)
    res.root = label
    by_path = inv.by_path()

    # (2) the whole package, and the chain of directories down to the install root
    for e in inv.entries:
        if e.kind in ("file", "dir"):
            if e.uid != 0 or e.gid != 0:
                res.add(f"package entry not root-owned (uid={e.uid} gid={e.gid}, {e.kind}): {e.path}")
            if e.group_or_other_writable:
                res.add(f"package entry group/other-writable (mode={oct(e.mode)}, {e.kind}): {e.path}")
            if e.mode & 0o6000:
                res.add(f"package entry has a setuid/setgid bit (mode={oct(e.mode)}, {e.kind}): {e.path}")
        elif e.kind in ("fifo", "dev", "other"):
            res.add(f"package contains a special file (kind={e.kind}): {e.path}")
        elif e.kind == "hardlink" and e.parts[:n] != DEB_INSTALL_ROOT:
            # A tar hardlink names another member by its ARCHIVE-ROOT-relative path
            # (never relative to its own directory), and dpkg links whatever is at
            # that path under the installation root. So outside the install tree it
            # must name a regular file that this package itself ships; hardlinks
            # INSIDE the install tree are judged by the shared policy below.
            try:
                resolved = (() if e.linkname.startswith("/")
                            else _resolve_relative((), e.linkname))
            except PathError:
                resolved = ()
            if not resolved:
                res.add(f"{e.kind} target escapes the package: {e.path} -> {e.linkname}")
            elif not any(t.kind == "file" for t in by_path.get(resolved, [])):
                res.add(f"hardlink target is not a regular file in the package: "
                        f"{e.path} -> {e.linkname}")
        elif e.parts[:n] != DEB_INSTALL_ROOT and e.linkname:
            # Links INSIDE the install tree are judged by the shared policy below.
            try:
                resolved = (normalize_path(e.linkname) if e.linkname.startswith("/")
                            else _resolve_relative(e.parts[:-1], e.linkname))
            except PathError:
                resolved = ()
            if not resolved:
                res.add(f"{e.kind} target escapes the package: {e.path} -> {e.linkname}")
    for i in range(1, n + 1):
        anc = DEB_INSTALL_ROOT[:i]
        matches = by_path.get(anc)
        if not matches:
            res.add(f"missing directory entry (cannot verify): {'/'.join(anc)}")
        elif any(m.kind != "dir" for m in matches):
            res.add(f"install-root ancestor is not a directory "
                    f"(kind={', '.join(sorted(m.kind for m in matches))}): {'/'.join(anc)}")

    # (1) the install tree, under the shared policy
    tree = Inventory()
    for e in inv.entries:
        if e.parts[:n] == DEB_INSTALL_ROOT:
            linkname = e.linkname
            if e.kind == "hardlink" and linkname and not linkname.startswith("/"):
                # The shared policy resolves a hardlink target from the archive root,
                # and the tree is re-rooted here, so a target inside the install tree
                # is re-rooted with it. Any other target is left as it is and is
                # refused below as escaping the install root.
                try:
                    target = _resolve_relative((), linkname)
                except PathError:
                    target = ()
                if target[:n] == DEB_INSTALL_ROOT:
                    linkname = "/".join((DEB_INSTALL_ROOT[-1], *target[n:]))
            tree.entries.append(Entry(parts=(DEB_INSTALL_ROOT[-1], *e.parts[n:]), kind=e.kind,
                                      mode=e.mode, uid=e.uid, gid=e.gid, linkname=linkname))
    if not tree.entries:
        res.add(f"required privileged file missing at expected position: the package has no "
                f"install tree at {label}")
        return res
    inner = validate_inventory(tree, require_all_present=True, full=full)
    for v in inner.violations:
        res.add(f"[{label}] {v}")
    return res


def _lstat_kind(st: os.stat_result) -> str:
    m = st.st_mode
    if stat.S_ISLNK(m):
        return "symlink"
    if stat.S_ISDIR(m):
        return "dir"
    if stat.S_ISREG(m):
        return "file"
    if stat.S_ISFIFO(m):
        return "fifo"
    if stat.S_ISCHR(m) or stat.S_ISBLK(m):
        return "dev"
    return "other"


def _entry_from_lstat(parts: tuple[str, ...], full: str, inv: Inventory) -> None:
    try:
        st = os.lstat(full)
    except OSError as e:
        inv.structural_errors.append(f"cannot stat {'/'.join(parts)}: {e}")
        return
    linkname = ""
    if stat.S_ISLNK(st.st_mode):
        try:
            linkname = os.readlink(full)
        except OSError:
            linkname = "?"
    inv.entries.append(
        Entry(
            parts=parts,
            kind=_lstat_kind(st),
            mode=stat.S_IMODE(st.st_mode),
            uid=st.st_uid,
            gid=st.st_gid,
            linkname=linkname,
        )
    )


def inventory_from_tree(root: str) -> Inventory:
    """Walk an installed tree with lstat (symlinks are entries, never followed).

    To share ONE model with archive mode, the install-root directory itself is
    represented as the single top-level component (its basename), and every
    walked path is recorded beneath it. The directory chain from the root down is
    included so ancestor ownership/mode/type are validated exactly as for an
    archive.
    """
    inv = Inventory()
    root = os.path.realpath(root)
    rootname = os.path.basename(root) or "ROOT"
    # The install root directory itself is a privileged ancestor: record it.
    _entry_from_lstat((rootname,), root, inv)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        # Record directories (including symlinked dirs, which os.walk lists in
        # dirnames — we lstat them so a symlinked dir shows kind="symlink").
        for name in list(dirnames) + filenames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            if rel == ".":
                continue
            try:
                relparts = normalize_path(rel.replace(os.sep, "/"))
            except PathError as e:
                inv.structural_errors.append(str(e))
                continue
            _entry_from_lstat((rootname, *relparts), full, inv)
        # Do not descend into symlinked directories (followlinks=False already);
        # keep walking real subdirs.
    return inv


# --- the rules (source-agnostic) --------------------------------------------
@dataclass
class Result:
    ok: bool
    violations: list[str] = field(default_factory=list)
    root: Optional[str] = None

    def add(self, reason: str) -> None:
        self.ok = False
        self.violations.append(reason)


def _single_install_root(inv: Inventory) -> tuple[Optional[str], list[str]]:
    """Return (root_component, errors). Every entry must share ONE top-level
    directory component — that shared directory IS the install root. Multiple
    distinct top-level components mean the archive is not one install tree
    (R4-01 "different roots" bypass)."""
    tops = {e.parts[0] for e in inv.entries if e.parts}
    errors: list[str] = []
    if not tops:
        errors.append("archive/tree contains no entries")
        return None, errors
    if len(tops) > 1:
        errors.append(
            "entries span multiple top-level roots "
            f"({', '.join(sorted(tops))}) — a single install tree is required"
        )
        return None, errors
    return next(iter(tops)), errors


def _privileged_paths(root: str, inv: Inventory) -> set[tuple[str, ...]]:
    """The set of paths that must satisfy the privileged-file invariant:
    the three required files (or, where the packager packs one into a container
    such as omni.ja, that container), every defaults/pref/*.js, and any native
    host."""
    priv: set[tuple[str, ...]] = set()
    present = {e.parts for e in inv.entries}
    for rel in REQUIRED_RELPATHS:
        want = (root, *rel.split("/"))
        container = CONTAINERISED_RELPATHS.get(rel)
        if want not in present and container and (root, container) in present:
            # Packed into its container (e.g. the AutoConfig loader inside
            # omni.ja): the container carries the privilege requirement, since a
            # writable omni.ja is exactly as dangerous as a writable pref file.
            priv.add((root, container))
        else:
            priv.add(want)
    pref_prefix = (root, *PREF_DIR.split("/"))
    for e in inv.entries:
        base = e.parts[-1] if e.parts else ""
        # every *.js directly under <root>/defaults/pref
        if (
            len(e.parts) == len(pref_prefix) + 1
            and e.parts[: len(pref_prefix)] == pref_prefix
            and base.endswith(".js")
        ):
            priv.add(e.parts)
        # any native-messaging host binary or manifest, wherever it appears
        if _is_native_host_binary(base) or _is_native_host_manifest(base):
            priv.add(e.parts)
    return priv


def _check_privileged_entry(e: Entry, res: Result) -> None:
    if e.kind != "file":
        res.add(
            f"privileged entry is not a regular file (kind={e.kind}"
            + (f" -> {e.linkname}" if e.linkname else "")
            + f"): {e.path}"
        )
        return  # ownership/mode of a non-file is meaningless; type is the failure
    if e.uid != 0 or e.gid != 0:
        res.add(f"privileged entry not root-owned (uid={e.uid} gid={e.gid}): {e.path}")
    if e.group_or_other_writable:
        res.add(f"privileged entry group/other-writable (mode={oct(e.mode)}): {e.path}")
    # Reject setuid/setgid: a setuid-root shipped binary (e.g. the native host)
    # is a direct local-privilege-escalation primitive, and setuid/setgid is
    # never legitimate on these release files. A group/other-write check alone
    # (mode & 0o022) is blind to the special bits — R4-01 red-team finding.
    if e.mode & 0o6000:
        res.add(f"privileged entry has a setuid/setgid bit (mode={oct(e.mode)}): {e.path}")


def _check_ancestors(
    entry_parts: tuple[str, ...],
    by_path: dict[tuple[str, ...], list[Entry]],
    res: Result,
    seen_reported: set[tuple[str, ...]],
) -> None:
    """Every ancestor directory of a privileged entry (up to and including the
    install root) must be an explicit, root-owned, non-writable directory that
    is not a symlink. A writable or user-owned ancestor allows replacing the
    file by rename; a symlinked ancestor allows target substitution."""
    # ancestors from root down to the entry's parent
    for i in range(1, len(entry_parts)):
        anc = entry_parts[:i]
        if anc in seen_reported:
            continue
        matches = by_path.get(anc)
        if not matches:
            # No explicit directory entry for a required ancestor. For a
            # controlled release package we require the chain to be present and
            # verifiable — a missing ancestor entry cannot be proven safe.
            res.add(f"missing ancestor directory entry (cannot verify): {'/'.join(anc)}")
            seen_reported.add(anc)
            continue
        for a in matches:
            if a.kind == "symlink":
                res.add(f"ancestor path is a symlink -> {a.linkname}: {'/'.join(anc)}")
            elif a.kind != "dir":
                res.add(f"ancestor path is not a directory (kind={a.kind}): {'/'.join(anc)}")
            else:
                if a.uid != 0 or a.gid != 0:
                    res.add(
                        f"ancestor dir not root-owned (uid={a.uid} gid={a.gid}): {'/'.join(anc)}"
                    )
                if a.group_or_other_writable:
                    res.add(
                        f"ancestor dir group/other-writable (mode={oct(a.mode)}): {'/'.join(anc)}"
                    )
                # setuid/setgid on a privileged directory is a hardening red flag
                # (setgid changes the group of files created within) and is never
                # legitimate in a locked-down install tree — R4-01 red-team.
                if a.mode & 0o6000:
                    res.add(
                        f"ancestor dir has a setuid/setgid bit (mode={oct(a.mode)}): {'/'.join(anc)}"
                    )
        seen_reported.add(anc)


def validate_inventory(inv: Inventory, *, require_all_present: bool, full: bool = False) -> Result:
    """Run the full privileged-file invariant over an inventory.

    require_all_present: when True (archive/root of a real package) the three
    required files MUST exist. The rules are otherwise identical for archive and
    installed trees — one model, no divergence (R4-02 acceptance).

    full: when True, enforce the WHOLE-payload integrity contract (T2-07) — EVERY
    file/dir must be root-owned and not group/other-writable with no setuid/setgid,
    and no FIFO/device/special entries anywhere — not just the privileged config.
    A root-owned config is meaningless if the executable, libraries, or bundled
    extensions can be replaced by a non-root user."""
    res = Result(ok=True)

    # 0. Structural path problems (absolute / traversal / backslash) are hard
    #    failures regardless of anything else.
    for err in inv.structural_errors:
        res.add(err)

    if not inv.entries:
        if res.ok:
            res.add("empty inventory — nothing to verify")
        return res

    # 1. Exactly one install root.
    root, root_errs = _single_install_root(inv)
    for err in root_errs:
        res.add(err)
    if root is None:
        return res
    res.root = root

    by_path = inv.by_path()

    # 2. Duplicate normalized names (e.g. a regular openbook.cfg AND a symlink
    #    openbook.cfg both normalizing to <root>/openbook.cfg) are ambiguous and
    #    a substitution vector — reject (R4-01 archive_duplicate_cfg_symlink).
    for parts, matches in by_path.items():
        if len(matches) > 1:
            kinds = ", ".join(sorted(m.kind for m in matches))
            res.add(f"duplicate entry for normalized path (kinds: {kinds}): {'/'.join(parts)}")

    # 3. Required files must exist at EXACT relative positions under the root,
    #    or — for entries the packager legitimately packs into a container — the
    #    container must be present and privileged in their place.
    for rel in REQUIRED_RELPATHS:
        want = (root, *rel.split("/"))
        if want in by_path:
            continue
        container = CONTAINERISED_RELPATHS.get(rel)
        if container and (root, container) in by_path:
            # The container is added to the privileged set below, so its
            # ownership and mode are checked exactly like a loose file's.
            continue
        if require_all_present:
            res.ok = False
            extra = (f" (nor inside {container}, which is also absent)" if container else "")
            res.violations.append(
                f"required privileged file missing at expected position: {'/'.join(want)}{extra}"
            )

    # 4. Every privileged entry: correct type, root-owned, not writable; and its
    #    whole ancestor chain is safe.
    priv = _privileged_paths(root, inv)
    seen_anc: set[tuple[str, ...]] = set()
    for parts in sorted(priv):
        matches = by_path.get(parts)
        if not matches:
            # A required-by-position file that is simply absent is handled in (3);
            # a defaults/pref/*.js or native host we derived from the inventory
            # always has a match. Nothing to check when absent.
            continue
        for e in matches:
            _check_privileged_entry(e, res)
        _check_ancestors(parts, by_path, res, seen_anc)

    # 5. No symlink/hardlink anywhere may target a path outside the install root
    #    or use an absolute target (escape / substitution), even if it is not
    #    itself a privileged file.
    for e in inv.entries:
        if e.kind in ("symlink", "hardlink") and e.linkname:
            tgt = e.linkname
            if tgt.startswith("/"):
                res.add(f"{e.kind} uses absolute target (escapes root): {e.path} -> {tgt}")
                continue
            # A symlink target is relative to the link's own directory. A tar HARDLINK
            # target is not: it names another archive member by its archive-root-
            # relative path (angle 4 F6). Resolving it from the member's directory made
            # "etc/shadow" look like <dir>/etc/shadow, inside the root, when extraction
            # links the real system file.
            base_dir = () if e.kind == "hardlink" else e.parts[:-1]
            try:
                resolved = _resolve_relative(base_dir, tgt)
            except PathError:
                res.add(f"{e.kind} target escapes install root: {e.path} -> {tgt}")
                continue
            if not resolved or resolved[0] != root:
                res.add(f"{e.kind} target escapes install root: {e.path} -> {tgt}")
                continue
            if e.kind == "hardlink":
                # It must name a regular file that is actually in the archive.
                target_entries = by_path.get(resolved, [])
                if not any(t.kind == "file" for t in target_entries):
                    res.add(f"hardlink target is not a regular file in the archive: "
                            f"{e.path} -> {tgt}")

    # 6. FULL-payload integrity (T2-07): every file/dir in the tree — the browser
    #    executable, libraries, bundled extensions, launcher, everything — must be
    #    root-owned, not group/other-writable, and free of setuid/setgid; no
    #    FIFO/device/special files may appear anywhere. This closes the gap where
    #    a non-root or setuid executable/library/XPI was blessed because only the
    #    three config files were checked.
    if full:
        for e in inv.entries:
            if e.kind in ("file", "dir"):
                if e.uid != 0 or e.gid != 0:
                    res.add(f"payload entry not root-owned (uid={e.uid} gid={e.gid}, {e.kind}): {e.path}")
                if e.group_or_other_writable:
                    res.add(f"payload entry group/other-writable (mode={oct(e.mode)}, {e.kind}): {e.path}")
                if e.mode & 0o6000:
                    res.add(f"payload entry has a setuid/setgid bit (mode={oct(e.mode)}, {e.kind}): {e.path}")
            elif e.kind in ("fifo", "dev", "other"):
                res.add(f"payload contains a special file (kind={e.kind}): {e.path}")
            # symlink/hardlink escape already checked in step 5.

    return res


def _resolve_relative(base_dir: tuple[str, ...], target: str) -> tuple[str, ...]:
    """Resolve a relative link target against base_dir, forbidding escape above
    the top-level root."""
    parts = list(base_dir)
    for comp in target.split("/"):
        if comp in ("", "."):
            continue
        if comp == "..":
            if not parts:
                raise PathError("escapes root")
            parts.pop()
        else:
            parts.append(comp)
    return tuple(parts)


# --- CLI ---------------------------------------------------------------------
def _report(res: Result, label: str) -> int:
    if res.ok:
        print(f"verify-release-permissions: OK — {label}: privileged entries are "
              f"root-owned, correctly typed, and not user-writable (root='{res.root}')")
        return EXIT_OK
    print(f"verify-release-permissions: FAIL — {label}:", file=sys.stderr)
    for v in res.violations:
        print(f"  - {v}", file=sys.stderr)
    # Distinguish "missing required file" (exit 3) from other violations (5) to
    # preserve the previous gate's exit-code contract where the only problem is
    # absence.
    only_missing = res.violations and all(
        "required privileged file missing" in v or "cannot read archive" in v
        or "contains no entries" in v
        for v in res.violations
    )
    return EXIT_MISSING if only_missing else EXIT_VIOLATION


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(
        prog="verify-release-permissions",
        description="Verify OpenBook privileged-file ownership/mode/layout (§11).",
    )
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--archive", metavar="FILE", help="a produced .tar.{xz,bz2,gz} or .deb")
    g.add_argument("--root", metavar="DIR", help="a staged/installed release tree")
    p.add_argument("--full", action="store_true",
                   help="enforce whole-payload integrity: EVERY file/dir root-owned, "
                        "non-writable, no setuid/setgid/special (T2-07). Use for an "
                        "installed/staged browser tree.")
    try:
        args = p.parse_args(argv)
    except SystemExit:
        return EXIT_USAGE

    if args.archive:
        if not os.path.isfile(args.archive):
            print(f"archive does not exist: {args.archive}", file=sys.stderr)
            return EXIT_MISSING
        # Detected by content, not by file name: a .deb is an ar container.
        if is_deb(args.archive):
            res = validate_deb_inventory(inventory_from_deb(args.archive), full=args.full)
            return _report(res, f"Debian package {args.archive}")
        if args.archive.endswith(".deb"):
            print(f"verify-release-permissions: FAIL — {args.archive}: cannot read archive: "
                  f"named .deb but not a Debian package (no ar magic)", file=sys.stderr)
            return EXIT_MISSING
        inv = inventory_from_archive(args.archive)
        res = validate_inventory(inv, require_all_present=True, full=args.full)
        return _report(res, f"archive {args.archive}")

    # --root
    if not os.path.isdir(args.root):
        print(f"root directory does not exist: {args.root}", file=sys.stderr)
        return EXIT_MISSING
    inv = inventory_from_tree(args.root)
    res = validate_inventory(inv, require_all_present=True, full=args.full)
    return _report(res, f"tree {args.root}")


if __name__ == "__main__":
    sys.exit(main())
