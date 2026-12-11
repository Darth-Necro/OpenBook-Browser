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
# Usage:
#   verify_release_permissions.py --archive FILE.tar.{xz,bz2,gz}
#   verify_release_permissions.py --archive FILE.deb      (read via its data.tar; format
#                                                          is detected from the ar magic)
#   verify_release_permissions.py --root DIR
#
# Exit codes (kept compatible with the previous shell gate):
#   0  ok
#   2  usage error
#   3  missing required file / unreadable archive
#   5  ownership / mode / type / layout violation
from __future__ import annotations

import argparse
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
    # Owner NAMES as recorded in the archive. GNU tar run as root WITHOUT
    # --numeric-owner maps by name when the account exists, so uid 0 with an
    # uname of "nobody" extracts as a user-owned privileged file (F7). "" is
    # tolerated (a numeric-only archive); anything but "root" is not.
    uname: str = ""
    gname: str = ""

    @property
    def name_owned_by_non_root(self) -> bool:
        return self.uname not in ("", "root") or self.gname not in ("", "root")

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
    try:
        # "r:*" transparently handles .xz/.gz/.bz2/uncompressed. We only read
        # members; nothing is extracted.
        with tarfile.open(path, mode="r:*") as tf:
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
                        uname=ti.uname or "",
                        gname=ti.gname or "",
                    )
                )
    except (tarfile.TarError, OSError, EOFError) as e:
        inv.structural_errors.append(f"cannot read archive: {e}")
    return inv


# --- .deb --------------------------------------------------------------------
# The release-permissions gate used to open every candidate with tarfile, so a
# .deb (an `ar` archive) was always "cannot read archive" and the
# release-permissions-invariant gate FAILED for the one artifact the APT channel
# publishes. A .deb is read through its data.tar member; only an archive that
# genuinely cannot be read fails.
AR_MAGIC = b"!<arch>\n"
DEB_PAYLOAD_ROOT = ("usr", "lib", "openbook")   # where package.sh stages the browser
_MAX_DEB_BYTES = 2 << 30


def is_deb(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(8) == AR_MAGIC
    except OSError:
        return False


def _ar_member(path: str, want_prefix: str) -> tuple[Optional[str], Optional[bytes], list[str]]:
    """Return (name, bytes, problems) of the first ar member whose name starts
    with want_prefix. Parses the ar container directly; nothing is extracted."""
    problems: list[str] = []
    try:
        size_total = os.path.getsize(path)
        if size_total > _MAX_DEB_BYTES:
            return None, None, [f"cannot read archive: .deb larger than {_MAX_DEB_BYTES} bytes"]
        with open(path, "rb") as fh:
            if fh.read(8) != AR_MAGIC:
                return None, None, ["cannot read archive: not an ar archive"]
            while True:
                hdr = fh.read(60)
                if not hdr:
                    break
                if len(hdr) < 60 or hdr[58:60] != b"`\n":
                    return None, None, ["cannot read archive: corrupt ar member header"]
                name = hdr[0:16].decode("ascii", "replace").strip().rstrip("/")
                try:
                    size = int(hdr[48:58].decode("ascii").strip())
                except ValueError:
                    return None, None, ["cannot read archive: corrupt ar member size"]
                if name.startswith(want_prefix):
                    data = fh.read(size)
                    if len(data) != size:
                        return None, None, ["cannot read archive: truncated ar member"]
                    return name, data, problems
                fh.seek(size + (size & 1), 1)
    except OSError as e:
        return None, None, [f"cannot read archive: {e}"]
    return None, None, ["cannot read archive: .deb has no data.tar member"]


def _deb_data_tar(path: str) -> tuple[Optional[bytes], list[str]]:
    """The decompressed data.tar of a .deb (xz/gz/bz2/plain natively; zstd via
    dpkg-deb or zstd when present). Returns (tar bytes, problems)."""
    name, data, problems = _ar_member(path, "data.tar")
    if data is None:
        return None, problems
    if name.endswith(".zst"):
        for cmd in (["dpkg-deb", "--fsys-tarfile", path], ["zstd", "-dc"]):
            if shutil.which(cmd[0]):
                try:
                    r = subprocess.run(cmd, input=None if cmd[0] == "dpkg-deb" else data,
                                       capture_output=True, timeout=300)
                except (OSError, subprocess.SubprocessError) as e:
                    problems.append(f"cannot read archive: {cmd[0]} failed: {e}")
                    continue
                if r.returncode == 0 and r.stdout:
                    return r.stdout, []
                problems.append(f"cannot read archive: {cmd[0]} exited {r.returncode}")
        return None, problems or ["cannot read archive: zstd data.tar and neither dpkg-deb nor zstd is available"]
    return data, []   # tarfile "r:*" handles .xz/.gz/.bz2/plain


def inventory_from_deb(path: str) -> tuple[Inventory, list[str]]:
    """Inventory a .deb: the browser payload under usr/lib/openbook is re-rooted
    so the SAME rules that judge a tarball judge it, and every OTHER data member is
    returned for the generic ownership/mode checks."""
    inv = Inventory()
    extra: list[str] = []
    raw, problems = _deb_data_tar(path)
    inv.structural_errors.extend(problems)
    if raw is None:
        return inv, extra
    root_name = DEB_PAYLOAD_ROOT[-1]
    seen_root = False
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
            for ti in tf:
                try:
                    parts = normalize_path(ti.name)
                except PathError as e:
                    inv.structural_errors.append(str(e))
                    continue
                kind = _TAR_KIND.get(ti.type, "other")
                ent = dict(mode=ti.mode & 0o7777, uid=ti.uid, gid=ti.gid, linkname=ti.linkname or "",
                           uname=ti.uname or "", gname=ti.gname or "")
                if parts[:3] == DEB_PAYLOAD_ROOT:
                    seen_root = True
                    inv.entries.append(Entry(parts=(root_name, *parts[3:]), kind=kind, **ent))
                    continue
                if not parts:
                    parts = (".",)
                e = Entry(parts=parts, kind=kind, **ent)
                label = "/".join(parts)
                if kind not in ("file", "dir", "symlink"):
                    extra.append(f"deb member is a special file (kind={kind}): {label}")
                if e.uid != 0 or e.gid != 0 or e.name_owned_by_non_root:
                    extra.append(f"deb member not root-owned (uid={e.uid} gid={e.gid} "
                                 f"uname={e.uname!r} gname={e.gname!r}): {label}")
                if e.group_or_other_writable and kind != "symlink":
                    extra.append(f"deb member group/other-writable (mode={oct(e.mode)}): {label}")
                if e.mode & 0o6000:
                    extra.append(f"deb member has a setuid/setgid bit (mode={oct(e.mode)}): {label}")
                if kind == "symlink" and e.linkname.startswith("/") is False and ".." in e.linkname.split("/"):
                    extra.append(f"deb symlink escapes via '..': {label} -> {e.linkname}")
    except (tarfile.TarError, OSError, EOFError) as ex:
        inv.structural_errors.append(f"cannot read archive: {ex}")
    if not seen_root and not inv.structural_errors:
        inv.structural_errors.append(
            f"not an OpenBook .deb: no payload under {'/'.join(DEB_PAYLOAD_ROOT)} (nothing to verify)")
    if not inv.structural_errors:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        # R3-01: members outside the payload (etc/cron.d, usr/sbin, ...) and the control
        # tarball (maintainer scripts, conffiles, triggers) used to be judged only for
        # ownership and mode. Only the names on a short allowlist may exist; the CONTENT
        # of the permitted ones is bound by the signed deb inventory (deb_binding.py).
        try:
            import deb_binding
            control, data, _ = deb_binding.read_deb(path, check_dpkg=False)
            extra.extend(f"deb: {w}" for w in deb_binding.policy_problems(control, data, ownership=False))
        except deb_binding.DebError as e:
            inv.structural_errors.append(f"cannot read archive: {e}")
    return inv, extra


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
    elif e.name_owned_by_non_root:
        res.add(f"privileged entry owner NAME is not root (uname={e.uname!r} gname={e.gname!r}; "
                f"extraction as root maps by name): {e.path}")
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
            # resolve the link target relative to the link's parent and ensure
            # it stays within the install root
            # A tar HARDLINK target is named from the archive root; only a symlink
            # resolves relative to the link's own directory.
            base_dir = e.parts[:-1]
            if e.kind == "hardlink":
                # hardlink names carry the top-level directory as their first component
                try:
                    resolved = _resolve_relative((), tgt)
                except PathError:
                    res.add(f"{e.kind} target escapes install root: {e.path} -> {e.linkname}")
                    continue
                if not resolved or resolved[0] != root:
                    res.add(f"{e.kind} target escapes install root: {e.path} -> {e.linkname}")
                continue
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
                elif e.name_owned_by_non_root:
                    res.add(f"payload entry owner NAME is not root (uname={e.uname!r} gname={e.gname!r}): {e.path}")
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
    g.add_argument("--archive", metavar="FILE", help="a produced .tar.{xz,bz2,gz}")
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
        if is_deb(args.archive):
            inv, extra = inventory_from_deb(args.archive)
            res = validate_inventory(inv, require_all_present=True, full=args.full)
            for msg in extra:
                res.add(msg)
            return _report(res, f"deb {args.archive}")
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
