#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Regression tests for the structured release-permissions validator (R4-01/R4-02).

These are intent-level tests: each case asserts that a specific UNSAFE layout is
REJECTED for the intended reason and that a valid layout PASSES. Crafted archives
are built with tarfile metadata only and are NEVER extracted (the validator reads
TarInfo without writing any member to disk).

The cases map to the audit's representative fixtures:
  archive_common_parent_world_writable, archive_same_top_root_different_installs,
  archive_duplicate_cfg_symlink, archive_extra_pref_symlink,
  archive_native_host_symlink, installed_root_extra_writable_pref, and the safe
  positive controls.

Run: python3 tests/release/test_verify_permissions.py
"""
from __future__ import annotations

import io
import os
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "build" / "scripts"))

import verify_release_permissions as vrp  # noqa: E402

FAILURES: list[str] = []
CHECKS = 0


def _expect(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append(msg)
        print(f"  FAIL: {msg}", file=sys.stderr)


# --- tar fixture builder (metadata only; never extracted) -------------------
class TarBuilder:
    def __init__(self) -> None:
        self._members: list[tuple[tarfile.TarInfo, bytes | None]] = []

    def add(self, name, *, kind="file", mode=0o644, uid=0, gid=0,
            content=b"", linkname="") -> "TarBuilder":
        ti = tarfile.TarInfo(name=name)
        ti.mode = mode
        ti.uid = uid
        ti.gid = gid
        ti.uname = "root" if uid == 0 else "user"
        ti.gname = "root" if gid == 0 else "user"
        data: bytes | None = None
        if kind == "file":
            ti.type = tarfile.REGTYPE
            ti.size = len(content)
            data = content
        elif kind == "dir":
            ti.type = tarfile.DIRTYPE
            ti.mode = mode if mode != 0o644 else 0o755
        elif kind == "symlink":
            ti.type = tarfile.SYMTYPE
            ti.linkname = linkname
        elif kind == "hardlink":
            ti.type = tarfile.LNKTYPE
            ti.linkname = linkname
        elif kind == "fifo":
            ti.type = tarfile.FIFOTYPE
        else:
            raise ValueError(kind)
        self._members.append((ti, data))
        return self

    def valid_tree(self, root="openbook") -> "TarBuilder":
        """A safe, complete install tree — the positive control skeleton."""
        self.add(root, kind="dir", mode=0o755)
        self.add(f"{root}/openbook.cfg", mode=0o644)
        self.add(f"{root}/defaults", kind="dir", mode=0o755)
        self.add(f"{root}/defaults/pref", kind="dir", mode=0o755)
        self.add(f"{root}/defaults/pref/autoconfig.js", mode=0o644)
        self.add(f"{root}/distribution", kind="dir", mode=0o755)
        self.add(f"{root}/distribution/policies.json", mode=0o644)
        return self

    def write(self, path: str) -> None:
        with tarfile.open(path, "w") as tf:  # uncompressed; validator reads r:*
            for ti, data in self._members:
                tf.addfile(ti, io.BytesIO(data) if data is not None else None)


def run_archive(builder: TarBuilder) -> vrp.Result:
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "artifact.tar")
        builder.write(p)
        inv = vrp.inventory_from_archive(p)
        return vrp.validate_inventory(inv, require_all_present=True)


def _reasons(res: vrp.Result) -> str:
    return " | ".join(res.violations)


# --- archive cases -----------------------------------------------------------
def test_archive_valid_positive_control() -> None:
    res = run_archive(TarBuilder().valid_tree())
    _expect(res.ok, f"valid tree must PASS but failed: {_reasons(res)}")


def test_archive_common_parent_world_writable() -> None:
    # The exact R4-01 regression: root dir recorded 0777. The old awk parser
    # missed it because the dir listing name ended in "/".
    b = TarBuilder()
    b.add("openbook", kind="dir", mode=0o777)
    b.add("openbook/openbook.cfg", mode=0o644)
    b.add("openbook/defaults", kind="dir", mode=0o755)
    b.add("openbook/defaults/pref", kind="dir", mode=0o755)
    b.add("openbook/defaults/pref/autoconfig.js", mode=0o644)
    b.add("openbook/distribution", kind="dir", mode=0o755)
    b.add("openbook/distribution/policies.json", mode=0o644)
    res = run_archive(b)
    _expect(not res.ok, "world-writable common parent must be REJECTED")
    _expect(any("group/other-writable" in v and "ancestor" in v for v in res.violations),
            f"expected ancestor-writable reason, got: {_reasons(res)}")


def test_archive_common_parent_user_owned() -> None:
    b = TarBuilder()
    b.add("openbook", kind="dir", mode=0o755, uid=1000, gid=1000)
    b.add("openbook/openbook.cfg", mode=0o644)
    b.add("openbook/defaults", kind="dir", mode=0o755)
    b.add("openbook/defaults/pref", kind="dir", mode=0o755)
    b.add("openbook/defaults/pref/autoconfig.js", mode=0o644)
    b.add("openbook/distribution", kind="dir", mode=0o755)
    b.add("openbook/distribution/policies.json", mode=0o644)
    res = run_archive(b)
    _expect(not res.ok, "user-owned common parent must be REJECTED")
    _expect(any("ancestor dir not root-owned" in v for v in res.violations),
            f"expected ancestor-not-root reason, got: {_reasons(res)}")


def test_archive_same_top_root_different_installs() -> None:
    # Shared first component "openbook" but the required files live under
    # different subdirs — NOT one install root (R4-01).
    b = TarBuilder()
    b.add("openbook", kind="dir", mode=0o755)
    b.add("openbook/a", kind="dir", mode=0o755)
    b.add("openbook/a/openbook.cfg", mode=0o644)
    b.add("openbook/b", kind="dir", mode=0o755)
    b.add("openbook/b/defaults", kind="dir", mode=0o755)
    b.add("openbook/b/defaults/pref", kind="dir", mode=0o755)
    b.add("openbook/b/defaults/pref/autoconfig.js", mode=0o644)
    b.add("openbook/c", kind="dir", mode=0o755)
    b.add("openbook/c/distribution", kind="dir", mode=0o755)
    b.add("openbook/c/distribution/policies.json", mode=0o644)
    res = run_archive(b)
    _expect(not res.ok, "split installation under one top dir must be REJECTED")
    _expect(any("required privileged file missing at expected position" in v
                for v in res.violations),
            f"expected wrong-position reason, got: {_reasons(res)}")


def test_archive_duplicate_cfg_symlink() -> None:
    b = TarBuilder().valid_tree()
    # a second openbook.cfg, this time a symlink — duplicate normalized name
    b.add("openbook/openbook.cfg", kind="symlink", linkname="defaults/pref/autoconfig.js")
    res = run_archive(b)
    _expect(not res.ok, "duplicate cfg (regular + symlink) must be REJECTED")
    _expect(any("duplicate entry" in v for v in res.violations),
            f"expected duplicate reason, got: {_reasons(res)}")


def test_archive_extra_pref_symlink() -> None:
    b = TarBuilder().valid_tree()
    b.add("openbook/defaults/pref/evil.js", kind="symlink", linkname="../../openbook.cfg")
    res = run_archive(b)
    _expect(not res.ok, "symlinked extra pref JS must be REJECTED")
    _expect(any("not a regular file" in v and "evil.js" in v for v in res.violations),
            f"expected non-regular-file reason for evil.js, got: {_reasons(res)}")


def test_archive_extra_pref_writable_regular() -> None:
    b = TarBuilder().valid_tree()
    b.add("openbook/defaults/pref/extra.js", mode=0o666)
    res = run_archive(b)
    _expect(not res.ok, "world-writable extra pref JS must be REJECTED")
    _expect(any("group/other-writable" in v and "extra.js" in v for v in res.violations),
            f"expected writable extra.js reason, got: {_reasons(res)}")


def test_archive_native_host_symlink() -> None:
    b = TarBuilder().valid_tree()
    b.add("openbook/openbook-vault-host", kind="symlink", linkname="/bin/sh")
    res = run_archive(b)
    _expect(not res.ok, "symlinked native host binary must be REJECTED")
    _expect(any("openbook-vault-host" in v for v in res.violations),
            f"expected native-host reason, got: {_reasons(res)}")


def test_archive_symlinked_ancestor() -> None:
    # defaults/ replaced by a symlink; autoconfig.js reached through it.
    b = TarBuilder()
    b.add("openbook", kind="dir", mode=0o755)
    b.add("openbook/openbook.cfg", mode=0o644)
    b.add("openbook/defaults", kind="symlink", linkname="/etc")
    b.add("openbook/defaults/pref/autoconfig.js", mode=0o644)
    b.add("openbook/distribution", kind="dir", mode=0o755)
    b.add("openbook/distribution/policies.json", mode=0o644)
    res = run_archive(b)
    _expect(not res.ok, "symlinked ancestor must be REJECTED")
    _expect(any("ancestor path is a symlink" in v for v in res.violations),
            f"expected symlinked-ancestor reason, got: {_reasons(res)}")


def test_archive_traversal() -> None:
    b = TarBuilder().valid_tree()
    b.add("openbook/../../etc/cron.d/x", mode=0o644)
    res = run_archive(b)
    _expect(not res.ok, "path traversal must be REJECTED")
    _expect(any("traversal" in v for v in res.violations),
            f"expected traversal reason, got: {_reasons(res)}")


def test_archive_absolute_path() -> None:
    b = TarBuilder().valid_tree()
    b.add("/etc/cron.d/x", mode=0o644)
    res = run_archive(b)
    _expect(not res.ok, "absolute path entry must be REJECTED")
    _expect(any("absolute path" in v for v in res.violations),
            f"expected absolute-path reason, got: {_reasons(res)}")


def test_archive_fifo_required_file() -> None:
    b = TarBuilder()
    b.add("openbook", kind="dir", mode=0o755)
    b.add("openbook/openbook.cfg", kind="fifo")
    b.add("openbook/defaults", kind="dir", mode=0o755)
    b.add("openbook/defaults/pref", kind="dir", mode=0o755)
    b.add("openbook/defaults/pref/autoconfig.js", mode=0o644)
    b.add("openbook/distribution", kind="dir", mode=0o755)
    b.add("openbook/distribution/policies.json", mode=0o644)
    res = run_archive(b)
    _expect(not res.ok, "FIFO in place of a required file must be REJECTED")
    _expect(any("not a regular file" in v for v in res.violations),
            f"expected non-regular reason, got: {_reasons(res)}")


def test_archive_hardlink_cfg() -> None:
    b = TarBuilder()
    b.add("openbook", kind="dir", mode=0o755)
    b.add("openbook/openbook.cfg", kind="hardlink", linkname="openbook/defaults/pref/autoconfig.js")
    b.add("openbook/defaults", kind="dir", mode=0o755)
    b.add("openbook/defaults/pref", kind="dir", mode=0o755)
    b.add("openbook/defaults/pref/autoconfig.js", mode=0o644)
    b.add("openbook/distribution", kind="dir", mode=0o755)
    b.add("openbook/distribution/policies.json", mode=0o644)
    res = run_archive(b)
    _expect(not res.ok, "hardlink in place of a required file must be REJECTED")


def _tree_with_extra(extra) -> TarBuilder:
    b = TarBuilder().valid_tree()
    extra(b)
    return b


def test_archive_hardlink_outside_root_rejected() -> None:
    # tar hardlink targets are archive-root-relative. Resolved against the member's
    # own directory (the old behaviour) "etc/shadow" looked like openbook/lib/etc/shadow
    # and stayed "inside" the root; extracted, it links the system file (angle 4 F6).
    res = run_archive(_tree_with_extra(lambda b: (
        b.add("openbook/lib", kind="dir", mode=0o755),
        b.add("openbook/lib/helper", kind="hardlink", linkname="etc/shadow"))))
    _expect(not res.ok, "a hardlink whose archive-root-relative target is outside the install root "
                        "must be REJECTED")


def test_archive_hardlink_dotdot_rejected() -> None:
    res = run_archive(_tree_with_extra(lambda b: (
        b.add("openbook/lib", kind="dir", mode=0o755),
        b.add("openbook/lib/helper", kind="hardlink", linkname="openbook/../etc/shadow"))))
    _expect(not res.ok, "a hardlink target that climbs out of the root with '..' must be REJECTED")


def test_archive_hardlink_missing_target_rejected() -> None:
    res = run_archive(_tree_with_extra(lambda b: (
        b.add("openbook/lib", kind="dir", mode=0o755),
        b.add("openbook/lib/helper", kind="hardlink", linkname="openbook/lib/nope"))))
    _expect(not res.ok, "a hardlink to a member that is not in the archive must be REJECTED")


def test_archive_hardlink_inside_root_allowed() -> None:
    res = run_archive(_tree_with_extra(lambda b: (
        b.add("openbook/lib", kind="dir", mode=0o755),
        b.add("openbook/lib/real.so", mode=0o755),
        b.add("openbook/lib/alias.so", kind="hardlink", linkname="openbook/lib/real.so"))))
    _expect(res.ok, f"a hardlink to an existing in-root regular file must still PASS: {_reasons(res)}")


def test_archive_missing_required_file() -> None:
    b = TarBuilder()
    b.add("openbook", kind="dir", mode=0o755)
    b.add("openbook/defaults", kind="dir", mode=0o755)
    b.add("openbook/defaults/pref", kind="dir", mode=0o755)
    b.add("openbook/defaults/pref/autoconfig.js", mode=0o644)
    b.add("openbook/distribution", kind="dir", mode=0o755)
    b.add("openbook/distribution/policies.json", mode=0o644)
    res = run_archive(b)  # no openbook.cfg
    _expect(not res.ok, "missing openbook.cfg must be REJECTED")
    _expect(any("required privileged file missing" in v and "openbook.cfg" in v
                for v in res.violations),
            f"expected missing-cfg reason, got: {_reasons(res)}")


def test_archive_multiple_top_roots() -> None:
    b = TarBuilder()
    b.add("a", kind="dir", mode=0o755)
    b.add("a/openbook.cfg", mode=0o644)
    b.add("b", kind="dir", mode=0o755)
    b.add("b/defaults", kind="dir", mode=0o755)
    b.add("b/defaults/pref", kind="dir", mode=0o755)
    b.add("b/defaults/pref/autoconfig.js", mode=0o644)
    res = run_archive(b)
    _expect(not res.ok, "multiple top-level roots must be REJECTED")
    _expect(any("multiple top-level roots" in v for v in res.violations),
            f"expected multiple-roots reason, got: {_reasons(res)}")


# --- pure model cases (root-owned positive controls without needing root) ----
def _mk(parts, kind="file", mode=0o644, uid=0, gid=0, linkname=""):
    return vrp.Entry(parts=tuple(parts), kind=kind, mode=mode, uid=uid, gid=gid,
                     linkname=linkname)


def _valid_model_inventory() -> vrp.Inventory:
    inv = vrp.Inventory()
    inv.entries = [
        _mk(("openbook",), kind="dir", mode=0o755),
        _mk(("openbook", "openbook.cfg")),
        _mk(("openbook", "defaults"), kind="dir", mode=0o755),
        _mk(("openbook", "defaults", "pref"), kind="dir", mode=0o755),
        _mk(("openbook", "defaults", "pref", "autoconfig.js")),
        _mk(("openbook", "distribution"), kind="dir", mode=0o755),
        _mk(("openbook", "distribution", "policies.json")),
    ]
    return inv


def test_model_valid_positive_control() -> None:
    res = vrp.validate_inventory(_valid_model_inventory(), require_all_present=True)
    _expect(res.ok, f"valid root-owned model must PASS: {_reasons(res)}")


def test_model_user_owned_defaults() -> None:
    inv = _valid_model_inventory()
    inv.entries = [e if e.parts != ("openbook", "defaults")
                   else _mk(("openbook", "defaults"), kind="dir", mode=0o755, uid=1000, gid=1000)
                   for e in inv.entries]
    res = vrp.validate_inventory(inv, require_all_present=True)
    _expect(not res.ok, "user-owned defaults/ dir must be REJECTED")
    _expect(any("ancestor dir not root-owned" in v for v in res.violations),
            f"expected ancestor-not-root reason, got: {_reasons(res)}")


def test_model_world_writable_distribution() -> None:
    inv = _valid_model_inventory()
    inv.entries = [e if e.parts != ("openbook", "distribution")
                   else _mk(("openbook", "distribution"), kind="dir", mode=0o777)
                   for e in inv.entries]
    res = vrp.validate_inventory(inv, require_all_present=True)
    _expect(not res.ok, "world-writable distribution/ dir must be REJECTED")


# --- installed-tree adapter cases (no root needed) ---------------------------
def test_installed_enumerates_extra_writable_pref() -> None:
    """R4-02: the --root walker must enumerate EVERY defaults/pref/*.js, not just
    the named loader. On a non-root dev tree ownership already fails; we assert
    the EXTRA writable pref is enumerated and flagged (proving it is inspected)."""
    with tempfile.TemporaryDirectory() as d:
        root = os.path.join(d, "openbook")
        os.makedirs(os.path.join(root, "defaults", "pref"))
        os.makedirs(os.path.join(root, "distribution"))
        Path(root, "openbook.cfg").write_text("// cfg\n")
        Path(root, "defaults", "pref", "autoconfig.js").write_text("// loader\n")
        Path(root, "distribution", "policies.json").write_text("{}\n")
        extra = Path(root, "defaults", "pref", "extra.js")
        extra.write_text("// extra\n")
        os.chmod(extra, 0o666)
        inv = vrp.inventory_from_tree(root)
        res = vrp.validate_inventory(inv, require_all_present=True)
        _expect(not res.ok, "installed tree with extra writable pref must be REJECTED")
        _expect(any("extra.js" in v for v in res.violations),
                f"extra.js must be enumerated and flagged, got: {_reasons(res)}")


def test_installed_symlinked_pref_flagged() -> None:
    with tempfile.TemporaryDirectory() as d:
        root = os.path.join(d, "openbook")
        os.makedirs(os.path.join(root, "defaults", "pref"))
        os.makedirs(os.path.join(root, "distribution"))
        Path(root, "openbook.cfg").write_text("// cfg\n")
        Path(root, "defaults", "pref", "autoconfig.js").write_text("// loader\n")
        Path(root, "distribution", "policies.json").write_text("{}\n")
        os.symlink("/etc/passwd", os.path.join(root, "defaults", "pref", "evil.js"))
        inv = vrp.inventory_from_tree(root)
        res = vrp.validate_inventory(inv, require_all_present=True)
        _expect(not res.ok, "symlinked pref in installed tree must be REJECTED")
        _expect(any("evil.js" in v and "not a regular file" in v for v in res.violations),
                f"expected symlink pref flagged, got: {_reasons(res)}")


# --- red-team regressions (workflow-confirmed bypasses) ----------------------
def test_archive_setuid_native_host_rejected() -> None:
    b = TarBuilder().valid_tree()
    b.add("openbook/lib", kind="dir", mode=0o755)
    b.add("openbook/lib/openbook-vault-host", mode=0o4755, content=b"ELF\n")  # setuid root
    res = run_archive(b)
    _expect(not res.ok, "setuid-root native host must be REJECTED (LPE primitive)")
    _expect(any("setuid/setgid" in v and "openbook-vault-host" in v for v in res.violations),
            f"expected setuid reason, got: {_reasons(res)}")


def test_archive_setuid_cfg_rejected() -> None:
    b = TarBuilder()
    b.add("openbook", kind="dir", mode=0o755)
    b.add("openbook/openbook.cfg", mode=0o4755, content=b"//cfg\n")  # setuid
    b.add("openbook/defaults", kind="dir", mode=0o755)
    b.add("openbook/defaults/pref", kind="dir", mode=0o755)
    b.add("openbook/defaults/pref/autoconfig.js", mode=0o644)
    b.add("openbook/distribution", kind="dir", mode=0o755)
    b.add("openbook/distribution/policies.json", mode=0o644)
    res = run_archive(b)
    _expect(not res.ok, "setuid openbook.cfg must be REJECTED")
    _expect(any("setuid/setgid" in v for v in res.violations),
            f"expected setuid reason, got: {_reasons(res)}")


def test_archive_setgid_ancestor_dir_rejected() -> None:
    b = TarBuilder()
    b.add("openbook", kind="dir", mode=0o755)
    b.add("openbook/openbook.cfg", mode=0o644)
    b.add("openbook/defaults", kind="dir", mode=0o755)
    b.add("openbook/defaults/pref", kind="dir", mode=0o2755)  # setgid dir
    b.add("openbook/defaults/pref/autoconfig.js", mode=0o644)
    b.add("openbook/distribution", kind="dir", mode=0o755)
    b.add("openbook/distribution/policies.json", mode=0o644)
    res = run_archive(b)
    _expect(not res.ok, "setgid privileged ancestor dir must be REJECTED")
    _expect(any("setuid/setgid" in v and "ancestor" in v for v in res.violations),
            f"expected setgid-ancestor reason, got: {_reasons(res)}")


def test_archive_multistream_xz_rejected() -> None:
    import verify_release_permissions as vrp
    with tempfile.TemporaryDirectory() as d:
        s1 = os.path.join(d, "a.tar.xz")
        s2 = os.path.join(d, "b.tar.xz")
        # stream 1: a valid tree; stream 2: a decoy with a setuid binary
        import tarfile as _t
        with _t.open(s1, "w:xz") as tf:
            for name, kind, mode in [("openbook", "dir", 0o755), ("openbook/openbook.cfg", "file", 0o644),
                                     ("openbook/defaults", "dir", 0o755), ("openbook/defaults/pref", "dir", 0o755),
                                     ("openbook/defaults/pref/autoconfig.js", "file", 0o644),
                                     ("openbook/distribution", "dir", 0o755),
                                     ("openbook/distribution/policies.json", "file", 0o644)]:
                ti = _t.TarInfo(name); ti.uid = ti.gid = 0
                if kind == "dir": ti.type = _t.DIRTYPE; ti.mode = mode; tf.addfile(ti)
                else: ti.type = _t.REGTYPE; ti.mode = mode; ti.size = 2; tf.addfile(ti, io.BytesIO(b"//"))
        with _t.open(s2, "w:xz") as tf:
            ti = _t.TarInfo("openbook/evil"); ti.uid = ti.gid = 0; ti.type = _t.REGTYPE
            ti.mode = 0o4755; ti.size = 3; tf.addfile(ti, io.BytesIO(b"ELF"))
        combined = os.path.join(d, "combined.tar.xz")
        with open(combined, "wb") as out:
            out.write(open(s1, "rb").read())
            out.write(open(s2, "rb").read())
        inv = vrp.inventory_from_archive(combined)
        res = vrp.validate_inventory(inv, require_all_present=True)
        _expect(not res.ok, "concatenated multi-stream .tar.xz must be REJECTED")
        _expect(any("xz stream" in v for v in res.violations),
                f"expected multi-stream reason, got: {_reasons(res)}")


# --- T2-07 full-payload-integrity model tests -------------------------------
def _full_inventory():
    inv = vrp.Inventory()
    inv.entries = [
        _mk(("openbook",), kind="dir", mode=0o755),
        _mk(("openbook", "openbook.cfg")),
        _mk(("openbook", "defaults"), kind="dir", mode=0o755),
        _mk(("openbook", "defaults", "pref"), kind="dir", mode=0o755),
        _mk(("openbook", "defaults", "pref", "autoconfig.js")),
        _mk(("openbook", "distribution"), kind="dir", mode=0o755),
        _mk(("openbook", "distribution", "policies.json")),
        _mk(("openbook", "openbook"), kind="file", mode=0o755),   # the binary
        _mk(("openbook", "libxul.so"), kind="file", mode=0o644),  # a library
    ]
    return inv


def test_full_mode_accepts_all_root_tree() -> None:
    res = vrp.validate_inventory(_full_inventory(), require_all_present=True, full=True)
    _expect(res.ok, f"all-root payload must PASS in --full: {_reasons(res)}")


def test_full_mode_rejects_non_root_library() -> None:
    inv = _full_inventory()
    inv.entries = [e if e.parts != ("openbook", "libxul.so")
                   else _mk(("openbook", "libxul.so"), kind="file", mode=0o644, uid=1000, gid=1000)
                   for e in inv.entries]
    res = vrp.validate_inventory(inv, require_all_present=True, full=True)
    _expect(not res.ok, "non-root library must be REJECTED in --full (T2-07)")
    _expect(any("not root-owned" in v and "libxul.so" in v for v in res.violations),
            f"expected non-root library reason, got: {_reasons(res)}")


def test_full_mode_rejects_setuid_binary() -> None:
    inv = _full_inventory()
    inv.entries = [e if e.parts != ("openbook", "openbook")
                   else _mk(("openbook", "openbook"), kind="file", mode=0o4755)
                   for e in inv.entries]
    res = vrp.validate_inventory(inv, require_all_present=True, full=True)
    _expect(not res.ok, "setuid browser binary must be REJECTED in --full")
    _expect(any("setuid/setgid" in v for v in res.violations),
            f"expected setuid reason, got: {_reasons(res)}")


def test_full_mode_rejects_writable_extension() -> None:
    inv = _full_inventory()
    inv.entries.append(_mk(("openbook", "distribution", "extensions"), kind="dir", mode=0o755))
    inv.entries.append(_mk(("openbook", "distribution", "extensions", "x.xpi"), kind="file", mode=0o666))
    res = vrp.validate_inventory(inv, require_all_present=True, full=True)
    _expect(not res.ok, "world-writable extension must be REJECTED in --full")


# --- Debian packages (recorded data.tar metadata; never extracted) -----------
VERIFY_SH = ROOT / "build" / "scripts" / "verify-release-permissions.sh"
DEB_ROOT = "usr/lib/openbook"


def _ar(members: list[tuple[str, bytes]]) -> bytes:
    """A minimal `ar` container, the outer format of a .deb."""
    out = b"!<arch>\n"
    for name, data in members:
        out += (f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}".encode() + b"`\n")
        out += data + (b"\n" if len(data) & 1 else b"")
    return out


def _deb_tree(mutate=None) -> TarBuilder:
    """The layout build/scripts/package.sh emits: install tree under
    /usr/lib/openbook, launcher in /usr/bin, desktop entry under /usr/share."""
    b = TarBuilder()
    for d in ("usr", "usr/lib", "usr/bin", "usr/share", "usr/share/applications"):
        b.add(d, kind="dir", mode=0o755)
    b.valid_tree(root=DEB_ROOT)
    b.add("usr/bin/openbook", mode=0o755, content=b"#!/bin/sh\n")
    b.add("usr/share/applications/openbook.desktop", content=b"[Desktop Entry]\n")
    if mutate:
        mutate(b)
    return b


def _tar_bytes(builder: TarBuilder, compression: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=f"w:{compression}", format=tarfile.GNU_FORMAT) as tf:
        for ti, data in builder._members:
            tf.addfile(ti, io.BytesIO(data) if data is not None else None)
    return buf.getvalue()


def _deb_bytes(builder: TarBuilder, compression: str = "xz") -> bytes:
    suffix = f".{compression}" if compression else ""
    return _ar([("debian-binary", b"2.0\n"),
                ("control.tar" + suffix, _tar_bytes(TarBuilder().add("control", content=b"Package: openbook\n"), compression)),
                ("data.tar" + suffix, _tar_bytes(builder, compression))])


def run_deb(raw: bytes, *, full: bool = True, name: str = "openbook_1.0_amd64.deb"):
    """Through the NORMAL entry point (the shell wrapper candidate-acceptance.sh
    calls), returning (exit code, combined output)."""
    import subprocess
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, name)
        with open(path, "wb") as fh:
            fh.write(raw)
        cmd = ["bash", str(VERIFY_SH), "--archive", path] + (["--full"] if full else [])
        cp = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        return cp.returncode, cp.stdout + cp.stderr


def test_deb_valid_positive_control_all_stdlib_compressions() -> None:
    for comp in ("xz", "gz", "bz2", ""):
        rc, out = run_deb(_deb_bytes(_deb_tree(), comp))
        _expect(rc == 0, f"valid .deb (data.tar{'.' + comp if comp else ''}) must PASS, rc={rc}: {out}")
        _expect("Debian package" in out and DEB_ROOT in out,
                f"verdict names the package and its install root: {out}")
    rc, out = run_deb(_deb_bytes(_deb_tree()), full=False)
    _expect(rc == 0, f"valid .deb must PASS without --full too, rc={rc}: {out}")


def test_deb_built_by_dpkg_deb_default_compression() -> None:
    """A package produced by the real tool, as package.sh does (`dpkg-deb
    --root-owner-group --build`), in whatever compression it defaults to here
    (zstd on Ubuntu). Ownership comes from the RECORDED metadata, so this works
    for an unprivileged builder too."""
    import shutil
    import subprocess
    if not shutil.which("dpkg-deb"):
        print("  SKIP: dpkg-deb not installed — real-tool .deb case not run")
        return
    with tempfile.TemporaryDirectory() as td:
        stage = Path(td) / "stage"
        for d in ("DEBIAN", "usr/bin", DEB_ROOT + "/defaults/pref", DEB_ROOT + "/distribution"):
            (stage / d).mkdir(parents=True)
        (stage / "DEBIAN/control").write_text(
            "Package: openbook-fixture\nVersion: 0.0.1\nArchitecture: all\n"
            "Maintainer: fixture <fixture@invalid>\nDescription: synthetic fixture\n")
        (stage / DEB_ROOT / "openbook.cfg").write_text("// cfg\n")
        (stage / DEB_ROOT / "defaults/pref/autoconfig.js").write_text("// pref\n")
        (stage / DEB_ROOT / "distribution/policies.json").write_text("{}\n")
        (stage / "usr/bin/openbook").write_text("#!/bin/sh\n")
        os.chmod(stage / "usr/bin/openbook", 0o755)
        for p in [stage, *stage.rglob("*")]:
            if p.is_dir():
                os.chmod(p, 0o755)
            elif p.name != "openbook":
                os.chmod(p, 0o644)
        deb = Path(td) / "fixture.deb"
        cp = subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(stage), str(deb)],
                            capture_output=True, text=True)
        _expect(cp.returncode == 0, f"dpkg-deb built the fixture: {cp.stderr}")
        if cp.returncode != 0:
            return
        member, _ = vrp._deb_data_member(str(deb))
        cp = subprocess.run(["bash", str(VERIFY_SH), "--archive", str(deb), "--full"],
                            capture_output=True, text=True, timeout=120)
        _expect(cp.returncode == 0,
                f"dpkg-deb package ({member}) must PASS, rc={cp.returncode}: {cp.stdout}{cp.stderr}")
        # The same package with a group-writable privileged file must fail:
        os.chmod(stage / DEB_ROOT / "openbook.cfg", 0o664)
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(stage), str(deb)],
                       capture_output=True, text=True, check=True)
        cp = subprocess.run(["bash", str(VERIFY_SH), "--archive", str(deb), "--full"],
                            capture_output=True, text=True, timeout=120)
        _expect(cp.returncode == 5 and "openbook.cfg" in cp.stderr and "writable" in cp.stderr,
                f"dpkg-deb package with writable cfg must be REJECTED (5), rc={cp.returncode}: {cp.stderr}")


def _deb_rejected(label: str, mutate, needles: tuple[str, ...], *, rc_want: int = 5, full: bool = True) -> None:
    rc, out = run_deb(_deb_bytes(_deb_tree(mutate)), full=full)
    _expect(rc == rc_want, f"{label}: expected exit {rc_want}, got {rc}: {out}")
    _expect(all(n in out for n in needles), f"{label}: expected reason {needles}, got: {out}")


def _replace(b: TarBuilder, name: str, **kw) -> None:
    b._members = [(ti, d) for ti, d in b._members if ti.name != name]
    b.add(name, **kw)


def test_deb_privileged_file_writable_rejected() -> None:
    _deb_rejected("world-writable openbook.cfg",
                  lambda b: _replace(b, DEB_ROOT + "/openbook.cfg", mode=0o666, content=b"x"),
                  ("group/other-writable", "openbook.cfg"), full=False)


def test_deb_privileged_file_wrong_owner_rejected() -> None:
    _deb_rejected("user-owned policies.json",
                  lambda b: _replace(b, DEB_ROOT + "/distribution/policies.json", uid=1000, gid=1000, content=b"{}"),
                  ("not root-owned", "policies.json", "uid=1000"), full=False)


def test_deb_privileged_dir_wrong_owner_rejected() -> None:
    _deb_rejected("user-owned defaults/pref",
                  lambda b: _replace(b, DEB_ROOT + "/defaults/pref", kind="dir", uid=1000, gid=1000),
                  ("not root-owned", "defaults/pref"), full=False)


def test_deb_install_root_ancestor_writable_rejected() -> None:
    _deb_rejected("world-writable usr/lib",
                  lambda b: _replace(b, "usr/lib", kind="dir", mode=0o777),
                  ("group/other-writable", "usr/lib"), full=False)


def test_deb_launcher_outside_install_root_checked() -> None:
    _deb_rejected("user-owned /usr/bin launcher",
                  lambda b: _replace(b, "usr/bin/openbook", mode=0o755, uid=1000, gid=1000),
                  ("not root-owned", "usr/bin/openbook"), full=False)
    _deb_rejected("setuid /usr/bin launcher",
                  lambda b: _replace(b, "usr/bin/openbook", mode=0o4755),
                  ("setuid/setgid", "usr/bin/openbook"), full=False)


def test_deb_missing_required_file_rejected() -> None:
    def drop(b):
        b._members = [(ti, d) for ti, d in b._members if ti.name != DEB_ROOT + "/openbook.cfg"]
    _deb_rejected("no openbook.cfg", drop, ("missing", "openbook.cfg"), rc_want=3)


def test_deb_without_install_tree_rejected() -> None:
    b = TarBuilder().add("usr", kind="dir").add("usr/bin", kind="dir").add("usr/bin/openbook", mode=0o755)
    rc, out = run_deb(_deb_bytes(b))
    _expect(rc == 5 and "no install tree at usr/lib/openbook" in out
            and "missing directory entry (cannot verify): usr/lib/openbook" in out,
            f"a package with no install tree must fail closed, rc={rc}: {out}")


def test_deb_symlinked_cfg_rejected() -> None:
    _deb_rejected("symlinked openbook.cfg",
                  lambda b: _replace(b, DEB_ROOT + "/openbook.cfg", kind="symlink", linkname="/tmp/evil.cfg"),
                  ("openbook.cfg",))


def _deb_lib(b: TarBuilder) -> None:
    b.add(DEB_ROOT + "/lib", kind="dir", mode=0o755)
    b.add(DEB_ROOT + "/lib/real.so", mode=0o644, content=b"x")


def test_deb_hardlinks_resolve_from_the_package_root() -> None:
    # A tar hardlink target is archive-root-relative. In a .deb the install tree is
    # re-rooted for the shared policy, so the same rule has to follow it there.
    def inside(b):
        _deb_lib(b)
        b.add(DEB_ROOT + "/lib/alias.so", kind="hardlink", linkname="./" + DEB_ROOT + "/lib/real.so")
    rc, out = run_deb(_deb_bytes(_deb_tree(inside)))
    _expect(rc == 0, f"a .deb hardlink to a regular file inside the install tree must PASS, rc={rc}: {out}")

    def to_system_file(b):
        _deb_lib(b)
        b.add(DEB_ROOT + "/lib/helper", kind="hardlink", linkname="etc/shadow")
    _deb_rejected("install-tree hardlink to etc/shadow", to_system_file,
                  ("hardlink target escapes install root", "etc/shadow"))

    def missing(b):
        _deb_lib(b)
        b.add(DEB_ROOT + "/lib/helper", kind="hardlink", linkname=DEB_ROOT + "/lib/nope")
    _deb_rejected("install-tree hardlink to a member that is not shipped", missing,
                  ("hardlink target is not a regular file in the archive",))

    _deb_rejected("/usr/bin hardlink to etc/shadow",
                  lambda b: b.add("usr/bin/helper", kind="hardlink", linkname="etc/shadow"),
                  ("hardlink target is not a regular file in the package", "etc/shadow"))
    _deb_rejected("/usr/bin hardlink climbing out with ..",
                  lambda b: b.add("usr/bin/helper", kind="hardlink", linkname="../etc/shadow"),
                  ("hardlink target escapes the package",))
    rc, out = run_deb(_deb_bytes(_deb_tree(
        lambda b: b.add("usr/bin/openbook-alias", kind="hardlink", linkname="usr/bin/openbook"))))
    _expect(rc == 0, f"a /usr/bin hardlink to a regular file the package ships must PASS, rc={rc}: {out}")


def test_deb_malformed_fails_clearly() -> None:
    good = _deb_bytes(_deb_tree())
    cases = {
        "truncated package": (good[: len(good) // 2], "truncated"),
        "ar magic only": (b"!<arch>\n", "debian-binary"),
        "not a package at all": (b"this is not a debian package\n" * 8, "no ar magic"),
        "no data.tar member": (_ar([("debian-binary", b"2.0\n"), ("control.tar.xz", b"x")]), "data.tar"),
        "two data.tar members": (_ar([("debian-binary", b"2.0\n"), ("data.tar", b""), ("data.tar.xz", b"")]),
                                 "exactly one data.tar"),
        "corrupt data.tar.xz": (_ar([("debian-binary", b"2.0\n"), ("data.tar.xz", b"\xfd7zXZ\x00garbage")]),
                                "corrupt"),
        "unknown compression": (_ar([("debian-binary", b"2.0\n"), ("data.tar.lz4", b"zz")]),
                                "unsupported filesystem-archive compression"),
        "not a tar inside": (_ar([("debian-binary", b"2.0\n"), ("data.tar", b"A" * 1024)]), "cannot read archive"),
        "wrong first member": (_ar([("data.tar", b"")]), "debian-binary"),
        "bad header": (b"!<arch>\n" + b"x" * 60, "corrupt ar member header"),
    }
    for label, (raw, needle) in cases.items():
        rc, out = run_deb(raw)
        _expect(rc == 3, f"malformed .deb ({label}) must exit 3 (unverifiable), got {rc}: {out}")
        _expect("cannot read archive" in out and needle in out and "Traceback" not in out,
                f"malformed .deb ({label}) must say why ({needle!r}), got: {out}")


def test_deb_xz_trailing_stream_rejected() -> None:
    import lzma
    good = _tar_bytes(_deb_tree(), "xz")
    evil = good + lzma.compress(_tar_bytes(TarBuilder().add("usr/lib/openbook/openbook.cfg", mode=0o666), ""))
    rc, out = run_deb(_ar([("debian-binary", b"2.0\n"), ("data.tar.xz", evil)]))
    _expect(rc == 3 and "after its first xz stream" in out,
            f"data.tar.xz with a hidden second stream must be refused, rc={rc}: {out}")


def test_deb_zstd_tool_failure_is_explicit() -> None:
    """A zstd data.tar that the tools cannot decompress is an explicit,
    non-zero outcome — never an empty inventory that looks like a pass."""
    rc, out = run_deb(_ar([("debian-binary", b"2.0\n"), ("data.tar.zst", b"not zstd at all")]))
    _expect(rc == 3 and "data.tar.zst" in out and "Traceback" not in out,
            f"undecompressable data.tar.zst must fail clearly, rc={rc}: {out}")


def main() -> int:
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for t in tests:
        t()
    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks across {len(tests)} tests",
              file=sys.stderr)
        return 1
    print(f"OK: verify_release_permissions — {CHECKS} checks across {len(tests)} tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
