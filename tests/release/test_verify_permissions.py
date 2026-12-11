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
