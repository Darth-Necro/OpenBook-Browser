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
SKIPPED: list = []     # controls that did NOT run: the run is then BLOCKED (77), never OK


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


# --- .deb candidates (F3) -----------------------------------------------------
# candidate-acceptance runs `verify-release-permissions.sh --archive <candidate>`;
# the validator opened every candidate with tarfile, so a .deb (an ar archive) was
# always "cannot read archive" and the gate FAILED for the artifact APT publishes.
import lzma  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402


def _data_tar(members, comp="xz") -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tf:
        for name, kind, mode, uid, uname, content in members:
            ti = tarfile.TarInfo(name)
            ti.mode, ti.uid, ti.gid, ti.uname, ti.gname = mode, uid, uid, uname, uname
            if kind == "dir":
                ti.type = tarfile.DIRTYPE
                tf.addfile(ti)
            else:
                ti.size = len(content)
                tf.addfile(ti, io.BytesIO(content))
    if comp == "xz":
        return lzma.compress(raw.getvalue())
    import gzip
    return gzip.compress(raw.getvalue())


def _ar(members: list[tuple[str, bytes]]) -> bytes:
    out = b"!<arch>\n"
    for name, data in members:
        out += f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}".encode() + b"`\n" + data
        if len(data) & 1:
            out += b"\n"
    return out


def _deb(path: str, members, comp="xz") -> None:
    ext = {"xz": "xz", "gz": "gz"}[comp]
    Path(path).write_bytes(_ar([("debian-binary", b"2.0\n"), ("control.tar.xz", lzma.compress(b"\0" * 1024)),
                                (f"data.tar.{ext}", _data_tar(members, comp))]))


def _good_deb_members(uid=0, uname="root", cfg_mode=0o644):
    P = "./usr/lib/openbook"
    return [
        ("./", "dir", 0o755, 0, "root", b""), ("./usr", "dir", 0o755, 0, "root", b""),
        ("./usr/lib", "dir", 0o755, 0, "root", b""), (P, "dir", 0o755, 0, "root", b""),
        (P + "/defaults", "dir", 0o755, 0, "root", b""), (P + "/defaults/pref", "dir", 0o755, 0, "root", b""),
        (P + "/distribution", "dir", 0o755, 0, "root", b""),
        (P + "/openbook.cfg", "file", cfg_mode, uid, uname, b"x"),
        (P + "/defaults/pref/autoconfig.js", "file", 0o644, 0, "root", b"x"),
        (P + "/distribution/policies.json", "file", 0o644, 0, "root", b"{}"),
        (P + "/openbook", "file", 0o755, 0, "root", b"\x7fELF"),
        ("./usr/bin", "dir", 0o755, 0, "root", b""), ("./usr/bin/openbook", "file", 0o755, 0, "root", b"#!/bin/sh\n"),
    ]


def _deb_result(members, comp="xz", *, full=True) -> tuple[int, str]:
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "openbook-162.0-1-linux-x64.deb")
        _deb(p, members, comp)
        import contextlib
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            rc = vrp.main(["--archive", p] + (["--full"] if full else []))
        return rc, err.getvalue()


def test_deb_is_readable_and_passes_when_root_owned() -> None:
    for comp in ("xz", "gz"):
        rc, err = _deb_result(_good_deb_members(), comp)
        _expect(rc == vrp.EXIT_OK, f"a root-owned .deb ({comp} data.tar) must PASS, not 'cannot read archive' (rc={rc}: {err[:200]})")


def test_deb_violations_are_rejected_for_the_right_reason() -> None:
    rc, err = _deb_result(_good_deb_members(cfg_mode=0o666))
    _expect(rc == vrp.EXIT_VIOLATION and "writable" in err, f"a group/other-writable openbook.cfg in a .deb is rejected (rc={rc})")
    rc, err = _deb_result(_good_deb_members(uid=1000, uname="user"))
    _expect(rc == vrp.EXIT_VIOLATION and "not root-owned" in err, f"a user-owned privileged file in a .deb is rejected (rc={rc})")
    bad = _good_deb_members() + [("./usr/share/evil", "file", 0o4755, 0, "root", b"x")]
    rc, err = _deb_result(bad)
    _expect(rc == vrp.EXIT_VIOLATION and "setuid" in err, f"a setuid file OUTSIDE the payload root is rejected (rc={rc})")
    bad = _good_deb_members() + [("./etc/x", "file", 0o644, 1000, "user", b"x")]
    rc, err = _deb_result(bad)
    _expect(rc == vrp.EXIT_VIOLATION, f"a user-owned file outside the payload root is rejected (rc={rc})")
    nopayload = [("./", "dir", 0o755, 0, "root", b""), ("./usr", "dir", 0o755, 0, "root", b""),
                 ("./usr/bin", "dir", 0o755, 0, "root", b"")]
    rc, err = _deb_result(nopayload)
    _expect(rc != vrp.EXIT_OK, f"a .deb with no usr/lib/openbook payload is refused (rc={rc})")


def test_deb_members_outside_the_allowlist_are_rejected() -> None:
    """R3-01: etc/cron.d/evil or a conffiles control member are root-owned and 0644, so the old
    ownership/mode rules passed them. Only the launcher, desktop entry, icons and the payload may
    exist, and only control/postinst/prerm in the control tarball."""
    bad = _good_deb_members() + [("./etc/cron.d", "dir", 0o755, 0, "root", b""),
                                 ("./etc/cron.d/evil", "file", 0o644, 0, "root", b"* * * * * root /x\n")]
    rc, err = _deb_result(bad)
    _expect(rc == vrp.EXIT_VIOLATION and "etc/cron.d" in err and "allowlist" in err,
            f"a root-owned etc/cron.d/evil member is rejected as off the allowlist (rc={rc}: {err[-160:]!r})")
    ok = _good_deb_members() + [("./usr/share", "dir", 0o755, 0, "root", b""),
                                ("./usr/share/applications", "dir", 0o755, 0, "root", b""),
                                ("./usr/share/applications/openbook.desktop", "file", 0o644, 0, "root", b"[Desktop Entry]\n")]
    rc, err = _deb_result(ok)
    _expect(rc == vrp.EXIT_OK, f"positive control: the launcher and desktop entry are on the allowlist (rc={rc}: {err[-160:]!r})")
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "openbook-162.0-1-linux-x64.deb")
        ctl = io.BytesIO()
        with tarfile.open(fileobj=ctl, mode="w") as tf:
            for nm in ("control", "conffiles"):
                ti = tarfile.TarInfo(nm); ti.size = 2; tf.addfile(ti, io.BytesIO(b"x\n"))
        Path(p).write_bytes(_ar([("debian-binary", b"2.0\n"), ("control.tar.xz", lzma.compress(ctl.getvalue())),
                                 ("data.tar.xz", _data_tar(_good_deb_members(), "xz"))]))
        rc = vrp.main(["--archive", p, "--full"])
        _expect(rc == vrp.EXIT_VIOLATION, f"a DEBIAN/conffiles control member is rejected (rc={rc})")


def test_unreadable_deb_fails_but_only_for_being_unreadable() -> None:
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "x.deb")
        Path(p).write_bytes(b"!<arch>\n" + b"garbage" * 20)
        rc = vrp.main(["--archive", p, "--full"])
        _expect(rc == vrp.EXIT_MISSING, f"a corrupt ar file is the 'cannot read' exit (rc={rc})")


def test_real_dpkg_deb_is_readable() -> None:
    if not shutil.which("dpkg-deb"):
        print("  SKIP: dpkg-deb unavailable (the python-built .deb cases above still ran)")
        SKIPPED.append("test_real_dpkg_deb_is_readable (dpkg-deb unavailable)")
        return
    with tempfile.TemporaryDirectory() as d:
        root = Path(d, "root"); P = root / "usr" / "lib" / "openbook"
        (P / "defaults" / "pref").mkdir(parents=True); (P / "distribution").mkdir()
        (P / "openbook.cfg").write_text("x"); (P / "defaults/pref/autoconfig.js").write_text("x")
        (P / "distribution/policies.json").write_text("{}")
        (root / "DEBIAN").mkdir()
        (root / "DEBIAN" / "control").write_text("Package: t\nVersion: 1\nArchitecture: amd64\nMaintainer: t <t@e.invalid>\nDescription: t\n")
        for pth in [root, *root.rglob("*")]:
            os.chmod(pth, 0o755 if pth.is_dir() else 0o644)
        out = os.path.join(d, "t.deb")
        r = subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(root), out], capture_output=True)
        if r.returncode != 0:
            print(f"  SKIP: dpkg-deb could not build the fixture: {r.stderr[:100]!r}")
            SKIPPED.append("test_real_dpkg_deb_is_readable (dpkg-deb could not build the fixture)")
            return
        rc = vrp.main(["--archive", out, "--full"])
        _expect(rc == vrp.EXIT_OK, f"a real dpkg-deb package is readable and passes (rc={rc})")


def test_tar_owner_names_must_be_root() -> None:
    # F7: numeric uid/gid 0 with an owner NAME of "nobody" extracts as a user-owned
    # privileged file under GNU tar as root without --numeric-owner.
    b = TarBuilder().valid_tree()
    b._members = [(ti, d) for ti, d in b._members]
    for ti, _ in b._members:
        if ti.name.endswith("openbook.cfg"):
            ti.uname = "nobody"
    res = run_archive(b)
    _expect(not res.ok and "NAME" in _reasons(res), f"uid 0 with uname 'nobody' on a privileged file is rejected: {_reasons(res)}")


def main() -> int:
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for t in tests:
        t()
    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks across {len(tests)} tests",
              file=sys.stderr)
        return 1
    if SKIPPED:
        # A control that did not run is not a pass (project convention: 77 = BLOCKED).
        print(f"BLOCKED: verify_release_permissions — {CHECKS} checks passed, but {len(SKIPPED)} did NOT run: "
              + "; ".join(SKIPPED) + " (not a pass)", file=sys.stderr)
        return 77
    print(f"OK: verify_release_permissions — {CHECKS} checks across {len(tests)} tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
