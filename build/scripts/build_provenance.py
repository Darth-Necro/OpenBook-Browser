#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook Browser — build-provenance attestation (OBT4-01, T5-01, T5-02).
#
# WHY THIS EXISTS, AND WHY THE tester5 ROUND REWROTE IT.
# ------------------------------------------------------
# A structural check ("is this an ELF?") cannot tell the OpenBook build from any
# other ELF. tester4 added a hash record — but tester5 correctly showed that
# implementation was CIRCULAR: the PACKAGER generated the record from whatever
# files it was handed and then compared those files to it, labelling the result
# "verified". That authenticates nothing.
#
# The trust boundary is therefore split, and this module enforces the split:
#
#   * GENERATION happens at the trusted BUILD boundary (build/scripts/build.sh),
#     over the dist the build just produced, and records the full build identity:
#     git commit, upstream Firefox version + source SHA-256, the OpenBook patch-
#     set SHA-256, toolchain, build flags, SOURCE_DATE_EPOCH, build id, and the
#     builder identity — plus the SHA-256 of EVERY security-relevant shipped file
#     (executable, Gecko runtime, application.ini, the AutoConfig loader,
#     openbook.cfg, the enterprise policy, and each bundled extension XPI).
#
#   * The attestation is SIGNED on maintainer hardware (build/scripts/sign.sh) —
#     never here.
#
#   * CONSUMPTION happens at packaging (build/scripts/package.sh), which does NOT
#     regenerate the record. It loads the build's attestation, VERIFIES its
#     detached signature against an approved key, and only then treats the shipped
#     bytes as a "verified" build. Without an approved signature the result is
#     UNVERIFIED and the package is developer-only — never a promotable release.
#
# So `verified` now means "an approved builder signed this exact inventory and the
# shipped bytes match it", not "a file equals a hash I just computed from it".
# Signature verification needs the approved public key; in an environment without
# it, a verified release is correctly UNREACHABLE (BLOCKED), not faked.
#
# Exit codes: 0 ok; 2 usage; 3 missing input; 6 provenance violation.
from __future__ import annotations

import argparse
import hashlib
import pathlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import source_chain as sc  # noqa: E402

PROVENANCE_KIND = "openbook-build-provenance"
SCHEMA_VERSION = 2

# role -> relative path under the install/dist root. The FULL security-relevant
# inventory (T5-02) — not just the executable/runtime. Extension XPIs are added
# dynamically at generation time (their ids vary), each with role "extension".
CORE_ARTIFACTS = {
    "openbook": "openbook",
    "libxul": "libxul.so",
    "application_ini": "application.ini",
    "autoconfig_loader": "defaults/pref/autoconfig.js",
    "openbook_cfg": "openbook.cfg",
    "policies": "distribution/policies.json",
}
# The application add-on scope, from release/scope-manifest.json
# (install_root.extension_dir). Runtime-verified as <install>/browser/extensions.
EXT_DIR = "browser/extensions"

# Files that legitimately appear in a shipped tree but are NOT part of the sealed
# runtime: the attestation itself (it cannot contain its own hash), its detached
# signature, and the packager's manifest. Everything else is sealed — a member
# that is added, removed, resized, re-moded, re-linked or re-hashed invalidates.
SEAL_EXCLUSIONS = (
    "openbook-build-provenance.json",
    "openbook-build-provenance.json.asc",
    "openbook-build-provenance.json.sig",
)

# F3 (real 162.0 build): Firefox's build system creates `browser/.purgecaches`
# and Firefox DELETES it on its first launch (it is the marker that makes the
# next start purge the startup caches). It is not runtime code and carries no
# behaviour, but sealing it meant that launching the browser ONCE from dist/bin
# made `--verify` fail with "sealed member MISSING", so a release could not be
# packaged after any smoke launch. Exactly this one path is excluded, and only
# while it is what the marker is: a REGULAR file of at most
# PURGECACHES_MAX_BYTES (the real one is 1 byte, "\n"). A symlink, a directory
# or a large file at that path, and the same name anywhere else in the tree, is
# still sealed like any other member. Nothing else is excluded by this rule.
PURGECACHES_REL = "browser/.purgecaches"
PURGECACHES_MAX_BYTES = 16

# F2: symlink target classes recorded in the seal.
CLASS_ABSOLUTE = "absolute-build-host"   # target is an absolute build-host path
CLASS_INTERNAL = "relative-internal"     # relative, stays inside the sealed root
CLASS_ESCAPING = "relative-escaping"     # relative, leaves the sealed root


def _seal_excluded(rel: str, st: "os.stat_result | None" = None) -> bool:
    if rel in SEAL_EXCLUSIONS or rel.endswith(".manifest.json"):
        return True
    if rel == PURGECACHES_REL and st is not None:
        return stat.S_ISREG(st.st_mode) and st.st_size <= PURGECACHES_MAX_BYTES
    return False


def _symlink_class(rel: str, target: str) -> str:
    if os.path.isabs(target):
        return CLASS_ABSOLUTE
    import posixpath
    joined = posixpath.normpath(posixpath.join(posixpath.dirname(rel), target))
    if joined == ".." or joined.startswith("../"):
        return CLASS_ESCAPING
    return CLASS_INTERNAL


def _resolved_record(full: str) -> dict:
    """What a symlink currently resolves to, as content, so that a package that
    DEREFERENCES it (`mach package` copies the target's bytes) can be bound to the
    seal. Never follows into a directory."""
    try:
        st = os.stat(full)  # follows the link
    except OSError:
        return {"kind": "dangling"}
    if stat.S_ISDIR(st.st_mode):
        return {"kind": "dir"}
    if not stat.S_ISREG(st.st_mode):
        return {"kind": "other"}
    digest, size = _sha256_path(full)
    rec = {"kind": "file", "sha256": digest, "size": size,
           "mode": stat.S_IMODE(st.st_mode), "exec": bool(st.st_mode & 0o111),
           "setuid": bool(st.st_mode & stat.S_ISUID), "setgid": bool(st.st_mode & stat.S_ISGID)}
    bid = build_id_of_file(full)
    if bid:
        rec["gnu_build_id"] = bid
    with open(full, "rb") as fh:
        rec["elf"] = fh.read(4) == b"\x7fELF"
    return rec


def reproducible_view(sealed: dict) -> dict:
    """The sealed inventory with build-host-specific text removed, for comparing two
    builds. An ABSOLUTE symlink target is the build host's directory layout, not
    build content, so it is dropped here (the content it resolved to, the target
    class and every other field are kept). Relative targets are layout inside the
    product and stay. The attestation itself still carries the absolute target
    (a retargeted link in the build tree must be detected), so two attestations
    from different build paths differ in those strings only; compare THIS view."""
    out: dict = {}
    for rel, m in sealed.items():
        if m.get("type") == "symlink" and m.get("target_class") == CLASS_ABSOLUTE:
            m = {k: v for k, v in m.items() if k != "target"}
        out[rel] = m
    return out


def seal_tree(root: str) -> dict:
    """Canonical inventory of EVERY member of an application tree.

    tester6 OB6-02 showed the previous six-path inventory was blind: changing
    omni.ja or adding defaults/pref/zzz-audit.js left verify_tree() returning no
    errors, so a signed attestation certified a tree that no longer matched the
    build. This records path -> {type, size, sha256, mode, target} for every file,
    symlink and directory, so any mutation is detectable.
    """
    members: dict[str, dict] = {}
    root = os.path.abspath(root)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(dirnames + filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            st = os.lstat(full)
            if _seal_excluded(rel, st):
                continue
            mode = stat.S_IMODE(st.st_mode)
            if stat.S_ISLNK(st.st_mode):
                target = os.readlink(full)
                members[rel] = {"type": "symlink", "target": target, "mode": mode,
                                "target_class": _symlink_class(rel, target),
                                "resolved": _resolved_record(full)}
            elif stat.S_ISDIR(st.st_mode):
                members[rel] = {"type": "dir", "mode": mode}
            elif stat.S_ISREG(st.st_mode):
                digest, size = _sha256_path(full)
                members[rel] = {"type": "file", "sha256": digest, "size": size, "mode": mode,
                                "setuid": bool(st.st_mode & stat.S_ISUID),
                                "setgid": bool(st.st_mode & stat.S_ISGID),
                                "exec": bool(mode & 0o111)}
                # DIAGNOSTIC ONLY: a GNU build-id is an editable PT_NOTE, never a
                # binding. Recorded so a later packaged-vs-built comparison can
                # explain a stripped ELF; the binding is the signed package
                # inventory (see build_package_inventory).
                bid = build_id_of_file(full)
                if bid:
                    members[rel]["gnu_build_id"] = bid
                with open(full, "rb") as fh:
                    if fh.read(4) == b"\x7fELF":
                        members[rel]["elf"] = True
            else:
                members[rel] = {"type": "other", "mode": mode}
    return members


def compare_inventories(sealed: dict, found: dict, *, label: str = "sealed member",
                        extra_label: str = "UNEXPECTED member not covered by the attestation",
                        exact_modes: bool = False) -> list[str]:
    """Diff two path -> entry inventories BOTH ways: unexpected AND missing members fail.

    Shared by verify_seal (build tree vs the signed seal) and the archive checks
    (archive members vs the signed package inventory), so a packaged archive is
    judged by exactly the rule the build tree is."""
    errors: list[str] = []
    for rel in sorted(set(sealed) - set(found)):
        errors.append(f"{label} MISSING from the tree: {rel}")
    for rel in sorted(set(found) - set(sealed)):
        errors.append(f"{extra_label}: {rel}")
    for rel in sorted(set(sealed) & set(found)):
        want, got = sealed[rel], found[rel]
        # CONTENT and shape must match exactly.
        mismatched = None
        for field in ("type", "sha256", "size", "target", "target_class", "resolved",
                      "uid", "gid", "uname", "gname"):
            if field in want and want[field] != got.get(field):
                mismatched = (field, want[field], got.get(field))
                break
        if mismatched:
            f, w, g = mismatched
            errors.append(f"{label} {rel} {f}: shipped {g!r} != attested {w!r}")
            continue
        # PERMISSIONS are compared DIRECTIONALLY. Packaging legitimately
        # TIGHTENS modes between the build tree and the shipped tree (the .deb
        # path chowns to root and strips group/other write; the tar path
        # normalizes ownership), so an exact mode match would fail every real
        # package for a safe reason. What must never happen is LOOSENING, so any
        # permission bit the shipped file has that the attested file did not is a
        # violation — as is gaining setuid/setgid or becoming executable.
        w_mode, g_mode = want.get("mode"), got.get("mode")
        if exact_modes and isinstance(w_mode, int) and w_mode != g_mode:
            errors.append(f"{label} {rel} mode: shipped 0o{g_mode:o} != attested 0o{w_mode:o}")
            continue
        if isinstance(w_mode, int) and isinstance(g_mode, int) and (g_mode & ~w_mode):
            errors.append(
                f"{label} {rel} mode: shipped 0o{g_mode:o} is MORE permissive than attested "
                f"0o{w_mode:o} (added {oct(g_mode & ~w_mode)})")
            continue
        for bit in ("setuid", "setgid"):
            if got.get(bit) and not want.get(bit):
                errors.append(f"{label} {rel}: gained {bit} after the build")
                break
        else:
            if got.get("exec") and want.get("exec") is False:
                errors.append(f"{label} {rel}: became executable after the build")
    return errors


def verify_seal(root: str, prov: dict) -> list[str]:
    """Diff the sealed inventory BOTH ways: unexpected AND missing members fail."""
    sealed = prov.get("sealed_tree")
    if not isinstance(sealed, dict) or not sealed:
        return ["attestation carries no sealed_tree inventory (pre-OB6-02 format); refusing"]
    return compare_inventories(sealed, seal_tree(root))

EXIT_OK, EXIT_USAGE, EXIT_MISSING, EXIT_VIOLATION = 0, 2, 3, 6


class ProvenanceError(Exception):
    pass


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_path(path: str) -> tuple[str, int]:
    h = hashlib.sha256()
    n = 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
            n += len(chunk)
    return h.hexdigest(), n


def patch_receipt(repo_root: str) -> dict:
    """The ORDERED applied-patch receipt (OB6-10).

    The previous implementation walked the patches directory and sorted by
    filename, ignoring patches/SERIES — the file that actually determines apply
    order. tester6 reproduced the consequence: REVERSING SERIES left the hash
    unchanged, so two builds with different transformations of upstream had the
    same recorded identity. Order matters (a later patch can depend on, or undo,
    an earlier one), so the receipt is built strictly from SERIES and the hash
    covers the sequence, each entry's position and its bytes.

    Returns {"order": [{"index", "path", "sha256"}...], "sha256": <digest>}.
    """
    patch_dir = os.path.join(repo_root, "patches")
    series_path = os.path.join(patch_dir, "SERIES")
    if not os.path.isfile(series_path):
        raise ProvenanceError(
            "patches/SERIES is missing — the applied-patch order cannot be recorded, so the "
            "build identity would not identify the build (OB6-10)")
    entries: list[dict] = []
    with open(series_path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            full = os.path.join(patch_dir, line)
            if not os.path.isfile(full):
                raise ProvenanceError(f"patches/SERIES lists a missing patch: {line}")
            with open(full, "rb") as pf:
                data = pf.read()
            digest = hashlib.sha256(data).hexdigest()
            idx = len(entries)
            entries.append({"index": idx, "path": line, "sha256": digest})
    if not entries:
        raise ProvenanceError("patches/SERIES lists no patches — refusing to record an empty transformation")
    # Position is part of the hash, so reversing SERIES changes it. One definition
    # (source_chain.series_receipt_sha256) serves the intended and the applied list.
    return {"order": entries, "sha256": sc.series_receipt_sha256(entries)}


def _patch_set_sha256(repo_root: str) -> str:
    return patch_receipt(repo_root)["sha256"]


def _toolchain() -> dict:
    """Best-effort record of the build toolchain (identity, not a guarantee)."""
    out = {}
    for key, cmd in (("cc", ["cc", "--version"]), ("rustc", ["rustc", "--version"]),
                     ("node", ["node", "--version"])):
        exe = cmd[0]
        if shutil.which(exe):
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
                out[key] = (r.stdout or r.stderr).splitlines()[0].strip() if (r.stdout or r.stderr) else ""
            except (OSError, subprocess.SubprocessError):
                out[key] = "error"
    return out


def _effective_build_flags(path: str) -> list:
    """The configure-visible options of the mozconfig actually used (OB6-10).

    Only lines configure reads are recorded: ac_add_options and exported
    environment options. mk_add_options lines are make variables that never reach
    configure, so recording them would overstate what the build enforced."""
    flags: list[str] = []
    if not path or not os.path.isfile(path):
        return flags
    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.split("#", 1)[0].strip()
            if line.startswith("ac_add_options "):
                flags.append(line[len("ac_add_options "):].strip())
            elif line.startswith("export "):
                flags.append(line.strip())
    return flags


def read_application_ini_build_id(dist_root: str) -> str:
    """The BuildID the BUILD actually produced, read from application.ini.

    OB6-10: deriving it from SOURCE_DATE_EPOCH recorded what the packager wished
    the build id were, not what the binary carries."""
    ini = os.path.join(dist_root, "application.ini")
    if not os.path.isfile(ini):
        return ""
    section = ""
    with open(ini, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1].lower()
            elif section == "app" and line.lower().startswith("buildid="):
                return line.split("=", 1)[1].strip()
    return ""


def generate(dist_root: str, *, ob_version: str, upstream_version: str,
             source_revision: str, repo_root: str = "",
             upstream_source_sha256: str = "", build_id: str = "",
             source_date_epoch: str = "", builder: str = "",
             build_flags: list | None = None, release: bool = False,
             mozconfig: str = "", source_dirty: bool = False,
             upstream_record: dict | None = None, patch_record: dict | None = None,
             source_tree_sha256: str = "") -> dict:
    """Hash the FULL security-relevant inventory under a build/dist root and record
    the build identity. Run ONLY by build.sh at the trusted-build boundary."""
    if not source_revision:
        raise ProvenanceError("build provenance requires a non-empty source_revision")
    # The BuildID the build really produced always wins over a caller-supplied one.
    actual_build_id = read_application_ini_build_id(dist_root)
    if actual_build_id and build_id and actual_build_id != build_id:
        # Not fatal by itself — but the attestation records what shipped, and the
        # mismatch is recorded so a reproducibility diff can explain itself.
        build_id_note = f"caller passed {build_id!r}; application.ini says {actual_build_id!r}"
    else:
        build_id_note = ""
    build_id = actual_build_id or build_id
    receipt = patch_receipt(repo_root) if repo_root else None
    if upstream_record is not None:
        # The digest comes from what fetch-verify-upstream.sh verified. An explicit
        # value that disagrees is a contradiction, not an override.
        rec_digest = upstream_record.get("archive_sha256")
        if upstream_source_sha256 and upstream_source_sha256.lower() != rec_digest:
            raise ProvenanceError(
                f"upstream digest {upstream_source_sha256[:12]}… disagrees with the verified upstream "
                f"record ({str(rec_digest)[:12]}…)")
        upstream_source_sha256 = rec_digest or ""
    mozconfig_sha = (hashlib.sha256(open(mozconfig, "rb").read()).hexdigest()
                     if mozconfig and os.path.isfile(mozconfig) else None)
    source_chain = None
    if upstream_record is not None and patch_record is not None:
        source_chain = sc.make_chain(upstream_record, patch_record,
                                     source_tree_sha256=source_tree_sha256, mozconfig_sha256=mozconfig_sha)
    builder = builder or os.environ.get("OPENBOOK_BUILDER") or ""
    if release:
        # OB6-10: release-mode identity gaps are FATAL, never a warning.
        missing = []
        if not upstream_source_sha256:
            missing.append("upstream source_sha256 (run build/scripts/fetch-verify-upstream.sh; it writes .openbook-verified.json)")
        if not build_id:
            missing.append("build_id (application.ini had none)")
        if not builder:
            missing.append("builder identity (set OPENBOOK_BUILDER)")
        if not build_flags:
            missing.append("effective build flags")
        if not receipt:
            missing.append("applied-patch receipt (no repo root)")
        if source_dirty:
            missing.append("a CLEAN source tree (the working tree has uncommitted changes)")
        if source_chain is None:
            missing.append("the source chain (upstream record + patch-application record)")
        if missing:
            raise ProvenanceError(
                "release build identity is incomplete: " + "; ".join(missing) +
                " — refusing to emit an attestation that does not identify the build")
    artifacts: dict[str, dict] = {}

    def _record(rel: str, role: str, required: bool):
        p = os.path.join(dist_root, rel)
        if not os.path.isfile(p):
            if required:
                raise ProvenanceError(f"cannot record provenance: missing artifact {rel} under {dist_root}")
            return
        digest, size = _sha256_path(p)
        entry = {"sha256": digest, "size": size, "role": role}
        # Record the build-id for ELF members so the packager can still bind them
        # after `mach package` strips them (sha256 alone cannot survive that).
        bid = build_id_of_file(p)
        if bid:
            entry["gnu_build_id"] = bid
        artifacts[rel] = entry

    for _role, rel in CORE_ARTIFACTS.items():
        _record(rel, _role, required=True)
    # Every bundled extension XPI (T5-02: extensions bound to the reviewed build).
    ext_path = os.path.join(dist_root, EXT_DIR)
    if os.path.isdir(ext_path):
        for fn in sorted(os.listdir(ext_path)):
            if fn.endswith(".xpi"):
                _record(f"{EXT_DIR}/{fn}", "extension", required=True)

    sealed = seal_tree(dist_root)
    return {
        "manifest_kind": PROVENANCE_KIND,
        "schema_version": SCHEMA_VERSION,
        "openbook_build": ob_version,
        "upstream": {
            "product": "firefox",
            "version": upstream_version,
            "source_sha256": upstream_source_sha256 or None,
        },
        "patch_set_sha256": receipt["sha256"] if receipt else None,
        # The ordered receipt itself, so a reviewer can see WHICH patches in WHICH
        # order produced this build (reversing SERIES changes patch_set_sha256).
        "applied_patches": receipt["order"] if receipt else None,
        "source_dirty": bool(source_dirty),
        "mozconfig_sha256": mozconfig_sha,
        # fetch-verify-upstream.sh -> apply-patches.sh -> build.sh, in one place
        # (source_chain.py). None for a development build; never release-grade.
        "source_chain": source_chain,
        "build_id_note": build_id_note or None,
        "source_revision": source_revision,
        "build_id": build_id or None,
        "source_date_epoch": source_date_epoch or None,
        "toolchain": _toolchain(),
        "build_flags": build_flags or [],
        "builder": builder or (os.environ.get("OPENBOOK_BUILDER") or ""),
        "artifacts": artifacts,
        # The COMPLETE application tree (OB6-02). `artifacts` keeps the
        # role-tagged security-relevant subset for readable diagnostics; this is
        # what actually binds the build: every file, symlink and directory.
        "sealed_tree": sealed,
        "sealed_member_count": len(sealed),
        # This attestation is meaningless until an approved key signs it; the
        # packager REFUSES a verified release without a valid signature.
        "signature_required": True,
        "generated_by": "build_provenance.py",
    }


def load(path: str) -> dict:
    if not os.path.isfile(path):
        raise ProvenanceError(f"build-provenance manifest not found: {path}")
    try:
        obj = json.loads(open(path, encoding="utf-8").read())
    except json.JSONDecodeError as e:
        raise ProvenanceError(f"build-provenance manifest is not valid JSON: {e}")
    if not isinstance(obj, dict) or obj.get("manifest_kind") != PROVENANCE_KIND:
        raise ProvenanceError("not an openbook-build-provenance manifest")
    if not obj.get("source_revision"):
        raise ProvenanceError("build-provenance manifest has no source_revision (null provenance)")
    arts = obj.get("artifacts")
    if not isinstance(arts, dict) or not arts:
        raise ProvenanceError("build-provenance manifest records no artifacts")
    for role_rel in CORE_ARTIFACTS.values():
        if role_rel not in arts:
            raise ProvenanceError(f"build-provenance manifest is missing core artifact {role_rel!r}")
    for rel, meta in arts.items():
        if not isinstance(meta, dict) or len((meta.get("sha256") or "")) != 64:
            raise ProvenanceError(f"build-provenance artifact {rel!r} has no valid sha256")
    sealed = obj.get("sealed_tree")
    if not isinstance(sealed, dict) or not sealed:
        raise ProvenanceError(
            "build-provenance manifest has no sealed_tree inventory — it can only bind six paths "
            "and would certify a tree whose omni.ja or pref files were replaced (OB6-02)")
    return obj


def assert_identity(prov: dict, *, ob_version: str, upstream_version: str) -> None:
    if prov.get("openbook_build") != ob_version:
        raise ProvenanceError(
            f"build-provenance openbook_build {prov.get('openbook_build')!r} != candidate {ob_version!r}")
    up = (prov.get("upstream") or {}).get("version")
    if up != upstream_version:
        raise ProvenanceError(
            f"build-provenance upstream version {up!r} != {upstream_version!r}")


# --- GNU build-id -------------------------------------------------------------
# OB6-02 follow-up: `mach package` STRIPS the launcher and libxul.so, so the
# shipped bytes legitimately differ from the build-tree bytes and a sha256
# comparison must fail. Exempting those two members from the attestation — the
# first fix attempted here — left the two largest and most security-relevant
# files in the package bound to NOTHING, which is precisely the hole OB6-02
# described. tests/release/test_package_identity.py caught it: an unrelated ELF
# sailed through.
#
# The GNU build-id is the binding that survives the transformation. It is
# computed by the linker over the linked image and carried in a PT_NOTE segment,
# which `strip` preserves byte-for-byte. Verified on the real candidate: the
# launcher's sha256 changes (727,616 -> 578,512 bytes) while its build-id
# a6369699b8d954c054a622d548ad7382c7be2c05 is identical on both sides.
#
# Parsed from PROGRAM headers, not section headers: a stripped binary may have
# its section table removed entirely, and an attacker controls section names.
PT_NOTE = 4
NT_GNU_BUILD_ID = 3


def elf_build_id(data: bytes) -> str | None:
    """Return the lowercase hex GNU build-id of an ELF64 image, or None.

    Returns None rather than raising for anything malformed: the caller decides
    what an absent build-id means, and for a member that must be bound the
    absence is itself a refusal.
    """
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None
    e_phoff = int.from_bytes(data[32:40], "little")
    e_phentsize = int.from_bytes(data[54:56], "little")
    e_phnum = int.from_bytes(data[56:58], "little")
    if e_phentsize != 56 or e_phnum == 0 or e_phoff == 0:
        return None
    if e_phoff + e_phnum * e_phentsize > len(data):
        return None
    for i in range(e_phnum):
        ph = e_phoff + i * e_phentsize
        if int.from_bytes(data[ph:ph + 4], "little") != PT_NOTE:
            continue
        off = int.from_bytes(data[ph + 8:ph + 16], "little")
        size = int.from_bytes(data[ph + 32:ph + 40], "little")
        if off + size > len(data):
            continue
        note, pos = data[off:off + size], 0
        while pos + 12 <= len(note):
            namesz = int.from_bytes(note[pos:pos + 4], "little")
            descsz = int.from_bytes(note[pos + 4:pos + 8], "little")
            ntype = int.from_bytes(note[pos + 8:pos + 12], "little")
            name_off = pos + 12
            desc_off = name_off + ((namesz + 3) // 4) * 4
            desc_end = desc_off + descsz
            if desc_end > len(note):
                break
            if ntype == NT_GNU_BUILD_ID and note[name_off:name_off + namesz] == b"GNU\x00":
                if descsz:
                    return note[desc_off:desc_end].hex()
            pos = desc_off + ((descsz + 3) // 4) * 4
    return None


def build_id_of_file(path: str) -> str | None:
    """Read just enough of a file to extract its build-id (avoids slurping libxul)."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(64)
            if len(head) < 64 or head[:4] != b"\x7fELF":
                return None
            e_phoff = int.from_bytes(head[32:40], "little")
            e_phnum = int.from_bytes(head[56:58], "little")
            e_phentsize = int.from_bytes(head[54:56], "little")
            if e_phentsize != 56 or e_phnum == 0:
                return None
            fh.seek(e_phoff)
            phdrs = fh.read(e_phnum * e_phentsize)
            for i in range(e_phnum):
                ph = phdrs[i * 56:(i + 1) * 56]
                if len(ph) < 56 or int.from_bytes(ph[0:4], "little") != PT_NOTE:
                    continue
                off = int.from_bytes(ph[8:16], "little")
                size = int.from_bytes(ph[32:40], "little")
                if size > (1 << 20):
                    continue
                fh.seek(off)
                # reuse the in-memory parser on a synthetic minimal image
                note, pos = fh.read(size), 0
                while pos + 12 <= len(note):
                    namesz = int.from_bytes(note[pos:pos + 4], "little")
                    descsz = int.from_bytes(note[pos + 4:pos + 8], "little")
                    ntype = int.from_bytes(note[pos + 8:pos + 12], "little")
                    name_off = pos + 12
                    desc_off = name_off + ((namesz + 3) // 4) * 4
                    desc_end = desc_off + descsz
                    if desc_end > len(note):
                        break
                    if ntype == NT_GNU_BUILD_ID and note[name_off:name_off + namesz] == b"GNU\x00" and descsz:
                        return note[desc_off:desc_end].hex()
                    pos = desc_off + ((descsz + 3) // 4) * 4
    except OSError:
        return None
    return None


def verify_members(prov: dict, digests: dict) -> list[str]:
    """Role-tagged subset check (readable diagnostics).

    NOTE: this deliberately tolerates extra files — it is NOT the binding check.
    verify_seal() is, and it rejects unexpected members. Keeping both means a
    failure names the security-relevant file by role when it can."""
    errors: list[str] = []
    for rel, meta in prov["artifacts"].items():
        got = digests.get(rel)
        if got is None:
            errors.append(f"attested artifact absent from package: {rel}")
        elif got != meta["sha256"]:
            errors.append(
                f"shipped {rel} sha256 {got[:12]}… != attested {meta['sha256'][:12]}… "
                f"— not the verified build output")
    return errors


def digests_for_tree(root: str) -> dict:
    d = {}
    for rel in list(CORE_ARTIFACTS.values()):
        p = os.path.join(root, rel)
        if os.path.isfile(p):
            d[rel], _ = _sha256_path(p)
    ext_path = os.path.join(root, EXT_DIR)
    if os.path.isdir(ext_path):
        for fn in sorted(os.listdir(ext_path)):
            if fn.endswith(".xpi"):
                p = os.path.join(ext_path, fn)
                d[f"{EXT_DIR}/{fn}"], _ = _sha256_path(p)
    return d


def verify_tree(root: str, prov: dict, *, ob_version: str, upstream_version: str) -> list[str]:
    errors: list[str] = []
    try:
        assert_identity(prov, ob_version=ob_version, upstream_version=upstream_version)
    except ProvenanceError as e:
        errors.append(str(e))
    errors.extend(verify_members(prov, digests_for_tree(root)))
    # OB6-02: the role-tagged subset above is diagnostics; the SEAL is the bind.
    errors.extend(verify_seal(root, prov))
    # F4: completeness is demanded of the attestation whatever flags emitted it.
    errors.extend(f"attestation is not release-grade: {g}" for g in release_grade_errors(prov))
    return errors


# --- release-grade completeness (F4) ------------------------------------------
def release_grade_errors(prov: dict) -> list[str]:
    """Identity gaps that make an attestation unfit to certify a PACKAGE.

    generate(release=False) happily records source_dirty=true, a null upstream
    digest, no builder and no flags; it was only the --release flag at EMIT time
    that refused those, and build.sh only passed it when OPENBOOK_BUILD_MODE was
    "release". An attestation is consumed by the packager, so the packager must
    not depend on how the emitter was invoked: the same completeness is demanded
    here, unconditionally, of anything that is verified for packaging."""
    gaps: list[str] = []
    if prov.get("source_dirty") is not False:
        gaps.append("source_dirty is not false (the build tree had uncommitted changes, or the field is absent)")
    if not (prov.get("upstream") or {}).get("source_sha256"):
        gaps.append("upstream.source_sha256 is empty (the upstream source is not identified)")
    if not prov.get("patch_set_sha256") or not prov.get("applied_patches"):
        gaps.append("no applied-patch receipt (patch_set_sha256 / applied_patches)")
    if not prov.get("builder"):
        gaps.append("builder identity is empty")
    if not prov.get("build_flags"):
        gaps.append("effective build flags are empty")
    if not prov.get("build_id"):
        gaps.append("build_id is empty")
    gaps.extend(sc.chain_errors(prov))
    return gaps


# --- the packaged archive, after its final transformations ----------------------
# `mach package` TRANSFORMS the sealed build tree (strips ELF files, packs chrome
# and default prefs into omni.ja), so the archive cannot be compared with the seal
# member for member. Binding it to the seal alone left every member that is not
# one of six named files unbound (omni.ja, any other .so, extra defaults/pref/*.js).
#
# The binding is therefore an inventory of the archive computed AFTER those
# transformations, inside the trusted packaging step, hashed per member and signed
# by the approved key. A GNU build-id is NOT part of the binding: it is an editable
# PT_NOTE, so it is carried only as a diagnostic.
INVENTORY_KIND = "openbook-package-inventory"

# Files `mach package` itself creates or rewrites, which therefore cannot appear in
# the pre-package seal. Deliberately tiny: anything else absent from the seal is an
# UNATTESTED member and is refused. defaults/pref/*.js and *.so are never here.
PACKAGER_GENERATED = ("omni.ja", "browser/omni.ja", "precomplete", "removed-files")
# EXACT paths, no globs and no suffix rules. Each is allowed to be ABSENT from the
# pre-package seal and (if sealed) to differ from it, and nothing more: it must be a
# regular file, not executable, not setuid/setgid, and `browser/` (the parent of
# browser/omni.ja) may appear as a directory. The omni.ja members are further
# checked as zip containers by package_manifest.py. Everything else that differs
# from, or is missing from, the seal is refused. Not covered, and why: the real
# `mach package` layout was not available when this list was written, so a layout
# change fails CLOSED (a new generated file is reported as UNATTESTED) and must be
# added here deliberately, with a test, after inspecting a real package.
PACKAGER_GENERATED_TYPE = "file"

_MAX_ELF_BYTES = 1 << 30


def sha256_file(path: str) -> str:
    return _sha256_path(path)[0]


def normalize_member_name(name: str) -> tuple[list[str], str]:
    """Split a tar member name into path components, or say why it is unsafe.

    Only leading "./" PREFIXES are dropped. (The previous lstrip("./") removed any
    run of '.' and '/' characters, so "../firefox/x" became "firefox/x" and was
    inventoried as a harmless member.) Absolute names, any ".." or "." component and
    empty components (a//b) are refused rather than normalised away: two spellings
    of one path are exactly how a duplicate hides."""
    n = name
    while n.startswith("./"):
        n = n[2:]
    n = n.rstrip("/")
    if n in ("", "."):
        return [], ""
    if n.startswith("/"):
        return [], "absolute path"
    parts = n.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return [], "'..', '.' or empty path component"
    return parts, ""


def archive_inventory(path: str) -> tuple[dict, list[str]]:
    """Inventory every member of a tar archive, in the shape seal_tree() uses.

    Returns (members, problems). `problems` are structural reasons the archive
    cannot be inventoried honestly: duplicate members (the last one wins at
    extraction, so the first would be a decoy), hard links, device nodes, absolute
    or parent-relative names, more than one top-level directory."""
    import tarfile
    members: dict[str, dict] = {}
    problems: list[str] = []
    tops: set[str] = set()
    top_seen = False
    try:
        with tarfile.open(path, mode="r:*") as tf:
            for ti in tf:
                parts, bad = normalize_member_name(ti.name)
                if bad:
                    problems.append(f"unsafe member name {ti.name!r}: {bad}")
                    continue
                if not parts:
                    continue
                tops.add(parts[0])
                rel = "/".join(parts[1:])
                if not rel:
                    # R3-09: the top-level member is extracted too; a symlink, device
                    # or world-writable directory there redirects or exposes the tree.
                    if top_seen:
                        problems.append(f"duplicate top-level member {parts[0]!r}")
                    top_seen = True
                    if not ti.isdir():
                        problems.append(f"top-level member {parts[0]!r} is not a directory "
                                        f"(type {ti.type.decode('latin-1')!r}); it would redirect the extraction")
                    elif ti.mode & 0o022:
                        problems.append(f"top-level directory {parts[0]!r} is group/other-writable "
                                        f"(0o{ti.mode & 0o7777:o})")
                    elif ti.mode & 0o7000:
                        problems.append(f"top-level directory {parts[0]!r} has setuid/setgid/sticky bits")
                    continue
                if rel in members:
                    problems.append(f"duplicate archive member {rel!r}")
                    continue
                mode = ti.mode & 0o7777
                if ti.isdir():
                    members[rel] = {"type": "dir", "mode": mode}
                elif ti.issym():
                    members[rel] = {"type": "symlink", "target": ti.linkname, "mode": mode}
                elif ti.isreg():
                    fh = tf.extractfile(ti)
                    h = hashlib.sha256()
                    n = 0
                    head = fh.read(4) if fh else b""
                    h.update(head)
                    n += len(head)
                    elf = bytearray(head) if (head == b"\x7fELF" and ti.size <= _MAX_ELF_BYTES) else None
                    while fh:
                        chunk = fh.read(1 << 20)
                        if not chunk:
                            break
                        h.update(chunk)
                        n += len(chunk)
                        if elf is not None:
                            elf += chunk
                    entry = {"type": "file", "sha256": h.hexdigest(), "size": n, "mode": mode,
                             "setuid": bool(mode & 0o4000), "setgid": bool(mode & 0o2000),
                             "exec": bool(mode & 0o111)}
                    if head == b"\x7fELF":
                        entry["elf"] = True
                    if elf is not None:
                        bid = elf_build_id(bytes(elf))
                        if bid:
                            entry["gnu_build_id"] = bid
                    members[rel] = entry
                else:
                    members[rel] = {"type": "other", "mode": mode,
                                    "tar_type": ti.type.decode("latin-1")}
                    problems.append(f"member {rel!r} is a hard link, device or other non-regular type")
                # R3-10: record who owns every member (the signed inventory binds it).
                members[rel].update({"uid": ti.uid, "gid": ti.gid,
                                     "uname": ti.uname or "", "gname": ti.gname or ""})
    except (tarfile.TarError, OSError, EOFError) as e:
        problems.append(f"cannot read archive: {e}")
    if len(tops) > 1:
        problems.append(f"archive has more than one top-level directory: {sorted(tops)}")
    return members, problems


def build_package_inventory(archive: str, provenance_path: str) -> dict:
    """The post-transformation inventory of `archive`, bound to the attestation
    and to the archive's own hash. Emitted by the trusted packaging step, then
    SIGNED by the approved key before anything may certify the archive."""
    members, problems = archive_inventory(archive)
    if problems:
        raise ProvenanceError("cannot inventory the archive: " + "; ".join(problems))
    if not members:
        raise ProvenanceError("the archive has no members; refusing to attest an empty package")
    return {
        "manifest_kind": INVENTORY_KIND,
        "schema_version": 1,
        "archive": os.path.basename(archive),
        "archive_sha256": sha256_file(archive),
        "attestation_sha256": sha256_file(provenance_path),
        "members": members,
        "member_count": len(members),
        "generated_by": "build_provenance.py",
    }


def build_package_seal(archive: str, attestation_path: str) -> dict:
    """Name used by the signed-seal flow (main ADR-0035). The package seal and the
    signed package inventory are the SAME document: one inventory of every member of
    the FINAL archive (type, size, sha256, mode, owner, link target), bound to the
    archive's own hash and to the attestation's sha256, signed by the release key."""
    return build_package_inventory(archive, attestation_path)


def _check_dereferenced(rel: str, m: dict, s: dict) -> tuple[list[str], list[str], dict]:
    """F2: the build output has a SYMLINK where `mach package` shipped a regular file
    (it copies what the link points at). Accept that only when the shipped bytes
    are the content the seal recorded for the link's target at attestation time.

    Returns (errors, diagnostics, effective_sealed_entry). The effective entry
    describes the resolved FILE so the caller's permission/exec/setuid checks
    compare the shipped file with the target it was copied from, not with the
    link (a link's own mode is always 0777). A symlink the seal records without a
    resolved content hash (an attestation from before this field), one that
    resolves to a directory or nothing, or one that escapes the root is refused."""
    res = s.get("resolved")
    if not isinstance(res, dict) or res.get("kind") is None:
        return ([f"archive member {rel} is a file but the build produced a symlink and the attestation "
                 f"records no resolved content for it (attestation from before the F2 seal format); "
                 f"regenerate the attestation"], [], s)
    if res.get("kind") != "file":
        return ([f"archive member {rel} is a file but the sealed symlink resolves to a {res.get('kind')}, "
                 f"not a file"], [], s)
    eff = {"type": "file", "sha256": res.get("sha256"), "size": res.get("size"), "mode": res.get("mode"),
           "exec": res.get("exec"), "setuid": res.get("setuid"), "setgid": res.get("setgid")}
    if res.get("gnu_build_id"):
        eff["gnu_build_id"] = res["gnu_build_id"]
    note = f"{rel}: dereferenced at packaging (sealed symlink -> {s.get('target_class')})"
    if m.get("sha256") == res.get("sha256") and m.get("size") == res.get("size"):
        return ([], [note + "; bytes equal the resolved target recorded in the seal"], eff)
    # `mach package` also STRIPS ELF files, and it strips the file a link points at
    # just the same. A stripped ELF cannot hash-match; it may differ only when both
    # sides are ELF and the build-id (strip keeps the note), where the seal has
    # one, agrees. Where the target has no build-id there is nothing to
    # corroborate with, and the signed package inventory is the only binding.
    if m.get("elf") and res.get("elf"):
        want, got = (res.get("gnu_build_id") or "").lower(), (m.get("gnu_build_id") or "").lower()
        if want and got and want != got:
            return ([f"archive member {rel} (dereferenced ELF) build-id {got[:16]} != sealed target build-id "
                     f"{want[:16]}"], [], eff)
        if want and not got:
            return ([f"archive member {rel} (dereferenced ELF) lost its build-id; the sealed target has "
                     f"{want[:16]}"], [], eff)
        how = "build-id matches" if want else "no build-id on the sealed target"
        return ([], [note + f"; stripped ELF ({how}); bound by the signed inventory"], eff)
    return ([f"archive member {rel} is a dereferenced copy whose bytes differ from the content the seal "
             f"recorded for its symlink target"], [], eff)


def stage_archive(archive: str, dest: str) -> dict:
    """Extract a packaged archive into `dest` (the install root: the archive's single
    top-level directory is stripped) so another package format can ship EXACTLY the
    tree the tar path ships. Refuses anything archive_inventory() refuses, and any
    symlink at all (the mach package output is dereferenced; a link in it would be
    either a build-host path or an escape). Each file is hashed while it is written
    and must equal the inventory entry computed from the same archive, so the
    staged bytes are the inventoried bytes. Returns the archive inventory."""
    import tarfile
    members, problems = archive_inventory(archive)
    if problems:
        raise ProvenanceError("cannot stage the archive: " + "; ".join(problems))
    if not members:
        raise ProvenanceError("cannot stage an empty archive")
    dest = os.path.abspath(dest)
    os.makedirs(dest, exist_ok=True)
    dir_modes: list[tuple[str, int]] = []
    seen: set[str] = set()
    with tarfile.open(archive, mode="r:*") as tf:
        for ti in tf:
            parts, bad = normalize_member_name(ti.name)
            if bad:
                raise ProvenanceError(f"unsafe member name {ti.name!r}: {bad}")
            rel = "/".join(parts[1:])
            if not rel:
                continue
            out = os.path.join(dest, *parts[1:])
            if os.path.commonpath([dest, os.path.abspath(out)]) != dest:
                raise ProvenanceError(f"member {rel!r} escapes the staging root")
            want = members.get(rel)
            if ti.mode & 0o7000:
                raise ProvenanceError(f"member {rel!r} has setuid/setgid/sticky bits (0o{ti.mode & 0o7777:o}); "
                                      f"refusing to stage it")
            if ti.isdir():
                os.makedirs(out, exist_ok=True)
                dir_modes.append((out, ti.mode & 0o755 | 0o500))
            elif ti.isreg():
                os.makedirs(os.path.dirname(out), exist_ok=True)
                h = hashlib.sha256()
                fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    src = tf.extractfile(ti)
                    while src:
                        chunk = src.read(1 << 20)
                        if not chunk:
                            break
                        h.update(chunk)
                        fh.write(chunk)
                if not want or h.hexdigest() != want.get("sha256"):
                    raise ProvenanceError(f"staged {rel!r} does not match the archive inventory")
                os.chmod(out, ti.mode & 0o777)
            else:
                raise ProvenanceError(f"member {rel!r} is a {ti.type!r}; the staged tree is regular files "
                                      f"and directories only")
            seen.add(rel)
    for out, mode in sorted(dir_modes, key=lambda t: -t[0].count(os.sep)):
        os.chmod(out, mode)
    missing = sorted(set(members) - seen)
    if missing:
        raise ProvenanceError(f"staging did not produce: {', '.join(missing[:5])}")
    return members


def seal_consistency(members: dict, prov: dict) -> tuple[list[str], list[str]]:
    """Relate the post-package members to the signed pre-package seal.

    Returns (errors, diagnostics). A member that is not in the seal and is not one
    the packager itself generates is UNATTESTED and fatal. A sealed non-ELF file
    whose bytes changed is fatal unless it is a packager-rewritten container.
    A stripped ELF legitimately differs in bytes; its build-id is compared and
    any disagreement is reported as a diagnostic only."""
    sealed = prov.get("sealed_tree")
    if not isinstance(sealed, dict) or not sealed:
        return ["attestation carries no sealed_tree inventory; refusing"], []
    errors: list[str] = []
    diags: list[str] = []
    gen = set(PACKAGER_GENERATED)
    gen_dirs = {g.rsplit("/", 1)[0] for g in gen if "/" in g}
    attested_ids = {rel: (m or {}).get("gnu_build_id") for rel, m in (prov.get("artifacts") or {}).items()}
    for rel, m in sorted(members.items()):
        s = sealed.get(rel)
        if rel in gen:
            if m.get("type") != PACKAGER_GENERATED_TYPE:
                errors.append(f"packager-generated {rel} is a {m.get('type')}, not a regular file")
            elif m.get("exec") or m.get("setuid") or m.get("setgid"):
                errors.append(f"packager-generated {rel} is executable or setuid/setgid")
        if s is None:
            if rel in gen or (m.get("type") == "dir" and rel in gen_dirs):
                continue
            errors.append(f"UNATTESTED archive member (not in the signed build seal and not a "
                          f"packager-generated file): {rel}")
            continue
        deref = False
        if s.get("type") == "symlink":
            cls = s.get("target_class")
            if cls == CLASS_ESCAPING:
                errors.append(f"archive member {rel}: the build output is a symlink that escapes the root "
                              f"({s.get('target')!r}); it must not ship, as a link or as a copy")
                continue
            if m.get("type") == "symlink":
                if cls == CLASS_ABSOLUTE:
                    errors.append(f"archive symlink {rel} points at a build-host path; an absolute link "
                                  f"must be dereferenced at packaging, not shipped")
                    continue
            elif m.get("type") == "file":
                derr, ddiag, s = _check_dereferenced(rel, m, s)
                errors.extend(derr)
                diags.extend(ddiag)
                if derr:
                    continue
                deref = True
        if s.get("type") != m.get("type"):
            errors.append(f"archive member {rel} is a {m.get('type')} but the build produced a {s.get('type')}")
            continue
        # Metadata outside the approved transformation. Packaging may re-mode files
        # (tar normalisation, 0444 -> 0644), so read bits are not compared; what it
        # may never do is add privilege or write access, or make a file executable.
        for bit in ("setuid", "setgid"):
            if m.get(bit) and not s.get(bit):
                errors.append(f"archive member {rel} gained {bit} after the build")
        if m.get("type") == "file" and m.get("exec") and s.get("exec") is False:
            errors.append(f"archive member {rel} became executable after the build")
        if isinstance(m.get("mode"), int) and m["mode"] & 0o022 and not (isinstance(s.get("mode"), int) and s["mode"] & 0o022):
            errors.append(f"archive member {rel} is group/other-writable (0o{m['mode']:o}) but the build output was not")
        if m.get("type") == "symlink" and s.get("target") != m.get("target"):
            errors.append(f"archive symlink {rel} -> {m.get('target')!r} != built {s.get('target')!r}")
        if deref:
            continue  # content already judged against the resolved target above
        if m.get("type") != "file" or s.get("sha256") == m.get("sha256"):
            continue
        if rel in gen:
            continue
        # R3-08: the packager may only rewrite the BYTES of an ELF (strip). A sealed
        # file that was not an ELF may not change at all, a sealed ELF may not stop
        # being an ELF, and two build-ids that are both present must agree. The
        # build-id is still an editable note, so equal ids stay a diagnostic (the
        # signed inventory is the binding); but different bytes of the wrong KIND,
        # or a contradicting id, are refused.
        want = (s.get("gnu_build_id") or attested_ids.get(rel) or "").lower()
        got = (m.get("gnu_build_id") or "").lower()
        sealed_elf = bool(s.get("elf")) or bool(want)
        shipped_elf = bool(m.get("elf")) or bool(got)
        if not sealed_elf:
            errors.append(f"archive member {rel} differs from the sealed build output and was not an ELF "
                          f"in the build (the packager may only strip ELF files)")
        elif not shipped_elf:
            errors.append(f"archive member {rel} was an ELF in the build but is not an ELF in the package")
        elif want and got and want != got:
            errors.append(f"archive member {rel}: build-id {got[:16]} does not match the sealed build-id "
                          f"{want[:16]}; a stripped ELF keeps its build-id")
        elif want and not got:
            errors.append(f"archive member {rel}: the shipped ELF lost the sealed build-id {want[:16]}")
        elif want and want == got:
            diags.append(f"{rel}: stripped/rewritten by the packager; build-id {got[:16]} matches (diagnostic only; "
                         f"bound by the signed inventory)")
        else:
            diags.append(f"{rel}: ELF rewritten by the packager with no build-id to corroborate; "
                         f"bound by the signed inventory only")
    return errors, diags


def inventory_document_errors(inv: object, prov: dict, provenance_path: str) -> tuple[list[str], list[str]]:
    """The checks on an inventory DOCUMENT that need no archive: kind, members present,
    bound to this attestation, and consistent with the build seal. (A .deb is checked
    against the same document by deb_binding.py.)"""
    errors: list[str] = []
    if not isinstance(inv, dict) or inv.get("manifest_kind") != INVENTORY_KIND:
        return ["not an openbook-package-inventory document"], []
    members = inv.get("members")
    if not isinstance(members, dict) or not members:
        return ["package inventory has no members"], []
    if inv.get("attestation_sha256") != sha256_file(provenance_path):
        errors.append("package inventory is bound to a different build attestation")
    # The inventory is the binding, but it must not contradict the build seal.
    cerr, diags = seal_consistency(members, prov)
    errors.extend(cerr)
    return errors, diags


def verify_package_inventory(inv: dict, archive: str, prov: dict, *, provenance_path: str) -> tuple[list[str], list[str]]:
    """Verify `archive` against a package inventory (signature checked separately
    by the caller via verify_signature): archive hash, attestation hash, an EXACT
    two-way member diff (reusing compare_inventories), and consistency with the seal."""
    errors, diags = inventory_document_errors(inv, prov, provenance_path)
    if not isinstance(inv, dict) or not isinstance(inv.get("members"), dict) or not inv.get("members"):
        return errors, diags
    if inv.get("archive_sha256") != sha256_file(archive):
        errors.append("package inventory describes a different archive (archive_sha256 mismatch)")
    found, problems = archive_inventory(archive)
    errors.extend(problems)
    errors.extend(compare_inventories(inv["members"], found, label="inventoried member",
                                      extra_label="archive member NOT in the signed package inventory",
                                      exact_modes=True))
    return errors, diags


def verify_package_seal(archive: str, seal: dict, *, attestation_path: str) -> list[str]:
    """Errors from checking `archive` against its package seal (signature checked
    separately by the caller). Same check as verify_package_inventory."""
    prov = load(attestation_path)
    errors, _diags = verify_package_inventory(seal, archive, prov, provenance_path=attestation_path)
    return errors


def verify_signature(path: str, *, approved_key: str, sig_path: str = "",
                     keyring: str = "") -> tuple[bool, str]:
    """Authenticate the attestation's detached signature. Returns (ok, reason).

    tester6 OB6-01: the previous implementation concatenated gpg's stdout and
    stderr, searched that text for "GOODSIG"/"VALIDSIG" anywhere, searched it for
    the approved fingerprint anywhere, ignored gpg's exit status, and used the
    invoking user's DEFAULT keyring. A DIFFERENT key whose user ID merely
    contained the approved fingerprint therefore verified as approved.

    Now: an explicitly supplied ISOLATED keyring, gpgv with machine-readable
    --status-fd records, and the decision delegated to build/scripts/pin-signer.sh
    — exactly one VALIDSIG, GOODSIG present, no BADSIG/ERRSIG/EXPSIG/EXPKEYSIG/
    REVKEYSIG/KEYREVOKED/NO_PUBKEY/FAILURE, full 40-hex pins only, and an EXACT
    match on the signing-key or its bound primary-key fingerprint.
    """
    if not approved_key:
        return False, "no approved key fingerprint supplied — an attestation cannot be authenticated"
    keyring = keyring or os.environ.get("OPENBOOK_PROVENANCE_KEYRING", "")
    if not keyring:
        return False, ("no approved KEYRING supplied (OPENBOOK_PROVENANCE_KEYRING / --approved-keyring); "
                       "refusing to authenticate against the invoking user's default keyring")
    if not os.path.isfile(keyring):
        return False, f"approved keyring is not a file: {keyring}"
    # gpgv resolves a bare name against GNUPGHOME, not the cwd that isfile() just
    # checked, so a same-named file in the homedir could be used instead.
    keyring = os.path.realpath(keyring)
    if not shutil.which("gpgv"):
        return False, "gpgv not available to verify the attestation signature"
    sig = sig_path or (path + ".asc")
    if not os.path.isfile(sig):
        sig = path + ".sig"
    if not os.path.isfile(sig):
        return False, f"no detached signature next to {os.path.basename(path)} (.asc/.sig)"

    pin = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pin-signer.sh")
    if not os.path.isfile(pin):
        return False, "build/scripts/pin-signer.sh is missing — cannot evaluate the signature safely"
    fd, status_path = tempfile.mkstemp(prefix="openbook-prov-status-")
    os.close(fd)
    try:
        # Status records on fd 1 and human text on fd 2, so the file we hand to
        # pin-signer.sh contains ONLY machine-readable records — never the
        # attacker-influenced user-ID text that misled the old substring check.
        r = subprocess.run(["gpgv", "--status-fd", "1", "--keyring", keyring, sig, path],
                           capture_output=True, text=True, timeout=60)
        pathlib.Path(status_path).write_text(r.stdout)
        if r.returncode != 0:
            return False, f"gpgv rejected the signature (exit {r.returncode})"
        pr = subprocess.run([pin, status_path, approved_key], capture_output=True, text=True, timeout=30)
        if pr.returncode != 0:
            return False, (pr.stderr.strip().splitlines() or ["signer is not the approved key"])[-1]
        return True, pr.stdout.strip() or "signature authenticated against the approved key"
    except (OSError, subprocess.SubprocessError) as e:
        return False, f"signature verification failed to run: {e}"
    finally:
        try:
            os.unlink(status_path)
        except OSError:
            pass


def describe(prov: dict) -> list[str]:
    """The identity an attestation states, one `field: value` line each (read-only).

    For a reviewer who starts from an artifact: everything here is a CLAIM of the
    attestation. It is worth what the attestation's signature is worth, and it says
    nothing about the archive until --verify-package has bound the two."""
    chain = prov.get("source_chain") or {}
    up = chain.get("upstream_record") or {}
    pt = chain.get("patch_record") or {}
    signer = up.get("signer") or {}
    tool = prov.get("toolchain") or {}
    lines = [
        f"openbook_build: {prov.get('openbook_build')}",
        f"source_revision: {prov.get('source_revision')}",
        f"source_dirty: {json.dumps(prov.get('source_dirty'))}",
        f"upstream: {(prov.get('upstream') or {}).get('product')} {(prov.get('upstream') or {}).get('version')}",
        f"upstream_archive: {up.get('archive')}",
        f"upstream_archive_sha256: {(prov.get('upstream') or {}).get('source_sha256')}",
        f"upstream_sha256sums_sha256: {up.get('sha256sums_sha256')}",
        f"upstream_signer_primary_fpr: {signer.get('primary_fpr')}",
        f"upstream_signer_signing_fpr: {signer.get('signing_fpr')}",
        f"upstream_signer_pin_overridden: {json.dumps(up.get('pin_overridden'))}",
        f"upstream_tree_sha256: {(up.get('extraction') or {}).get('tree_sha256')}",
        f"upstream_record_sha256: {chain.get('upstream_record_sha256')}",
        f"patch_set_sha256: {prov.get('patch_set_sha256')}",
    ]
    lines += [f"patch[{e.get('index')}]: {e.get('sha256')}  {e.get('path')}" for e in prov.get("applied_patches") or []]
    lines += [
        f"patch_method: {pt.get('method')}",
        f"patched_tree_sha256: {chain.get('source_tree_sha256')}",
        f"mozconfig_sha256: {prov.get('mozconfig_sha256')}",
        f"build_flags: {' ; '.join(prov.get('build_flags') or [])}",
        f"build_id: {prov.get('build_id')}",
        f"source_date_epoch: {prov.get('source_date_epoch')}",
        f"builder: {prov.get('builder')}",
    ]
    # Version strings of whatever cc/rustc/node were first on the build host's PATH
    # (_toolchain()). mach may compile with a toolchain it bootstrapped instead, so
    # this is NOT an inventory of the compilers that produced the binaries.
    lines += [f"host_path_tool[{k}]: {tool[k]}" for k in sorted(tool)]
    lines.append(f"sealed_build_tree_members: {prov.get('sealed_member_count')}")
    lines += [f"artifact[{rel}]: {a.get('sha256')}" + (f"  build-id {a['gnu_build_id']}" if a.get("gnu_build_id") else "")
              for rel, a in sorted((prov.get("artifacts") or {}).items())]
    return lines


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="build_provenance",
                                description="Emit (build-time) or verify (package-time) an OpenBook build-provenance attestation.")
    sub = p.add_mutually_exclusive_group(required=True)
    sub.add_argument("--emit", action="store_true", help="hash a dist root and write the attestation (build.sh only)")
    sub.add_argument("--verify", action="store_true", help="verify a tree + signature against an attestation")
    sub.add_argument("--emit-package-inventory", action="store_true",
                     help="inventory a packaged archive AFTER packaging (trusted step); SIGN the output (sign.sh)")
    sub.add_argument("--seal-package", metavar="ARCHIVE",
                     help="alias of --emit-package-inventory for ARCHIVE: the package seal and the signed package "
                          "inventory are ONE document (write with --out, pin to --provenance); SIGN it with sign.sh")
    sub.add_argument("--stage-archive", action="store_true",
                     help="extract --archive into --stage-into (regular files only; hash-checked while written)")
    sub.add_argument("--verify-package", action="store_true",
                     help="verify an archive against a signed package inventory + the attestation")
    sub.add_argument("--describe", action="store_true",
                     help="print what --provenance says about source, upstream, patches and build inputs, and "
                          "whether it is release-grade; checks the signature only when --approved-key is given")
    p.add_argument("--archive", help="packaged archive (with --emit-package-inventory/--verify-package)")
    p.add_argument("--package-inventory", help="signed package inventory (with --verify-package)")
    p.add_argument("--stage-into", help="empty destination directory (with --stage-archive)")
    p.add_argument("--dist", help="dist/install root (with --emit)")
    p.add_argument("--root", help="install tree to verify (with --verify)")
    p.add_argument("--provenance", help="attestation path (with --verify)")
    p.add_argument("--out", help="output path (with --emit)")
    p.add_argument("--repo-root", default="")
    p.add_argument("--version", help="OpenBook build version, e.g. 156.0-1")
    p.add_argument("--upstream-version", help="pinned Firefox version, e.g. 156.0")
    p.add_argument("--source-revision", default="")
    p.add_argument("--upstream-digest", default="")
    p.add_argument("--build-id", default="")
    p.add_argument("--source-date-epoch", default="")
    p.add_argument("--builder", default="")
    p.add_argument("--upstream-record", default="", help="fetch-verify-upstream.sh record (with --emit)")
    p.add_argument("--patch-record", default="", help="apply-patches.sh record (with --emit)")
    p.add_argument("--source-tree-sha256", default="", help="tree hash verified immediately before the build")
    p.add_argument("--release", action="store_true",
                   help="release mode: an incomplete build identity is FATAL (OB6-10)")
    p.add_argument("--source-dirty", action="store_true",
                   help="the source tree had uncommitted changes (refused in release mode)")
    p.add_argument("--mozconfig", default="", help="mozconfig to bind by hash")
    p.add_argument("--build-flag-file", default="",
                   help="file whose ac_add_options/export lines are recorded as the effective flags")
    p.add_argument("--approved-keyring", default=os.environ.get("OPENBOOK_PROVENANCE_KEYRING", ""),
                   help="ISOLATED keyring holding ONLY approved signing keys (never the user default)")
    p.add_argument("--approved-key", default=os.environ.get("OPENBOOK_PROVENANCE_PUBKEY", ""),
                   help="approved signing key id/fingerprint; --verify requires a signature from it")
    try:
        args = p.parse_args(argv)
    except SystemExit:
        return EXIT_USAGE

    try:
        if args.emit_package_inventory or args.seal_package:
            if args.seal_package:
                args.archive = args.seal_package
            if not (args.archive and args.provenance and args.out):
                print("--emit-package-inventory requires --archive --provenance --out", file=sys.stderr)
                return EXIT_USAGE
            inv = build_package_inventory(args.archive, args.provenance)
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(inv, indent=2, sort_keys=True) + "\n")
            print(f"build_provenance: wrote {args.out} ({inv['member_count']} members; SIGN IT before use)")
            return EXIT_OK
        if args.describe:
            if not args.provenance:
                print("--describe requires --provenance", file=sys.stderr)
                return EXIT_USAGE
            prov = load(args.provenance)
            print(f"attestation_sha256: {sha256_file(args.provenance)}")
            problems = [f"attestation is not release-grade: {g}" for g in release_grade_errors(prov)]
            if args.approved_key:
                ok, reason = verify_signature(args.provenance, approved_key=args.approved_key,
                                              keyring=args.approved_keyring)
                print(f"signature: {reason if ok else 'NOT AUTHENTICATED'}")
                if not ok:
                    problems.append(f"attestation not authenticated: {reason}")
            else:
                print("signature: NOT CHECKED (no --approved-key): every line below is an unauthenticated claim")
            for line in describe(prov):
                print(line)
            for e in problems:
                print(f"build_provenance: {e}", file=sys.stderr)
            print("release_grade: " + ("no" if problems else "yes (identity and source chain are complete and consistent)"))
            return EXIT_VIOLATION if problems else EXIT_OK
        if args.stage_archive:
            if not (args.archive and args.stage_into):
                print("--stage-archive requires --archive --stage-into", file=sys.stderr)
                return EXIT_USAGE
            if os.path.exists(args.stage_into) and os.listdir(args.stage_into):
                print(f"--stage-into {args.stage_into} is not empty", file=sys.stderr)
                return EXIT_USAGE
            staged = stage_archive(args.archive, args.stage_into)
            print(f"build_provenance: staged {len(staged)} members from {os.path.basename(args.archive)}")
            return EXIT_OK
        if args.verify_package:
            if not (args.archive and args.provenance and args.package_inventory):
                print("--verify-package requires --archive --provenance --package-inventory", file=sys.stderr)
                return EXIT_USAGE
            prov = load(args.provenance)
            errors = []
            for what, path in (("attestation", args.provenance), ("package inventory", args.package_inventory)):
                ok, reason = verify_signature(path, approved_key=args.approved_key, keyring=args.approved_keyring)
                if not ok:
                    errors.append(f"{what} not authenticated: {reason}")
            inv = json.loads(open(args.package_inventory, encoding="utf-8").read())
            ierrs, _diags = verify_package_inventory(inv, args.archive, prov, provenance_path=args.provenance)
            errors.extend(ierrs)
            if errors:
                print("build_provenance: PACKAGE VIOLATION:", file=sys.stderr)
                for e in errors:
                    print(f"  - {e}", file=sys.stderr)
                return EXIT_VIOLATION
            print("build_provenance: OK - archive matches the signed package inventory and attestation")
            return EXIT_OK
        if args.emit:
            if not (args.dist and args.version and args.upstream_version and args.out):
                print("build_provenance --emit requires --dist --version --upstream-version --out", file=sys.stderr)
                return EXIT_USAGE
            prov = generate(args.dist, ob_version=args.version,
                            upstream_version=args.upstream_version,
                            source_revision=args.source_revision,
                            repo_root=args.repo_root,
                            upstream_source_sha256=args.upstream_digest,
                            build_id=args.build_id,
                            source_date_epoch=args.source_date_epoch,
                            builder=args.builder,
                            release=args.release,
                            source_dirty=args.source_dirty,
                            mozconfig=args.mozconfig,
                            build_flags=_effective_build_flags(args.build_flag_file),
                            upstream_record=json.loads(open(args.upstream_record, encoding="utf-8").read())
                            if args.upstream_record else None,
                            patch_record=json.loads(open(args.patch_record, encoding="utf-8").read())
                            if args.patch_record else None,
                            source_tree_sha256=args.source_tree_sha256)
            text = json.dumps(prov, indent=2, sort_keys=True)
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(text + "\n")
            print(f"build_provenance: wrote {args.out} ({len(prov['artifacts'])} artifacts; "
                  f"SIGN IT with build/scripts/sign.sh before packaging)")
            return EXIT_OK
        # --verify
        if not (args.root and args.provenance and args.version and args.upstream_version):
            print("build_provenance --verify requires --root --provenance --version --upstream-version", file=sys.stderr)
            return EXIT_USAGE
        prov = load(args.provenance)
        errors = verify_tree(args.root, prov, ob_version=args.version, upstream_version=args.upstream_version)
        ok, reason = verify_signature(args.provenance, approved_key=args.approved_key,
                                      keyring=args.approved_keyring)
        if not ok:
            errors.append(f"attestation not authenticated: {reason}")
        if errors:
            print("build_provenance: PROVENANCE VIOLATION:", file=sys.stderr)
            for e in errors:
                print(f"  - {e}", file=sys.stderr)
            return EXIT_VIOLATION
        print(f"build_provenance: OK — {args.root} matches the signed, approved build attestation")
        return EXIT_OK
    except ProvenanceError as e:
        print(f"build_provenance: {e}", file=sys.stderr)
        return EXIT_VIOLATION


if __name__ == "__main__":
    sys.exit(main())
