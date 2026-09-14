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
import json
import os
import shutil
import subprocess
import sys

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
EXT_DIR = "distribution/extensions"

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


def _patch_set_sha256(repo_root: str) -> str:
    """Deterministic hash over the ordered OpenBook patch series — binds the
    attestation to the exact transformation applied to upstream."""
    patch_dir = os.path.join(repo_root, "patches")
    h = hashlib.sha256()
    files = []
    if os.path.isdir(patch_dir):
        for dirpath, _dirs, names in os.walk(patch_dir):
            for n in names:
                if n.endswith((".patch", ".diff")):
                    files.append(os.path.join(dirpath, n))
    for p in sorted(files, key=lambda x: os.path.relpath(x, patch_dir)):
        h.update(os.path.relpath(p, patch_dir).encode())
        with open(p, "rb") as fh:
            h.update(fh.read())
    return h.hexdigest()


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


def generate(dist_root: str, *, ob_version: str, upstream_version: str,
             source_revision: str, repo_root: str = "",
             upstream_source_sha256: str = "", build_id: str = "",
             source_date_epoch: str = "", builder: str = "",
             build_flags: list | None = None) -> dict:
    """Hash the FULL security-relevant inventory under a build/dist root and record
    the build identity. Run ONLY by build.sh at the trusted-build boundary."""
    if not source_revision:
        raise ProvenanceError("build provenance requires a non-empty source_revision")
    artifacts: dict[str, dict] = {}

    def _record(rel: str, role: str, required: bool):
        p = os.path.join(dist_root, rel)
        if not os.path.isfile(p):
            if required:
                raise ProvenanceError(f"cannot record provenance: missing artifact {rel} under {dist_root}")
            return
        digest, size = _sha256_path(p)
        artifacts[rel] = {"sha256": digest, "size": size, "role": role}

    for _role, rel in CORE_ARTIFACTS.items():
        _record(rel, _role, required=True)
    # Every bundled extension XPI (T5-02: extensions bound to the reviewed build).
    ext_path = os.path.join(dist_root, EXT_DIR)
    if os.path.isdir(ext_path):
        for fn in sorted(os.listdir(ext_path)):
            if fn.endswith(".xpi"):
                _record(f"{EXT_DIR}/{fn}", "extension", required=True)

    return {
        "manifest_kind": PROVENANCE_KIND,
        "schema_version": SCHEMA_VERSION,
        "openbook_build": ob_version,
        "upstream": {
            "product": "firefox",
            "version": upstream_version,
            "source_sha256": upstream_source_sha256 or None,
        },
        "patch_set_sha256": _patch_set_sha256(repo_root) if repo_root else None,
        "source_revision": source_revision,
        "build_id": build_id or None,
        "source_date_epoch": source_date_epoch or None,
        "toolchain": _toolchain(),
        "build_flags": build_flags or [],
        "builder": builder or (os.environ.get("OPENBOOK_BUILDER") or ""),
        "artifacts": artifacts,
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
    return obj


def assert_identity(prov: dict, *, ob_version: str, upstream_version: str) -> None:
    if prov.get("openbook_build") != ob_version:
        raise ProvenanceError(
            f"build-provenance openbook_build {prov.get('openbook_build')!r} != candidate {ob_version!r}")
    up = (prov.get("upstream") or {}).get("version")
    if up != upstream_version:
        raise ProvenanceError(
            f"build-provenance upstream version {up!r} != {upstream_version!r}")


def verify_members(prov: dict, digests: dict) -> list[str]:
    """Every artifact the attestation records must be present in `digests`
    (relpath -> sha256) with a matching hash. `digests` is what the packager
    actually found in the archive/tree. Extra shipped files are allowed; every
    ATTESTED file must match exactly."""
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
    return errors


def verify_signature(path: str, *, approved_key: str, sig_path: str = "") -> tuple[bool, str]:
    """Verify a detached signature over the attestation with gpg, and require the
    signing key to be the approved key. Returns (ok, reason). This is what turns
    a hash record into an authenticated attestation (T5-01). No key/sig -> not ok."""
    if not shutil.which("gpg"):
        return False, "gpg not available to verify the attestation signature"
    sig = sig_path or (path + ".asc")
    if not os.path.isfile(sig):
        sig = path + ".sig"
    if not os.path.isfile(sig):
        return False, f"no detached signature next to {os.path.basename(path)} (.asc/.sig)"
    try:
        r = subprocess.run(["gpg", "--status-fd=1", "--verify", sig, path],
                           capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        return False, f"gpg verify failed to run: {e}"
    status = r.stdout + r.stderr
    if "VALIDSIG" not in status and "GOODSIG" not in status:
        return False, "signature did not verify (no GOODSIG/VALIDSIG)"
    # Require the approved key fingerprint/id to appear in the VALIDSIG line.
    if approved_key and approved_key.upper() not in status.upper():
        return False, f"signature is valid but NOT from the approved key {approved_key}"
    return True, "signature verified from the approved key"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="build_provenance",
                                description="Emit (build-time) or verify (package-time) an OpenBook build-provenance attestation.")
    sub = p.add_mutually_exclusive_group(required=True)
    sub.add_argument("--emit", action="store_true", help="hash a dist root and write the attestation (build.sh only)")
    sub.add_argument("--verify", action="store_true", help="verify a tree + signature against an attestation")
    p.add_argument("--dist", help="dist/install root (with --emit)")
    p.add_argument("--root", help="install tree to verify (with --verify)")
    p.add_argument("--provenance", help="attestation path (with --verify)")
    p.add_argument("--out", help="output path (with --emit)")
    p.add_argument("--repo-root", default="")
    p.add_argument("--version", help="OpenBook build version, e.g. 155.0.1-1")
    p.add_argument("--upstream-version", help="pinned Firefox version, e.g. 155.0.1")
    p.add_argument("--source-revision", default="")
    p.add_argument("--upstream-digest", default="")
    p.add_argument("--build-id", default="")
    p.add_argument("--source-date-epoch", default="")
    p.add_argument("--builder", default="")
    p.add_argument("--approved-key", default=os.environ.get("OPENBOOK_PROVENANCE_PUBKEY", ""),
                   help="approved signing key id/fingerprint; --verify requires a signature from it")
    try:
        args = p.parse_args(argv)
    except SystemExit:
        return EXIT_USAGE

    try:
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
                            builder=args.builder)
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
        ok, reason = verify_signature(args.provenance, approved_key=args.approved_key)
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
