#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook Browser — build-provenance manifest (OBT4-01/OBT4-02/OBT4-03).
#
# WHY THIS EXISTS. The tester4 audit demonstrated that a purely STRUCTURAL check
# ("is this 64 bytes of ELF-looking header?") cannot tell a real OpenBook build
# from a 64-byte stub OR from an unrelated real ELF (a renamed /usr/bin/true, or
# libm.so.6 renamed to libxul.so). No amount of header inspection fixes that:
# the only thing that distinguishes THE product from any-old-ELF is the exact
# bytes the trusted build system produced.
#
# So the trust anchor moves off the bytes' *shape* and onto their *identity*:
# the build host emits a build-provenance manifest recording the SHA-256 of the
# critical runtime artifacts it just produced (the `openbook` launcher binary,
# the `libxul.so` Gecko runtime, and `application.ini`), together with the build
# identity (OpenBook version, upstream Firefox version + source digest, source
# revision, BuildID, toolchain). Release packaging then REQUIRES this manifest
# and refuses to ship any artifact whose bytes do not hash-match it.
#
#   * A 64-byte stub does not match the recorded openbook hash  -> rejected.
#   * A renamed /usr/bin/true does not match it either          -> rejected.
#   * Only the exact build output the build system recorded passes.
#
# This manifest MUST be produced by the build (build/scripts/build.sh) on a
# trusted build host and SIGNED on maintainer hardware (build/scripts/sign.sh),
# exactly like SHA256SUMS. Signature verification is the release-gate step; it
# needs the maintainer key and is BLOCKED in an environment without one. What is
# implemented and tested here is the manifest CONTRACT and the hash-binding that
# make a hand-assembled fixture non-promotable.
#
# Exit codes: 0 ok; 2 usage; 3 missing input; 6 provenance violation.
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

PROVENANCE_KIND = "openbook-build-provenance"
SCHEMA_VERSION = 1

# role -> relative path under the install/dist root. These are the artifacts
# whose *identity* (not just shape) must match the trusted build.
PROVENANCE_ARTIFACTS = {
    "openbook": "openbook",
    "libxul": "libxul.so",
    "application_ini": "application.ini",
}

EXIT_OK, EXIT_USAGE, EXIT_MISSING, EXIT_VIOLATION = 0, 2, 3, 6


class ProvenanceError(Exception):
    pass


def _sha256_path(path: str) -> tuple[str, int]:
    h = hashlib.sha256()
    n = 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
            n += len(chunk)
    return h.hexdigest(), n


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def generate(dist_root: str, *, ob_version: str, upstream_version: str,
             source_revision: str, upstream_source_sha256: str = "",
             build_id: str = "", toolchain: dict | None = None) -> dict:
    """Hash the critical artifacts under an on-disk build/dist root and record
    the build identity. Run on the build host by build.sh."""
    if not source_revision:
        raise ProvenanceError("build provenance requires a non-empty source_revision")
    artifacts: dict[str, dict] = {}
    for role, rel in PROVENANCE_ARTIFACTS.items():
        p = os.path.join(dist_root, rel)
        if not os.path.isfile(p):
            raise ProvenanceError(f"cannot record provenance: missing artifact {rel} under {dist_root}")
        digest, size = _sha256_path(p)
        artifacts[role] = {"path": rel, "sha256": digest, "size": size}
    return {
        "manifest_kind": PROVENANCE_KIND,
        "schema_version": SCHEMA_VERSION,
        "openbook_build": ob_version,
        "upstream_version": upstream_version,
        "source_revision": source_revision,
        "upstream_source_sha256": upstream_source_sha256 or None,
        "build_id": build_id or None,
        "toolchain": toolchain or {},
        "artifacts": artifacts,
        "generated_by": "build_provenance.py",
        # A note, not a substitute for a detached signature: the release gate
        # must verify a maintainer signature over this file (sign.sh).
        "signature_required": True,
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
    if not isinstance(arts, dict) or any(r not in arts for r in PROVENANCE_ARTIFACTS):
        raise ProvenanceError(
            f"build-provenance manifest must record artifacts {sorted(PROVENANCE_ARTIFACTS)}")
    for role, meta in arts.items():
        if not isinstance(meta, dict) or len((meta.get("sha256") or "")) != 64:
            raise ProvenanceError(f"build-provenance artifact {role!r} has no valid sha256")
    return obj


def assert_identity(prov: dict, *, ob_version: str, upstream_version: str) -> None:
    """The provenance must describe THIS candidate, not some other build."""
    if prov.get("openbook_build") != ob_version:
        raise ProvenanceError(
            f"build-provenance openbook_build {prov.get('openbook_build')!r} != candidate {ob_version!r}")
    if prov.get("upstream_version") != upstream_version:
        raise ProvenanceError(
            f"build-provenance upstream_version {prov.get('upstream_version')!r} != {upstream_version!r}")


def assert_artifact(prov: dict, role: str, digest: str) -> None:
    """The shipped artifact's own hash must equal the recorded build hash."""
    want = prov["artifacts"][role]["sha256"]
    if digest != want:
        raise ProvenanceError(
            f"shipped {PROVENANCE_ARTIFACTS[role]} sha256 {digest[:12]}… does not match the "
            f"build-provenance record {want[:12]}… — this is NOT the verified build output "
            f"(stub, renamed unrelated binary, or tampered artifact)")


def verify_tree(root: str, prov: dict, *, ob_version: str, upstream_version: str) -> list[str]:
    """Verify an on-disk install/dist tree against a loaded provenance manifest."""
    errors: list[str] = []
    try:
        assert_identity(prov, ob_version=ob_version, upstream_version=upstream_version)
    except ProvenanceError as e:
        errors.append(str(e))
    for role, rel in PROVENANCE_ARTIFACTS.items():
        p = os.path.join(root, rel)
        if not os.path.isfile(p):
            errors.append(f"provenance-listed artifact missing from tree: {rel}")
            continue
        digest, _ = _sha256_path(p)
        try:
            assert_artifact(prov, role, digest)
        except ProvenanceError as e:
            errors.append(str(e))
    return errors


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="build_provenance",
                                description="Emit or verify an OpenBook build-provenance manifest (OBT4-01).")
    sub = p.add_mutually_exclusive_group(required=True)
    sub.add_argument("--emit", action="store_true", help="hash a dist root and write a provenance manifest")
    sub.add_argument("--verify", action="store_true", help="verify a tree against a provenance manifest")
    p.add_argument("--dist", help="dist/install root (with --emit)")
    p.add_argument("--root", help="install tree to verify (with --verify)")
    p.add_argument("--provenance", help="provenance manifest path (with --verify)")
    p.add_argument("--out", help="output path (with --emit)")
    p.add_argument("--version", help="OpenBook build version, e.g. 155.0.1-1")
    p.add_argument("--upstream-version", help="pinned Firefox version, e.g. 155.0.1")
    p.add_argument("--source-revision", default="")
    p.add_argument("--upstream-digest", default="")
    p.add_argument("--build-id", default="")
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
                            upstream_source_sha256=args.upstream_digest,
                            build_id=args.build_id)
            text = json.dumps(prov, indent=2, sort_keys=True)
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(text + "\n")
            print(f"build_provenance: wrote {args.out} "
                  f"(openbook={prov['artifacts']['openbook']['sha256'][:12]}…)")
            return EXIT_OK
        # --verify
        if not (args.root and args.provenance and args.version and args.upstream_version):
            print("build_provenance --verify requires --root --provenance --version --upstream-version", file=sys.stderr)
            return EXIT_USAGE
        prov = load(args.provenance)
        errors = verify_tree(args.root, prov, ob_version=args.version, upstream_version=args.upstream_version)
        if errors:
            print("build_provenance: PROVENANCE VIOLATION:", file=sys.stderr)
            for e in errors:
                print(f"  - {e}", file=sys.stderr)
            return EXIT_VIOLATION
        print(f"build_provenance: OK — {args.root} matches the verified build provenance")
        return EXIT_OK
    except ProvenanceError as e:
        print(f"build_provenance: {e}", file=sys.stderr)
        return EXIT_VIOLATION


if __name__ == "__main__":
    sys.exit(main())
