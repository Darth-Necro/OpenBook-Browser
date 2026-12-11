#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""One verifiable chain from the signed upstream archive to the tree that was built.

Before this module the build attestation's `upstream.source_sha256` came from the
environment (OPENBOOK_UPSTREAM_SHA256): nothing tied it to the digest that
fetch-verify-upstream.sh had actually verified, the tree that was patched was never
hashed, and the "patch receipt" described the series in the repository (what was
INTENDED), not what had been applied to the directory that was built.

The chain, each link a small JSON record whose canonical hash the next link names:

  fetch-verify-upstream.sh   -> upstream record  (archive sha256, SHA256SUMS hashes,
                                signer fingerprints, pin state, hash of the FRESHLY
                                extracted tree)
  apply-patches.sh           -> patch record     (names the upstream record, hashes
                                the tree it started from, hashes each patch's bytes
                                AT THE MOMENT it was applied, in order, and hashes
                                the tree it produced)
  build.sh                   -> attestation      (embeds both records; re-hashes the
                                tree immediately before `mach build` and refuses if
                                it is not the patch record's output tree)

`chain_errors()` is the consuming-side check. It is applied by
build_provenance.release_grade_errors(), i.e. at packaging and at promotion, so a
record that is merely SIGNED but names an inconsistent chain is not promotable.

TRUST. These records are produced by the build host and are authenticated only by
the signature on the attestation that embeds them. They are not independent
evidence that the host told the truth; they make the host's claims checkable for
internal consistency and make a different upstream digest, tree, patch order or
patch byte visible. See docs/PROMOTION.md "Trust model".

Exit: 0 ok; 2 usage; 3 missing input; 6 chain violation.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys

UPSTREAM_KIND = "openbook-upstream-record"
PATCH_KIND = "openbook-patch-application"
SCHEMA_VERSION = 1

# Mozilla "Software Releases" signing key (primary). MUST equal the constant in
# build/scripts/fetch-verify-upstream.sh (tests/release/test_source_chain.py pins it).
MOZILLA_RELEASE_KEY_FPR = "14F26682D0916CDD81E37B6D61B7B526D98F0353"

# Top-level directories that are NOT source: a build writes its objdir inside the
# source directory, and a git work tree's metadata is not part of what was verified.
# Exact prefixes, top level only. A release build refuses a pre-existing objdir
# (build.sh), so this exclusion cannot hide unattested inputs from a release.
TREE_EXCLUDED_TOP_PREFIXES = ("obj-openbook-",)
TREE_EXCLUDED_TOP_NAMES = (".git",)

EXIT_OK, EXIT_USAGE, EXIT_MISSING, EXIT_VIOLATION = 0, 2, 3, 6


class ChainError(Exception):
    pass


def canonical_sha256(obj: object) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def tree_hash(root: str, ignore_bytecode: bool = False) -> tuple[str, int, list[str]]:
    """Deterministic identity of a source tree: (sha256, member_count, problems).

    Covers every path, its type, the executable bit (not the other mode bits, which
    tar --no-same-permissions leaves umask-dependent) and the content digest or
    link target. mtimes and ownership are ignored. `problems` lists members that
    cannot be hashed honestly (devices, sockets, fifos).

    EXACTLY what is NOT covered (docs/BUILD.md repeats this list):
      * a TOP-LEVEL entry named `.git` (any type) - a work tree's metadata, so
        .git/hooks/* and every other file below it are invisible to the hash;
      * a TOP-LEVEL entry whose name starts with `obj-openbook-` - the objdir a build
        writes inside the source directory. A release build refuses a pre-existing
        one (build.sh), so it cannot carry unattested input INTO a build, but
        whatever the build writes there is not hashed;
      * mode bits other than the owner/group/other execute bit, mtimes, uid/gid;
      * with ignore_bytecode=True ONLY (the post-build drift check): any directory
        named __pycache__ and any *.pyc, which mach writes while it runs.
    Nothing else is excluded; nested `.git` or `obj-openbook-*` names are hashed."""
    h = hashlib.sha256()
    h.update(b"openbook-source-tree-v1\n")
    count = 0
    problems: list[str] = []
    root = os.path.abspath(root)

    def walk(dirpath: str, rel_prefix: str, top: bool) -> None:
        nonlocal count
        with os.scandir(dirpath) as it:
            entries = sorted(it, key=lambda e: os.fsencode(e.name))
        for e in entries:
            rel = (rel_prefix + e.name) if rel_prefix else e.name
            if top and (e.name in TREE_EXCLUDED_TOP_NAMES
                        or any(e.name.startswith(p) for p in TREE_EXCLUDED_TOP_PREFIXES)):
                continue
            if ignore_bytecode and (e.name == "__pycache__" or e.name.endswith(".pyc")):
                continue
            st = e.stat(follow_symlinks=False)
            relb = os.fsencode(rel)
            if stat.S_ISLNK(st.st_mode):
                h.update(b"l\0" + relb + b"\0" + os.fsencode(os.readlink(e.path)) + b"\n")
            elif stat.S_ISDIR(st.st_mode):
                h.update(b"d\0" + relb + b"\n")
                count += 1
                walk(e.path, rel + "/", False)
                continue
            elif stat.S_ISREG(st.st_mode):
                fh = hashlib.sha256()
                with open(e.path, "rb") as f:
                    for chunk in iter(lambda: f.read(1 << 20), b""):
                        fh.update(chunk)
                h.update(b"f\0" + relb + b"\0" + (b"x" if st.st_mode & 0o111 else b"-") + b"\0"
                         + fh.hexdigest().encode() + b"\n")
            else:
                problems.append(f"{rel}: not a regular file, directory or symlink")
                h.update(b"o\0" + relb + b"\n")
            count += 1

    walk(root, "", True)
    return h.hexdigest(), count, problems


def series_receipt_sha256(entries: list[dict]) -> str:
    """The patch-set hash: order, path and bytes of every patch, position included.

    Same function build_provenance.patch_receipt() uses for the INTENDED series, so
    the intended and the applied sequences are compared with one definition."""
    h = hashlib.sha256()
    h.update(b"openbook-patch-series-v2\n")
    for idx, e in enumerate(entries):
        h.update(f"{idx}\0{e['path']}\0{e['sha256']}\n".encode())
    return h.hexdigest()


def parse_validsig(status_text: str) -> dict:
    """Signer fingerprints from gpgv --status-fd records ONLY (never human text)."""
    recs = [ln.split() for ln in status_text.splitlines() if ln.startswith("[GNUPG:] VALIDSIG ")]
    if len(recs) != 1:
        raise ChainError(f"expected exactly one VALIDSIG status record, found {len(recs)}")
    f = recs[0]
    # [GNUPG:] VALIDSIG <fpr> <date> <ts> <exp> <ver> <res> <pk> <hash> <class> <primary-fpr>
    if len(f) < 4:
        raise ChainError("malformed VALIDSIG record")
    signing = f[2].upper()
    primary = f[-1].upper() if len(f) >= 12 else signing
    return {"signing_fpr": signing, "primary_fpr": primary}


# ---- record construction ----------------------------------------------------
def build_upstream_record(*, version: str, archive_name: str, archive_path: str, sums_path: str,
                          sums_asc_path: str, status_text: str, accepted_pins: list[str],
                          pin_overridden: bool, extracted_tree: str | None,
                          tree_name: str) -> dict:
    signer = parse_validsig(status_text)
    ext = None
    if extracted_tree:
        digest, count, problems = tree_hash(extracted_tree)
        if problems:
            raise ChainError("the verified extraction contains members that cannot be hashed: " + "; ".join(problems))
        ext = {"tree_name": tree_name, "tree_sha256": digest, "member_count": count}
    return {
        "manifest_kind": UPSTREAM_KIND,
        "schema_version": SCHEMA_VERSION,
        "product": "firefox",
        "version": version,
        "archive": archive_name,
        "archive_sha256": sha256_file(archive_path),
        "sha256sums_sha256": sha256_file(sums_path),
        "sha256sums_asc_sha256": sha256_file(sums_asc_path),
        "signer": signer,
        "accepted_pins": sorted(p.upper() for p in accepted_pins),
        "pin_overridden": bool(pin_overridden),
        "compiled_in_pin": MOZILLA_RELEASE_KEY_FPR,
        "extraction": ext,
        # Flat view of the same facts, for the consumers that read the record without
        # this module (build.sh's digest read, main ADR-0036). They are NOT a second
        # source of truth: upstream_record_errors() refuses a record whose flat fields
        # contradict the structured ones.
        "firefox_version": version,
        "source_name": archive_name,
        "tarball_sha256": sha256_file(archive_path),
        "signer_fingerprint": signer.get("primary_fpr") if isinstance(signer, dict) else None,
        "pinned_fingerprints": ",".join(sorted(p.upper() for p in accepted_pins)),
        "key_rotation": bool(pin_overridden),
        "extracted_dir": tree_name if ext else "",
    }


def build_patch_record(*, upstream_record: dict | None, upstream_record_path: str,
                       tree_before: str, tree_after: str, applied: list[dict], method: str,
                       series_file_sha256: str | None, branding_staged: bool,
                       git_dir_present: bool) -> dict:
    return {
        "manifest_kind": PATCH_KIND,
        "schema_version": SCHEMA_VERSION,
        "upstream_record_sha256": canonical_sha256(upstream_record) if upstream_record else None,
        "tree_before_sha256": tree_before,
        "applied": applied,
        "applied_sha256": series_receipt_sha256(applied) if applied else None,
        "series_file_sha256": series_file_sha256,
        "method": method,
        "branding_staged": bool(branding_staged),
        "git_dir_present": bool(git_dir_present),
        "tree_after_sha256": tree_after,
    }


# ---- consuming-side checks ---------------------------------------------------
def _hex64(v: object) -> bool:
    return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)


def upstream_record_errors(rec: object) -> list[str]:
    if not isinstance(rec, dict) or rec.get("manifest_kind") != UPSTREAM_KIND:
        return ["not an openbook-upstream-record"]
    errs: list[str] = []
    for k in ("archive_sha256", "sha256sums_sha256", "sha256sums_asc_sha256"):
        if not _hex64(rec.get(k)):
            errs.append(f"upstream record {k} is not a sha256")
    ext = rec.get("extraction")
    if not isinstance(ext, dict) or not _hex64(ext.get("tree_sha256")):
        errs.append("upstream record has no extraction tree hash (fetched with --no-extract?): the "
                    "built tree is not linked to the verified archive")
    signer = rec.get("signer") or {}
    pins = rec.get("accepted_pins") or []
    for flat, structured, label in (("tarball_sha256", rec.get("archive_sha256"), "archive_sha256"),
                                    ("signer_fingerprint", signer.get("primary_fpr"), "signer.primary_fpr"),
                                    ("key_rotation", bool(rec.get("pin_overridden")), "pin_overridden"),
                                    ("firefox_version", rec.get("version"), "version")):
        if flat in rec and rec[flat] != structured:
            errs.append(f"upstream record {flat} contradicts {label}")
    if rec.get("pin_overridden"):
        errs.append("upstream signer pin was OVERRIDDEN (--allow-key-pin-override): not an approved signer")
    if rec.get("compiled_in_pin") != MOZILLA_RELEASE_KEY_FPR:
        errs.append("upstream record names a different compiled-in pin than this checkout")
    if MOZILLA_RELEASE_KEY_FPR not in (signer.get("primary_fpr"), signer.get("signing_fpr")):
        errs.append(f"upstream archive manifest was not signed by the pinned Mozilla release key "
                    f"(signer {signer.get('primary_fpr') or '<none>'})")
    if pins != [MOZILLA_RELEASE_KEY_FPR]:
        errs.append(f"upstream record accepted pins {pins} are not exactly the compiled-in Mozilla pin")
    return errs


def chain_errors(prov: dict) -> list[str]:
    """Is the attestation's embedded chain complete and self-consistent?

    Used with release_grade_errors(): a signed attestation whose chain is absent or
    contradicts its own identity fields is NOT promotable."""
    chain = prov.get("source_chain")
    if not isinstance(chain, dict):
        return ["no source_chain: the verified upstream archive, the applied patches and the built tree "
                "are not linked (OPENBOOK_UPSTREAM_SHA256 from the environment is not evidence)"]
    errs: list[str] = []
    up, pt = chain.get("upstream_record"), chain.get("patch_record")
    errs.extend(upstream_record_errors(up))
    if not isinstance(pt, dict) or pt.get("manifest_kind") != PATCH_KIND:
        errs.append("source_chain has no openbook-patch-application record")
        return errs
    if not isinstance(up, dict):
        return errs
    if chain.get("upstream_record_sha256") != canonical_sha256(up):
        errs.append("source_chain.upstream_record_sha256 does not match the embedded upstream record")
    if chain.get("patch_record_sha256") != canonical_sha256(pt):
        errs.append("source_chain.patch_record_sha256 does not match the embedded patch record")
    attested_up = prov.get("upstream") or {}
    if attested_up.get("source_sha256") != up.get("archive_sha256"):
        errs.append("attestation upstream.source_sha256 != the digest fetch-verify-upstream.sh verified "
                    f"({str(attested_up.get('source_sha256'))[:12]}… vs {str(up.get('archive_sha256'))[:12]}…)")
    if attested_up.get("version") != up.get("version"):
        errs.append(f"attestation upstream version {attested_up.get('version')!r} != verified archive "
                    f"version {up.get('version')!r}")
    if pt.get("upstream_record_sha256") != canonical_sha256(up):
        errs.append("the patch record was produced against a different upstream record")
    ext = up.get("extraction") or {}
    if pt.get("tree_before_sha256") != ext.get("tree_sha256"):
        errs.append("patches were applied to a tree that is not the verified extraction "
                    "(tree_before_sha256 != the upstream record's extraction tree hash)")
    if pt.get("git_dir_present"):
        errs.append("the patched tree contains a .git directory that is not part of the verified source")
    applied = pt.get("applied")
    if not isinstance(applied, list) or not applied:
        errs.append("patch record lists no applied patches")
        applied = []
    elif pt.get("applied_sha256") != series_receipt_sha256(applied):
        errs.append("patch record applied_sha256 does not match its own ordered list")
    intended = prov.get("applied_patches") or []
    key = lambda lst: [(p.get("path"), p.get("sha256")) for p in lst]  # noqa: E731
    if key(applied) != key(intended):
        errs.append("the patches APPLIED to the built tree differ from the series receipt in the "
                    "attestation (order, path or bytes): intended != actual")
    if prov.get("patch_set_sha256") != pt.get("applied_sha256"):
        errs.append("attestation patch_set_sha256 != the hash of what was actually applied")
    if not pt.get("branding_staged"):
        errs.append("the patch record does not show branding staged into the tree")
    if chain.get("source_tree_sha256") != pt.get("tree_after_sha256"):
        errs.append("the tree hashed immediately before the build is not the tree the patch step produced "
                    "(source_tree_sha256 != patch record tree_after_sha256)")
    if not _hex64(prov.get("mozconfig_sha256")):
        errs.append("attestation records no mozconfig hash: the build configuration is not identified")
    elif chain.get("mozconfig_sha256") != prov.get("mozconfig_sha256"):
        errs.append("source_chain.mozconfig_sha256 != attestation mozconfig_sha256")
    return errs


def make_chain(upstream_record: dict, patch_record: dict, *, source_tree_sha256: str,
               mozconfig_sha256: str | None) -> dict:
    return {
        "upstream_record": upstream_record,
        "upstream_record_sha256": canonical_sha256(upstream_record),
        "patch_record": patch_record,
        "patch_record_sha256": canonical_sha256(patch_record),
        "source_tree_sha256": source_tree_sha256,
        "mozconfig_sha256": mozconfig_sha256,
    }


def _load(path: str, what: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            obj = json.load(fh)
    except (OSError, json.JSONDecodeError) as e:
        raise ChainError(f"cannot read {what} {path}: {e}")
    if not isinstance(obj, dict):
        raise ChainError(f"{what} {path} is not a JSON object")
    return obj


def _write(path: str, obj: dict) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(obj, indent=2, sort_keys=True) + "\n")
    os.replace(tmp, path)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="source_chain", description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("tree-hash"); s.add_argument("--root", required=True)
    s.add_argument("--ignore-bytecode", action="store_true",
                   help="skip __pycache__ and *.pyc (the post-build drift check only)")

    s = sub.add_parser("upstream-record")
    s.add_argument("--version", required=True); s.add_argument("--archive", required=True)
    s.add_argument("--sums", required=True); s.add_argument("--sums-asc", required=True)
    s.add_argument("--status-file", required=True)
    s.add_argument("--accepted-pins", required=True, help="comma-separated fingerprints")
    s.add_argument("--pin-overridden", choices=("0", "1"), default="0")
    s.add_argument("--extracted-tree", default=""); s.add_argument("--tree-name", default="")
    s.add_argument("--out", required=True)

    s = sub.add_parser("verify-upstream-tree",
                       help="the tree about to be patched is the verified extraction")
    s.add_argument("--record", required=True); s.add_argument("--source", required=True)

    s = sub.add_parser("patch-record")
    s.add_argument("--source", required=True)
    s.add_argument("--upstream-record", default="")
    s.add_argument("--tree-before", required=True)
    s.add_argument("--receipts", required=True, help="TSV: index<TAB>path<TAB>sha256 of each applied patch")
    s.add_argument("--method", choices=("patch", "git-am"), required=True)
    s.add_argument("--series-file", default="")
    s.add_argument("--branding-staged", choices=("0", "1"), default="0")
    s.add_argument("--out", required=True)

    s = sub.add_parser("verify-patched-tree",
                       help="the tree about to be built is the patch record's output")
    s.add_argument("--patch-record", required=True); s.add_argument("--source", required=True)

    s = sub.add_parser("verify-chain", help="consistency of an upstream+patch record pair")
    s.add_argument("--upstream-record", required=True); s.add_argument("--patch-record", required=True)

    a = ap.parse_args(argv)
    try:
        if a.cmd == "tree-hash":
            d, n, problems = tree_hash(a.root, ignore_bytecode=a.ignore_bytecode)
            print(d)
            for p in problems:
                print(f"source_chain: {p}", file=sys.stderr)
            return EXIT_VIOLATION if problems else EXIT_OK
        if a.cmd == "upstream-record":
            status = open(a.status_file, encoding="utf-8", errors="replace").read()
            rec = build_upstream_record(
                version=a.version, archive_name=os.path.basename(a.archive), archive_path=a.archive,
                sums_path=a.sums, sums_asc_path=a.sums_asc, status_text=status,
                accepted_pins=[p for p in a.accepted_pins.split(",") if p],
                pin_overridden=a.pin_overridden == "1",
                extracted_tree=a.extracted_tree or None, tree_name=a.tree_name)
            _write(a.out, rec)
            print(f"source_chain: wrote {a.out} (archive {rec['archive_sha256'][:12]}…, signer "
                  f"{rec['signer']['primary_fpr'][:16]}…, tree "
                  f"{(rec['extraction'] or {}).get('tree_sha256', 'none')[:12]})")
            return EXIT_OK
        if a.cmd == "verify-upstream-tree":
            rec = _load(a.record, "upstream record")
            errs = upstream_record_errors(rec)
            want = (rec.get("extraction") or {}).get("tree_sha256")
            got, _n, problems = tree_hash(a.source)
            if want != got:
                errs.append(f"{a.source} is not the verified extraction: tree {got[:12]}… != recorded "
                            f"{str(want)[:12]}… (a stale, planted or modified file is present)")
            errs.extend(problems)
            if errs:
                for e in errs:
                    print(f"source_chain: {e}", file=sys.stderr)
                return EXIT_VIOLATION
            print(f"source_chain: {a.source} is the verified extraction ({got[:12]}…)")
            return EXIT_OK
        if a.cmd == "patch-record":
            up = _load(a.upstream_record, "upstream record") if a.upstream_record else None
            applied = []
            for ln in open(a.receipts, encoding="utf-8"):
                if not ln.strip():
                    continue
                idx, path, digest = ln.rstrip("\n").split("\t")
                applied.append({"index": int(idx), "path": path, "sha256": digest})
            after, _n, problems = tree_hash(a.source)
            if problems:
                raise ChainError("patched tree has unhashable members: " + "; ".join(problems))
            rec = build_patch_record(
                upstream_record=up, upstream_record_path=a.upstream_record, tree_before=a.tree_before,
                tree_after=after, applied=applied, method=a.method,
                series_file_sha256=sha256_file(a.series_file) if a.series_file and os.path.isfile(a.series_file) else None,
                branding_staged=a.branding_staged == "1",
                git_dir_present=os.path.lexists(os.path.join(a.source, ".git")))
            _write(a.out, rec)
            print(f"source_chain: wrote {a.out} ({len(applied)} patches, tree {after[:12]}…)")
            return EXIT_OK
        if a.cmd == "verify-patched-tree":
            rec = _load(a.patch_record, "patch record")
            got, _n, problems = tree_hash(a.source)
            if rec.get("tree_after_sha256") != got:
                print(f"source_chain: {a.source} is not the tree the patch step produced: {got[:12]}… != "
                      f"{str(rec.get('tree_after_sha256'))[:12]}… (changed between patching and building)",
                      file=sys.stderr)
                return EXIT_VIOLATION
            if problems:
                for p in problems:
                    print(f"source_chain: {p}", file=sys.stderr)
                return EXIT_VIOLATION
            print(got)
            return EXIT_OK
        if a.cmd == "verify-chain":
            up, pt = _load(a.upstream_record, "upstream record"), _load(a.patch_record, "patch record")
            errs = upstream_record_errors(up)
            if pt.get("upstream_record_sha256") != canonical_sha256(up):
                errs.append("the patch record was produced against a different upstream record")
            if pt.get("tree_before_sha256") != (up.get("extraction") or {}).get("tree_sha256"):
                errs.append("patches were applied to a tree that is not the verified extraction")
            if errs:
                for e in errs:
                    print(f"source_chain: {e}", file=sys.stderr)
                return EXIT_VIOLATION
            print("source_chain: upstream and patch records are consistent")
            return EXIT_OK
    except ChainError as e:
        print(f"source_chain: {e}", file=sys.stderr)
        return EXIT_VIOLATION
    return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
