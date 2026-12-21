#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""The product-level CycloneDX document of an OpenBook SBOM run, and its coverage statement.

ci/sbom.sh calls this after the per-extension `npm sbom` runs. It writes
`openbook-browser.cdx.json` (CycloneDX 1.5), which holds:

  * upstream Firefox as ONE component: version, download URL and signer pin read from
    the single pin definition (build/scripts/fetch-verify-upstream.sh), and, only when
    the record that script wrote is supplied (--upstream-record), the SHA-256 it
    verified. The pin definition holds no digest: the digest comes from Mozilla's
    signed SHA256SUMS at fetch time, so without the record the component carries no
    hash and the coverage statement says so;
  * each shipping extension as a first-party component that points at its
    `npm-<id>.cdx.json` by file name and SHA-256;
  * optionally (--upstream-source DIR, a tree this script first verifies against the
    upstream record or the patch record) what the tree itself declares as vendored:
    the third-party crates of its Cargo.lock and the `origin:` block of every
    `moz.yaml`. That is what the SOURCE declares, not what was linked into libxul;
  * a machine-readable COVERAGE STATEMENT in metadata.properties: one
    `openbook:sbom:coverage:<class>` status per component class, with `:detail` and
    `:evidence`, and `openbook:sbom:omissions` naming every class the inventory does
    not enumerate. `compositions` marks the product and Firefox as `incomplete`.

`--verify BOM --attestation FILE` compares a document with a build attestation
(build_provenance.py): same source revision, same upstream version and digest, same
upstream record. It checks no signature; verify the attestation's signature first.

Exit codes: 0 ok; 2 usage; 6 an input is missing, malformed or contradicts the pin.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "build", "scripts"))
import source_chain as sc  # noqa: E402

EXIT_OK, EXIT_USAGE, EXIT_VIOLATION = 0, 2, 6
BOM_NAME = "openbook-browser.cdx.json"
PROP = "openbook:sbom:"
COVERAGE_SCHEMA = "1"

# Status vocabulary of the coverage statement. OMITTED statuses are listed in
# `openbook:sbom:omissions`: the inventory does not enumerate that class.
ST_ENUMERATED = "enumerated"                    # every member is a component of this run's documents
ST_SUPERSET = "enumerated-superset"             # listed from a lockfile; more than what ships
ST_PARTIAL = "partially-enumerated"             # some members listed, known to be incomplete
ST_SINGLE = "single-component"                  # one component stands for the whole class
ST_ARCHIVE_ONLY = "upstream-archive-only"       # inside the Firefox archive; not listed separately
ST_FIRST_PARTY = "first-party"                  # this repository's own files at the source revision
ST_NOT_SHIPPED = "not-shipped"                  # excluded from the shipping scope
ST_NOT_COVERED = "not-covered"                  # no component and no stand-in in this SBOM
STATUSES = (ST_ENUMERATED, ST_SUPERSET, ST_PARTIAL, ST_SINGLE, ST_ARCHIVE_ONLY, ST_FIRST_PARTY,
            ST_NOT_SHIPPED, ST_NOT_COVERED)
OMITTED = (ST_SUPERSET, ST_PARTIAL, ST_ARCHIVE_ONLY, ST_NOT_COVERED)


class SbomError(Exception):
    pass


# ---- the pin: read from the one definition, never copied ---------------------
def read_pin(repo_root: str) -> dict:
    """Version, download URL and signer fingerprint from fetch-verify-upstream.sh.

    The shell assignments are read and `${NAME}` references expanded, so a re-pin or
    a moved mirror changes this output with no edit here. The one thing this function
    shares with the script by convention is the `source/` path segment of the
    download line; tests/release/test_sbom_coverage.py holds the two together."""
    path = os.path.join(repo_root, "build", "scripts", "fetch-verify-upstream.sh")
    try:
        text = open(path, encoding="utf-8").read()
    except OSError as e:
        raise SbomError(f"pin definition unreadable: {e}")
    env: dict[str, str] = {}

    def assignment(name: str) -> str:
        m = re.search(rf'^{name}="([^"]*)"', text, re.M)
        if not m:
            raise SbomError(f"{path} defines no {name}")
        return re.sub(r"\$\{([A-Z_]+)\}", lambda r: env[r.group(1)], m.group(1))

    for name in ("FIREFOX_VERSION", "MOZ_RELEASE_KEY_FPR", "BASE_URL", "SOURCE_NAME"):
        try:
            env[name] = assignment(name)
        except KeyError as e:
            raise SbomError(f"{path}: {name} refers to {e} before it is defined")
    if not re.fullmatch(r"[0-9]+(\.[0-9]+)+", env["FIREFOX_VERSION"]):
        raise SbomError(f"FIREFOX_VERSION {env['FIREFOX_VERSION']!r} is not a version")
    if 'download "${BASE_URL}/source/${SOURCE_NAME}"' not in text:
        raise SbomError(f"{path} no longer downloads ${{BASE_URL}}/source/${{SOURCE_NAME}}; "
                        "update read_pin() with it")
    return {"version": env["FIREFOX_VERSION"], "signer_pin": env["MOZ_RELEASE_KEY_FPR"],
            "archive": env["SOURCE_NAME"], "url": f"{env['BASE_URL']}/source/{env['SOURCE_NAME']}",
            "sums_url": f"{env['BASE_URL']}/SHA256SUMS"}


def load_upstream_record(path: str, pin: dict) -> dict:
    try:
        rec = json.loads(open(path, encoding="utf-8").read())
    except (OSError, ValueError) as e:
        raise SbomError(f"upstream record unreadable: {e}")
    errs = sc.upstream_record_errors(rec)
    if not errs and rec.get("version") != pin["version"]:
        errs.append(f"upstream record is for Firefox {rec.get('version')!r}, this checkout pins {pin['version']!r}")
    if not errs and rec.get("archive") != pin["archive"]:
        errs.append(f"upstream record archive {rec.get('archive')!r} != pinned {pin['archive']!r}")
    if errs:
        raise SbomError("upstream record refused: " + "; ".join(errs))
    return rec


# ---- what the verified upstream tree declares as vendored --------------------
def _load_toml(path: str) -> dict:
    try:
        import tomllib
    except ImportError:  # Python < 3.11
        raise SbomError("--upstream-source needs Python 3.11+ (tomllib) to read Cargo.lock")
    try:
        with open(path, "rb") as fh:
            return tomllib.load(fh)
    except (OSError, ValueError) as e:
        raise SbomError(f"{path} unreadable: {e}")


def cargo_lock_components(tree: str) -> tuple[list[dict], dict]:
    """Third-party crates named by <tree>/Cargo.lock (registry and git sources).

    Packages with no `source` are path crates inside the Firefox tree: Firefox's own
    code, counted but not listed. The lockfile resolves the whole workspace for every
    platform and feature, so this is a SUPERSET of the crates compiled into the
    linux-x64 binaries; nothing here establishes linkage."""
    path = os.path.join(tree, "Cargo.lock")
    if not os.path.isfile(path):
        raise SbomError(f"{path} not found: not a Firefox source tree")
    packages = _load_toml(path).get("package")
    if not isinstance(packages, list) or not packages:
        raise SbomError(f"{path} lists no packages")
    comps, in_tree = [], 0
    for p in packages:
        name, version, source = p.get("name"), p.get("version"), p.get("source")
        if not (isinstance(name, str) and isinstance(version, str)):
            raise SbomError(f"{path}: a package has no name/version")
        if not source:
            in_tree += 1
            continue
        kind = source.split("+", 1)[0]
        c = {"type": "library", "bom-ref": f"cargo:{name}@{version}:{hashlib.sha256(source.encode()).hexdigest()[:8]}",
             "name": name, "version": version, "purl": f"pkg:cargo/{name}@{version}",
             "properties": [{"name": PROP + "origin", "value": "upstream Cargo.lock"},
                            {"name": PROP + "cargo-source", "value": source}]}
        if kind != "registry":
            del c["purl"]   # a git source is not the crates.io package of that name
        if re.fullmatch(r"[0-9a-f]{64}", str(p.get("checksum", ""))):
            c["hashes"] = [{"alg": "SHA-256", "content": p["checksum"]}]
        comps.append(c)
    comps.sort(key=lambda c: c["bom-ref"])
    return comps, {"cargo_lock_sha256": sc.sha256_file(path), "third_party": len(comps), "in_tree": in_tree}


_SKIP_DIRS = {".git", "node_modules"}


def moz_yaml_components(tree: str) -> tuple[list[dict], dict]:
    """The `origin:` block of every moz.yaml in the tree (Mozilla's vendoring metadata).

    PARTIAL by construction: a vendored library with no moz.yaml (ICU, the ffmpeg
    subset in media/ffvpx, Skia and others, as of the trees this was run on) is not
    found, and a moz.yaml may describe test-only or other-platform code. Only plain
    `  key: value` lines of the origin block are read; no YAML library is needed."""
    comps, seen, skipped = [], 0, []
    for dirpath, dirnames, filenames in os.walk(tree):
        rel_dir = os.path.relpath(dirpath, tree)
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS
                             and not (rel_dir == "." and d.startswith("obj-openbook-")))
        if "moz.yaml" not in filenames:
            continue
        seen += 1
        rel = os.path.join(rel_dir, "moz.yaml").replace(os.sep, "/")
        origin: dict[str, str] = {}
        inside = False
        with open(os.path.join(dirpath, "moz.yaml"), encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if re.match(r"^origin:\s*$", line):
                    inside = True
                    continue
                if not inside:
                    continue
                if re.match(r"^\S", line):
                    break
                m = re.match(r"^  ([a-z-]+):\s*(.*?)\s*$", line)
                if m and m.group(2) and m.group(1) not in origin:
                    origin[m.group(1)] = m.group(2).strip("\"'")
        name = origin.get("name")
        version = origin.get("release") or origin.get("revision")
        if not name or not version:
            skipped.append(rel)
            continue
        c = {"type": "library", "bom-ref": f"moz.yaml:{rel}", "name": name, "version": version,
             "properties": [{"name": PROP + "origin", "value": "upstream moz.yaml"},
                            {"name": PROP + "moz-yaml", "value": rel}]}
        if origin.get("revision"):
            c["properties"].append({"name": PROP + "revision", "value": origin["revision"]})
        if origin.get("license"):
            c["properties"].append({"name": PROP + "declared-license", "value": origin["license"]})
        if re.match(r"^https?://\S+$", origin.get("url", "")):
            c["externalReferences"] = [{"type": "website", "url": origin["url"]}]
        comps.append(c)
    comps.sort(key=lambda c: c["bom-ref"])
    return comps, {"files": seen, "listed": len(comps), "without_name_or_release": skipped}


def verify_tree(tree: str, record: dict, patch_record_path: str) -> str:
    """Which record the tree was matched against. Raises unless one matches."""
    got, _count, problems = sc.tree_hash(tree)
    if problems:
        raise SbomError("upstream source tree has unhashable members: " + "; ".join(problems[:3]))
    if patch_record_path:
        try:
            pt = json.loads(open(patch_record_path, encoding="utf-8").read())
        except (OSError, ValueError) as e:
            raise SbomError(f"patch record unreadable: {e}")
        if pt.get("upstream_record_sha256") != sc.canonical_sha256(record):
            raise SbomError("the patch record was produced against a different upstream record")
        if pt.get("tree_after_sha256") != got:
            raise SbomError(f"{tree} is not the tree the patch step produced ({got[:12]}… != "
                            f"{str(pt.get('tree_after_sha256'))[:12]}…)")
        return "patch-record"
    want = (record.get("extraction") or {}).get("tree_sha256")
    if want != got:
        raise SbomError(f"{tree} is not the verified extraction ({got[:12]}… != {str(want)[:12]}…); "
                        "for a patched tree pass --patch-record")
    return "upstream-record"


# ---- repository facts --------------------------------------------------------
def source_revision(repo_root: str, explicit: str) -> tuple[str, str]:
    """(revision, state): state is clean, dirty, declared or unknown."""
    if explicit:
        if not re.fullmatch(r"[0-9a-f]{40}", explicit):
            raise SbomError("--source-revision must be a full 40-hex commit id")
        return explicit, "declared"
    try:
        rev = subprocess.run(["git", "-C", repo_root, "rev-parse", "HEAD"], capture_output=True,
                             text=True, timeout=30)
        if rev.returncode != 0 or not re.fullmatch(r"[0-9a-f]{40}", rev.stdout.strip()):
            return "", "unknown"
        dirty = subprocess.run(["git", "-C", repo_root, "status", "--porcelain"], capture_output=True,
                               text=True, timeout=60)
        return rev.stdout.strip(), ("dirty" if dirty.returncode != 0 or dirty.stdout.strip() else "clean")
    except (OSError, subprocess.SubprocessError):
        return "", "unknown"


def npm_counts(repo_root: str, ext: str, out_dir: str) -> dict:
    """Runtime vs development-only npm packages of an extension.

    Counted from this run's npm-<id>.cdx.json when it exists (so the statement
    describes the document it points at), otherwise from the lockfile."""
    bom = os.path.join(out_dir, f"npm-{ext}.cdx.json")
    if os.path.isfile(bom):
        try:
            comps = json.loads(open(bom, encoding="utf-8").read()).get("components") or []
        except (OSError, ValueError) as e:
            raise SbomError(f"{bom} unreadable: {e}")
        runtime = sorted(f"{c.get('name')}@{c.get('version')}" for c in comps
                         if not any(p.get("name") == "cdx:npm:package:development" and p.get("value") == "true"
                                    for p in c.get("properties") or []))
        return {"total": len(comps), "runtime": runtime, "basis": "npm sbom"}
    path = os.path.join(repo_root, "extensions", ext, "package-lock.json")
    try:
        lock = json.loads(open(path, encoding="utf-8").read())
    except (OSError, ValueError) as e:
        raise SbomError(f"{path} unreadable: {e}")
    pkgs = {k: v for k, v in (lock.get("packages") or {}).items() if k}
    runtime = sorted(k for k, v in pkgs.items() if not (v.get("dev") or v.get("devOptional")))
    return {"total": len(pkgs), "runtime": runtime, "basis": "package-lock.json"}


def extension_component(repo_root: str, ext: str, out_dir: str) -> dict:
    mpath = os.path.join(repo_root, "extensions", ext, "manifest.json")
    try:
        manifest = json.loads(open(mpath, encoding="utf-8").read())
    except (OSError, ValueError) as e:
        raise SbomError(f"{mpath} unreadable: {e}")
    gecko = ((manifest.get("browser_specific_settings") or {}).get("gecko") or {})
    c = {"type": "application", "bom-ref": f"extension:{ext}", "name": gecko.get("id") or ext,
         "version": str(manifest.get("version", "")),
         "properties": [{"name": PROP + "origin", "value": "first-party"},
                        {"name": PROP + "source-path", "value": f"extensions/{ext}"}]}
    bom = f"npm-{ext}.cdx.json"
    if os.path.isfile(os.path.join(out_dir, bom)):
        c["externalReferences"] = [{"type": "bom", "url": bom, "comment": "npm dependency inventory of this extension",
                                    "hashes": [{"alg": "SHA-256", "content": sc.sha256_file(os.path.join(out_dir, bom))}]}]
    return c


# ---- the document ------------------------------------------------------------
def build_document(*, repo_root: str, out_dir: str, extensions: list[str], natives: list[str],
                   upstream_record_path: str = "", upstream_source: str = "", patch_record_path: str = "",
                   revision: str = "", epoch: str = "") -> dict:
    pin = read_pin(repo_root)
    version = open(os.path.join(repo_root, "VERSION"), encoding="utf-8").read().strip()
    rev, rev_state = source_revision(repo_root, revision)
    record = load_upstream_record(upstream_record_path, pin) if upstream_record_path else None
    if upstream_source and record is None:
        raise SbomError("--upstream-source requires --upstream-record: an unverified tree is not inventoried")
    if patch_record_path and not upstream_source:
        raise SbomError("--patch-record is only meaningful with --upstream-source")

    firefox = {
        "type": "application", "bom-ref": "firefox-upstream-source", "name": "firefox", "version": pin["version"],
        "supplier": {"name": "Mozilla"},
        "description": "Upstream Firefox release source archive that OpenBook patches and builds.",
        "externalReferences": [{"type": "distribution", "url": pin["url"]}],
        "properties": [{"name": PROP + "origin", "value": "build/scripts/fetch-verify-upstream.sh"},
                       {"name": PROP + "upstream:archive", "value": pin["archive"]},
                       {"name": PROP + "upstream:signed-checksums", "value": pin["sums_url"]},
                       {"name": PROP + "upstream:signer-pin", "value": pin["signer_pin"]}],
    }
    if record:
        firefox["hashes"] = [{"alg": "SHA-256", "content": record["archive_sha256"]}]
        signer = record.get("signer") or {}
        firefox["properties"] += [
            {"name": PROP + "upstream:record-sha256", "value": sc.canonical_sha256(record)},
            {"name": PROP + "upstream:sha256sums-sha256", "value": record["sha256sums_sha256"]},
            {"name": PROP + "upstream:signer-primary-fpr", "value": str(signer.get("primary_fpr"))},
            {"name": PROP + "upstream:signer-signing-fpr", "value": str(signer.get("signing_fpr"))},
            {"name": PROP + "upstream:extracted-tree-sha256", "value": record["extraction"]["tree_sha256"]}]

    cargo_stats = moz_stats = None
    tree_basis = ""
    if upstream_source:
        tree_basis = verify_tree(upstream_source, record, patch_record_path)
        crates, cargo_stats = cargo_lock_components(upstream_source)
        vendored, moz_stats = moz_yaml_components(upstream_source)
        firefox["components"] = crates + vendored
        firefox["properties"] += [
            {"name": PROP + "upstream:tree-verified-against", "value": tree_basis},
            {"name": PROP + "upstream:cargo-lock-sha256", "value": cargo_stats["cargo_lock_sha256"]}]

    ext_components = [extension_component(repo_root, e, out_dir) for e in extensions]
    locks = {e: npm_counts(repo_root, e, out_dir) for e in extensions}
    runtime_total = sum(len(v["runtime"]) for v in locks.values())
    have_npm_boms = all("externalReferences" in c for c in ext_components)

    # ---- coverage statement: (class, status, detail, evidence) ----
    cov: list[tuple[str, str, str, str]] = []
    cov.append(("openbook-patches-config-branding", ST_FIRST_PARTY,
                "patches/, config/, branding/, build/mozconfig and packaging/ of this repository at the source "
                "revision; not listed file by file.",
                "openbook:sbom:source-revision; the build attestation's patch_set_sha256, mozconfig_sha256 and artifacts"))
    cov.append(("extensions-first-party-code", ST_FIRST_PARTY if extensions else ST_NOT_SHIPPED,
                f"{len(extensions)} shipping extension(s) ({', '.join(extensions) or 'none'}), compiled from "
                "extensions/<id>/src at the source revision.",
                "components extension:<id>; XPI hashes in the build attestation's artifacts and in SHA256SUMS"))
    cov.append(("extensions-npm-runtime-dependencies", ST_ENUMERATED if have_npm_boms else ST_NOT_COVERED,
                f"{runtime_total} npm package(s) are runtime dependencies of the shipping extensions"
                + ("; the XPIs bundle no npm package." if runtime_total == 0 else
                   ": " + ", ".join(f"{e}:{p}" for e, v in locks.items() for p in v["runtime"]) + ".")
                + ("" if have_npm_boms else " The npm-<id>.cdx.json documents were not produced in this run."),
                "npm-<id>.cdx.json (components without cdx:npm:package:development); extensions/<id>/package-lock.json"))
    cov.append(("extensions-npm-build-dependencies", ST_ENUMERATED if have_npm_boms else ST_NOT_COVERED,
                "Development-only npm packages (TypeScript compiler, test runner, type definitions): "
                + ", ".join(f"{e}: {v['total'] - len(v['runtime'])}" for e, v in locks.items())
                + ". Used to build and test the extensions; not shipped in the XPIs."
                + ("" if have_npm_boms else " The npm-<id>.cdx.json documents were not produced in this run."),
                "npm-<id>.cdx.json (cdx:npm:package:development = true)"))
    cov.append(("native-hosts", ST_NOT_COVERED if natives else ST_NOT_SHIPPED,
                ("Shipping native hosts " + ", ".join(natives) + " are inventoried by ci/sbom.sh as rust-<id> "
                 "documents, which this document does not reference.") if natives else
                "No native host is in the shipping scope (release/scope-manifest.json); none is built or inventoried.",
                "release/scope-manifest.json"))
    cov.append(("firefox-upstream-source", ST_SINGLE,
                f"One component for the whole Firefox {pin['version']} source archive: version, download URL and "
                "signer pin from the pin definition. "
                + ("Its SHA-256 is the digest fetch-verify-upstream.sh verified against Mozilla's signed SHA256SUMS."
                   if record else
                   "NO SHA-256 is recorded here: the pin definition holds none (the digest is established at fetch "
                   "time from Mozilla's signed SHA256SUMS) and no upstream record was supplied to this run. The "
                   "digest of the archive a given build used is in that build's signed attestation."),
                "component firefox-upstream-source; build attestation upstream.source_sha256 and source_chain.upstream_record"))
    cov.append(("firefox-first-party-code", ST_ARCHIVE_ONLY,
                "Gecko and the Firefox front end, including the "
                + (f"{cargo_stats['in_tree']} in-tree path crates of Cargo.lock" if cargo_stats else "in-tree crates")
                + "; represented only by the upstream archive component.",
                "component firefox-upstream-source"))
    if cargo_stats:
        cov.append(("firefox-vendored-rust-crates", ST_SUPERSET,
                    f"{cargo_stats['third_party']} registry/git packages read from the Cargo.lock of the source tree "
                    f"(verified against the {tree_basis}). The lockfile covers every platform, feature and "
                    "workspace member, so this lists more than is compiled into the linux-x64 binaries, and it does "
                    "not show which crates are linked.",
                    "nested components of firefox-upstream-source with openbook:sbom:origin = upstream Cargo.lock; "
                    "openbook:sbom:upstream:cargo-lock-sha256"))
        cov.append(("firefox-vendored-c-cpp-libraries", ST_PARTIAL,
                    f"{moz_stats['listed']} entries read from the origin block of {moz_stats['files']} moz.yaml "
                    "files in the verified source tree. Incomplete: a vendored library without a moz.yaml (for "
                    "example ICU, the ffmpeg subset, Skia) is not listed, entries may be test-only or for another "
                    "platform, and linkage is not established.",
                    "nested components of firefox-upstream-source with openbook:sbom:origin = upstream moz.yaml"))
    else:
        for cls, what in (("firefox-vendored-rust-crates", "Rust crates under third_party/rust"),
                          ("firefox-vendored-c-cpp-libraries",
                           "C/C++ libraries vendored in the tree (NSS, ICU, SQLite, media codecs and others)")):
            cov.append((cls, ST_ARCHIVE_ONLY,
                        f"{what}, compiled into libxul and the other shipped binaries, are NOT listed. They are "
                        "represented only by the upstream archive component. A run with --upstream-record and "
                        "--upstream-source on a build host lists what the verified tree declares.",
                        "component firefox-upstream-source"))
    cov.append(("build-toolchain", ST_NOT_COVERED,
                "The compilers, Rust toolchain, sysroot and helper tools that mach bootstrap downloads, and the "
                "build host's own packages, are not inventoried or pinned by this SBOM.",
                "build attestation toolchain (version strings of cc, rustc and node on the build host PATH only)"))
    cov.append(("packaging-tools", ST_NOT_COVERED,
                "tar, xz, dpkg-deb, gpg, python3 and the other tools that package and sign are not inventoried.",
                "repro-environment.json of a build/scripts/repro-build.sh run records apt package versions; none otherwise"))
    cov.append(("runtime-system-libraries", ST_NOT_COVERED,
                "Shared libraries the installed browser loads from the operating system (GTK, glibc and others) "
                "are not inventoried.",
                "the Depends field of the .deb control file"))
    cov.append(("ci-actions-and-test-tooling", ST_NOT_COVERED,
                "GitHub Actions (pinned by commit in .github/workflows) and tools/gate-deps are CI and test "
                "tooling; not shipped and not inventoried.",
                ".github/workflows/*.yml; tools/gate-deps/package-lock.json"))
    for _cls, status, _d, _e in cov:
        assert status in STATUSES, status

    props = [{"name": PROP + "coverage-schema", "value": COVERAGE_SCHEMA},
             {"name": PROP + "source-revision", "value": rev or "unknown"},
             {"name": PROP + "source-revision-state", "value": rev_state},
             {"name": PROP + "upstream-sha256-recorded", "value": "true" if record else "false"},
             {"name": PROP + "upstream-tree-enumerated", "value": "true" if upstream_source else "false"},
             {"name": PROP + "linkage", "value": "not-established: no component in this document is shown to be "
              "compiled into a particular shipped binary"},
             {"name": PROP + "omissions", "value": ",".join(c for c, s, _d, _e in cov if s in OMITTED)}]
    for cls, status, detail, evidence in cov:
        props += [{"name": f"{PROP}coverage:{cls}", "value": status},
                  {"name": f"{PROP}coverage:{cls}:detail", "value": detail},
                  {"name": f"{PROP}coverage:{cls}:evidence", "value": evidence}]

    root_ref = "openbook-browser"
    doc = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {
            "tools": [{"vendor": "OpenBook", "name": "ci/sbom_coverage.py"}],
            "component": {"type": "application", "bom-ref": root_ref, "name": "openbook-browser", "version": version},
            "properties": props,
        },
        "components": [firefox] + ext_components,
        "dependencies": [{"ref": root_ref, "dependsOn": [firefox["bom-ref"]] + [c["bom-ref"] for c in ext_components]}],
        # CycloneDX's own completeness vocabulary: neither assembly is fully described.
        "compositions": [{"aggregate": "incomplete", "assemblies": [root_ref, firefox["bom-ref"]]}],
    }
    if epoch:
        if not re.fullmatch(r"[0-9]+", epoch):
            raise SbomError("SOURCE_DATE_EPOCH is not a number")
        ts = datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc)
    else:
        ts = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    doc["metadata"]["timestamp"] = ts.strftime("%Y-%m-%dT%H:%M:%SZ")
    # Deterministic serial: the same inputs give the same document.
    doc["serialNumber"] = "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, "openbook-sbom:" + sc.canonical_sha256(doc)))
    return doc


# ---- reading a document back --------------------------------------------------
def properties(doc: dict) -> dict:
    return {p["name"]: p["value"] for p in (doc.get("metadata") or {}).get("properties") or []
            if isinstance(p, dict) and "name" in p}


def coverage(doc: dict) -> dict:
    """{class: {status, detail, evidence}} from a document's coverage statement."""
    out: dict[str, dict] = {}
    pre = PROP + "coverage:"
    for name, value in properties(doc).items():
        if not name.startswith(pre):
            continue
        cls, _, field = name[len(pre):].partition(":")
        out.setdefault(cls, {})[field or "status"] = value
    return out


def firefox_component(doc: dict) -> dict:
    for c in doc.get("components") or []:
        if isinstance(c, dict) and c.get("bom-ref") == "firefox-upstream-source":
            return c
    return {}


def attestation_errors(doc: dict, prov: dict) -> list[str]:
    """Does this document describe the same source as this build attestation?"""
    errs: list[str] = []
    props = properties(doc)
    fx = firefox_component(doc)
    fprops = {p["name"]: p["value"] for p in fx.get("properties") or []}
    if not fx:
        return ["the document has no firefox-upstream-source component"]
    if props.get(PROP + "source-revision") != prov.get("source_revision"):
        errs.append(f"source revision: SBOM {props.get(PROP + 'source-revision')!r} != attestation "
                    f"{prov.get('source_revision')!r}")
    if props.get(PROP + "source-revision-state") == "dirty":
        errs.append("the SBOM was generated from a checkout with uncommitted changes")
    up = prov.get("upstream") or {}
    if fx.get("version") != up.get("version"):
        errs.append(f"upstream version: SBOM {fx.get('version')!r} != attestation {up.get('version')!r}")
    digest = next((h.get("content") for h in fx.get("hashes") or [] if h.get("alg") == "SHA-256"), None)
    if digest is None:
        errs.append("the SBOM records no upstream SHA-256 (generated without --upstream-record): it cannot "
                    "be matched to the attested archive by digest")
    elif digest != up.get("source_sha256"):
        errs.append(f"upstream SHA-256: SBOM {digest[:12]}… != attestation {str(up.get('source_sha256'))[:12]}…")
    chain = prov.get("source_chain") or {}
    rec_sha = fprops.get(PROP + "upstream:record-sha256")
    if rec_sha is not None and rec_sha != chain.get("upstream_record_sha256"):
        errs.append("the SBOM was generated from a different upstream record than the attestation embeds")
    return errs


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--repo-root", default=os.path.dirname(HERE))
    p.add_argument("--out-dir", help="directory of this SBOM run; openbook-browser.cdx.json is written there")
    p.add_argument("--extension", action="append", default=[], help="shipping extension id (repeatable)")
    p.add_argument("--native", action="append", default=[], help="shipping native-host id (repeatable)")
    p.add_argument("--upstream-record", default="", help=".openbook-verified.json written by fetch-verify-upstream.sh")
    p.add_argument("--upstream-source", default="", help="extracted Firefox tree to read Cargo.lock and moz.yaml from")
    p.add_argument("--patch-record", default="", help="apply-patches.sh record, when --upstream-source is the patched tree")
    p.add_argument("--source-revision", default="", help="commit the SBOM describes (default: git HEAD)")
    p.add_argument("--verify", metavar="BOM", default="", help="compare an openbook-browser.cdx.json with --attestation")
    p.add_argument("--attestation", default="", help="build attestation (with --verify)")
    try:
        a = p.parse_args(argv)
    except SystemExit as e:
        return EXIT_OK if e.code == 0 else EXIT_USAGE
    try:
        if a.verify:
            if not a.attestation:
                print("sbom_coverage: --verify requires --attestation", file=sys.stderr)
                return EXIT_USAGE
            try:
                doc = json.loads(open(a.verify, encoding="utf-8").read())
                prov = json.loads(open(a.attestation, encoding="utf-8").read())
            except (OSError, ValueError) as e:
                raise SbomError(f"unreadable input: {e}")
            errs = attestation_errors(doc, prov)
            for e in errs:
                print(f"sbom_coverage: MISMATCH: {e}", file=sys.stderr)
            if errs:
                return EXIT_VIOLATION
            print(f"sbom_coverage: OK - the SBOM and the attestation name source revision "
                  f"{prov.get('source_revision')} and upstream archive "
                  f"{(prov.get('upstream') or {}).get('source_sha256')} (no signature was checked here)")
            return EXIT_OK
        if not a.out_dir:
            print("sbom_coverage: --out-dir is required", file=sys.stderr)
            return EXIT_USAGE
        doc = build_document(repo_root=a.repo_root, out_dir=a.out_dir, extensions=a.extension, natives=a.native,
                             upstream_record_path=a.upstream_record, upstream_source=a.upstream_source,
                             patch_record_path=a.patch_record, revision=a.source_revision,
                             epoch=os.environ.get("SOURCE_DATE_EPOCH", ""))
        out = os.path.join(a.out_dir, BOM_NAME)
        tmp = out + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(doc, indent=2, sort_keys=True) + "\n")
        os.replace(tmp, out)
        omitted = properties(doc)[PROP + "omissions"]
        print(f"sbom_coverage: wrote {out} (Firefox {firefox_component(doc)['version']}, upstream SHA-256 "
              f"{'recorded' if 'hashes' in firefox_component(doc) else 'NOT recorded'}; omissions: {omitted})")
        return EXIT_OK
    except SbomError as e:
        print(f"sbom_coverage: error: {e}", file=sys.stderr)
        return EXIT_VIOLATION


if __name__ == "__main__":
    sys.exit(main())
