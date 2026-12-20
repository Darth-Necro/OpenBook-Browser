#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""The SBOM states what it covers and what it omits, and names the pinned upstream.

Before: ci/sbom.sh wrote one `npm sbom` document per shipping extension and nothing
else. Every component in them is a development-only npm package; upstream Firefox,
which is nearly all of the shipped browser, was not a component at all, and nothing
machine-readable said so. The documents read as an inventory of the product.

It also covers `build_provenance.py --describe`, the read-only view a reviewer uses
to read source revision, upstream digest and build inputs out of an attestation.

This drives the production code (ci/sbom_coverage.py and ci/sbom.sh) over the real
pin definition, records built by the production constructors, and small fixture
trees. It does not download or build Firefox, and it needs no npm: the product
document is written with or without the npm documents, and says which.
"""
from __future__ import annotations

import copy
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "ci"))
import chain_fixture  # noqa: E402
import sbom_coverage as cov  # noqa: E402
import source_chain as sc  # noqa: E402

SBOM_SH = ROOT / "ci" / "sbom.sh"
FETCH = ROOT / "build" / "scripts" / "fetch-verify-upstream.sh"
P = cov.PROP
checks = 0
failures: list[str] = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        failures.append(msg)


def refused(fn, needle: str) -> bool:
    try:
        fn()
    except cov.SbomError as e:
        return needle in str(e)
    return False


def pin_from_script() -> str:
    # The same expression package.sh, package-components.sh and release.yml use.
    return re.search(r'^FIREFOX_VERSION="([^"]*)"', FETCH.read_text(), re.M).group(1)


def scope_extensions() -> list[str]:
    scope = json.loads((ROOT / "release" / "scope-manifest.json").read_text())
    return [c["id"] for c in scope["preview"]["components"]["included"] if c["kind"] == "extension"]


def build(out: Path, **kw) -> dict:
    kw.setdefault("extensions", scope_extensions())
    kw.setdefault("natives", [])
    kw.setdefault("revision", "a" * 40)
    return cov.build_document(repo_root=str(ROOT), out_dir=str(out), **kw)


def fprops(doc: dict) -> dict:
    return {p["name"]: p["value"] for p in cov.firefox_component(doc).get("properties", [])}


def pin_tests() -> None:
    print("pin: one definition")
    pin = cov.read_pin(str(ROOT))
    version = pin_from_script()
    check(pin["version"] == version, "the SBOM pin is FIREFOX_VERSION of fetch-verify-upstream.sh")
    check(pin["signer_pin"] == sc.MOZILLA_RELEASE_KEY_FPR, "the signer pin is the one source_chain.py enforces")
    check(pin["url"] == f"https://ftp.mozilla.org/pub/firefox/releases/{version}/source/firefox-{version}.source.tar.xz",
          "the download URL is BASE_URL/source/SOURCE_NAME expanded from the script")
    check('download "${BASE_URL}/source/${SOURCE_NAME}"' in FETCH.read_text(),
          "the script still downloads from the path read_pin() assumes")
    text = (ROOT / "ci" / "sbom_coverage.py").read_text() + SBOM_SH.read_text()
    check(version not in text.replace("1.5", ""), "neither SBOM script contains the pinned version as a literal")
    with tempfile.TemporaryDirectory() as td:
        fake = Path(td) / "build" / "scripts"
        fake.mkdir(parents=True)
        (fake / "fetch-verify-upstream.sh").write_text(FETCH.read_text().replace(f'"{version}"', '"999.0.1"', 1))
        repin = cov.read_pin(td)
        check(repin["version"] == "999.0.1" and "/999.0.1/source/firefox-999.0.1.source.tar.xz" in repin["url"],
              "a re-pin changes version, archive name and URL with no edit to the SBOM code")
        (fake / "fetch-verify-upstream.sh").write_text(FETCH.read_text().replace("/source/${SOURCE_NAME}", "/src/${SOURCE_NAME}"))
        check(refused(lambda: cov.read_pin(td), "no longer downloads"),
              "a changed download path is refused, not guessed")


def default_document_tests(tmp: Path) -> None:
    print("default run: Firefox is one component and the omissions are stated")
    out = tmp / "default"
    out.mkdir()
    doc = build(out)
    fx = cov.firefox_component(doc)
    props, c = cov.properties(doc), cov.coverage(doc)
    version = pin_from_script()
    check(doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.5", "CycloneDX 1.5, the format npm sbom writes")
    check(fx.get("name") == "firefox" and fx.get("version") == version, "upstream Firefox is a component at the pinned version")
    check(fx["externalReferences"] == [{"type": "distribution", "url": cov.read_pin(str(ROOT))["url"]}],
          "it carries the pinned download URL")
    check(fprops(doc)[P + "upstream:signer-pin"] == sc.MOZILLA_RELEASE_KEY_FPR, "and the pinned signer fingerprint")
    check("hashes" not in fx and props[P + "upstream-sha256-recorded"] == "false",
          "with no upstream record there is NO hash, and the document says so")
    check("NO SHA-256 is recorded" in c["firefox-upstream-source"]["detail"], "the statement explains the missing digest")
    check("components" not in fx and props[P + "upstream-tree-enumerated"] == "false",
          "nothing inside the archive is listed by default")
    for cls in ("firefox-first-party-code", "firefox-vendored-rust-crates", "firefox-vendored-c-cpp-libraries"):
        check(c[cls]["status"] == cov.ST_ARCHIVE_ONLY, f"{cls}: represented only by the upstream archive")
    for cls in ("build-toolchain", "packaging-tools", "runtime-system-libraries", "ci-actions-and-test-tooling"):
        check(c[cls]["status"] == cov.ST_NOT_COVERED, f"{cls}: not covered")
    check(c["native-hosts"]["status"] == cov.ST_NOT_SHIPPED, "native hosts: not shipped (empty native scope)")
    omitted = props[P + "omissions"].split(",")
    check(sorted(omitted) == sorted(k for k, v in c.items() if v["status"] in cov.OMITTED) and
          {"firefox-vendored-rust-crates", "build-toolchain"} <= set(omitted),
          "openbook:sbom:omissions names exactly the classes that are not enumerated")
    check(all(v["status"] in cov.STATUSES and v.get("detail") and v.get("evidence") for v in c.values()),
          "every class has a status from the vocabulary, a detail and an evidence pointer")
    check(doc["compositions"] == [{"aggregate": "incomplete", "assemblies": ["openbook-browser", "firefox-upstream-source"]}],
          "CycloneDX compositions mark the product and Firefox as incomplete")
    check(props[P + "source-revision"] == "a" * 40 and props[P + "linkage"].startswith("not-established"),
          "the source revision is recorded and linkage is declared not established")
    check(doc["metadata"]["component"]["version"] == (ROOT / "VERSION").read_text().strip(),
          "the product component carries VERSION")
    check(c["extensions-npm-build-dependencies"]["status"] == cov.ST_NOT_COVERED and
          "were not produced in this run" in c["extensions-npm-build-dependencies"]["detail"],
          "without the npm documents the npm classes are not claimed as enumerated")
    check(build(out, epoch="1700000000") == build(out, epoch="1700000000") and
          build(out, epoch="1700000000")["metadata"]["timestamp"] == "2023-11-14T22:13:20Z",
          "with SOURCE_DATE_EPOCH the document is reproducible")

    print("npm documents: shipped versus development-only")
    out2 = tmp / "npm"
    out2.mkdir()
    exts = scope_extensions()
    dev = {"name": "typescript", "version": "5.0.0",
           "properties": [{"name": "cdx:npm:package:development", "value": "true"}]}
    for e in exts:
        (out2 / f"npm-{e}.cdx.json").write_text(json.dumps({"components": [dev, dev]}))
    c2 = cov.coverage(build(out2))
    check(c2["extensions-npm-build-dependencies"]["status"] == cov.ST_ENUMERATED and
          f"{exts[0]}: 2" in c2["extensions-npm-build-dependencies"]["detail"],
          "development-only packages are counted from the npm document and called not shipped")
    check(c2["extensions-npm-runtime-dependencies"]["detail"].startswith("0 npm package(s)"),
          "zero runtime packages is stated, not implied")
    ref = build(out2)["components"][1]["externalReferences"][0]
    check(ref["type"] == "bom" and ref["url"] == f"npm-{exts[0]}.cdx.json" and
          ref["hashes"][0]["content"] == sc.sha256_file(str(out2 / f"npm-{exts[0]}.cdx.json")),
          "each extension component points at its npm document by name and SHA-256")
    (out2 / f"npm-{exts[0]}.cdx.json").write_text(json.dumps({"components": [dev, {"name": "left-pad", "version": "1.3.0"}]}))
    c3 = cov.coverage(build(out2))
    check("left-pad@1.3.0" in c3["extensions-npm-runtime-dependencies"]["detail"] and
          "bundle no npm package" not in c3["extensions-npm-runtime-dependencies"]["detail"],
          "a runtime npm dependency is named, and the 'bundles none' sentence disappears")


def make_tree(root: Path, name: str) -> Path:
    t = root / name
    (t / "media" / "libfoo").mkdir(parents=True)
    (t / "third_party" / "nometa").mkdir(parents=True)
    (t / "tools" / "lint").mkdir(parents=True)
    (t / "Cargo.lock").write_text(
        'version = 4\n\n'
        '[[package]]\nname = "gecko-thing"\nversion = "0.1.0"\ndependencies = ["adler2"]\n\n'
        '[[package]]\nname = "adler2"\nversion = "2.0.1"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        f'checksum = "{"3" * 64}"\n\n'
        '[[package]]\nname = "aa-stroke"\nversion = "0.1.0"\n'
        'source = "git+https://example.invalid/aa-stroke?rev=abc#abc"\n')
    (t / "media" / "libfoo" / "moz.yaml").write_text(
        "schema: 1\n\norigin:\n\n  name: libfoo\n\n  url: https://example.invalid/libfoo\n\n"
        "  release: v1.2.3 (2026-01-01).\n\n  revision: deadbeef\n\n  license: BSD-2-Clause\n\n"
        "vendoring:\n  url: https://example.invalid/other\n  name: not-this\n")
    (t / "tools" / "lint" / "moz.yaml").write_text("origin:\n  name: nameonly\n")
    (t / "third_party" / "nometa" / "code.c").write_text("int x;\n")
    return t


def record_for(tree: Path | None, version: str) -> dict:
    up, _pt = chain_fixture.make_records(upstream_version=version)
    if tree is not None:
        digest, count, _ = sc.tree_hash(str(tree))
        up["extraction"] = {"tree_name": tree.name, "tree_sha256": digest, "member_count": count}
    return up


def write(path: Path, obj: dict) -> str:
    path.write_text(json.dumps(obj))
    return str(path)


def record_tests(tmp: Path) -> None:
    print("--upstream-record: the verified digest, or a refusal")
    version = pin_from_script()
    out = tmp / "rec"
    out.mkdir()
    up = record_for(None, version)
    doc = build(out, upstream_record_path=write(tmp / "up.json", up))
    fx = cov.firefox_component(doc)
    check(fx["hashes"] == [{"alg": "SHA-256", "content": up["archive_sha256"]}],
          "the Firefox component carries the SHA-256 the fetch step verified")
    check(fprops(doc)[P + "upstream:record-sha256"] == sc.canonical_sha256(up) and
          cov.properties(doc)[P + "upstream-sha256-recorded"] == "true",
          "and the hash of the record it came from, as the attestation embeds it")
    check("NO SHA-256" not in cov.coverage(doc)["firefox-upstream-source"]["detail"], "the statement no longer reports a missing digest")
    other = record_for(None, "1.0")
    check(refused(lambda: build(out, upstream_record_path=write(tmp / "other.json", other)), "this checkout pins"),
          "a record for another Firefox version is refused")
    bad = copy.deepcopy(up)
    bad["pin_overridden"] = True
    check(refused(lambda: build(out, upstream_record_path=write(tmp / "bad.json", bad)), "OVERRIDDEN"),
          "a record made with an overridden signer pin is refused")
    forged = copy.deepcopy(up)
    forged["signer"] = {"primary_fpr": "F" * 40, "signing_fpr": "E" * 40}
    forged["signer_fingerprint"] = "F" * 40
    check(refused(lambda: build(out, upstream_record_path=write(tmp / "forged.json", forged)), "not signed by the pinned"),
          "a record naming another signer is refused")
    (tmp / "junk.json").write_text("{not json")
    check(refused(lambda: build(out, upstream_record_path=str(tmp / "junk.json")), "unreadable"), "an unreadable record is refused")


def tree_tests(tmp: Path) -> None:
    print("--upstream-source: what a verified tree declares, labelled for what it is")
    version = pin_from_script()
    out = tmp / "tree"
    out.mkdir()
    tree = make_tree(tmp, f"firefox-{version}")
    up = record_for(tree, version)
    rec = write(tmp / "up-tree.json", up)
    doc = build(out, upstream_record_path=rec, upstream_source=str(tree))
    nested = cov.firefox_component(doc)["components"]
    by = {c["name"]: c for c in nested}
    c = cov.coverage(doc)
    check(sorted(by) == ["aa-stroke", "adler2", "libfoo"], "registry and git crates and moz.yaml origins are nested under Firefox")
    check("gecko-thing" not in by and "1 in-tree path crates" in c["firefox-first-party-code"]["detail"],
          "in-tree path crates are counted as Firefox's own code, not listed as third party")
    check(by["adler2"]["purl"] == "pkg:cargo/adler2@2.0.1" and by["adler2"]["hashes"][0]["content"] == "3" * 64,
          "a registry crate has its purl and the lockfile checksum")
    check("purl" not in by["aa-stroke"] and "hashes" not in by["aa-stroke"], "a git crate gets no crates.io purl and no invented hash")
    lib = {p["name"]: p["value"] for p in by["libfoo"]["properties"]}
    check(by["libfoo"]["version"] == "v1.2.3 (2026-01-01)." and lib[P + "revision"] == "deadbeef" and
          lib[P + "declared-license"] == "BSD-2-Clause" and lib[P + "moz-yaml"] == "media/libfoo/moz.yaml",
          "a moz.yaml origin is read from the origin block only (not the vendoring block)")
    check(c["firefox-vendored-rust-crates"]["status"] == cov.ST_SUPERSET and
          "more than is compiled" in c["firefox-vendored-rust-crates"]["detail"],
          "the crate list is labelled a superset")
    check(c["firefox-vendored-c-cpp-libraries"]["status"] == cov.ST_PARTIAL and
          "1 entries read from the origin block of 2 moz.yaml" in c["firefox-vendored-c-cpp-libraries"]["detail"],
          "the moz.yaml list is labelled partial (a library without moz.yaml, or without a release, is absent)")
    omitted = cov.properties(doc)[P + "omissions"].split(",")
    check({"firefox-vendored-rust-crates", "firefox-vendored-c-cpp-libraries"} <= set(omitted),
          "superset and partial classes stay in the omissions list")
    check(fprops(doc)[P + "upstream:tree-verified-against"] == "upstream-record" and
          fprops(doc)[P + "upstream:cargo-lock-sha256"] == sc.sha256_file(str(tree / "Cargo.lock")),
          "the document records how the tree was verified and the Cargo.lock hash")
    check(refused(lambda: build(out, upstream_source=str(tree)), "requires --upstream-record"),
          "a tree without a record is refused")

    planted = tmp / "planted"
    planted.mkdir()
    ptree = make_tree(planted, f"firefox-{version}")
    with (ptree / "Cargo.lock").open("a") as fh:
        fh.write('\n[[package]]\nname = "planted"\nversion = "9.9.9"\nsource = "registry+https://example.invalid"\n')
    check(refused(lambda: build(out, upstream_record_path=rec, upstream_source=str(ptree)), "not the verified extraction"),
          "a tree that differs from the verified extraction is refused")

    # The patched tree: accepted only with the patch record that names its hash.
    (ptree / "Cargo.lock").write_text((tree / "Cargo.lock").read_text())
    (ptree / "openbook-patched.txt").write_text("patched\n")
    after, _n, _p = sc.tree_hash(str(ptree))
    pt = sc.build_patch_record(upstream_record=up, upstream_record_path="", tree_before=up["extraction"]["tree_sha256"],
                               tree_after=after, applied=[{"index": 0, "path": "x.patch", "sha256": "4" * 64}],
                               method="patch", series_file_sha256="0" * 64, branding_staged=True, git_dir_present=False)
    ptp = write(tmp / "pt.json", pt)
    d2 = build(out, upstream_record_path=rec, upstream_source=str(ptree), patch_record_path=ptp)
    check(fprops(d2)[P + "upstream:tree-verified-against"] == "patch-record", "a patched tree is accepted against its patch record")
    (ptree / "late.txt").write_text("after patching\n")
    check(refused(lambda: build(out, upstream_record_path=rec, upstream_source=str(ptree), patch_record_path=ptp),
                  "not the tree the patch step produced"),
          "a tree changed after patching is refused")
    foreign = copy.deepcopy(pt)
    foreign["upstream_record_sha256"] = "5" * 64
    check(refused(lambda: build(out, upstream_record_path=rec, upstream_source=str(ptree),
                                patch_record_path=write(tmp / "pt2.json", foreign)), "different upstream record"),
          "a patch record for another upstream record is refused")


def attestation_tests(tmp: Path) -> None:
    print("--verify: does the SBOM describe the attested source?")
    version = pin_from_script()
    out = tmp / "att"
    out.mkdir()
    up = record_for(None, version)
    doc = build(out, upstream_record_path=write(tmp / "up-att.json", up), revision="b" * 40)
    prov = {"source_revision": "b" * 40, "upstream": {"version": version, "source_sha256": up["archive_sha256"]},
            "source_chain": {"upstream_record_sha256": sc.canonical_sha256(up)}}
    check(cov.attestation_errors(doc, prov) == [], "same revision, version, digest and record: no mismatch")
    for label, mutate, needle in (
            ("another source revision", lambda p: p.update(source_revision="c" * 40), "source revision"),
            ("another upstream digest", lambda p: p["upstream"].update(source_sha256="9" * 64), "upstream SHA-256"),
            ("another upstream version", lambda p: p["upstream"].update(version="1.0"), "upstream version"),
            ("another upstream record", lambda p: p["source_chain"].update(upstream_record_sha256="8" * 64), "different upstream record")):
        p2 = copy.deepcopy(prov)
        mutate(p2)
        check(any(needle in e for e in cov.attestation_errors(doc, p2)), f"{label} is reported")
    nohash = build(out, revision="b" * 40)
    check(any("records no upstream SHA-256" in e for e in cov.attestation_errors(nohash, prov)),
          "an SBOM without the upstream digest is not reported as matching")
    bom, att = tmp / "bom.json", tmp / "prov.json"
    bom.write_text(json.dumps(doc)); att.write_text(json.dumps(prov))
    r = subprocess.run([sys.executable, "-I", str(ROOT / "ci" / "sbom_coverage.py"), "--verify", str(bom), "--attestation", str(att)],
                       capture_output=True, text=True)
    check(r.returncode == 0 and "no signature was checked here" in r.stdout, "CLI: a match exits 0 and says no signature was checked")
    att.write_text(json.dumps({**prov, "source_revision": "c" * 40}))
    r = subprocess.run([sys.executable, "-I", str(ROOT / "ci" / "sbom_coverage.py"), "--verify", str(bom), "--attestation", str(att)],
                       capture_output=True, text=True)
    check(r.returncode == 6 and "MISMATCH" in r.stderr, "CLI: a mismatch exits 6")


def script_tests(tmp: Path) -> None:
    print("ci/sbom.sh: the entry point writes the statement, or fails")
    out = tmp / "sh"
    r = subprocess.run(["bash", str(SBOM_SH), "--out", str(out), "--source-revision", "d" * 40], capture_output=True, text=True)
    bom = out / cov.BOM_NAME
    check(r.returncode == 0 and bom.is_file(), "a default run writes openbook-browser.cdx.json")
    if bom.is_file():
        doc = json.loads(bom.read_text())
        check(cov.firefox_component(doc).get("version") == pin_from_script() and
              "build-toolchain" in cov.properties(doc)[P + "omissions"],
              "it names the pinned Firefox and lists the omissions")
        check([c["bom-ref"] for c in doc["components"][1:]] == [f"extension:{e}" for e in scope_extensions()],
              "the shipping extensions come from the scope manifest")
    check("NOT a complete inventory" in r.stdout, "the run says it is not a complete inventory")
    other = write(tmp / "other-sh.json", record_for(None, "1.0"))
    r = subprocess.run(["bash", str(SBOM_SH), "--out", str(out), "--upstream-record", other], capture_output=True, text=True)
    check(r.returncode == 6 and not bom.exists(),
          "a record for another version: exit 6, and the earlier document is not left behind")
    r = subprocess.run(["bash", str(SBOM_SH), "--out", str(out), "--upstream-record"], capture_output=True, text=True)
    check(r.returncode == 2, "an option without its value is a usage error")
    pc = (ROOT / "build" / "scripts" / "package-components.sh").read_text()
    check('_req_sboms+=("openbook-browser")' in pc, "the strict release SBOM set requires the product document")


def describe_tests(tmp: Path) -> None:
    print("build_provenance.py --describe: the identity a reviewer reads from the attestation")
    import build_provenance as bp
    up, pt = chain_fixture.make_records(upstream_version=pin_from_script())
    applied = pt["applied"]
    moz = sc.sha256_file(str(chain_fixture.MOZCONFIG))
    prov = {
        "manifest_kind": bp.PROVENANCE_KIND, "schema_version": bp.SCHEMA_VERSION, "openbook_build": "1.0-1",
        "source_revision": "e" * 40, "source_dirty": False, "builder": "fixture", "build_id": "20260101000000",
        "build_flags": ["--disable-eme"], "source_date_epoch": "1", "mozconfig_sha256": moz,
        "upstream": {"product": "firefox", "version": up["version"], "source_sha256": up["archive_sha256"]},
        "applied_patches": applied, "patch_set_sha256": pt["applied_sha256"],
        "toolchain": {"cc": "cc 1.0"},
        "artifacts": {rel: {"sha256": "6" * 64, "role": role} for role, rel in bp.CORE_ARTIFACTS.items()},
        "sealed_tree": {"x": {"type": "dir", "mode": 493}}, "sealed_member_count": 1,
        "source_chain": sc.make_chain(up, pt, source_tree_sha256=pt["tree_after_sha256"], mozconfig_sha256=moz),
    }
    path = tmp / "describe.json"
    path.write_text(json.dumps(prov))
    cmd = [sys.executable, "-I", str(ROOT / "build" / "scripts" / "build_provenance.py"), "--describe", "--provenance", str(path)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    lines = dict(ln.split(": ", 1) for ln in r.stdout.splitlines() if ": " in ln)
    check(r.returncode == 0 and lines.get("release_grade", "").startswith("yes"), "a complete, consistent attestation is release-grade")
    check(lines.get("source_revision") == "e" * 40 and lines.get("upstream_archive_sha256") == up["archive_sha256"] and
          lines.get("upstream_signer_primary_fpr") == sc.MOZILLA_RELEASE_KEY_FPR and
          lines.get("patch_set_sha256") == pt["applied_sha256"] and lines.get("mozconfig_sha256") == moz,
          "it prints source revision, upstream digest and signer, patch-set and mozconfig hashes")
    check(lines.get("signature", "").startswith("NOT CHECKED"), "without a key it says the signature was NOT checked")
    check(lines.get("host_path_tool[cc]") == "cc 1.0", "toolchain strings are labelled as tools on the host PATH")
    check(lines.get("attestation_sha256") == sc.sha256_file(str(path)), "it prints the attestation's own SHA-256 (what the seal names)")
    broken = copy.deepcopy(prov)
    broken["upstream"]["source_sha256"] = "7" * 64
    path.write_text(json.dumps(broken))
    r = subprocess.run(cmd, capture_output=True, text=True)
    check(r.returncode == 6 and "release_grade: no" in r.stdout and "not release-grade" in r.stderr,
          "an attestation whose upstream digest contradicts its embedded record is reported, exit 6")
    path.write_text(json.dumps(prov))
    r = subprocess.run(cmd + ["--approved-key", "A" * 40], capture_output=True, text=True)
    check(r.returncode == 6 and "signature: NOT AUTHENTICATED" in r.stdout, "with a key and no signature: NOT AUTHENTICATED, exit 6")


def main() -> int:
    pin_tests()
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        default_document_tests(tmp)
        record_tests(tmp)
        tree_tests(tmp)
        attestation_tests(tmp)
        script_tests(tmp)
        describe_tests(tmp)
    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
