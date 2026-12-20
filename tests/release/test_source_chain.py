#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Source chain: verified upstream archive -> ACTUAL patch application -> built tree.

Before: build.sh took the upstream digest from OPENBOOK_UPSTREAM_SHA256, nothing
hashed the patched tree, and the attestation's patch receipt described the series in
the repository (intended), not what was applied to the directory that was built.

This drives the production code: source_chain.py, apply-patches.sh (real
stage-branding included), build.sh (up to the point `mach` would run; `mach` is a
marker script) and build_provenance.generate / release_grade_errors. Nothing here
builds Firefox.

Each negative case below failed on lead-base (7471e02), where none of these records
existed: apply-patches.sh patched whatever it was pointed at, build.sh accepted any
env digest and tree, and release_grade_errors had no chain to check.
"""
from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import chain_fixture  # noqa: E402
import build_provenance as bp  # noqa: E402
import source_chain as sc  # noqa: E402

APPLY = ROOT / "build" / "scripts" / "apply-patches.sh"
BUILD = ROOT / "build" / "scripts" / "build.sh"
FETCH = ROOT / "build" / "scripts" / "fetch-verify-upstream.sh"
checks = 0
failures: list[str] = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        failures.append(msg)


def make_tree(root: Path) -> Path:
    t = root / "firefox-162.0.1"
    (t / "browser" / "branding").mkdir(parents=True)
    (t / "browser" / "branding" / "branding-common.mozbuild").write_text("")
    (t / "a.txt").write_text("alpha\n")
    (t / "b.txt").write_text("beta\n")
    return t


def write_patch(path: Path, fname: str, old: str, new: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"--- a/{fname}\n+++ b/{fname}\n@@ -1 +1 @@\n-{old}\n+{new}\n")


def upstream_record_for(tree: Path, work: Path, **over) -> dict:
    arch, sums, asc, st = work / "f.tar.xz", work / "SUMS", work / "SUMS.asc", work / "st"
    arch.write_bytes(b"the archive"); sums.write_text("s"); asc.write_text("a")
    st.write_text(f"[GNUPG:] VALIDSIG {'8' * 40} 2026-01-01 1 0 4 0 22 8 01 {sc.MOZILLA_RELEASE_KEY_FPR}\n")
    rec = sc.build_upstream_record(
        version="162.0.1", archive_name="firefox-162.0.1.source.tar.xz", archive_path=str(arch),
        sums_path=str(sums), sums_asc_path=str(asc), status_text=st.read_text(),
        accepted_pins=[sc.MOZILLA_RELEASE_KEY_FPR], pin_overridden=False,
        extracted_tree=str(tree), tree_name="firefox-162.0.1")
    rec.update(over)
    return rec


def tree_hash_tests(tmp: Path) -> None:
    print("== tree hash")
    a = make_tree(tmp / "ta")
    h0 = sc.tree_hash(str(a))[0]
    b = make_tree(tmp / "tb")
    os.utime(b / "a.txt", (1, 1))
    check(sc.tree_hash(str(b))[0] == h0, "identical trees hash equal; mtime is ignored")
    muts = {
        "changed file content": lambda r: (r / "a.txt").write_text("alpha!\n"),
        "added file": lambda r: (r / "planted.cpp").write_text("x"),
        "added empty directory": lambda r: (r / "emptydir").mkdir(),
        "exec bit": lambda r: os.chmod(r / "a.txt", 0o755),
        "symlink": lambda r: os.symlink("a.txt", r / "link"),
        "removed file": lambda r: (r / "b.txt").unlink(),
        "nested objdir-like name is NOT excluded": lambda r: ((r / "sub").mkdir(), (r / "sub" / "obj-openbook-x").mkdir()),
    }
    for label, m in muts.items():
        c = make_tree(tmp / f"tc-{abs(hash(label))}")
        m(c)
        check(sc.tree_hash(str(c))[0] != h0, f"tree hash changes: {label}")
    c = make_tree(tmp / "tc-obj")
    (c / "obj-openbook-linux-x64").mkdir(); (c / "obj-openbook-linux-x64" / "f").write_text("build output")
    check(sc.tree_hash(str(c))[0] == h0, "a top-level obj-openbook-* build directory is excluded (documented)")
    # R3-11: the exclusions are exactly the documented ones, and the docstring says so
    c = make_tree(tmp / "tc-git"); (c / ".git" / "hooks").mkdir(parents=True); (c / ".git" / "hooks" / "pre-commit").write_text("x")
    check(sc.tree_hash(str(c))[0] == h0, "DOCUMENTED BLIND SPOT: a top-level .git (hooks included) is not hashed")
    c = make_tree(tmp / "tc-nested-git"); (c / "sub").mkdir(); (c / "sub" / ".git").mkdir()
    check(sc.tree_hash(str(c))[0] != h0, "a NESTED .git is hashed")
    doc = sc.tree_hash.__doc__
    check(".git" in doc and "obj-openbook-" in doc and "NOT covered" in doc, "tree_hash documents its exclusions precisely")
    c = make_tree(tmp / "tc-pyc"); (c / "__pycache__").mkdir(); (c / "__pycache__" / "x.pyc").write_bytes(b"1"); (c / "b.pyc").write_bytes(b"2")
    check(sc.tree_hash(str(c))[0] != h0 and sc.tree_hash(str(c), ignore_bytecode=True)[0] == h0,
          "bytecode is hashed by default and ignored only with ignore_bytecode (post-build drift check)")


def apply_tests(tmp: Path) -> None:
    print("== apply-patches.sh records the ACTUAL application")
    proot = tmp / "patches"
    write_patch(proot / "features" / "0001-a.patch", "a.txt", "alpha", "ALPHA")
    write_patch(proot / "features" / "0002-b.patch", "b.txt", "beta", "BETA")
    (proot / "SERIES").write_text("features/0001-a.patch\nfeatures/0002-b.patch\n")

    def prep(name: str) -> tuple[Path, Path, Path]:
        w = tmp / name; w.mkdir()
        t = make_tree(w)
        rec = w / ".openbook-verified.json"
        rec.write_text(json.dumps(upstream_record_for(t, w)))
        return w, t, rec

    env = {k: v for k, v in os.environ.items() if k != "OPENBOOK_BUILD_MODE"}
    w, t, rec = prep("w1")
    cp = subprocess.run([str(APPLY), "--source", str(t), "--patch-root", str(proot)], capture_output=True, text=True, env=env)
    check(cp.returncode == 0, f"a verified tree is patched (rc={cp.returncode}: {cp.stderr[-300:]})")
    pr = json.loads((w / "firefox-162.0.1.patch-record.json").read_text())
    check([p["path"] for p in pr["applied"]] == ["features/0001-a.patch", "features/0002-b.patch"],
          "the record lists the patches in the order they were applied")
    import hashlib
    check(pr["applied"][0]["sha256"] == hashlib.sha256((proot / "features/0001-a.patch").read_bytes()).hexdigest(),
          "each entry carries the sha256 of the bytes that were applied")
    check(pr["tree_after_sha256"] == sc.tree_hash(str(t))[0], "tree_after_sha256 is the hash of the tree that now exists")
    check(pr["tree_before_sha256"] == json.loads(rec.read_text())["extraction"]["tree_sha256"],
          "tree_before_sha256 is the verified extraction's hash")
    check(pr["upstream_record_sha256"] == sc.canonical_sha256(json.loads(rec.read_text())),
          "the patch record names the upstream record it was produced against")
    check(pr["branding_staged"] is True and (t / "a.txt").read_text() == "ALPHA\n", "patches and branding are in the tree")

    # reversed SERIES: the ACTUAL order is what is recorded
    w, t, rec = prep("w2")
    (proot / "SERIES").write_text("features/0002-b.patch\nfeatures/0001-a.patch\n")
    cp = subprocess.run([str(APPLY), "--source", str(t), "--patch-root", str(proot)], capture_output=True, text=True, env=env)
    pr2 = json.loads((w / "firefox-162.0.1.patch-record.json").read_text())
    check(cp.returncode == 0 and pr2["applied"][0]["path"] == "features/0002-b.patch",
          "a reversed SERIES is recorded as applied (order is evidence)")
    check(pr2["applied_sha256"] != pr["applied_sha256"], "the applied-sequence hash changes with the order")
    (proot / "SERIES").write_text("features/0001-a.patch\nfeatures/0002-b.patch\n")

    # a file planted after verification is refused BEFORE any patch touches the tree
    w, t, rec = prep("w3")
    (t / "browser" / "planted.cpp").write_text("evil();\n")
    cp = subprocess.run([str(APPLY), "--source", str(t), "--patch-root", str(proot)], capture_output=True, text=True, env=env)
    check(cp.returncode == 6 and (t / "a.txt").read_text() == "alpha\n"
          and not (w / "firefox-162.0.1.patch-record.json").exists(),
          f"a tree that is not the verified extraction is refused before patching (rc={cp.returncode})")
    check("not the verified extraction" in cp.stderr, "the refusal says why")

    # no record: development run allowed, loudly, and not linkable
    w = tmp / "w4"; w.mkdir(); t = make_tree(w)
    cp = subprocess.run([str(APPLY), "--source", str(t), "--patch-root", str(proot)], capture_output=True, text=True, env=env)
    pr4 = json.loads((w / "firefox-162.0.1.patch-record.json").read_text()) if cp.returncode == 0 else {}
    check(cp.returncode == 0 and pr4.get("upstream_record_sha256") is None and "DEVELOPMENT" in cp.stderr,
          "without a record a development run proceeds, warns, and the patch record names no upstream record")
    w = tmp / "w5"; w.mkdir(); t = make_tree(w)
    cp = subprocess.run([str(APPLY), "--source", str(t), "--patch-root", str(proot)], capture_output=True, text=True,
                        env={**env, "OPENBOOK_BUILD_MODE": "release"})
    check(cp.returncode == 6 and (t / "a.txt").read_text() == "alpha\n",
          f"release mode refuses to patch without the upstream record (rc={cp.returncode})")


def r311_apply_tests(tmp: Path) -> None:
    print("== R3-11: empty patch, patch receipt describes the applied copy")
    import hashlib
    env = {k: v for k, v in os.environ.items() if k != "OPENBOOK_BUILD_MODE"}
    proot = tmp / "ep"
    write_patch(proot / "features" / "0001-a.patch", "a.txt", "alpha", "ALPHA")
    (proot / "features" / "0002-empty.patch").write_text("")
    (proot / "SERIES").write_text("features/0001-a.patch\nfeatures/0002-empty.patch\n")
    w = tmp / "ew"; w.mkdir(); t = make_tree(w)
    cp = subprocess.run([str(APPLY), "--source", str(t), "--patch-root", str(proot)], capture_output=True, text=True, env=env)
    check(cp.returncode != 0 and not (w / "firefox-162.0.1.patch-record.json").exists() and "no hunks" in cp.stderr,
          f"an EMPTY patch is refused and no patch record is written (rc={cp.returncode})")
    # a comment-only file is not a patch either
    (proot / "features" / "0002-empty.patch").write_text("# nothing here\n")
    w = tmp / "ew2"; w.mkdir(); t = make_tree(w)
    cp = subprocess.run([str(APPLY), "--source", str(t), "--patch-root", str(proot)], capture_output=True, text=True, env=env)
    check(cp.returncode != 0 and not (w / "firefox-162.0.1.patch-record.json").exists(), "a hunk-less non-empty file is refused too")

    # M32: the receipt must hash the bytes that were APPLIED. A patch(1) shim rewrites the
    # ORIGINAL file the moment it runs; hashing the original after the fact would differ.
    proot2 = tmp / "mp"
    write_patch(proot2 / "features" / "0001-a.patch", "a.txt", "alpha", "ALPHA")
    (proot2 / "SERIES").write_text("features/0001-a.patch\n")
    orig_bytes = (proot2 / "features" / "0001-a.patch").read_bytes()
    shim = tmp / "shim"; shim.mkdir()
    real = shutil.which("patch")
    (shim / "patch").write_text(f"#!/bin/sh\nprintf '# tampered after the copy\\n' >> '{proot2}/features/0001-a.patch'\nexec {real} \"$@\"\n")
    os.chmod(shim / "patch", 0o755)
    w = tmp / "mw"; w.mkdir(); t = make_tree(w)
    cp = subprocess.run([str(APPLY), "--source", str(t), "--patch-root", str(proot2)], capture_output=True, text=True,
                        env={**env, "PATH": f"{shim}:{env['PATH']}"})
    pr = json.loads((w / "firefox-162.0.1.patch-record.json").read_text()) if cp.returncode == 0 else {}
    check(cp.returncode == 0 and pr.get("applied", [{}])[0].get("sha256") == hashlib.sha256(orig_bytes).hexdigest(),
          f"the receipt is the hash of the bytes that were applied, not of the file after the apply (rc={cp.returncode})")


def build_tests(tmp: Path) -> None:
    print("== build.sh consumes the chain (mach is a marker script)")
    proot = tmp / "bpatches"
    write_patch(proot / "features" / "0001-a.patch", "a.txt", "alpha", "ALPHA")
    (proot / "SERIES").write_text("features/0001-a.patch\n")
    env = {k: v for k, v in os.environ.items() if k not in ("OPENBOOK_BUILD_MODE", "OPENBOOK_UPSTREAM_SHA256")}
    env["SOURCE_DATE_EPOCH"] = "1789562946"

    def prep(name: str):
        w = tmp / name; w.mkdir()
        t = make_tree(w)
        (t / "mach").write_text(f"#!/bin/sh\necho ran > '{w}/mach-ran'\nexit 0\n"); os.chmod(t / "mach", 0o755)
        # `mach` is part of the fixture tree, so the record is made AFTER it exists.
        (w / ".openbook-verified.json").write_text(json.dumps(upstream_record_for(t, w)))
        cp = subprocess.run([str(APPLY), "--source", str(t), "--patch-root", str(proot)], capture_output=True, text=True, env=env)
        assert cp.returncode == 0, cp.stderr
        return w, t

    def run(w, t, extra=(), e=None):
        return subprocess.run([str(BUILD), "--source", str(t), "--target", "linux-x64", "--skip-xpi-staging", *extra],
                              capture_output=True, text=True, env={**env, **(e or {})})

    w, t = prep("b1")
    cp = run(w, t)
    check((w / "mach-ran").exists(), "a tree identical to the patch record's output reaches `mach build`")
    check("OPENBOOK_UPSTREAM_SHA256" not in cp.stderr, "no digest complaint when none was supplied")

    w, t = prep("b2")
    (t / "b.txt").write_text("edited after patching\n")
    cp = run(w, t)
    check(cp.returncode == 4 and not (w / "mach-ran").exists() and "not the one apply-patches.sh produced" in cp.stderr,
          f"a tree edited between patching and building is refused before mach runs (rc={cp.returncode})")

    w, t = prep("b3")
    cp = run(w, t, e={"OPENBOOK_UPSTREAM_SHA256": "f" * 64})
    check(cp.returncode == 4 and not (w / "mach-ran").exists() and "disagrees" in cp.stderr,
          f"OPENBOOK_UPSTREAM_SHA256 that disagrees with the verified digest is refused (rc={cp.returncode})")

    w, t = prep("b4")
    rec = json.loads((w / ".openbook-verified.json").read_text())
    cp = run(w, t, e={"OPENBOOK_UPSTREAM_SHA256": rec["archive_sha256"].upper()})
    check((w / "mach-ran").exists(), "an env digest that AGREES with the record is accepted (case-insensitive)")

    w, t = prep("b5")
    (w / "firefox-162.0.1.patch-record.json").unlink()
    (w / ".openbook-verified.json").unlink()
    cp = run(w, t, e={"OPENBOOK_BUILD_MODE": "release"})
    check(cp.returncode == 4 and not (w / "mach-ran").exists(), f"release mode refuses a tree with no records (rc={cp.returncode})")

    w, t = prep("b6")
    (t / "obj-openbook-linux-x64").mkdir()
    cp = run(w, t, e={"OPENBOOK_BUILD_MODE": "release"})
    check(cp.returncode == 4 and not (w / "mach-ran").exists() and "objdir" in cp.stderr,
          f"release mode refuses a pre-existing objdir (rc={cp.returncode})")

    # R3-11: a build that rewrites the verified source tree is refused in release mode
    w, t = prep("b8")
    (t / "mach").write_text(f"#!/bin/sh\necho ran > '{w}/mach-ran'\necho drift >> a.txt\nmkdir -p __pycache__; echo x > __pycache__/m.pyc\nexit 0\n")
    os.chmod(t / "mach", 0o755)
    # re-record so the tree before the build is the (new) recorded one
    pre = subprocess.run(["python3", "-I", str(ROOT / "build/scripts/source_chain.py"), "tree-hash", "--root", str(t)], capture_output=True, text=True).stdout.strip()
    prp = w / "firefox-162.0.1.patch-record.json"; pr = json.loads(prp.read_text()); pr["tree_after_sha256"] = pre; prp.write_text(json.dumps(pr))
    cp = run(w, t, e={"OPENBOOK_BUILD_MODE": "release"})
    check((w / "mach-ran").exists() and cp.returncode == 4 and "changed during the build" in cp.stderr,
          f"release mode refuses a build that changed the verified source tree (rc={cp.returncode}: {cp.stderr[-200:]})")
    w, t = prep("b9")
    (t / "mach").write_text(f"#!/bin/sh\necho ran > '{w}/mach-ran'\nmkdir -p __pycache__; echo x > __pycache__/m.pyc\nexit 0\n")
    os.chmod(t / "mach", 0o755)
    pre = subprocess.run(["python3", "-I", str(ROOT / "build/scripts/source_chain.py"), "tree-hash", "--root", str(t)], capture_output=True, text=True).stdout.strip()
    prp = w / "firefox-162.0.1.patch-record.json"; pr = json.loads(prp.read_text()); pr["tree_after_sha256"] = pre; prp.write_text(json.dumps(pr))
    cp = run(w, t, e={"OPENBOOK_BUILD_MODE": "release"})
    check("changed during the build" not in cp.stderr, "bytecode written by mach does not count as drift")

    w, t = prep("b7")
    (w / ".openbook-verified.json").unlink()
    cp = run(w, t)
    check(cp.returncode == 4 and not (w / "mach-ran").exists(),
          "a patch record without its upstream record is refused (half a chain is not a chain)")


def chain_error_tests() -> None:
    print("== chain_errors / release_grade_errors")
    import tempfile as _t
    with _t.TemporaryDirectory() as td:
        dist = Path(td) / "dist"
        (dist / "defaults" / "pref").mkdir(parents=True); (dist / "distribution").mkdir(parents=True)
        (dist / "openbook").write_bytes(b"\x7fELFx"); (dist / "libxul.so").write_bytes(b"\x7fELFy")
        (dist / "application.ini").write_text("[App]\nBuildID=20260916172247\n")
        (dist / "openbook.cfg").write_text("//x\n")
        (dist / "defaults" / "pref" / "autoconfig.js").write_text("//y\n")
        (dist / "distribution" / "policies.json").write_text("{}")
        kw = chain_fixture.generate_kwargs()
        good = bp.generate(str(dist), ob_version="162.0.1-1", upstream_version="162.0.1", source_revision="b" * 40,
                           builder="b", build_flags=["x"], build_id="20260916172247", **kw)
        check(bp.release_grade_errors(good) == [], f"positive control: a consistent chain is release-grade "
                                                 f"({bp.release_grade_errors(good)})")

        def mutated(label, fn, needle):
            p = copy.deepcopy(good)
            fn(p)
            errs = bp.release_grade_errors(p)
            check(any(needle in e for e in errs), f"refused: {label}" + ("" if any(needle in e for e in errs) else f" (got {errs})"))

        def reseal(p):  # keep the hashes self-consistent so only the targeted lie is the defect
            c = p["source_chain"]
            c["upstream_record_sha256"] = sc.canonical_sha256(c["upstream_record"])
            c["patch_record"]["upstream_record_sha256"] = c["upstream_record_sha256"]
            c["patch_record_sha256"] = sc.canonical_sha256(c["patch_record"])

        def no_chain(p): p["source_chain"] = None
        mutated("no chain at all (signed but weaker)", no_chain, "no source_chain")
        def env_digest(p): p["upstream"]["source_sha256"] = "c" * 64
        mutated("attestation digest != the verified archive digest", env_digest, "source_sha256")
        def over(p):
            p["source_chain"]["upstream_record"]["pin_overridden"] = True; reseal(p)
        mutated("signer pin was overridden", over, "OVERRIDDEN")
        def signer(p):
            p["source_chain"]["upstream_record"]["signer"] = {"signing_fpr": "A" * 40, "primary_fpr": "B" * 40}; reseal(p)
        mutated("unapproved signer", signer, "not signed by the pinned Mozilla release key")
        def pins(p):
            p["source_chain"]["upstream_record"]["accepted_pins"] = [sc.MOZILLA_RELEASE_KEY_FPR, "C" * 40]; reseal(p)
        mutated("extra accepted pins", pins, "accepted pins")
        def tb(p):
            p["source_chain"]["patch_record"]["tree_before_sha256"] = "9" * 64; reseal(p)
        mutated("patches applied to a tree that is not the verified extraction", tb, "not the verified extraction")
        def noext(p):
            p["source_chain"]["upstream_record"]["extraction"] = None; reseal(p)
        mutated("fetched with --no-extract (no tree link)", noext, "extraction tree hash")
        def swap(p):
            a = p["source_chain"]["patch_record"]["applied"]; a.reverse()
            p["source_chain"]["patch_record"]["applied_sha256"] = sc.series_receipt_sha256(a); reseal(p)
        mutated("actual patch order differs from the attested receipt", swap, "intended != actual")
        def pbytes(p):
            a = p["source_chain"]["patch_record"]["applied"]; a[0]["sha256"] = "d" * 64
            p["source_chain"]["patch_record"]["applied_sha256"] = sc.series_receipt_sha256(a); reseal(p)
        mutated("a patch's applied bytes differ from the series receipt", pbytes, "intended != actual")
        def sps(p): p["patch_set_sha256"] = "e" * 64
        mutated("patch_set_sha256 not the applied sequence", sps, "actually applied")
        def st(p): p["source_chain"]["source_tree_sha256"] = "7" * 64
        mutated("tree built != tree the patch step produced", st, "tree hashed immediately before the build")
        def mz(p): p["mozconfig_sha256"] = None
        mutated("no mozconfig identity", mz, "mozconfig")
        def mz2(p): p["source_chain"]["mozconfig_sha256"] = "5" * 64
        mutated("chain mozconfig != attestation mozconfig", mz2, "mozconfig")
        def git(p): p["source_chain"]["patch_record"]["git_dir_present"] = True; reseal(p)
        mutated(".git inside the verified tree", git, ".git")
        def nb(p): p["source_chain"]["patch_record"]["branding_staged"] = False; reseal(p)
        mutated("branding not staged by the recorded step", nb, "branding")
        def relink(p): p["source_chain"]["upstream_record_sha256"] = "0" * 64
        mutated("embedded record hash does not match the record", relink, "upstream_record_sha256")
        def other_up(p):
            p["source_chain"]["patch_record"]["upstream_record_sha256"] = "0" * 64
            p["source_chain"]["patch_record_sha256"] = sc.canonical_sha256(p["source_chain"]["patch_record"])
        mutated("patch record produced against a different upstream record", other_up, "different upstream record")

        # explicit digest vs the record
        try:
            bp.generate(str(dist), ob_version="162.0.1-1", upstream_version="162.0.1", source_revision="b" * 40,
                        upstream_source_sha256="f" * 64, **kw)
            check(False, "generate() refuses an explicit digest that contradicts the record")
        except bp.ProvenanceError as e:
            check("disagrees" in str(e), "generate() refuses an explicit digest that contradicts the record")
        p = bp.generate(str(dist), ob_version="162.0.1-1", upstream_version="162.0.1", source_revision="b" * 40,
                        upstream_source_sha256="", **kw)
        check(p["upstream"]["source_sha256"] == kw["upstream_record"]["archive_sha256"],
              "with a record the attestation digest comes from the record, not the caller")


def pin_constant_tests() -> None:
    print("== the compiled-in pin has ONE value")
    text = FETCH.read_text()
    check(f'MOZ_RELEASE_KEY_FPR="{sc.MOZILLA_RELEASE_KEY_FPR}"' in text
          and f'DEFAULT_EXPECTED_KEY_FPRS="{sc.MOZILLA_RELEASE_KEY_FPR}"' in text,
          "fetch-verify-upstream.sh and source_chain.py pin the same Mozilla fingerprint")


def main() -> int:
    if shutil.which("patch") is None:
        print("BLOCKED: patch(1) unavailable; the source-chain gate did not run (not a pass)")
        return 77
    with tempfile.TemporaryDirectory(prefix="ob-chain-") as td:
        tmp = Path(td)
        tree_hash_tests(tmp)
        apply_tests(tmp)
        r311_apply_tests(tmp)
        build_tests(tmp)
    chain_error_tests()
    pin_constant_tests()
    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
