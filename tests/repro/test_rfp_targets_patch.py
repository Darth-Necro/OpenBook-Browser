#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""The RFP-target generator must not print the build directory (ADR-0056).

`modules/RFPTargetConstants.sys.mjs` ships inside omni.ja. Upstream generates
it with toolkit/components/resistfingerprinting/extract_rfp_targets.py, whose
header comment printed its three input paths as the build system passes them:
absolute. Two builds of the same source in different directories therefore
shipped different omni.ja files. patches/features/0003-... makes the comment
name the inputs by file name.

This test proves, on the unmodified upstream file (a fixture, with its hash):
  * the patch is in patches/SERIES and touches only that one file;
  * it applies with the exact patch(1) flags build/scripts/apply-patches.sh
    uses (no fuzz), and does not apply twice;
  * the patched generator, run on the same inputs placed in two different
    directories, writes identical output with no directory in it;
  * the unpatched generator does NOT (so the check can fail);
  * everything below the header comment is unchanged by the patch.

It does not build Firefox. That the shipped omni.ja is identical across two
real builds is a measurement (tests/repro/README.md, ADR-0056).

Run: python3 tests/repro/test_rfp_targets_patch.py
Set OPENBOOK_UPSTREAM_SRC=<pristine firefox source> to also dry-run on a real tree.
"""
from __future__ import annotations

import hashlib
import io
import os
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SERIES = ROOT / "patches" / "SERIES"
APPLY = ROOT / "build" / "scripts" / "apply-patches.sh"
PATCH = "features/0003-rfp-target-constants-path-independent-comment.patch"
TARGET = "toolkit/components/resistfingerprinting/extract_rfp_targets.py"
FIXTURE = ROOT / "tests" / "repro" / "fixtures" / "rfp-targets" / "extract_rfp_targets.py.upstream"
FIXTURE_SHA256 = "0e6002101ad092e187847779730b8c2495858ef85e8674b3bace26b03bae10d7"
INPUTS = ("RFPTargets.inc", "RFPTargetsDefaultBaseline.inc", "RFPTargetsDefault.inc")

FAILURES: list[str] = []
CHECKS = 0


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append(msg)
        print(f"  FAIL: {msg}", file=sys.stderr)


def series_entries() -> list[str]:
    out = []
    for raw in SERIES.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


def patch_targets(text: str) -> set[str]:
    return set(re.findall(r"^\+\+\+ b/(\S+)", text, re.MULTILINE))


def runner_flags() -> list[str]:
    """The flags apply-patches.sh hands to patch(1), read from the script."""
    m = re.search(r"^\s*patch\s+(?P<flags>-p1[^\n]*?)\s+--input\s+\"\$patch_file\"",
                  APPLY.read_text(encoding="utf-8"), re.MULTILINE)
    check(m is not None, "apply-patches.sh must invoke: patch -p1 <flags> --input \"$patch_file\"")
    return m.group("flags").split() if m else ["-p1", "--forward", "--fuzz=0", "--batch"]


def generate(script: Path, where: Path) -> str:
    """Run the generator's main() the way the build does: absolute input paths."""
    where.mkdir(parents=True)
    (where / INPUTS[0]).write_text("ITEM_VALUE(TouchEvents, 1)\nITEM_VALUE(PointerEvents, 2)\n", encoding="utf-8")
    (where / INPUTS[1]).write_text("DESKTOP_DEFAULT(TouchEvents)\n", encoding="utf-8")
    (where / INPUTS[2]).write_text("DESKTOP_DEFAULT(PointerEvents)\nANDROID_DEFAULT(TouchEvents)\n", encoding="utf-8")
    stub = types.ModuleType("buildconfig")
    stub.substs = {"MOZ_UPDATE_CHANNEL": "release"}
    saved = sys.modules.get("buildconfig")
    sys.modules["buildconfig"] = stub
    try:
        ns = runpy.run_path(str(script))
    finally:
        if saved is None:
            sys.modules.pop("buildconfig", None)
        else:
            sys.modules["buildconfig"] = saved
    out = io.StringIO()
    ns["main"](out, *[str((where / n).resolve()) for n in INPUTS])
    return out.getvalue()


def body(text: str) -> str:
    """Everything after the header comment block."""
    return text.split("\n\n", 1)[1]


def main() -> int:
    if shutil.which("patch") is None:
        print("BLOCKED: patch(1) not installed - the RFP-target patch was NOT applied (not a pass)", file=sys.stderr)
        return 77
    entries = series_entries()
    patch_path = ROOT / "patches" / PATCH
    check(PATCH in entries, f"patches/SERIES must list {PATCH}")
    check(patch_path.is_file(), f"patches/{PATCH} is missing")
    if not patch_path.is_file():
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks (no patch to inspect)", file=sys.stderr)
        return 1
    text = patch_path.read_text(encoding="utf-8")
    check(patch_targets(text) == {TARGET}, f"the patch must touch only {TARGET}, touches {sorted(patch_targets(text))}")
    touching = [e for e in entries if (ROOT / "patches" / e).is_file()
                and TARGET in patch_targets((ROOT / "patches" / e).read_text(encoding="utf-8"))]
    check(touching == [PATCH], f"exactly {PATCH} may patch {TARGET}; SERIES patches touching it: {touching}")
    check(hashlib.sha256(FIXTURE.read_bytes()).hexdigest() == FIXTURE_SHA256,
          "the upstream fixture changed: it must stay the unmodified upstream file")

    flags = runner_flags()
    check("--fuzz=0" in flags and "--forward" in flags and "--batch" in flags,
          f"apply-patches.sh must keep --forward --fuzz=0 --batch, has {flags}")
    with tempfile.TemporaryDirectory(prefix="rfp-targets-") as tmp:
        src = Path(tmp) / "src"
        (src / TARGET).parent.mkdir(parents=True)
        shutil.copyfile(FIXTURE, src / TARGET)

        before_a = generate(src / TARGET, Path(tmp) / "one" / "objdir")
        before_b = generate(src / TARGET, Path(tmp) / "another-place" / "objdir")
        check(before_a != before_b and tmp in before_a,
              "control: the UNPATCHED generator must print the input directory (else this test proves nothing)")

        r = subprocess.run(["patch", *flags, "--input", str(patch_path)], cwd=src,
                           capture_output=True, text=True, stdin=subprocess.DEVNULL)
        check(r.returncode == 0, f"the patch must apply to the upstream file with {flags}: rc={r.returncode} "
                                 f"out={r.stdout.strip()!r} err={r.stderr.strip()!r}")
        check("offset" not in r.stdout and "fuzz" not in r.stdout,
              f"the patch must apply without offset or fuzz: {r.stdout.strip()!r}")
        check(not list(src.rglob("*.rej")) and not list(src.rglob("*.orig")), "no .rej/.orig may be left behind")
        r2 = subprocess.run(["patch", *flags, "--input", str(patch_path)], cwd=src,
                            capture_output=True, text=True, stdin=subprocess.DEVNULL)
        check(r2.returncode != 0, "applying the patch a second time must fail (--forward), not double-apply")
        for junk in list(src.rglob("*.rej")) + list(src.rglob("*.orig")):
            junk.unlink()

        after_a = generate(src / TARGET, Path(tmp) / "one" / "objdir2")
        after_b = generate(src / TARGET, Path(tmp) / "another-place" / "objdir2")
        check(after_a == after_b, "the PATCHED generator must write the same bytes wherever its inputs live")
        comment = [ln.removeprefix("//") for ln in after_a.split("\n\n", 1)[0].splitlines()]
        check(tmp not in after_a and os.sep + "objdir" not in after_a and not any("/" in ln for ln in comment),
              f"the patched header must contain no directory: {after_a.splitlines()[:3]}")
        header = after_a.splitlines()[1] if len(after_a.splitlines()) > 1 else ""
        check(header == f"// See extract_rfp_targets.py, {', '.join(INPUTS)} files instead.",
              f"the patched header must name the three inputs by file name, got {header!r}")
        check(body(after_a) == body(before_a) and "TouchEvents" in body(after_a),
              "the patch must change the header comment only: the exported constants must be unchanged")

        upstream = os.environ.get("OPENBOOK_UPSTREAM_SRC")
        if upstream:
            r = subprocess.run(["patch", *flags, "--dry-run", "--input", str(patch_path)], cwd=upstream,
                               capture_output=True, text=True, stdin=subprocess.DEVNULL)
            check(r.returncode == 0, f"the patch must dry-run onto OPENBOOK_UPSTREAM_SRC={upstream}: "
                                     f"rc={r.returncode} {r.stdout.strip()!r} {r.stderr.strip()!r}")
            print(f"  upstream dry-run ({upstream}): rc={r.returncode} {r.stdout.strip()}")
        else:
            print("  (set OPENBOOK_UPSTREAM_SRC=<pristine firefox source> to also dry-run on the real tree)")

    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks", file=sys.stderr)
        return 1
    print(f"OK: RFP-target generator patch - {CHECKS} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
