#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Assert the build configuration keeps the build directory out of the output.

ADR-0052. Two builds of the same verified source in different directories
differed in every ELF file because the absolute source/object paths were
compiled in (__FILE__ strings, Rust panic locations). The remedy is Firefox's
own ``--enable-path-remapping`` configure option in the release mozconfig, a
linker flag that drops the local file symbols NASM objects carry, and an
always-exported MOZBUILD_STATE_PATH in build.sh so "variable set" versus
"variable defaulted" cannot change about:buildconfig.

This test only proves the configuration is PRESENT and not commented out. It
does not prove a build is reproducible; that takes two real builds compared
with tests/repro/repro_diff.py (docs/SECURITY.md and ADR-0052 record the
measured result).

Run: python3 tests/repro/test_path_remapping_config.py
"""
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
MOZCONFIG = REPO / "build" / "mozconfig" / "mozconfig.linux-x64"
BUILD_SH = REPO / "build" / "scripts" / "build.sh"


def active_lines(text: str) -> list[str]:
    """Lines that take effect: comments and blank lines removed."""
    out = []
    for raw in text.splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            out.append(line)
    return out


def test_linux_mozconfig_enables_path_remapping() -> None:
    lines = active_lines(MOZCONFIG.read_text(encoding="utf-8"))
    hits = [ln for ln in lines if re.fullmatch(r"ac_add_options\s+--enable-path-remapping(=\S+)?", ln)]
    assert len(hits) == 1, f"expected exactly one active --enable-path-remapping line, found {hits}"
    # A bare option enables both languages. If a value list is ever given it
    # must still name both, or half of the paths come back.
    if "=" in hits[0]:
        langs = set(hits[0].split("=", 1)[1].split(","))
        assert langs == {"c", "rust"}, f"path remapping must cover c and rust, got {sorted(langs)}"
    assert not any("--disable-path-remapping" in ln for ln in lines), \
        "mozconfig.linux-x64 must not disable path remapping"


def test_linux_mozconfig_adds_no_build_path_literals() -> None:
    # The mozconfig is itself an attested build input (mozconfig_sha256): it
    # must not carry a hand-written prefix map with somebody's directory in it.
    for ln in active_lines(MOZCONFIG.read_text(encoding="utf-8")):
        assert "-prefix-map=" not in ln and "--remap-path-prefix" not in ln, \
            f"use --enable-path-remapping, not a literal prefix map: {ln}"


def test_linux_mozconfig_discards_local_symbols_at_link() -> None:
    # NASM objects carry the absolute .asm path as a local STT_FILE symbol and
    # NASM has no prefix map; the linker must drop local symbols or the path
    # (and a build ID hashed over it) reaches the shipped libraries.
    lines = active_lines(MOZCONFIG.read_text(encoding="utf-8"))
    hits = [ln for ln in lines if re.match(r"export\s+LDFLAGS=", ln)]
    assert len(hits) == 1, f"expected exactly one LDFLAGS export, found {hits}"
    flags = hits[0].split("=", 1)[1].strip("\"'").split()
    assert "-Wl,--discard-all" in flags, f"LDFLAGS must carry -Wl,--discard-all, got {flags}"
    assert not any(f.startswith("-Wl,--build-id") for f in flags), \
        "do not override the build-id style here; configure selects sha1 for release builds"


def test_build_sh_pins_state_path_before_mach_build() -> None:
    lines = active_lines(BUILD_SH.read_text(encoding="utf-8"))
    export = 'export MOZBUILD_STATE_PATH="${MOZBUILD_STATE_PATH:-$HOME/.mozbuild}"'
    assert export in lines, "build.sh must always export the effective MOZBUILD_STATE_PATH"
    assert "./mach build" in lines, "build.sh no longer runs ./mach build; update this test"
    assert lines.index(export) < lines.index("./mach build"), \
        "MOZBUILD_STATE_PATH must be exported before ./mach build"


def main() -> int:
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for t in tests:
        try:
            t()
            print(f"ok   {t.__name__}")
        except AssertionError as e:
            failed += 1
            print(f"FAIL {t.__name__}: {e}")
    print("PASS" if not failed else f"FAILED: {failed} of {len(tests)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
