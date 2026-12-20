#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Verify the hicolor icon set that package.sh stages into the .deb (stdlib only).

The menu entry is `Icon=openbook`, resolved by the desktop from the hicolor theme. Until now
nothing looked at what was staged: a rasterizer that was missing or failed halfway produced a
WARNING and a package with a partial or empty PNG set, and a PNG that was truncated or the wrong
size would have shipped as long as its name was on the deb allowlist. This reads the staged tree:

  * hicolor/scalable/apps/openbook.svg  well-formed SVG, a few KiB, with nothing that can fetch or
                                        run anything (no DOCTYPE/ENTITY, script, foreignObject, image,
                                        or an http(s)/ftp reference): the browser is zero-telemetry and
                                        an icon that made a request would be one
  * hicolor/<N>x<N>/apps/openbook.png   for every size in SIZES: a complete PNG (signature, IHDR, IEND)
                                        whose IHDR says exactly N x N

SIZES must equal LINUX_SIZES in generate-icons.sh (a test compares them).

Usage: verify_icons.py --root <.../usr/share/icons> [--svg-only]
Exit: 0 ok; 1 problems (listed on stderr); 3 cannot read
"""
from __future__ import annotations

import argparse
import os
import re
import struct
import sys
import xml.etree.ElementTree as ET

SIZES = (16, 22, 24, 32, 48, 64, 128, 256, 512)
PNG_SIG = b"\x89PNG\r\n\x1a\n"
PNG_IEND = b"\x00\x00\x00\x00IEND\xaeB`\x82"
MAX_SVG = 256 * 1024
MAX_PNG = 2 * 1024 * 1024
_SVG_BANNED = re.compile(
    r"<!doctype|<!entity|<script|<foreignobject|<image\b|<use\b[^>]*href\s*=\s*[\"']\s*(?:https?|ftp|file)|"
    r"href\s*=\s*[\"']\s*(?:https?|ftp|file):|url\(\s*[\"']?\s*(?:https?|ftp|file):|@import|javascript:|\bon[a-z]+\s*=",
    re.I)


def svg_problems(path: str) -> list[str]:
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_SVG + 1)
    except OSError as e:
        return [f"{path}: cannot read: {e}"]
    if len(raw) > MAX_SVG:
        return [f"{path}: larger than {MAX_SVG} bytes"]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return [f"{path}: not UTF-8"]
    m = _SVG_BANNED.search(text)
    if m:
        return [f"{path}: contains {m.group(0)!r}: an icon must not declare entities, run script or reference anything outside itself"]
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        return [f"{path}: not well-formed XML: {e}"]
    if root.tag != "{http://www.w3.org/2000/svg}svg":
        return [f"{path}: root element is {root.tag!r}, not an SVG document"]
    return []


def png_problems(path: str, size: int) -> list[str]:
    try:
        st = os.lstat(path)
    except OSError:
        return [f"{path}: missing (the {size}x{size} icon)"]
    if not os.path.isfile(path) or os.path.islink(path):
        return [f"{path}: not a regular file"]
    if st.st_size < 64 or st.st_size > MAX_PNG:
        return [f"{path}: implausible size {st.st_size} bytes"]
    with open(path, "rb") as fh:
        head = fh.read(33)
        fh.seek(-12, os.SEEK_END)
        tail = fh.read(12)
    if head[:8] != PNG_SIG:
        return [f"{path}: not a PNG (bad signature)"]
    length, ctype = struct.unpack(">I4s", head[8:16])
    if ctype != b"IHDR" or length != 13:
        return [f"{path}: first chunk is not a 13-byte IHDR"]
    w, h = struct.unpack(">II", head[16:24])
    out = []
    if (w, h) != (size, size):
        out.append(f"{path}: is {w}x{h}, expected {size}x{size}")
    if tail != PNG_IEND:
        out.append(f"{path}: truncated (no IEND chunk at the end)")
    return out


def tree_problems(root: str, *, require_png: bool = True) -> list[str]:
    out = svg_problems(os.path.join(root, "hicolor", "scalable", "apps", "openbook.svg"))
    pngs = [(s, os.path.join(root, "hicolor", f"{s}x{s}", "apps", "openbook.png")) for s in SIZES]
    if require_png:
        for s, p in pngs:
            out.extend(png_problems(p, s))
    else:
        # developer build without a rasterizer: any PNG that IS there must still be right
        for s, p in pngs:
            if os.path.lexists(p):
                out.extend(png_problems(p, s))
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify the staged hicolor icon set")
    ap.add_argument("--root", required=True, help="the staged usr/share/icons directory")
    ap.add_argument("--svg-only", action="store_true", help="the PNG sizes are not required (developer build without a rasterizer)")
    try:
        a = ap.parse_args(argv)
    except SystemExit:
        return 2
    if not os.path.isdir(a.root):
        print(f"verify_icons: no such directory: {a.root}", file=sys.stderr)
        return 3
    problems = tree_problems(a.root, require_png=not a.svg_only)
    for p in problems:
        print(f"verify_icons: {p}", file=sys.stderr)
    if problems:
        return 1
    print(f"verify_icons: OK - scalable SVG{'' if a.svg_only else ' + ' + str(len(SIZES)) + ' PNG sizes ' + '/'.join(map(str, SIZES))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
