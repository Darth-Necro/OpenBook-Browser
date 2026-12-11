#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Assert the ownership and modes of the FINAL .deb, from `dpkg-deb -c` (review finding 4).

The staged tree is checked before `dpkg-deb --build`, but the package that ships is
the one dpkg-deb wrote. This reads its listing (metadata only, nothing extracted) and
refuses: any owner other than root/root; any group/other-writable entry; any
setuid/setgid bit; a directory a normal user cannot traverse (a 0700 /usr/bin would
break every non-root user); a regular file a normal user cannot read.

Usage: verify_deb_listing.py <package.deb>      exit 0 ok, 1 violation, 3 cannot read
"""
from __future__ import annotations

import re
import subprocess
import sys

LINE = re.compile(r"^(?P<perm>[-dlhcbps][rwxsStT-]{9})\s+(?P<owner>\S+)\s+\d+\s+\S+\s+\S+\s+(?P<name>.+?)(?:\s->\s.+|\s link to\s.+)?$")


def check_listing(text: str) -> list[str]:
    problems: list[str] = []
    n = 0
    for raw in text.splitlines():
        if not raw.strip():
            continue
        m = LINE.match(raw)
        if not m:
            problems.append(f"unparseable listing line: {raw!r}")
            continue
        n += 1
        perm, owner, name = m["perm"], m["owner"], m["name"]
        kind = perm[0]
        if owner != "root/root":
            problems.append(f"{name}: owned by {owner}, not root/root")
        if kind == "l":
            continue  # a symlink's own mode is meaningless
        if perm[5] != "-" or perm[8] != "-":
            problems.append(f"{name}: group/other-writable ({perm})")
        if perm[3] in "sS" or perm[6] in "sS":
            problems.append(f"{name}: setuid/setgid ({perm})")
        if kind == "d" and not (perm[7] == "r" and perm[9] in "xt"):
            problems.append(f"{name}: directory not world-readable/traversable ({perm})")
        if kind == "-" and perm[7] != "r":
            problems.append(f"{name}: file not world-readable ({perm})")
    if n == 0:
        problems.append("the package listing is empty")
    return problems


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 3
    try:
        r = subprocess.run(["dpkg-deb", "-c", argv[1]], capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f"verify_deb_listing: cannot run dpkg-deb: {e}", file=sys.stderr)
        return 3
    if r.returncode != 0:
        print(f"verify_deb_listing: dpkg-deb -c failed: {r.stderr.strip()}", file=sys.stderr)
        return 3
    problems = check_listing(r.stdout)
    for p in problems[:40]:
        print(f"verify_deb_listing: {p}", file=sys.stderr)
    if problems:
        return 1
    print("verify_deb_listing: OK - every entry root/root, no group/other write, traversable")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
