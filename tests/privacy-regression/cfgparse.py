#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Shared helper: strip JavaScript comments from an AutoConfig (.cfg) file
WITHOUT corrupting "//" that appears inside string literals.

The naive `line.split("//")[0]` used previously truncated any pref whose VALUE
contained "//" — e.g. the DoH resolver URL `"https://dns.quad9.net/dns-query"` —
so those prefs silently dropped out of the parsed set and nothing asserted on
them (a hostile resolver swap would pass). It also let /*...*/-block-commented
prefs count as set. This lexer handles both //-line and /* */-block comments and
respects single/double-quoted strings, so a commented-out pref never counts and
a URL value is preserved intact.
"""
from __future__ import annotations


def strip_js_comments(src: str) -> str:
    """Return `src` with // line comments and /* */ block comments removed,
    leaving string-literal contents (including any "//" inside them) untouched.
    Newlines outside block comments are preserved so line structure holds."""
    out: list[str] = []
    i, n = 0, len(src)
    in_str = False
    quote = ""
    in_block = False
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if in_block:
            if c == "*" and nxt == "/":
                in_block = False
                i += 2
                continue
            i += 1
            continue
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(nxt)  # keep the escaped char verbatim
                i += 2
                continue
            if c == quote:
                in_str = False
            i += 1
            continue
        # Not currently inside a string or block comment.
        if c in ('"', "'"):
            in_str = True
            quote = c
            out.append(c)
            i += 1
            continue
        if c == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                i += 1  # skip to (but keep) the newline
            continue
        if c == "/" and nxt == "*":
            in_block = True
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)
