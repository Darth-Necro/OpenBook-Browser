#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Assert every Docker base image in the repo is pinned BY DIGEST.

The reproducible-build trust model (a distrustful user rebuilds to verify the
published binary) requires that the base image cannot move under us. A floating
tag like ``ubuntu:24.04`` breaks determinism, and an all-zeros placeholder digest
is not a real pin. All three Dockerfiles' comments claim "CI verifies/asserts
the pin"; this test is that CI check, so the claim is not paper.

vault-harness.Dockerfile builds and runs the destructive cryptographic-lockout
/ erasure test suite (Build Plan §5.4) — the most security-sensitive test
surface in the repo — and previously used a floating ``rust:1.90-slim`` tag
with no CI check on it at all; it is pinned and covered here for parity with
the other two.

Wired into CI via .github/workflows/ci.yml (python-gates).
"""
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DOCKERFILES = [
    REPO / "build" / "docker" / "build.linux.Dockerfile",
    REPO / "build" / "docker" / "repro.Dockerfile",
    REPO / "build" / "docker" / "vault-harness.Dockerfile",
]

# ARG BASE_IMAGE=<repo>@sha256:<64 hex>
DIGEST_RE = re.compile(
    r"^ARG\s+BASE_IMAGE=\S+@sha256:([0-9a-fA-F]{64})\s*$"
)
ALL_ZEROS = "0" * 64


def check(path: Path) -> list[str]:
    errors: list[str] = []
    text = path.read_text(encoding="utf-8")
    arg_lines = [
        ln.strip()
        for ln in text.splitlines()
        if ln.strip().startswith("ARG BASE_IMAGE=")
    ]
    if not arg_lines:
        return [f"{path.name}: no 'ARG BASE_IMAGE=' default found"]
    # The effective default is the LAST ARG BASE_IMAGE= before FROM; there should
    # be exactly one active default. Guard every one of them regardless.
    for ln in arg_lines:
        m = DIGEST_RE.match(ln)
        if not m:
            errors.append(
                f"{path.name}: BASE_IMAGE is not digest-pinned "
                f"(must be '<repo>@sha256:<64-hex>'): {ln!r}"
            )
            continue
        if m.group(1).lower() == ALL_ZEROS:
            errors.append(
                f"{path.name}: BASE_IMAGE is the all-zeros placeholder digest — "
                f"replace with a real, verified digest before use: {ln!r}"
            )
    # Also assert no FROM uses a bare moving tag directly (belt and suspenders).
    for ln in text.splitlines():
        s = ln.strip()
        if s.startswith("FROM ") and "@sha256:" not in s and "${BASE_IMAGE}" not in s:
            errors.append(f"{path.name}: FROM line is not digest-pinned: {s!r}")
    return errors


def main() -> int:
    all_errors: list[str] = []
    for df in DOCKERFILES:
        if not df.exists():
            all_errors.append(f"missing Dockerfile: {df}")
            continue
        all_errors.extend(check(df))
    if all_errors:
        for e in all_errors:
            print(f"FAIL: {e}", file=sys.stderr)
        return 1
    print("OK: Docker base images are digest-pinned (build.linux + repro + vault-harness).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
