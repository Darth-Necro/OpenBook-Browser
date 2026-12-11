#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Workflow hardening and freshness (supply-chain review F7/F8, test review M2).

What this holds in place, each with a NEGATIVE fixture built by mutating the real
workflow text (and, where git history is present, the pre-fix workflows):

  * the upstream pin-currency gate runs DAILY, and the scheduled run is in
    release mode (a lookup it could not make is red, not a green skip);
  * release.yml requires a FRESH pin-currency verdict bound to this checkout's
    pin before anything is assembled;
  * no job that holds `contents: write` runs a package manager (npm/pip/cargo):
    installing dependencies executes third-party lifecycle scripts, and they must
    not do it next to a write token;
  * the job that does run `npm ci` for the extension builds does so with
    --ignore-scripts and a read-only token;
  * every checkout sets persist-credentials: false;
  * the CI job that runs the .deb build installs fakeroot, so the gate cannot
    silently become an exit-77 skip.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
checks = 0
failures: list[str] = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        failures.append(msg)


def code(text: str) -> str:
    return "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))


def jobs(text: str) -> dict:
    """job id -> its text, for a workflow (two-space-indented keys under jobs:)."""
    m = re.search(r"^jobs:\s*$", text, re.MULTILINE)
    body = text[m.end():] if m else ""
    parts = re.split(r"^  ([A-Za-z0-9_-]+):\s*$", body, flags=re.MULTILINE)
    return {parts[i]: parts[i + 1] for i in range(1, len(parts) - 1, 2)}


PKG = re.compile(r"\b(npm|npx|yarn|pnpm|pip3?|cargo|gem|bundle)\b")


def problems(ci: str, rel: str, exp: str = "") -> list:
    out = []
    # schedule: daily
    crons = re.findall(r'^\s*-\s*cron:\s*"([^"]+)"', ci, re.MULTILINE)
    if not crons:
        out.append("ci.yml has no schedule")
    for c in crons:
        f = c.split()
        if len(f) != 5 or f[2:] != ["*", "*", "*"]:
            out.append(f"ci.yml schedule {c!r} is not daily")
    cj = jobs(ci)
    pin = code(cj.get("pin-currency", ""))
    if "mfsa-track.sh --check-pin --release" not in pin or "schedule" not in pin:
        out.append("ci.yml pin-currency: the scheduled run must use --release")
    # fakeroot in the job that runs the deb build
    for jid, jt in cj.items():
        jc = code(jt)
        if "python3 tests/install-upgrade/test_deb_build.py" in jc:
            i, k = jc.find("apt-get install"), jc.find("python3 tests/install-upgrade/test_deb_build.py")
            if "fakeroot" not in jc or i == -1 or i > k:
                out.append(f"ci.yml job {jid}: fakeroot is not installed before test_deb_build.py")
    # release.yml
    rj = jobs(rel)
    pc = code(rj.get("pin-currency", ""))
    if "--check-pin --release" not in pc or "--result-out" not in pc or "--verify-result" not in pc:
        out.append("release.yml has no job that produces AND verifies a fresh release-mode pin-currency result")
    asm = rj.get("assemble", "")
    if "pin-currency" not in re.search(r"needs:\s*(.*)", asm).group(1) if re.search(r"needs:\s*(.*)", asm) else True:
        out.append("release.yml assemble does not depend on the pin-currency job")
    for jid, jt in rj.items():
        jc = code(jt)
        if re.search(r"contents:\s*write", jc) and PKG.search(jc):
            out.append(f"release.yml job {jid} holds contents: write AND runs a package manager")
    if re.search(r"contents:\s*write", code(asm)):
        out.append("release.yml assemble still has contents: write")
    for m in re.finditer(r"npm\b[^\n]*\bci\b[^\n]*", code(asm)):
        if "--ignore-scripts" not in m.group(0):
            out.append(f"release.yml assemble runs `{m.group(0).strip()}` without --ignore-scripts")
    if "npm" not in code(asm):
        out.append("release.yml assemble no longer builds the extensions (test is stale)")
    dr = rj.get("draft-release", "")
    if not re.search(r"contents:\s*write", code(dr)) or "assemble" not in dr:
        out.append("release.yml has no write-scoped draft-release job that follows assemble")
    for name, text in (("ci.yml", ci), ("release.yml", rel), ("experimental.yml", exp)):
        # M40: EVERY action reference is a full 40-hex commit SHA (a tag or branch moves).
        for m in re.finditer(r"^\s*(?:-\s*)?uses:\s*(\S+)", code(text), re.MULTILINE):
            ref = m.group(1)
            if ref.startswith("./"):
                continue
            if not re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", ref):
                out.append(f"{name}: action {ref} is not pinned to a 40-hex commit SHA")
    for name, text in (("experimental.yml", exp),):
        for m in re.finditer(r"uses:\s*actions/checkout@\S+[^\n]*\n((?:\s{8,}.*\n)*)", text):
            if "persist-credentials: false" not in m.group(1):
                out.append(f"{name}: a checkout keeps the token (persist-credentials not false)")
    fr = code(rj.get("scheduled-pin-check-fresh", ""))
    if "172800" not in fr or "event=schedule" not in fr or "actions: read" not in fr or re.search(r"contents:\s*write", fr):
        out.append("release.yml has no read-only 48h scheduled-run freshness assertion")
    if "scheduled-pin-check-fresh" not in (re.search(r"needs:\s*(.*)", asm).group(1) if re.search(r"needs:\s*(.*)", asm) else ""):
        out.append("release.yml assemble does not depend on the scheduled-run freshness assertion")
    if "ASSEMBLED_SUMS_SHA256" not in code(dr):
        out.append("release.yml draft-release does not check SHA256SUMS against the assembler's job output")
    if re.search(r"\$UPLOAD_FILES\b", code(dr)):
        out.append("release.yml draft-release expands UPLOAD_FILES unquoted")
    for name, text in (("ci.yml", ci), ("release.yml", rel)):
        for m in re.finditer(r"uses:\s*actions/checkout@\S+[^\n]*\n((?:\s{8,}.*\n)*)", text):
            if "persist-credentials: false" not in m.group(1):
                out.append(f"{name}: a checkout keeps the token (persist-credentials not false)")
    return out


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def git_show(rev: str, rel: str) -> str | None:
    try:
        r = subprocess.run(["git", "-C", str(ROOT), "show", f"{rev}:{rel}"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout if r.returncode == 0 else None


def main() -> int:
    ci, rel = read(".github/workflows/ci.yml"), read(".github/workflows/release.yml")
    exp = read(".github/workflows/experimental.yml")
    p = problems(ci, rel, exp)
    check(p == [], f"the workflows satisfy every hardening rule ({p})")

    def mutated(label, fn, which="rel", expect=None):
        if which == "exp":
            got = problems(ci, rel, fn(exp))
        else:
            c2, r2 = (ci, fn(rel)) if which == "rel" else (fn(ci), rel)
            got = problems(c2, r2, exp)
        check(bool(got) and (expect is None or any(expect in g for g in got)), f"{label} is detected ({got[:1]})")

    mutated("a weekly schedule", lambda t: t.replace('cron: "17 6 * * *"', 'cron: "17 6 * * 1"'), "ci", "not daily")
    mutated("a scheduled pin check without --release", lambda t: t.replace("--check-pin --release\n", "--check-pin\n"), "ci", "--release")
    mutated("a .deb job without fakeroot", lambda t: t.replace("fakeroot", "fake-root"), "ci", "fakeroot")
    mutated("no fresh pin-currency verdict in the release", lambda t: t.replace("--verify-result", "--nothing"), "rel", "pin-currency")
    mutated("assemble not waiting for pin-currency", lambda t: t.replace(", pin-currency]", "]"), "rel", "does not depend")
    mutated("assemble holding contents: write", lambda t: t.replace("      contents: read\n", "      contents: write\n", 1), "rel")
    mutated("npm ci with install scripts", lambda t: t.replace('ci --ignore-scripts', 'ci'), "rel", "--ignore-scripts")
    mutated("npm in the write-scoped job", lambda t: t.replace("(cd dist/release && sha256sum -c --strict SHA256SUMS)",
                                                              "npm --prefix extensions/x ci\n          (cd dist/release && sha256sum -c --strict SHA256SUMS)"), "rel", "package manager")
    mutated("a checkout that keeps the token", lambda t: t.replace("persist-credentials: false", "persist-credentials: true", 1), "rel", "keeps the token")

    # M40 and R3-12
    mutated("an unpinned action added to release.yml", lambda t: t.replace("  pin-currency:\n", "  pin-currency:\n    # x\n", 1).replace(
        "      - name: Upload artifact set (always, incl. dry-runs)\n        uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1",
        "      - name: Upload artifact set (always, incl. dry-runs)\n        uses: actions/upload-artifact@v4"), "rel", "not pinned")
    mutated("an unpinned action in ci.yml (short sha)", lambda t: t.replace("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/checkout@3d3c42e", 1), "ci", "not pinned")
    mutated("an unpinned action in experimental.yml", lambda t: t.replace("dtolnay/rust-toolchain@49fda20b3f489226feadfba7767be1db54e2cee1", "dtolnay/rust-toolchain@stable", 1), "exp", "not pinned")
    mutated("experimental.yml checkout keeps the token", lambda t: t.replace("persist-credentials: false", "persist-credentials: true", 1), "exp", "keeps the token")
    mutated("no freshness assertion", lambda t: t.replace("172800", "99999999"), "rel", "freshness")
    mutated("assemble ignores the freshness job", lambda t: t.replace("scheduled-pin-check-fresh, pin-currency]", "pin-currency]"), "rel", "freshness")
    mutated("SHA256SUMS not checked against the job output", lambda t: t.replace("ASSEMBLED_SUMS_SHA256", "ASSEMBLED_X"), "rel", "job output")
    mutated("UPLOAD_FILES expanded unquoted", lambda t: t.replace('"${UPLOAD_FILES[@]}" --clobber', '$UPLOAD_FILES --clobber'), "rel", "unquoted")

    # the pre-fix workflows (git history required; absent history is stated, not hidden)
    old_ci, old_rel = git_show("e0aa0f7", ".github/workflows/ci.yml"), git_show("e0aa0f7", ".github/workflows/release.yml")
    if old_ci and old_rel:
        got = problems(old_ci, old_rel)
        for needle in ("not daily", "fakeroot", "pin-currency", "contents: write", "persist-credentials"):
            check(any(needle in g for g in got), f"the pre-fix workflows violate: {needle}")
    else:
        print("  note: git history for e0aa0f7 is not available; the pre-fix replay was not run")

    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
