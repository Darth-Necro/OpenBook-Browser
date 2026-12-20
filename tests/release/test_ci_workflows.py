#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""CI / release-pipeline parity gate (tester6 OB6-07 + audit items a-l).

The production entry points asserted here are the REAL files CI executes:
``.github/workflows/*.yml``, ``.github/dependabot.yml``,
``build/scripts/release-gate.sh``, ``ci/mfsa-track.sh``,
``build/docker/vault-harness.Dockerfile`` and ``docs/BUILD.md``. Nothing is
mocked: every check reads the shipped file.

Why this gate exists: the workflows drifted away from the shipping scope
declared in ``release/scope-manifest.json``. Blocking CI built and gated on the
three EXCLUDED experimental components, two redundant phase workflows kept dead
3-OS build matrices alive (ADR-0020), the component-assembly gate could not run
because nothing installed its parser, and the gate script called a partial run
"RELEASE GATE: PASS". Each check below is one of those regressions.

Run:
    python3 tests/release/test_ci_workflows.py            # every check
    python3 tests/release/test_ci_workflows.py OB6-07     # one finding's checks
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

SELECT = [a for a in sys.argv[1:] if not a.startswith("-")]
FAILURES: list[str] = []
CHECKS = 0


def _selected(ident: str) -> bool:
    return not SELECT or any(ident.startswith(s) for s in SELECT)


def check(ident: str, cond: bool, why: str) -> None:
    global CHECKS
    if not _selected(ident):
        return
    CHECKS += 1
    if not cond:
        FAILURES.append(f"{ident}: {why}")
        print(f"  FAIL {ident}: {why}", file=sys.stderr)


def read(rel: str) -> str:
    p = ROOT / rel
    if not p.is_file():
        return ""
    return p.read_text(encoding="utf-8")


def block(text: str, key: str) -> str:
    """Return the indented block introduced by a top-level ``key:`` line."""
    out: list[str] = []
    grabbing = False
    for line in text.splitlines():
        if not grabbing:
            if line.rstrip() == key + ":" or line.startswith(key + ":"):
                grabbing = True
            continue
        if line.strip() == "" or line[:1] in (" ", "\t", "#"):
            out.append(line)
            continue
        break
    return "\n".join(out)


def idx(text: str, needle: str) -> int:
    return text.find(needle)


#: A comment-only line executes nothing, so a check of the form "this file must
#: not run X" has to read the EXECUTABLE lines. Stripping them is what lets the
#: workflows keep saying WHY a thing is absent ("vault-host and vpn-helper are
#: EXCLUDED, see experimental.yml") without that explanation reading as the
#: forbidden thing itself. `##` is preserved so Markdown headings inside a
#: heredoc (release.yml's draft notes) still count as content. Positive checks
#: keep reading the raw text, and trailing comments — the `# v7.0.1` on a pinned
#: `uses:` line, which AUDIT-e checks — survive because they are not line-initial.
_COMMENT_LINE = re.compile(r"^[ \t]*#(?!#).*$", re.MULTILINE)


def code(text: str) -> str:
    """The file with its comment-ONLY lines blanked (newlines kept)."""
    return _COMMENT_LINE.sub("", text)


# --------------------------------------------------------------------------
CI = read(".github/workflows/ci.yml")
REL = read(".github/workflows/release.yml")
EXP = read(".github/workflows/experimental.yml")
# The manual hosted build-and-accept workflow (ADR-0059). Its own rules, each with
# a mutation, are in tests/release/test_hosted_acceptance.py; listing it here puts
# it under the workflow-wide pin rules (AUDIT-e) as well.
WF_HOSTED = ".github/workflows/hosted-candidate-acceptance.yml"
HOSTED = read(WF_HOSTED)
GATE = read("build/scripts/release-gate.sh")
MFSA = read("ci/mfsa-track.sh")
BUILDDOC = read("docs/BUILD.md")
DEPBOT = read(".github/dependabot.yml")
VAULTDF = read("build/docker/vault-harness.Dockerfile")
ASSEMBLY = read("tests/install-upgrade/test_component_assembly.py")
WORKFLOWS = {
    ".github/workflows/ci.yml": CI,
    ".github/workflows/release.yml": REL,
    ".github/workflows/experimental.yml": EXP,
    WF_HOSTED: HOSTED,
}

CI_CODE, REL_CODE, EXP_CODE = code(CI), code(REL), code(EXP)
GATE_CODE, MFSA_CODE, VAULTDF_CODE = code(GATE), code(MFSA), code(VAULTDF)

EXCLUDED = ("vault-ui", "vault-host", "vpn-helper")


def main() -> int:
    # ---------------- OB6-07: the component-assembly gate can actually run ---
    check("OB6-07", (ROOT / "tools/gate-deps/package-lock.json").is_file(),
          "tools/gate-deps/package-lock.json must exist (the LOCKED gate parser)")
    lock = read("tools/gate-deps/package-lock.json")
    try:
        lockdata = json.loads(lock) if lock else {}
    except json.JSONDecodeError:
        lockdata = {}
    check("OB6-07", "node_modules/es-module-lexer" in lockdata.get("packages", {}),
          "tools/gate-deps lockfile must pin es-module-lexer")
    check("OB6-07", "integrity" in lock,
          "tools/gate-deps lockfile must carry integrity hashes (npm ci, not npm install)")
    check("OB6-07", "tools" in ASSEMBLY and "gate-deps" in ASSEMBLY,
          "test_component_assembly.py must resolve the parser from tools/gate-deps FIRST")
    check("OB6-07",
          idx(ASSEMBLY, "gate-deps") < idx(ASSEMBLY, 'ROOT / "extensions"') or
          idx(ASSEMBLY, 'ROOT / "tools"') < idx(ASSEMBLY, 'ROOT / "extensions" / e / "node_modules"'),
          "tools/gate-deps must be tried BEFORE an extension's node_modules")
    check("OB6-07", "OPENBOOK_JS_LEXER" in ASSEMBLY,
          "the gate must keep pinning a REAL parser (never restore a regex parser)")
    check("OB6-07", "sys.exit(77)" in ASSEMBLY,
          "a missing parser must exit 77 with a diagnostic naming the bootstrap")

    for name, text in ((".github/workflows/ci.yml", CI), (".github/workflows/release.yml", REL)):
        boot = idx(code(text), "npm ci --prefix tools/gate-deps")
        gatecall = idx(code(text), "python3 tests/install-upgrade/test_component_assembly.py")
        check("OB6-07", boot != -1,
              f"{name}: the python-gates job must run 'npm ci --prefix tools/gate-deps'")
        check("OB6-07", gatecall != -1, f"{name}: must run the component-assembly gate")
        check("OB6-07", boot != -1 and gatecall != -1 and boot < gatecall,
              f"{name}: the gate-deps bootstrap must come BEFORE the component-assembly gate "
              "in the SAME job")

    boot = idx(GATE_CODE, "npm ci --prefix tools/gate-deps")
    pyloop = idx(GATE_CODE, "tests/phase0/test_phase0_structure.py")
    check("OB6-07", boot != -1, "release-gate.sh must bootstrap tools/gate-deps")
    check("OB6-07", boot != -1 and pyloop != -1 and boot < pyloop,
          "release-gate.sh must bootstrap the parser BEFORE running the Python gates")
    check("OB6-07", "--clean" in GATE and "git archive" in GATE,
          "release-gate.sh must offer --clean (git archive export, or a pruned copy "
          "without .git) so the gate is proven on a tree with NO node_modules")
    check("OB6-07", "77" in GATE and "not a pass" in GATE.lower(),
          "release-gate.sh must treat exit 77 as NON-GREEN and say so")
    check("OB6-07", "_is_network_failure" in GATE,
          "the network-vs-lockfile classifier must stay (a lockfile/ERESOLVE failure is "
          "a REAL failure, never 'the registry was down')")

    # ---------------- (a) vpn-helper clippy ---------------------------------
    proto = read("native/vpn-helper/src/protocol.rs")
    check("AUDIT-a", "return serde_json::json!" not in proto,
          "native/vpn-helper/src/protocol.rs must not use needless `return` as the tail "
          "expression of a match arm (clippy::needless_return, -D warnings)")

    # ---------------- (b) excluded components out of blocking CI ------------
    for comp in EXCLUDED:
        check("AUDIT-b", comp not in CI_CODE,
              f"ci.yml must not build/test the EXCLUDED component {comp!r} "
              "(release/scope-manifest.json) — it belongs in experimental.yml")
        check("AUDIT-b", comp not in REL_CODE,
              f"release.yml must not build/test the EXCLUDED component {comp!r}")
    check("AUDIT-b", EXP != "", ".github/workflows/experimental.yml must exist")
    check("AUDIT-b", "paths:" in EXP,
          "experimental.yml must be paths-filtered (it must not run on every push)")
    for comp in EXCLUDED:
        check("AUDIT-b", comp in EXP_CODE,
              f"experimental.yml must cover {comp!r}")
    check("AUDIT-b", "cargo test" in EXP and "cargo clippy" in EXP,
          "experimental.yml must run cargo test + clippy for the excluded crates")
    check("AUDIT-b", "scope-manifest.json" in CI and "fromJSON" in CI,
          "ci.yml's extension matrix must be DERIVED from release/scope-manifest.json")
    check("AUDIT-b", "scope-manifest.json" in REL and "fromJSON" in REL,
          "release.yml's extension matrix/loop must be DERIVED from release/scope-manifest.json")
    check("AUDIT-b", "native-tests" not in REL_CODE,
          "release.yml must not have (or depend on) a native-tests job — no native host ships")
    check("AUDIT-b", "cargo-cyclonedx" not in REL_CODE and "cargo install" not in REL_CODE,
          "release.yml assemble must not install cargo-cyclonedx (empty native scope => no Rust SBOM)")
    check("AUDIT-b", "rust-toolchain" not in REL_CODE,
          "release.yml assemble must not install a Rust toolchain it never uses")

    # ---------------- (c) phase0/phase1 folded into ci.yml ------------------
    check("AUDIT-c", not (ROOT / ".github/workflows/phase0.yml").exists(),
          "phase0.yml is redundant with ci.yml and kept a dead 3-OS build matrix — delete it")
    check("AUDIT-c", not (ROOT / ".github/workflows/phase1.yml").exists(),
          "phase1.yml is redundant with ci.yml and kept a dead 3-OS build matrix — delete it")
    check("AUDIT-c", "tests/phase0/test_phase0_structure.py" in CI,
          "ci.yml must run the phase-0 structure gate (folded from phase0.yml)")
    check("AUDIT-c", "tests/phase1/test_phase1_config.py" in CI,
          "ci.yml must run the phase-1 config gate (folded from phase1.yml)")
    check("AUDIT-c", "test_first_run_egress.py" in CI and "77" in CI,
          "ci.yml must fold phase1.yml's first-run egress scaffold check (must exit 77)")
    check("AUDIT-c", "patch-apply-smoke" in CI,
          "ci.yml must fold phase1.yml's workflow_dispatch patch-apply smoke")
    check("AUDIT-c", "windows-latest" not in CI_CODE and "macos-latest" not in CI_CODE,
          "ci.yml must not carry a 3-OS build matrix — the preview is Linux x64 only "
          "(release/scope-manifest.json, ADR-0020)")
    for t in ("tests/phase0/test_phase0_structure.py", "tests/phase1/test_phase1_config.py"):
        txt = code(read(t))
        check("AUDIT-c",
              ".github/workflows/phase0.yml" not in txt
              and ".github/workflows/phase1.yml" not in txt,
              f"{t} must not assert on the deleted workflows")
        check("AUDIT-c", ".github/workflows/ci.yml" in txt,
              f"{t} must assert on ci.yml instead")

    # ---------------- (d) one run per change --------------------------------
    on_block = block(CI, "on")
    push_line = re.search(r"^  push:\s*$\n((?:    .*\n)*)", on_block + "\n", re.MULTILINE)
    check("AUDIT-d", push_line is not None and "main" in push_line.group(1),
          "ci.yml `on.push` must be restricted to [main]; push+pull_request on every "
          "branch ran every job twice")
    check("AUDIT-d", "  pull_request:" in on_block,
          "ci.yml must still run on pull_request (that is where branch coverage comes from)")
    check("AUDIT-d", "  workflow_dispatch:" in on_block,
          "ci.yml must keep workflow_dispatch")

    # ---------------- (e) honest action pins, pinned toolchain --------------
    bad_v4 = "3d3c42e5aac5ba805825da76410c181273ba90b1 # v4"
    for name, text in WORKFLOWS.items():
        check("AUDIT-e", bad_v4 not in text,
              f"{name}: actions/checkout SHA 3d3c42e5… is v7.0.1, not v4 — a wrong pin "
              "comment defeats the point of pinning")
        for m in re.finditer(r"uses:\s*([^\s@]+)@([0-9a-f]{40})(.*)$", text, re.MULTILINE):
            check("AUDIT-e", "#" in m.group(3),
                  f"{name}: pin {m.group(1)}@{m.group(2)[:8]}… has no version comment")
        check("AUDIT-e", "toolchain: stable" not in code(text),
              f"{name}: must not build/lint on a FLOATING 'stable' toolchain — pin 1.90.0 "
              "(the build image is 1.90.0)")
        if "rust-toolchain" in text:
            check("AUDIT-e", "1.90.0" in text,
                  f"{name}: the Rust toolchain must be pinned to 1.90.0")
            check("AUDIT-e", "49fda20b3f489226feadfba7767be1db54e2cee1" in text,
                  f"{name}: use the dtolnay/rust-toolchain 1.90.0 branch SHA "
                  "(49fda20b…), not the floating-stable branch SHA")

    check("AUDIT-e", HOSTED != "", f"{WF_HOSTED} must exist (or be removed from WORKFLOWS together with ADR-0059)")
    check("AUDIT-e", len(re.findall(r"uses:\s*[^\s@]+@[0-9a-f]{40}", HOSTED)) == len(re.findall(r"^\s*(?:- )?uses:", code(HOSTED), re.MULTILINE)),
          f"{WF_HOSTED}: every `uses:` must be pinned to a full commit SHA")

    # ---------------- (g) token separation, release provenance, no silent skips ----
    # Review angle 7 (CI-01..CI-06). Parse the jobs rather than grep the file, so a
    # permission cannot hide in another job's block.
    # No PyYAML on a hosted runner: split the file into its jobs by indentation.
    def jobs_of(text: str) -> dict[str, str]:
        out: dict[str, list[str]] = {}
        cur = None
        in_jobs = False
        for line in code(text).splitlines():
            if re.match(r"^jobs:\s*$", line):
                in_jobs = True
                continue
            if not in_jobs:
                continue
            if line and not line.startswith(" "):
                break
            m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
            if m:
                cur = m.group(1)
                out[cur] = []
            elif cur is not None:
                out[cur].append(line)
        return {k: "\n".join(v) for k, v in out.items()}

    rel_jobs, ci_jobs = jobs_of(REL), jobs_of(CI)
    asm, pub = rel_jobs.get("assemble", ""), rel_jobs.get("publish", "")
    perm = lambda job: dict(re.findall(r"^      (contents|actions): *(\w+)", job.split("    steps:")[0], re.MULTILINE))
    check("CI-01", asm != "" and perm(asm).get("contents") != "write",
          "release.yml assemble runs npm and must NOT hold a contents:write token")
    check("CI-01", pub != "" and perm(pub).get("contents") == "write" and re.search(r"^    environment: release\s*$", pub, re.MULTILINE) is not None,
          "release.yml publish is the only job with contents:write and sits behind the `release` environment")
    check("CI-01", sum(1 for n, j in rel_jobs.items() if perm(j).get("contents") == "write") == 1,
          "exactly one release.yml job may hold contents:write")
    check("CI-01", not re.search(r"\b(npm|npx|yarn|pnpm|pip|python3?)\b", pub),
          "release.yml publish must run no package manager or repository code (it holds the write token)")
    check("CI-01", re.search(r"npm --prefix \"extensions/\$ext\" ci --ignore-scripts", asm) is not None,
          "release.yml assemble must install dependencies with `npm ci --ignore-scripts`")
    for jname in ("assemble", "publish", "verify-version"):
        job = rel_jobs.get(jname, "")
        n_co = len(re.findall(r"uses: actions/checkout@", job))
        n_pc = len(re.findall(r"persist-credentials: false", job))
        check("CI-01", n_co >= 1 and n_pc == n_co,
              f"release.yml {jname}: every checkout must set persist-credentials: false")
    ver = rel_jobs.get("verify-version", "")
    check("CI-02", "ci/mfsa-track.sh --check-pin" in ver,
          "release.yml verify-version must hard-check that the upstream pin is current")
    check("CI-02", "merge-base --is-ancestor" in ver and "origin/main" in ver,
          "release.yml verify-version must require the tag commit to be reachable from main")
    for name, jobs in (("ci.yml", ci_jobs), ("release.yml", rel_jobs)):
        check("CI-04", re.search(r'OPENBOOK_REQUIRE_TOOLS: "1"', jobs.get("python-gates", "")) is not None,
              f"{name} python-gates must set OPENBOOK_REQUIRE_TOOLS=1 so a missing tool fails, not skips")
    cancel = re.search(r"^  cancel-in-progress: *(.+)$", block(code(CI), "concurrency"), re.MULTILINE)
    check("CI-03", cancel is not None and cancel.group(1).strip() not in ("true", "True") and "pull_request" in cancel.group(1),
          "ci.yml must cancel superseded runs for pull requests only, never main or scheduled runs")
    smoke = re.search(r"^    if: *(.+)$", ci_jobs.get("patch-apply-smoke", ""), re.MULTILINE)
    check("CI-05", smoke is not None and "schedule" in smoke.group(1),
          "the patch-apply smoke must also run on the weekly schedule")
    check("CI-06", re.search(r"reusing an already-installed parser[^\n]*\n[^\n]*gatedeps_blocked=1; blocked=1", GATE_CODE) is not None,
          "release-gate.sh must record BLOCKED (not only print it) when it reuses an unverified parser")

    # ---------------- (f) MFSA feed + hard pin-currency gate ----------------
    check("AUDIT-f", 'FIREFOX_PIN="' not in MFSA_CODE,
          "ci/mfsa-track.sh must NOT duplicate the pin — read it from "
          "build/scripts/fetch-verify-upstream.sh (single source of truth)")
    check("AUDIT-f", "fetch-verify-upstream.sh" in MFSA,
          "ci/mfsa-track.sh must derive the pin from fetch-verify-upstream.sh")
    check("AUDIT-f", "www.mozilla.org/en-US/security/advisories/index.json" not in MFSA_CODE,
          "the old MFSA feed URL 404s — it must be gone")
    check("AUDIT-f",
          "api.github.com/repos/mozilla/foundation-security-advisories/contents/announce" in MFSA,
          "ci/mfsa-track.sh must list announce/<year> from the "
          "mozilla/foundation-security-advisories repository")
    check("AUDIT-f", "--check-pin" in MFSA,
          "ci/mfsa-track.sh must offer --check-pin (the hard pin-currency gate)")
    check("AUDIT-f", "product-details.mozilla.org/1.0/firefox_versions.json" in MFSA
          and "LATEST_FIREFOX_VERSION" in MFSA,
          "--check-pin must compare LATEST_FIREFOX_VERSION from product-details")
    check("AUDIT-f", "mfsa-track.sh --check-pin" in CI_CODE,
          "ci.yml must run the pin-currency gate as a network job")
    check("AUDIT-f", "schedule:" in CI and "cron:" in CI,
          "the pin-currency gate must also run on a weekly schedule")
    check("AUDIT-f", "fixed_in" in MFSA,
          "the report must select advisories by their fixed_in Firefox version")

    # ---------------- (g)+(l) honest result lines and docs ------------------
    check("AUDIT-g", "COMPONENT GATES:" in GATE,
          "release-gate.sh must report COMPONENT GATES: PASS/FAIL/INCOMPLETE — it runs "
          "the component layer, not a release")
    check("AUDIT-g", "RELEASE GATE:" not in GATE_CODE,
          "release-gate.sh must stop calling a component subset a RELEASE GATE")
    for kind in ("PASS-UNIT", "PASS-INTEGRATION", "PASS-INSTALLED", "BLOCKED"):
        check("AUDIT-g", kind in GATE, f"release-gate.sh legend must define {kind}")
    check("AUDIT-g", "all gates" not in GATE_CODE and "all release gates" not in GATE_CODE,
          "release-gate.sh must never title a subset 'all gates'")
    check("AUDIT-g", "candidate-acceptance.sh" in BUILDDOC,
          "docs/BUILD.md must document the SECOND command: real-candidate acceptance")
    check("AUDIT-g", "release-gate.sh" in BUILDDOC,
          "docs/BUILD.md must document the component-gate command")
    check("AUDIT-g", "all release gates" not in BUILDDOC,
          "docs/BUILD.md must never title a subset 'all release gates'")
    for kind in ("unit", "fixture integration", "installed browser", "reproducibility", "signing"):
        check("AUDIT-g", kind in BUILDDOC.lower(),
              f"docs/BUILD.md must say which checks are {kind}")
    for name, text in ((".github/workflows/ci.yml", CI_CODE),
                       (".github/workflows/release.yml", REL_CODE),
                       ("build/scripts/release-gate.sh", GATE_CODE)):
        check("AUDIT-g", "frontend/home" not in text,
              f"{name}: frontend/ is removed — drop the frontend/home nodetest glob "
              "(the shipping home surface is covered by "
              "extensions/proxy-manager/nodetests/home.nodetest.ts)")
    check("AUDIT-l", "cargo" in GATE.lower() and "NOT RUN" in GATE,
          "release-gate.sh must state explicitly that it never runs cargo (the native "
          "hosts are EXCLUDED from the shipping scope) instead of implying coverage")

    # ---------------- (h) release.yml honesty -------------------------------
    for promise in ("rpm", "flatpak", "appimage", "dmg", "/pkg", "msi"):
        check("AUDIT-h", promise not in REL_CODE.lower(),
              f"release.yml draft notes promise {promise!r} — out of scope "
              "(release/scope-manifest.json: Linux x64 tar.xz + .deb/APT)")
    check("AUDIT-h", "tar.xz" in REL and ".deb" in REL,
          "release.yml notes must state the ACTUAL scope (Linux x64 tar.xz + .deb/APT)")
    check("AUDIT-h", "(unreleased)" in REL,
          "verify-version must FAIL when the CHANGELOG heading for this version is "
          "still marked '(unreleased)'")
    check("AUDIT-h", "grep -F -f" not in REL_CODE,
          "the determinism self-check must not compare with a substring grep")
    check("AUDIT-h", "--skip-native" not in REL_CODE,
          "the determinism self-check's --skip-native was a no-op (empty native scope) "
          "and hid that the two runs were not compared exactly")
    check("AUDIT-h", "diff -u" in REL,
          "the determinism self-check must compare the two SHA256SUMS with an exact diff")

    # ---------------- (i) orphaned divergent runners ------------------------
    for d in ("tests/extensions", "tests/native"):
        check("AUDIT-i", not (ROOT / d).exists(),
              f"{d}/ is an orphaned divergent copy of the CI commands — delete it")
    for needle in ("tests/extensions/run.sh", "tests/native/run.sh"):
        check("AUDIT-i", needle not in BUILDDOC,
              f"docs/BUILD.md must not point at the deleted {needle}")

    # ---------------- (j) dependabot ----------------------------------------
    check("AUDIT-j", DEPBOT != "", ".github/dependabot.yml must exist")
    check("AUDIT-j", DEPBOT.count("groups:") >= 6,
          "every npm/cargo root must GROUP its updates (one PR per root, not per dep)")
    check("AUDIT-j", "ignore:" in DEPBOT and "version-update:semver-major" in DEPBOT,
          "extension toolchains must ignore semver-major bumps (a major tsc/jest bump is "
          "a deliberate migration, not a CVE fix)")
    for comp, d in (("vault-ui", "/extensions/vault-ui"),
                    ("vault-host", "/native/vault-host"),
                    ("vpn-helper", "/native/vpn-helper")):
        m = re.search(rf'directory:\s*"{re.escape(d)}"\n((?:\s{{4}}.*\n)*)', DEPBOT)
        check("AUDIT-j", m is not None and "open-pull-requests-limit: 0" in m.group(1),
              f"{comp} is EXCLUDED from the shipping scope — its Dependabot limit must be 0 "
              "(no PR noise for code that does not ship)")

    # ---------------- (k) vault harness toolchain ---------------------------
    check("AUDIT-k", "rust:1.83" not in VAULTDF_CODE,
          "build/docker/vault-harness.Dockerfile pins rust:1.83 but vault-host needs "
          "1.89+ (std::fs::File::lock) — the harness cannot build")
    check("AUDIT-k", "1.90" in VAULTDF_CODE,
          "the vault harness must use the same 1.90 toolchain as the build image")

    # ---------------- (l) every job is bounded in time ------------------------
    # GitHub's default job timeout is 360 minutes. A hung step (a registry that
    # never answers, a test waiting on a socket) would then hold a runner for six
    # hours. Every job must set its own `timeout-minutes`, at job level (four
    # spaces), and the bound must be one a person would notice: 60 or less.
    LONG_JOB_LIMITS = {("hosted-candidate-acceptance.yml", "candidate"): 300}
    for wf_name, wf_text in WORKFLOWS.items():
        wf_jobs = jobs_of(wf_text)
        check("AUDIT-l", bool(wf_jobs), f"{wf_name}: no jobs found (parser drift?)")
        for job, body in sorted(wf_jobs.items()):
            m = re.search(r"^    timeout-minutes:\s*(\d+)\s*$", body, re.MULTILINE)
            check("AUDIT-l", m is not None,
                  f"{wf_name} job `{job}` has no job-level timeout-minutes "
                  "(the default is 360 minutes)")
            if m:
                # One job compiles the browser: the manual, evidence-only hosted
                # acceptance run (ADR-0059). Its bound is still explicit and below
                # the 360-minute default; every other job stays at 60 or less.
                limit = LONG_JOB_LIMITS.get((Path(wf_name).name, job), 60)
                check("AUDIT-l", 1 <= int(m.group(1)) <= limit,
                      f"{wf_name} job `{job}` timeout-minutes is {m.group(1)}; "
                      f"keep it between 1 and {limit}")

    # ---------------- gate-list parity --------------------------------------
    for t in sorted((ROOT / "tests" / "release").glob("test_*.py")):
        rel = f"tests/release/{t.name}"
        covered_gate = rel in GATE or "tests/release/test_*.py" in GATE
        covered_ci = rel in CI or "tests/release/test_*.py" in CI
        check("GATE-LIST", covered_gate, f"release-gate.sh does not run {rel}")
        check("GATE-LIST", covered_ci, f"ci.yml does not run {rel}")
    check("GATE-LIST", "tests/release/test_*.py" in GATE and "tests/release/test_*.py" in CI,
          "release-gate.sh and ci.yml must glob tests/release/test_*.py so a NEW release "
          "gate (e.g. tests/release/test_patch_scope.py) is picked up automatically")

    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks", file=sys.stderr)
        return 1
    scope = f" [{' '.join(SELECT)}]" if SELECT else ""
    print(f"OK: CI/release-pipeline parity{scope} — {CHECKS} checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
