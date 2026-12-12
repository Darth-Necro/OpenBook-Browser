#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Documentation honesty + staleness gate (OB6-16, documentation part).

The shipping documentation IS part of the product: a user decides what OpenBook
protects them from by reading it. Prose drifted from the code every round (a
145.0.2 pin after the 156.0 re-pin, links to frontend/ after it was deleted, a
branding patch that no longer exists, "CI must include first-run egress tests"
when CI only runs static gates). Nothing failed, because no gate read the docs.

This gate reads the shipped documentation files at their real paths and fails
when a claim contradicts the code, the scope manifest, or the filesystem.

Every check carries its finding ID so a failure names the contract it broke.

Run: python3 tests/release/test_doc_consistency.py
     python3 tests/release/test_doc_consistency.py --only OB6-16-DOC-PIN
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FAILURES: list[str] = []
CHECKS = 0
ONLY: str | None = None


def check(fid: str, cond: bool, msg: str) -> None:
    """Record one check under finding id `fid`."""
    global CHECKS
    if ONLY and fid != ONLY:
        return
    CHECKS += 1
    if not cond:
        FAILURES.append(f"[{fid}] {msg}")
        print(f"  FAIL [{fid}] {msg}", file=sys.stderr)


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


# Documentation that makes shipping claims to users/maintainers.
OWNED_DOCS = [
    "README.md",
    "docs/INSTALL.md",
    "docs/CLICK-TO-LAUNCH.md",
    "docs/UPDATE-CHANNEL.md",
    "docs/SECURITY.md",
    "docs/THREAT-MODEL.md",
    "docs/RELEASE-CHECKLIST.md",
    "docs/REMEDIATION-HISTORY.md",
    "ci/release-pipeline.md",
    "branding/README.md",
    "release/README.md",
    # Added after the c3631cd review: these carried stale pins the gate never saw.
    "tests/repro/README.md",
    "config/policies/README.md",
    "docs/PROMOTION.md",
    "docs/BUILD.md",
    # Stream E: claims/scope documentation reconciled with the implementation.
    "CONTRIBUTING.md",
    "docs/ACCEPTANCE.md",
    "docs/PROTECTED-MODE.md",
    "docs/SECURITY-AUDIT-PROCESS.md",
    "docs/remediation/open-claims.md",
    "docs/remediation/owner-actions.md",
    "docs/remediation/design-decisions.md",
    "extensions/proxy-manager/README.md",
    "extensions/ai-sidebar/README.md",
    "tests/privacy-regression/FIRST_RUN_EGRESS.md",
    "tests/acceptance/installed-extension-boundary.md",
    # Maintenance port: contributor-facing material makes claims too.
    "docs/SUPPORT-MATRIX.md",
    "docs/README.md",
    ".github/PULL_REQUEST_TEMPLATE.md",
    ".github/ISSUE_TEMPLATE/bug_report.yml",
]

# Repo-relative path prefixes that unambiguously name a file in THIS repo when
# they appear inside backticks. Upstream-Firefox paths (browser/..., toolkit/...)
# are deliberately absent: they name the patched Firefox tree, not this checkout.
REPO_PREFIXES = (
    "build/", "docs/", "ci/", "tests/", "extensions/", "native/", "config/",
    "patches/", "release/", "packaging/", "branding/", "tools/", "frontend/",
    ".github/", ".well-known/",
)

# Targets outside the Linux x64 developer preview. They may be NAMED in prose
# only on a line that marks them out of scope, never promised as deliverables.
OUT_OF_SCOPE_TARGETS = (
    "win-x64", "macos-universal", "linux-arm64", "Authenticode", "notariz",
    "winget", "Chocolatey", "Homebrew", "AppImage", "Flatpak", "flatpak",
    ".msi", ".rpm", "/rpm", "rpm repos", ".dmg", ".icns", ".ico",
)
OUT_OF_SCOPE_MARKERS = (
    "out of scope", "out-of-scope", "not advertised", "not in this preview",
    "deferred", "future", "v2", "later", "do not block", "repeat this contract",
    "only after", "beyond the preview", "NOT part of", "not part of",
)


def path_like_tokens(text: str) -> set[str]:
    """Backticked tokens that name a file/dir in this repository."""
    out: set[str] = set()
    for tok in re.findall(r"`([^`\n]+)`", text):
        tok = tok.strip()
        # Strip trailing punctuation that belongs to the sentence, not the path.
        tok = tok.rstrip(".,;:")
        if not tok.startswith(REPO_PREFIXES):
            continue
        # Placeholders / globs / shell are illustrative, not literal paths.
        if any(c in tok for c in "<>*?${}|\"' "):
            continue
        out.add(tok)
    return out


def main() -> int:
    scope = json.loads(read("release/scope-manifest.json"))["preview"]
    # Scanning loops read the docs that exist; REMEDIATION-HISTORY.md's own
    # existence is asserted by the OB6-16-DOC-HISTORY checks below, so a missing
    # file is reported as that finding rather than crashing the gate.
    present = [d for d in OWNED_DOCS if (ROOT / d).exists()]
    pin = scope["upstream"]["version"]          # e.g. "156.0"
    version = read("VERSION").strip()           # e.g. "156.0-1"
    ext_dir = scope["install_root"]["extension_dir"]  # e.g. "browser/extensions"

    # ---------------------------------------------------------------- PIN ---
    # Every Firefox version named in the docs must be the pin. A stale pin tells
    # a maintainer they are shipping CVE coverage they are not shipping.
    fx_ver = re.compile(r"[Ff]irefox[\s*_]*\**\s*v?(\d+\.\d+(?:\.\d+)?)")
    for rel in present:
        text = read(rel)
        for m in fx_ver.finditer(text):
            found = m.group(1)
            line = text[: m.start()].count("\n") + 1
            check("OB6-16-DOC-PIN", found == pin,
                  f"{rel}:{line}: names Firefox {found}, but the pin is {pin} "
                  f"(release/scope-manifest.json upstream.version)")
        # A pin can also be named without the word "Firefox" next to it
        # ("Exact version pin (145.0.2)"), so the superseded pins are forbidden
        # outright. Add a pin here whenever the project re-pins.
        for stale in ("145.0.2", "155.0.1", "156.0"):
            if stale in text:
                line = text[: text.index(stale)].count("\n") + 1
                check("OB6-16-DOC-PIN", False,
                      f"{rel}:{line}: names the superseded pin {stale}; the pin is {pin}")

        # The VERSION string itself must not be quoted stale either.
        for m in re.finditer(r"\b(\d{3}\.\d+(?:\.\d+)?)-(\d+)\b", text):
            line = text[: m.start()].count("\n") + 1
            check("OB6-16-DOC-PIN", m.group(1) == pin,
                  f"{rel}:{line}: example release version {m.group(0)!r} uses a "
                  f"stale upstream pin (current VERSION is {version})")

    # -------------------------------------------------------------- DEAD ---
    # A doc that links to a deleted file is worse than no doc: it sends a
    # maintainer looking for a control that no longer exists.
    for rel in present:
        text = read(rel)
        for tok in sorted(path_like_tokens(text)):
            if "::" in tok:
                # pytest-style `path.py::test_name`: the file must exist AND define
                # that function — a stale name is as dead as a deleted file.
                fpath, _, fn = tok.partition("::")
                f = ROOT / fpath
                ok = f.is_file() and re.search(r"^\s*def %s\b" % re.escape(fn),
                                              f.read_text(encoding="utf-8"), re.M) is not None
                check("OB6-16-DOC-DEAD", ok,
                      f"{rel}: references `{tok}`, but that file/function does not exist in the repo")
                continue
            check("OB6-16-DOC-DEAD", (ROOT / tok).exists(),
                  f"{rel}: references `{tok}`, which does not exist in the repo")

    # The README repository-layout block is inside a fenced code block, so the
    # backtick scan above cannot reach it. Every directory it names must exist,
    # or the map sends a reader to a directory that was deleted.
    layout = re.search(r"## Repository layout\s*\n+```\n(.*?)```", read("README.md"), re.DOTALL)
    check("OB6-16-DOC-DEAD", layout is not None, "README.md: repository-layout block not found")
    if layout:
        for raw in layout.group(1).splitlines():
            body = raw.split("#", 1)[0].strip()
            if not body:
                continue
            toks = body.split()
            parent = toks[0]
            check("OB6-16-DOC-DEAD", (ROOT / parent).is_dir(),
                  f"README.md repository layout names `{parent}`, which is not a directory")
            for child in toks[1:]:
                # In this block a directory is written with a trailing slash;
                # everything else on the line is prose describing the entry.
                if not child.endswith("/"):
                    continue
                check("OB6-16-DOC-DEAD", (ROOT / parent / child).exists(),
                      f"README.md repository layout names `{parent}{child}`, which does not exist")

    # ------------------------------------------------------------- SCOPE ---
    # The preview is Linux x64 only. Other targets may be discussed as future
    # work; they may not be listed as things this release produces.
    for rel in ("ci/release-pipeline.md", "docs/RELEASE-CHECKLIST.md", "README.md"):
        # Markdown wraps prose, so the unit a reader actually takes a claim from
        # is the paragraph/list-item block, not the physical line.
        line_no = 1
        for block in re.split(r"\n\s*\n", read(rel)):
            nlines = block.count("\n") + 1
            hits = sorted({t for t in OUT_OF_SCOPE_TARGETS if t in block})
            if hits:
                marked = any(mk.lower() in block.lower() for mk in OUT_OF_SCOPE_MARKERS)
                check("OB6-16-DOC-SCOPE", marked,
                      f"{rel}:~{line_no}: promises out-of-preview target(s) {hits} "
                      f"without marking them out of scope: "
                      f"{block.strip().splitlines()[0][:90]!r}")
            line_no += nlines + 1
    check("OB6-16-DOC-SCOPE", scope["target"] == "linux-x64",
          "scope manifest target changed; this gate's preview assumption is stale")

    # --------------------------------------------------------- OVERCLAIM ---
    # Claims that a control runs when it does not.
    forbidden = [
        # Understating is dishonest too: the live first-run capture HAS been run
        # against a built candidate (the 156.0 one; five connections, all security
        # services, with a negative control). It has not been re-run on the 162.0 pin, and the
        # docs must say that too — but "never automated" is still wrong. "Not yet automated in CI" now reads as "never done".
        ("README.md", "not yet automated in CI",
         "stale: the live capture runs via build/scripts/candidate-acceptance.sh "
         "against a built candidate and has been executed"),
        ("README.md", "pending CI automation",
         "same stale framing — name the candidate-acceptance command instead"),
        ("docs/THREAT-MODEL.md", "not yet automated in CI",
         "stale: state the split — static gates in CI, live capture at candidate acceptance"),
        ("docs/SECURITY.md", "not yet automated in",
         "stale: state the split — static gates in CI, live capture at candidate acceptance"),
        ("ci/release-pipeline.md", "not yet automated here",
         "stale: the capture is a candidate-acceptance stage, not an unimplemented plan"),
        ("docs/RELEASE-CHECKLIST.md", "CycloneDX for both Rust hosts and all three extensions",
         "the SBOM is scope-driven; excluded components are not inventoried"),
        ("docs/RELEASE-CHECKLIST.md", "four places",
         "the pin lives in VERSION + fetch-verify-upstream.sh only (mfsa-track reads the script)"),
    ]
    for rel, needle, why in forbidden:
        check("OB6-16-DOC-OVERCLAIM", needle not in read(rel),
              f"{rel}: contains the stale/overstated claim {needle!r} — {why}")

    # "compiled out" must not be claimed for anything that is only pref-locked.
    for rel in present:
        text = read(rel)
        for m in re.finditer(r"(?i)(normandy|healthreport|health report)[^.\n]{0,80}compiled[- ]out", text):
            # A sentence that DENIES the claim ("are not compiled out") is the
            # correction this check exists to produce, not a violation of it.
            if re.search(r"(?i)\bnot\b|\bnever\b", m.group(0)):
                continue
            line = text[: m.start()].count("\n") + 1
            check("OB6-16-DOC-OVERCLAIM", False,
                  f"{rel}:{line}: Normandy/HealthReport are neutralized by locked prefs + "
                  f"patched endpoints, NOT compiled out (only MOZ_TELEMETRY_REPORTING is)")

    # The honest replacements must actually be present and named.
    required = [
        ("docs/RELEASE-CHECKLIST.md", "candidate-acceptance.sh",
         "the checklist must name the command that performs runtime acceptance"),
        ("docs/RELEASE-CHECKLIST.md", "promote.sh",
         "the checklist must name the promotion control"),
        ("README.md", "candidate-acceptance.sh",
         "README must point at the command that runs the live egress capture"),
        ("docs/RELEASE-CHECKLIST.md", "ESR-only",
         "the DuckDuckGo check must note SearchEngines is ESR-only (ADR-0019)"),
        ("docs/THREAT-MODEL.md", "candidate-acceptance.sh",
         "the threat model must name the command that performs the live egress capture"),
        ("docs/SECURITY.md", "candidate-acceptance.sh",
         "the security policy must name the command that performs the live egress capture"),
        ("ci/release-pipeline.md", "candidate-acceptance.sh",
         "the pipeline must name its runtime-acceptance stage"),
    ]
    for rel, needle, why in required:
        check("OB6-16-DOC-OVERCLAIM", needle in read(rel),
              f"{rel}: must mention {needle!r} — {why}")

    # The quick start must not steer a developer at an EXCLUDED component.
    excluded_ids = {c["id"] for c in scope["components"]["excluded"]}
    readme = read("README.md")
    qs = re.search(r"## Build & verify.*?(?=\n## )", readme, re.DOTALL)
    check("OB6-16-DOC-OVERCLAIM", qs is not None, "README: quick-start section not found")
    if qs:
        for eid in sorted(excluded_ids):
            check("OB6-16-DOC-OVERCLAIM", eid not in qs.group(0),
                  f"README quick start runs excluded component {eid!r}; use an INCLUDED one")

    # AI provider keys are stored in plaintext storage.local — say so, or say nothing.
    for m in re.finditer(r"(?i)api key[^.\n]{0,60}(encrypted|secure storage|keychain)", readme):
        check("OB6-16-DOC-OVERCLAIM", False,
              f"README: AI provider API keys live in plaintext storage.local; "
              f"do not describe them as protected ({m.group(0)!r})")

    # ----------------------------------------------------------- EXT DIR ---
    # One source of truth for where the first-party XPIs install.
    for rel in present:
        text = read(rel)
        if "distribution/extensions" in text:
            line = text[: text.index("distribution/extensions")].count("\n") + 1
            check("OB6-16-DOC-EXTDIR", False,
                  f"{rel}:{line}: names the PROFILE-scope distribution/extensions/; the "
                  f"first-party XPIs ship in the application scope "
                  f"(release/scope-manifest.json install_root.extension_dir = {ext_dir!r})")
    check("OB6-16-DOC-EXTDIR", ext_dir in read("docs/INSTALL.md"),
          f"docs/INSTALL.md must state the app-scope extension directory {ext_dir!r}")

    # --------------------------------------------------------------- CTL ---
    ctl = read("docs/CLICK-TO-LAUNCH.md")
    check("OB6-16-DOC-CTL", "extensions/proxy-manager/home.html" in ctl,
          "CLICK-TO-LAUNCH.md must name the shipped new-tab page "
          "(extensions/proxy-manager/home.html), not a fork patch")
    for bad in ("fork patch", "frontend/home"):
        for m in re.finditer(re.escape(bad), ctl):
            # Take the enclosing sentence; a sentence that DENIES the claim
            # ("not a Firefox front-end fork patch") is the correction this
            # check exists to produce, not a violation of it.
            start = max(ctl.rfind(".", 0, m.start()), ctl.rfind("\n\n", 0, m.start())) + 1
            end = ctl.find(".", m.end())
            sentence = ctl[start: end if end != -1 else len(ctl)]
            if re.search(r"(?i)\bnot\b|\bno such\b|\bnever\b|\bwas deleted\b", sentence):
                continue
            check("OB6-16-DOC-CTL", False,
                  f"CLICK-TO-LAUNCH.md: the new-tab/home page is a shipped extension page, "
                  f"not {bad!r} — the frontend directory was deleted")

    # ----------------------------------------------------------- HISTORY ---
    # The five per-round remediation docs collapse into one register; every
    # disposition id must survive the consolidation.
    for old in ("docs/R4-REMEDIATION.md", "docs/T2-REMEDIATION.md", "docs/T3-REMEDIATION.md",
                "docs/T4-REMEDIATION.md", "docs/T5-REMEDIATION.md"):
        check("OB6-16-DOC-HISTORY", not (ROOT / old).exists(),
              f"{old} still exists; it is consolidated into docs/REMEDIATION-HISTORY.md")
    hist_path = ROOT / "docs/REMEDIATION-HISTORY.md"
    check("OB6-16-DOC-HISTORY", hist_path.exists(),
          "docs/REMEDIATION-HISTORY.md must exist (consolidated remediation register)")
    if hist_path.exists():
        hist = read("docs/REMEDIATION-HISTORY.md")
        expected = (
            [f"R4-{i:02d}" for i in range(1, 13)]
            + [f"T2-{i:02d}" for i in range(1, 25)]
            + [f"T3-{i:02d}" for i in range(1, 23)]
            + [f"OBT4-{i:02d}" for i in range(1, 21)]
            + [f"T5-{i:02d}" for i in range(1, 19)]
        )
        missing = [i for i in expected if i not in hist]
        check("OB6-16-DOC-HISTORY", not missing,
              f"docs/REMEDIATION-HISTORY.md drops {len(missing)} disposition id(s): "
              f"{missing[:12]}{' ...' if len(missing) > 12 else ''}")
        check("OB6-16-DOC-HISTORY", len(expected) == 96,
              f"expected 96 preserved dispositions, computed {len(expected)}")

    # No file anywhere in the repo may still link to the consolidated-away docs.
    for rel in present + ["CLAUDE.md", "CONTRIBUTING.md"]:
        text = read(rel)
        for old in ("R4-REMEDIATION", "T2-REMEDIATION", "T3-REMEDIATION",
                    "T4-REMEDIATION", "T5-REMEDIATION"):
            check("OB6-16-DOC-HISTORY", old not in text,
                  f"{rel}: links to deleted {old}.md — point at docs/REMEDIATION-HISTORY.md")

    # ------------------------------------------------------------ SECTXT ---
    # RFC 9116 contact is a placeholder. Say so in a way a maintainer can grep.
    st_root = read("security.txt")
    st_well = read(".well-known/security.txt")
    check("OB6-16-DOC-SECTXT", st_root == st_well,
          "security.txt and .well-known/security.txt must be byte-identical mirrors")
    for rel, text in (("security.txt", st_root), (".well-known/security.txt", st_well)):
        check("OB6-16-DOC-SECTXT", "TODO-maintainer" in text,
              f"{rel}: the placeholder contact must be marked 'TODO-maintainer' so it is "
              f"greppable and cannot be mistaken for a monitored channel")
        check("OB6-16-DOC-SECTXT", "openbook.browser" in text,
              f"{rel}: placeholder contact was replaced with an invented address — "
              f"a real channel must come from the maintainer, not from this repo")

    # ------------------------------------------------------------ CLAIMS ---
    # Public claims must not exceed the implementation (stream E). Wording that
    # promises network silence, or summarizes an invalid first capture as a
    # result, is a regression; the gap must be listed as an open claim instead.
    for rel in present + ["CHANGELOG.md", "ci/release-pipeline.md"]:
        text = read(rel)
        for needle in ("zero routable flows", "zero routable", "zero outbound connections",
                       "zero unexpected outbound", "stays silent on first run"):
            for block in re.split(r"\n\s*\n", text):
                if needle not in block.lower():
                    continue
                # A paragraph that QUOTES the phrase in order to correct it is the
                # fix this check exists to produce; it must say so explicitly.
                corrected = re.search(r"(?i)\binvalid\b|\bwrong\b|\bmust not be repeated\b|\bnot a [\"']?zero", block)
                check("OB-E-CLAIMS", corrected is not None,
                      f"{rel}: contains {needle!r} without correcting it; the egress contract is "
                      f"'no telemetry and no unattributed connection' (release/egress-policy.json), "
                      f"and the first capture was invalid")
    for rel, needle, why in (
        ("README.md", "release/egress-policy.json",
         "README must point at the typed egress policy that defines approved services"),
        ("README.md", "no plaintext fallback",
         "README must state the DoH-only default has no plaintext fallback (trr.mode 3, Fallback false)"),
        ("README.md", "owner confirmation pending",
         "README must say the DoH-only default is not yet confirmed by the owner"),
        ("README.md", "invalid",
         "README must say the original first egress observation was invalid"),
        ("docs/SECURITY.md", "OWNER-ACCEPTANCE-PENDING",
         "intake expectations are a proposal until the owner accepts them"),
        ("docs/SECURITY.md", "private vulnerability reporting is disabled",
         "the security policy must say there is no private channel today"),
        ("docs/THREAT-MODEL.md", "isAllowedIncognitoAccess",
         "private-window claims need the access API, behavior and traffic"),
        ("docs/PROTECTED-MODE.md", "isAllowedIncognitoAccess",
         "private-window claims need the access API, behavior and traffic"),
        ("tests/acceptance/installed-extension-boundary.md", "isAllowedIncognitoAccess",
         "step 6 must evaluate the access API, not the manifest key alone"),
        ("docs/PROTECTED-MODE.md", "Extension-lifetime boundary",
         "the extension-lifetime boundary must be stated"),
        ("docs/REMEDIATION-HISTORY.md", "invalid",
         "the history must correct the 'zero routable flows' summary"),
        ("docs/ACCEPTANCE.md", "Historical results are not current-pin results",
         "acceptance doc must mark previous-pin results as historical"),
        ("docs/remediation/owner-actions.md", "Private vulnerability reporting",
         "the exact owner decision list for intake"),
    ):
        check("OB-E-CLAIMS", (ROOT / rel).exists() and needle in read(rel),
              f"{rel}: must exist and mention {needle!r} - {why}")
    boundary = read("tests/acceptance/installed-extension-boundary.md")
    check("OB-E-CLAIMS", "absent/`\"not_allowed\"`, private windows run with NO" not in boundary,
          "installed-extension-boundary.md step 6 must not treat an absent incognito key alone as failure")
    claims_path = ROOT / "docs/remediation/open-claims.md"
    check("OB-E-CLAIMS", claims_path.exists(), "docs/remediation/open-claims.md must exist")
    if claims_path.exists():
        claims = claims_path.read_text(encoding="utf-8")
        for n in range(1, 13):
            check("OB-E-CLAIMS", f"| C{n} |" in claims,
                  f"open-claims.md must keep row C{n} (rows close only by code/evidence)")
    # Excluded experiments must not be advertised as shipped features.
    for m in re.finditer(r"(?i)\bprofile encryption\b[^.\n]{0,40}\b(is|are) (available|shipped|enabled)\b", readme):
        check("OB-E-CLAIMS", False, f"README: profile encryption is UNAVAILABLE ({m.group(0)!r})")

    # ------------------------------------------------------------ INTAKE ---
    # Contributor intake (bug form, pull-request template, contributor guide).
    # The form must collect what triage needs, must tell the reporter what to
    # redact, and must not promise a private vulnerability channel: none exists
    # until the owner acts (docs/remediation/owner-actions.md A1-A3).
    form_rel = ".github/ISSUE_TEMPLATE/bug_report.yml"
    form = read(form_rel) if (ROOT / form_rel).is_file() else ""
    check("MAINT-INTAKE", form != "", f"{form_rel} must exist")
    # No PyYAML on a hosted runner: split the form into its `- type:` items.
    items = re.split(r"(?m)^  - type:", form)[1:]
    by_id = {}
    for it in items:
        m = re.search(r"(?m)^    id:\s*(\S+)", it)
        if m:
            by_id[m.group(1)] = it
    for fid_ in ("version", "install_method", "platform", "expected", "observed", "reproduction"):
        it = by_id.get(fid_, "")
        check("MAINT-INTAKE", it != "", f"{form_rel}: field `{fid_}` is missing")
        check("MAINT-INTAKE", re.search(r"(?m)^      required:\s*true\s*$", it) is not None,
              f"{form_rel}: field `{fid_}` must be required")
    check("MAINT-INTAKE", "redact" in form.lower(),
          f"{form_rel} must tell the reporter how to redact before pasting")
    check("MAINT-INTAKE", "docs/SECURITY.md" in form,
          f"{form_rel} must send security reports to the policy in docs/SECURITY.md")
    intake_files = [form_rel, ".github/PULL_REQUEST_TEMPLATE.md",
                    ".github/ISSUE_TEMPLATE/config.yml", "CONTRIBUTING.md"]
    for rel in intake_files:
        text = read(rel) if (ROOT / rel).is_file() else ""
        check("MAINT-INTAKE", text != "", f"{rel} must exist")
        for needle in ("private channel", "privately via", "security@"):
            check("MAINT-INTAKE", needle not in text,
                  f"{rel}: contains {needle!r}; no monitored private reporting channel exists, "
                  f"so intake text may only point at docs/SECURITY.md")
    contributing = read("CONTRIBUTING.md")
    check("MAINT-INTAKE", "build/scripts/release-gate.sh" in contributing,
          "CONTRIBUTING.md must name the local pre-pull-request command")
    for stale in ("No network is required for any offline gate",
                  "on every push and pull request"):
        check("MAINT-INTAKE", stale not in contributing,
              f"CONTRIBUTING.md: {stale!r} is false (three npm ci installs need the registry; "
              f"clippy runs only in the path-filtered experimental workflow)")
    # Every document in docs/ is registered in the documentation index.
    index = read("docs/README.md")
    for doc in sorted((ROOT / "docs").glob("*.md")):
        if doc.name == "README.md":
            continue
        check("MAINT-INDEX", f"]({doc.name})" in index,
              f"docs/README.md does not list docs/{doc.name}")

    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} documentation-consistency checks",
              file=sys.stderr)
        return 1
    print(f"OK: documentation consistent with code, scope manifest and filesystem "
          f"({CHECKS} checks; pin={pin}, version={version}, extension_dir={ext_dir}).")
    return 0


if __name__ == "__main__":
    args = sys.argv[1:]
    if "--only" in args:
        ONLY = args[args.index("--only") + 1]
    sys.exit(main())
