#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""The manual hosted-runner build-and-accept workflow and its helpers (ADR-0059).

``.github/workflows/hosted-candidate-acceptance.yml`` is a multi-hour job on a
hosted runner that signs with a throwaway key. It must be impossible to start by
accident, hold nothing worth stealing, publish nothing, drive the repository's
own scripts in the repository's own order, and never report an unfinished run as
green. Each rule below is checked on the real workflow text and then again on a
MUTATED copy that breaks exactly that rule (the style of
tests/release/test_workflow_hardening.py): a rule no mutation can trip is not a
rule.

The helpers are run for real:

  * ci/acceptance-summary.py on reports in candidate-acceptance.sh's format: the
    gate list is promotion's own derivation, and a required gate with no row is
    shown BLOCKED, never left out;
  * ci/disposable-signing-key.sh (needs gpg; without it this part is a SKIP on a
    developer machine and a FAILURE under OPENBOOK_REQUIRE_TOOLS=1);
  * ci/ipv6-preflight.sh with no docker on PATH: never exit 0.

Nothing here runs the workflow. It has never run; see ADR-0059.

Run: python3 tests/release/test_hosted_acceptance.py
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WF_PATH = ".github/workflows/hosted-candidate-acceptance.yml"
ADR = "ADR-0059"
REQUIRE_TOOLS = os.environ.get("OPENBOOK_REQUIRE_TOOLS") == "1"
checks = 0
failures: list[str] = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        failures.append(msg)


def read(rel: str) -> str:
    p = ROOT / rel
    return p.read_text(encoding="utf-8") if p.is_file() else ""


def code(text: str) -> str:
    """The file with its comment-only lines blanked: a comment executes nothing."""
    return "\n".join("" if l.lstrip().startswith("#") else l for l in text.splitlines()) + "\n"


def known_pins() -> set:
    pins = set()
    for wf in ("ci.yml", "release.yml", "experimental.yml"):
        pins.update(re.findall(r"uses:\s*([^\s@]+)@([0-9a-f]{40})", read(f".github/workflows/{wf}")))
    return pins


#: The repository's scripts, in the order the job must reach them.
ORDER = [
    "sudo ci/ipv6-preflight.sh",
    "python3 tests/leak/netns_egress_observer.py --negative-control-only",
    "build/scripts/fetch-verify-upstream.sh --dest",
    "build/scripts/apply-patches.sh --source",
    "build/scripts/build.sh --source",
    "ci/disposable-signing-key.sh --gnupg-home",
    "build/scripts/sign.sh --target",
    "build/scripts/package.sh --source",
    "build/scripts/candidate-acceptance.sh \\\n",
    "python3 ci/acceptance-summary.py",
    "uses: actions/upload-artifact@",
    'exit "$ACCEPT_RC"',
]

ACCEPT_ARGS = ("--candidate", "--descriptor", "--package-seal", "--build-provenance",
               "--approved-key", "--approved-keyring", "--out")


def invocation(c: str, needle: str) -> str:
    """The whole command starting at `needle`, following backslash continuations; '' if absent."""
    i = c.find(needle)
    if i == -1:
        return ""
    lines = c[i:].split("\n")
    out = []
    for line in lines:
        out.append(line)
        if not line.rstrip().endswith("\\"):
            break
    return "\n".join(out)


def problems(raw: str, pins: set) -> list:
    out = []
    c = code(raw)

    # -- how it starts ------------------------------------------------------
    m = re.search(r"^on:\n((?:(?:[ \t].*)?\n)+)", c, re.MULTILINE)
    triggers = re.findall(r"^  ([A-Za-z_]+):", m.group(1), re.MULTILINE) if m else []
    if triggers != ["workflow_dispatch"]:
        out.append(f"trigger: the only trigger may be workflow_dispatch (found {triggers})")
    if not re.search(r"build_without_ipv6:\n(?:[ \t]+.*\n)*?[ \t]+default: false[ \t]*\n", c):
        out.append("input: build_without_ipv6 must exist and default to false")
    if re.search(r"^\s*(schedule|push|pull_request|pull_request_target|workflow_run):", c, re.MULTILINE):
        out.append("trigger: no schedule, push, pull_request or workflow_run may start a full build")

    # -- what it holds ------------------------------------------------------
    perms = re.findall(r"^( *)permissions:(.*)\n((?:\1 +.*\n)*)", c, re.MULTILINE)
    body = [l.strip() for l in (perms[0][2].splitlines() if perms else []) if l.strip()]
    if len(perms) != 1 or perms[0][0] != "" or perms[0][1].strip() or body != ["contents: read"]:
        out.append("token: exactly one permissions block, top level, exactly `contents: read`")
    if re.search(r":\s*write\b", c) or "write-all" in c:
        out.append("token: nothing may be granted write")
    secrets = re.findall(r"secrets\.([A-Za-z0-9_]+)", c)
    if secrets not in ([], ["OPENBOOK_UPSTREAM_GPG_KEYRING_B64"]):
        out.append(f"secrets: at most one reference, to the public Mozilla keyring secret (found {secrets})")
    if re.search(r"github\.token|GITHUB_TOKEN|GH_TOKEN|secrets\s*:\s*inherit|toJSON\(\s*secrets", c):
        out.append("secrets: no token may be referenced and secrets may not be passed wholesale")

    # -- actions ------------------------------------------------------------
    uses = re.findall(r"^\s*(?:- )?uses:\s*(\S+)(.*)$", c, re.MULTILINE)
    if len(uses) < 2:
        out.append("actions: expected at least a checkout and an artifact upload")
    for ref, rest in uses:
        m = re.fullmatch(r"([^\s@]+)@([0-9a-f]{40})", ref)
        if m is None:
            out.append(f"actions: `uses: {ref}` is not pinned to a full commit SHA")
        elif (m.group(1), m.group(2)) not in pins:
            out.append(f"actions: {ref} is not an action+SHA the other workflows already pin")
        if "#" not in rest:
            out.append(f"actions: `uses: {ref}` has no version comment")
    for m in re.finditer(r"uses:\s*actions/checkout@\S+[^\n]*\n((?:\s{8,}.*\n)*)", c):
        if "persist-credentials: false" not in m.group(1):
            out.append("checkout: keeps the token (persist-credentials is not false)")
    if "uses: actions/checkout@" not in c:
        out.append("checkout: missing")

    # -- the job ------------------------------------------------------------
    jobs = re.findall(r"^  ([A-Za-z0-9_-]+):\s*\n((?:(?:    .*)?\n)+)", c.split("\njobs:\n", 1)[-1], re.MULTILINE) \
        if "\njobs:\n" in c else []
    if len(jobs) != 1:
        out.append(f"job: exactly one job expected (found {[j[0] for j in jobs]})")
    for name, job in jobs:
        head = job.split("    steps:")[0]
        t = re.search(r"^    timeout-minutes: *(\d+)\s*$", head, re.MULTILINE)
        if t is None or not 0 < int(t.group(1)) <= 360:
            out.append(f"job {name}: needs timeout-minutes within the hosted limit (360)")
        if re.search(r"^    runs-on: *ubuntu-[0-9]+\.[0-9]+\s*$", head, re.MULTILINE) is None:
            out.append(f"job {name}: must run on a STANDARD hosted Ubuntu runner with a fixed version "
                       "(no larger, self-hosted or floating label)")
        if re.search(r'^      OPENBOOK_REQUIRE_TOOLS: "1"\s*$', head, re.MULTILINE) is None:
            out.append(f"job {name}: must set OPENBOOK_REQUIRE_TOOLS=1 (a missing tool fails, never skips)")
    if "continue-on-error" in c:
        out.append("status: no step may be continue-on-error")
    if re.search(r"\|\|\s*(true|:)(\s|$)", c):
        out.append("status: no step may swallow an exit status with `|| true`")

    # -- publishes nothing ---------------------------------------------------
    if re.search(r"gh release|git tag|git push|softprops|action-gh-release|create-release|upload-release|"
                 r"gh api|make-apt-repo|promote\.sh|promote_candidate", c):
        out.append("publish: must never create a release or a tag, push, promote or publish a repository")
    ups = list(re.finditer(r"^( *)(?:- )?(?:name: [^\n]*\n\1 +)?(?:if: ([^\n]*)\n\1 +)?uses: actions/upload-artifact@[^\n]*\n"
                           r"((?:\1 {2,}.*\n)*)", c, re.MULTILINE))
    if len(ups) != 1 or c.count("uses: actions/upload-artifact@") != 1:
        out.append("upload: exactly one artifact upload")
    else:
        u = ups[0]
        ret = re.search(r"retention-days: *(\d+)", u.group(3))
        if ret is None or int(ret.group(1)) > 14:
            out.append("upload: needs a short retention-days (<= 14)")
        if "always()" not in (u.group(2) or ""):
            out.append("upload: the evidence upload must run with `if: always()`")
        if not re.search(r"path: \$\{\{ runner\.temp \}\}/hosted-candidate-out\s*$", u.group(3), re.MULTILINE):
            out.append("upload: the only uploaded path is the run's output directory")
    if re.search(r'\bcp\b[^\n]*"\$(?:archive|CANDIDATE)"', c):
        out.append("upload: the candidate archive itself must not be copied into the uploaded directory")

    # -- the repository's scripts, in order ----------------------------------
    at = [c.find(s) for s in ORDER]
    if any(a == -1 for a in at) or at != sorted(at):
        missing = [s for s, a in zip(ORDER, at) if a == -1]
        out.append(f"order: the job must reach, in this order, {ORDER} (missing {missing}, positions {at})")
    pre = re.search(r"ci/ipv6-preflight\.sh[^\n]*", c)
    if pre is None or "--configure" not in pre.group(0):
        out.append("preflight: ci/ipv6-preflight.sh must run with --configure")
    stops = re.findall(r'if \[ "\$BUILD_WITHOUT_IPV6" = "true" \]; then\n[^\n]*::warning::[^\n]*\n(?:[^\n]*\n)?[ \t]*else\n'
                       r'[^\n]*::error::[^\n]*\n[ \t]*exit 1\n', c)
    if len(stops) != 2 or c.count("BUILD_WITHOUT_IPV6: ${{ inputs.build_without_ipv6 }}") != 2:
        out.append("preflight: without build_without_ipv6 a failed IPv6 preflight AND a failed capture self-test "
                   "must each stop the job before the build")
    if c.count("OPENBOOK_BUILD_MODE: release") < 2:
        out.append("chain: apply-patches.sh and build.sh must run in release mode (OPENBOOK_BUILD_MODE: release)")
    for script in ("apply-patches.sh", "build.sh"):
        if "--upstream-record" not in invocation(c, f"build/scripts/{script} --source"):
            out.append(f"chain: {script} must be given the verified-upstream record (--upstream-record)")
    if "--patch-record" not in invocation(c, "build/scripts/build.sh --source"):
        out.append("chain: build.sh must be given the patch record (--patch-record)")
    if re.search(r"--skip-config-install|--skip-xpi-staging|--allow-key-rotation|--allow-key-pin-override|"
                 r"--allow-empty|--reuse-existing|OPENBOOK_EXPECTED_KEY_FPRS|--dev-override-inputs", c):
        out.append("chain: no development or override switch of the build scripts may be used")
    pkg = invocation(c, "build/scripts/package.sh --source")
    if not pkg or "--dev" in pkg or re.search(r"--purpose +dev", c):
        out.append("chain: package.sh must run in release mode (no --dev) and no dev signature may be made")
    acc = invocation(c, "build/scripts/candidate-acceptance.sh \\\n")
    for arg in ACCEPT_ARGS:
        if arg + " " not in acc:
            out.append(f"acceptance: candidate-acceptance.sh must be called with {arg}")
    if re.search(r"sudo[^\n]*candidate-acceptance\.sh", c):
        out.append("acceptance: must run as the ordinary runner user, not under sudo")
    step = c[c.find("Installed-candidate acceptance (build/scripts/candidate-acceptance.sh)"):].split("\n      - name:", 1)[0]
    if 'OPENBOOK_ACCEPTANCE_SUDO: "1"' not in step.split("run:")[0]:
        out.append('acceptance: the step must set OPENBOOK_ACCEPTANCE_SUDO: "1", or the extension harnesses '
                   "(which need root) are BLOCKED on every run (ADR-0060)")

    # -- the key ------------------------------------------------------------
    if "DISPOSABLE" not in c or "NOT PROMOTABLE" not in c:
        out.append("key: the summary must say DISPOSABLE and NOT PROMOTABLE")
    if re.search(r"OPENBOOK_GPG_KEY_ID=(?!\$fpr\b)", c) or re.search(r"OPENBOOK_PROVENANCE_PUBKEY=(?!\$fpr\b)", c):
        out.append("key: the signing and approved key may only be the fingerprint the job just generated")
    if re.search(r"gpg[^\n]*--import(?![^\n]*mozilla-key)", c) or "--recv-keys" in c:
        out.append("key: no signing key may be imported into the job")

    # -- the result ---------------------------------------------------------
    tail = c[c.find("Job status follows the acceptance exit status"):] if "Job status follows" in c else ""
    if not tail or "always()" not in tail.split("run:")[0]:
        out.append("status: the final status step must run with `if: always()`")
    if 'if [ -z "${ACCEPT_RC:-}" ]; then' not in tail or not re.search(r'ACCEPT_RC:-\}" \]; then\n[^\n]*::error::[^\n]*\n\s*exit 1\n', tail):
        out.append("status: a run in which acceptance never started must fail")
    if 'if [ "$ACCEPT_RC" -ne 0 ]; then exit "$ACCEPT_RC"; fi' not in tail:
        out.append("status: the job must end with candidate-acceptance.sh's own non-zero exit status")
    if not re.search(r'^\s*77\)', tail, re.MULTILINE):
        out.append("status: exit 77 (BLOCKED) must be named as not a pass")
    if "hosted-run.json" not in tail or not re.search(r'if \[ -n "\$unmet" \]; then\n[^\n]*\n\s*exit 77\n', tail):
        out.append("status: exit 0 must still fail (77) when a required gate has no PASS row")
    summ = c[c.find("ci/acceptance-summary.py") - 3000:c.find("ci/acceptance-summary.py")]
    if "if: ${{ always() }}" not in summ.split("- name:")[-1]:
        out.append("summary: the summary step must run with `if: always()`")
    if ADR not in raw:
        out.append(f"docs: the workflow must cite {ADR}")
    return out


# --------------------------------------------------------------------------
def test_workflow() -> None:
    raw = read(WF_PATH)
    check(raw != "", f"{WF_PATH} exists")
    if not raw:
        return
    pins = known_pins()
    p = problems(raw, pins)
    check(p == [], f"the workflow satisfies every rule ({p})")

    def mutated(label: str, fn, expect: str) -> None:
        text = fn(raw)
        if text == raw:
            check(False, f"mutation '{label}' did not change the workflow (the test is stale)")
            return
        got = problems(text, pins)
        check(any(expect in g for g in got), f"{label} is detected ({[g for g in got if expect in g][:1] or got[:1]})")

    def rep(a: str, b: str, count: int = 1):
        return lambda t: t.replace(a, b, count)

    mutated("a schedule trigger", rep("on:\n  workflow_dispatch:", 'on:\n  schedule:\n    - cron: "0 3 * * 1"\n  workflow_dispatch:'), "trigger:")
    mutated("a pull_request trigger", rep("on:\n  workflow_dispatch:", "on:\n  pull_request:\n  workflow_dispatch:"), "trigger:")
    mutated("build_without_ipv6 defaulting to true", rep("        default: false", "        default: true"), "input:")
    mutated("a write token", rep("permissions:\n  contents: read", "permissions:\n  contents: write"), "token:")
    mutated("an extra permission", rep("permissions:\n  contents: read", "permissions:\n  contents: read\n  actions: read"), "token:")
    mutated("a job-level permissions block", rep("    timeout-minutes: 300\n", "    timeout-minutes: 300\n    permissions:\n      contents: write\n"), "token:")
    mutated("another secret", rep("secrets.OPENBOOK_UPSTREAM_GPG_KEYRING_B64", "secrets.OPENBOOK_RELEASE_GPG_KEY"), "secrets:")
    mutated("a second secret reference", rep("        env:\n          BUILD_WITHOUT_IPV6:", "        env:\n          K: ${{ secrets.SIGNING_KEY }}\n          BUILD_WITHOUT_IPV6:"), "secrets:")
    mutated("the workflow token", rep('echo "STAGE=IPv6 preflight"', 'echo "${{ github.token }}"; echo "STAGE=IPv6 preflight"'), "secrets:")
    mutated("an action on a tag", rep("actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a", "actions/upload-artifact@v7"), "not pinned")
    mutated("an action SHA nothing else pins", rep("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/checkout@" + "a" * 40), "already pin")
    mutated("a new third-party action", rep("      - uses: actions/setup-node@", "      - uses: someone/free-disk-space@" + "b" * 40 + " # v1\n      - uses: actions/setup-node@"), "already pin")
    mutated("a pin without a version comment", rep("3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1", "3d3c42e5aac5ba805825da76410c181273ba90b1"), "version comment")
    mutated("a checkout that keeps the token", rep("persist-credentials: false", "persist-credentials: true"), "checkout:")
    mutated("no job timeout", rep("    timeout-minutes: 300\n", ""), "timeout-minutes")
    mutated("a timeout beyond the hosted limit", rep("    timeout-minutes: 300\n", "    timeout-minutes: 900\n"), "timeout-minutes")
    mutated("a larger runner", rep("runs-on: ubuntu-24.04", "runs-on: ubuntu-24.04-16core"), "STANDARD")
    mutated("a self-hosted runner", rep("runs-on: ubuntu-24.04", "runs-on: [self-hosted, linux]"), "STANDARD")
    mutated("tools allowed to be missing", rep('      OPENBOOK_REQUIRE_TOOLS: "1"\n', ""), "OPENBOOK_REQUIRE_TOOLS")
    mutated("a step allowed to fail", rep("        timeout-minutes: 60\n", "        timeout-minutes: 60\n        continue-on-error: true\n"), "continue-on-error")
    mutated("a swallowed exit status", rep('| tee "$WORK/logs/package.log"', '| tee "$WORK/logs/package.log" || true'), "swallow")
    mutated("a release created", rep('echo "STAGE=after acceptance"', 'gh release create v0 "$CANDIDATE"; echo "STAGE=after acceptance"'), "publish:")
    mutated("promotion attempted", rep('echo "STAGE=after acceptance"', 'build/scripts/promote.sh --candidate "$CANDIDATE"; echo "STAGE=after acceptance"'), "publish:")
    mutated("a second upload", lambda t: t + "      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1\n        with:\n          name: candidate\n          path: /mnt\n          retention-days: 1\n", "upload:")
    mutated("a long retention", rep("retention-days: 7", "retention-days: 90"), "retention")
    mutated("an upload skipped on failure", lambda t: re.sub(r"(report, logs and capture[^\n]*\n)        if: \$\{\{ always\(\) \}\}\n", r"\1", t), "upload:")
    mutated("the work directory uploaded", rep("path: ${{ runner.temp }}/hosted-candidate-out", "path: ${{ runner.temp }}"), "upload:")
    mutated("the candidate archive uploaded", rep('cp -- "$manifest"', 'cp -- "$archive" "$manifest"'), "candidate archive")
    mutated("the build before the preflight", lambda t: (lambda a, b: t.replace(a, "").replace(b, a + b) if a and b else t)(
        _step(t, "Build (build/scripts/build.sh"), _step(t, "IPv6 preflight (kernel")), "order:")
    mutated("no capture self-test before the build", rep("tests/leak/netns_egress_observer.py --negative-control-only", "tests/leak/netns_egress_observer.py --help"), "order:")
    mutated("no upstream verification", rep("build/scripts/fetch-verify-upstream.sh --dest", "true --dest"), "order:")
    mutated("acceptance replaced", rep("          build/scripts/candidate-acceptance.sh \\\n", "          true \\\n"), "order:")
    mutated("a preflight that cannot configure Docker", rep("ci/ipv6-preflight.sh --configure", "ci/ipv6-preflight.sh"), "--configure")
    mutated("a failed preflight that does not stop the job", lambda t: t.replace(
        'Re-run with build_without_ipv6 to build anyway."\n              exit 1\n', 'Re-run with build_without_ipv6 to build anyway."\n', 1), "preflight:")
    mutated("a failed capture self-test that does not stop the job", lambda t: t.replace(
        'Re-run with build_without_ipv6 to build anyway."\n                exit 1\n', 'Re-run with build_without_ipv6 to build anyway."\n', 1), "preflight:")
    mutated("the override wired to something else", rep("BUILD_WITHOUT_IPV6: ${{ inputs.build_without_ipv6 }}", 'BUILD_WITHOUT_IPV6: "true"'), "preflight:")
    mutated("a non-release build", rep("        env:\n          OPENBOOK_BUILD_MODE: release\n        run: |\n          echo \"STAGE=building", "        run: |\n          echo \"STAGE=building"), "release mode")
    mutated("a build without the upstream record", rep('--target linux-x64 \\\n            --upstream-record "$UPSTREAM_RECORD" --patch-record', "--target linux-x64 \\\n            --patch-record"), "build.sh must be given the verified-upstream record")
    mutated("a build without the patch record", rep('--upstream-record "$UPSTREAM_RECORD" --patch-record "$PATCH_RECORD" 2>&1 | tee "$WORK/logs/build.log"', '--upstream-record "$UPSTREAM_RECORD" 2>&1 | tee "$WORK/logs/build.log"'), "patch record")
    mutated("a signer pin override", rep("build/scripts/fetch-verify-upstream.sh --dest", "build/scripts/fetch-verify-upstream.sh --allow-key-rotation --dest"), "override switch")
    mutated("a build without the settings layer", rep("build/scripts/build.sh --source \"$SRC\" --target linux-x64", "build/scripts/build.sh --skip-config-install --source \"$SRC\" --target linux-x64"), "override switch")
    mutated("a dev package", rep("--target linux-x64 --format tar.xz", "--target linux-x64 --format tar.xz --dev"), "package.sh must run in release mode")
    mutated("acceptance without the package seal", rep('            --package-seal "${CANDIDATE}.packageseal.json" \\\n', ""), "--package-seal")
    mutated("acceptance without the approved key", rep('            --approved-key "$OPENBOOK_PROVENANCE_PUBKEY" \\\n', ""), "--approved-key")
    mutated("acceptance as root", rep("          build/scripts/candidate-acceptance.sh \\\n", "          sudo -H build/scripts/candidate-acceptance.sh \\\n"), "sudo")
    mutated("acceptance without the root the extension harnesses need", rep('          OPENBOOK_ACCEPTANCE_SUDO: "1"\n', ""), "OPENBOOK_ACCEPTANCE_SUDO")
    mutated("a summary that does not say NOT PROMOTABLE", lambda t: t.replace("NOT PROMOTABLE", "not for release"), "NOT PROMOTABLE")
    mutated("a signing key from elsewhere", rep('echo "OPENBOOK_GPG_KEY_ID=$fpr"', 'echo "OPENBOOK_GPG_KEY_ID=$RELEASE_KEY"'), "key:")
    mutated("an imported signing key", rep('echo "STAGE=generating the disposable signing key"', 'gpg --batch --import "$HOME/release.key"; echo "STAGE=generating the disposable signing key"'), "imported")
    mutated("a final step skipped on failure", lambda t: re.sub(r"(Job status follows the acceptance exit status\n)        if: \$\{\{ always\(\) \}\}\n", r"\1", t), "final status step")
    mutated("a run without acceptance reported green", lambda t: t.replace(
        'Every acceptance gate is BLOCKED for this run."\n            exit 1\n', 'Every acceptance gate is BLOCKED for this run."\n', 1), "never started")
    mutated("a job that ignores the acceptance status", rep('if [ "$ACCEPT_RC" -ne 0 ]; then exit "$ACCEPT_RC"; fi', 'if [ "$ACCEPT_RC" -eq 1 ]; then exit "$ACCEPT_RC"; fi'), "own non-zero exit status")
    mutated("the old exit-code table", rep("            77) echo", "            4) echo"), "exit 77")
    mutated("green with an unrecorded required gate", rep("Not a pass (exit 77).\"\n            exit 77\n", "Not a pass (exit 77).\"\n"), "no PASS row")
    mutated("a summary skipped on failure", lambda t: re.sub(r"(Summary \(every required gate, with its status\)\n)        if: \$\{\{ always\(\) \}\}\n", r"\1", t), "summary:")
    mutated("no ADR citation", lambda t: t.replace(ADR, "ADR-0000"), "docs:")

    # the other workflow-wide rules reach this file too
    for helper in ("ci/ipv6-preflight.sh", "ci/disposable-signing-key.sh", "ci/acceptance-summary.py"):
        hp = ROOT / helper
        check(hp.is_file() and (hp.stat().st_mode & 0o111) != 0, f"{helper} exists and is executable")
    check(f"## {ADR} " in read("docs/DECISIONS.md"), f"{ADR} is recorded in docs/DECISIONS.md")
    acc = read("docs/ACCEPTANCE.md")
    check("hosted-candidate-acceptance.yml" in acc and "has not been run" in acc,
          "docs/ACCEPTANCE.md says how to run the hosted workflow and that it has not been run")
    check("WF_HOSTED" in read("tests/release/test_ci_workflows.py") or WF_PATH in read("tests/release/test_ci_workflows.py"),
          "tests/release/test_ci_workflows.py applies its pin rules to the hosted workflow")


def _step(text: str, name_prefix: str) -> str:
    """The whole `- name: <prefix>...` step, or '' when it is not there."""
    m = re.search(rf"^      - name: {re.escape(name_prefix)}[^\n]*\n(?:(?:        .*)?\n)*", text, re.MULTILINE)
    return m.group(0) if m else ""


# --------------------------------------------------------------------------
SUMMARY = ROOT / "ci" / "acceptance-summary.py"
SHA = "ab" * 32
#: The seven rows candidate-acceptance.sh records (its section 2 to 7).
RECORDED = [
    ("release-permissions-invariant", "PASS", "fixture-integration"),
    ("package-identity-and-seal", "PASS", "fixture-integration"),
    ("installed-candidate-launch", "PASS", "installed-candidate"),
    ("runtime-hardening-effective", "PASS", "installed-candidate"),
    ("installed-extension-activation", "PASS", "installed-candidate"),
    ("independent-egress-capture", "BLOCKED", "installed-candidate"),
    ("signed-update-n-to-n1", "BLOCKED", "installed-candidate"),
]


def make_report(tmp: Path, rows=RECORDED, *, verdicts: dict | None = None) -> Path:
    """A report in the shape candidate-acceptance.sh writes (schema_version 1)."""
    logs = tmp / "openbook.tar.xz.acceptance-logs"
    (logs / "egress-evidence").mkdir(parents=True, exist_ok=True)
    if verdicts is not None:
        (logs / "egress-evidence" / "verdicts.json").write_text(json.dumps(verdicts), encoding="utf-8")
    gates = []
    for gid, status, kind in rows:
        g = {"id": gid, "status": status, "kind": kind, "exit_code": 0 if status == "PASS" else 77,
             "log": str(logs / (gid + ".log")), "command": f"cmd for {gid} | with a pipe", "candidate_sha256": SHA}
        if gid == "independent-egress-capture":
            g["log"] = str(logs / "egress.log")
            g.update({"scenarios_run": ["first-run"], "scenarios_not_run": ["proxy-failure", "webrtc"]})
        gates.append(g)
    doc = {"manifest_kind": "openbook-candidate-acceptance", "schema_version": 1,
           "candidate": {"archive": "openbook.tar.xz", "sha256": SHA}, "source_revision": "c" * 40,
           "generated_utc": "2026-12-12T00:00:00Z", "note": "n", "gates": gates}
    p = tmp / "acceptance.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    return p


def run_summary(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SUMMARY), *args], capture_output=True, text=True, timeout=120)


def table(md: str) -> dict:
    rows = {}
    for line in md.splitlines():
        m = re.match(r"^\| `([^`]+)` \| \*\*([^*]+)\*\* \| (.*) \|$", line)
        if m:
            rows[m.group(1)] = (m.group(2), m.group(3))
    return rows


def test_summary() -> None:
    sys.path.insert(0, str(ROOT / "build" / "scripts"))
    import promote_candidate
    mandatory = json.loads(read("release/mandatory-gates.json"))
    scope = json.loads(read("release/scope-manifest.json"))
    required = promote_candidate.required_gate_ids(mandatory, scope)
    check(len(required) >= 8 and "signed-update-n-to-n1" in required, f"promotion's derived gate set is non-trivial ({len(required)})")
    recorded_ids = {r[0] for r in RECORDED}
    unrecorded = [g for g in required if g not in recorded_ids
                  and "installed-candidate" in (mandatory["gates"].get(g) or {}).get("allowed_kinds", [])]

    with tempfile.TemporaryDirectory(prefix="ob-hosted-") as td:
        tmp = Path(td)
        # 1. a report in candidate-acceptance.sh's shape
        verdicts = {"verdict": "BLOCKED", "reason": "partial",
                    "scenarios": {"negative-control": {"verdict": "PASS", "blind_to": [], "warnings": ["weak | pipe"]}}}
        rep = make_report(tmp, verdicts=verdicts)
        ctx = tmp / "hosted-run.json"
        cp = run_summary("--report", str(rep), "--acceptance-exit", "77", "--key-fingerprint", "F" * 40,
                         "--ipv6-preflight", "available", "--context-out", str(ctx))
        check(cp.returncode == 0, f"summary of a real-shaped report exits 0 ({cp.stderr.strip()[-200:]})")
        rows = table(cp.stdout)
        check(set(required) <= set(rows), f"every gate promotion requires is listed (missing {sorted(set(required) - set(rows))})")
        check(all(rows.get(g, ("", ""))[0] == s for g, s, _ in RECORDED), "a recorded gate is shown with the report's own status")
        check(all(rows.get(g, ("", ""))[0] == "BLOCKED" and "no row" in rows[g][1] for g in unrecorded),
              f"a required gate the report has no row for is BLOCKED with the reason ({unrecorded})")
        check(rows.get("component-gates", ("", ""))[0] == "NOT PRODUCED HERE", "component-gates is stated as not produced by acceptance")
        check("PASS" not in {rows[g][0] for g in unrecorded} and all(rows[g][0] != "PASS" for g in rows if g not in recorded_ids),
              "nothing the report did not record is shown PASS")
        check("**77** (BLOCKED" in cp.stdout, "exit 77 is explained as BLOCKED, not a pass")
        check("NOT promotable" in cp.stdout and "DISPOSABLE" in cp.stdout, "the summary says DISPOSABLE and NOT promotable")
        check("Negative control: **PASS**" in cp.stdout and "weak \\| pipe" in cp.stdout,
              "the negative control's verdict and warnings come from the kept capture, with table characters escaped")
        check("`proxy-failure`, `webrtc`" in cp.stdout, "the scenarios the observer did not run are listed")
        check(all(f"`{g}`" in cp.stdout.split("Not recorded by it")[-1] for g in unrecorded) if unrecorded else True,
              "the summary says which required gates the exit status does not cover")
        d = json.loads(ctx.read_text(encoding="utf-8"))
        check(d.get("promotable") is False and d["signing_key"]["disposable"] is True and d["signing_key"]["fingerprint"] == "F" * 40,
              "hosted-run.json states promotable=false and the disposable key")
        got = {g["id"]: (g["status"], g["recorded_by_acceptance"]) for g in d["acceptance"]["gates"]}
        check(all(got.get(g) == ("BLOCKED", False) for g in unrecorded) and set(required) <= set(got),
              "hosted-run.json lists every required gate and marks the unrecorded ones BLOCKED")

        # 2. the final workflow step's question: is anything required not PASS?
        allpass = make_report(tmp, [(g, "PASS", k) for g, _, k in RECORDED])
        cp = run_summary("--report", str(allpass), "--acceptance-exit", "0", "--context-out", str(ctx))
        d = json.loads(ctx.read_text(encoding="utf-8"))
        unmet = [g["id"] for g in d["acceptance"]["gates"] if g["status"] not in ("PASS", "NOT PRODUCED HERE")]
        check(sorted(unmet) == sorted(unrecorded),
              f"with every recorded gate PASS, the unmet list is exactly the required gates with no row ({unmet})")

        # 3. no report at all: every acceptance gate BLOCKED with the stage
        cp = run_summary("--report", str(tmp / "absent.json"), "--stopped-at", "the run stopped at: IPv6 preflight",
                         "--context-out", str(ctx))
        rows = table(cp.stdout)
        acc_gates = [g for g in required if g != "component-gates"]
        check(cp.returncode == 0 and all(rows.get(g, ("", ""))[0] == "BLOCKED" and "IPv6 preflight" in rows[g][1] for g in acc_gates),
              "with no report every acceptance gate is BLOCKED and names the stage that stopped the run")
        check("did not run" in cp.stdout and json.loads(ctx.read_text())["acceptance"]["report_present"] is False,
              "with no report the summary says acceptance did not run")

        # 4. a report that is not one
        bad = tmp / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        cp = run_summary("--report", str(bad))
        check(cp.returncode == 0 and all(v[0] in ("BLOCKED", "NOT PRODUCED HERE") for v in table(cp.stdout).values()),
              "an unreadable report is treated as no report (all BLOCKED), not as an empty pass")

        # 5. an extra gate in the report is still shown; a FAIL stays a FAIL
        extra = make_report(tmp, RECORDED[:5] + [("independent-egress-capture", "FAIL", "installed-candidate"),
                                                 ("signed-update-n-to-n1", "BLOCKED", "installed-candidate"),
                                                 ("some-new-gate", "FAIL", "installed-candidate")])
        rows = table(run_summary("--report", str(extra), "--acceptance-exit", "1").stdout)
        check(rows.get("some-new-gate", ("", ""))[0] == "FAIL" and rows["independent-egress-capture"][0] == "FAIL",
              "a FAIL is shown as FAIL, and a recorded gate outside the required set is not dropped")

        # 6. the gate set is DERIVED: a scope component with a new acceptance gate appears
        scope2 = json.loads(json.dumps(scope))
        inc = scope2["preview"]["components"]["included"]
        key = next((k for c in inc for k in c if k == "acceptance_gates"), None)
        derived_before = set(promote_candidate.required_gate_ids(mandatory, scope))
        if key:
            next(c for c in inc if key in c)[key].append("a-derived-gate")
        if "a-derived-gate" in set(promote_candidate.required_gate_ids(mandatory, scope2)) - derived_before:
            sp = tmp / "scope.json"
            sp.write_text(json.dumps(scope2), encoding="utf-8")
            rows = table(run_summary("--report", str(rep), "--scope-manifest", str(sp)).stdout)
            check(rows.get("a-derived-gate", ("", ""))[0] == "BLOCKED",
                  "a gate that only the scope manifest requires is listed (the set is derived, not hardcoded)")
        else:
            check(False, "could not construct a scope manifest that adds a derived gate (the test is stale)")

        # 7. no policy: refuse rather than print a summary that could omit a gate
        cp = run_summary("--report", str(rep), "--mandatory", str(tmp / "nope.json"))
        check(cp.returncode == 3 and "| Gate |" not in cp.stdout, "an unreadable gate policy is refused (exit 3), no partial table")
        empty = tmp / "empty.json"
        empty.write_text('{"gates": {}}', encoding="utf-8")
        check(run_summary("--report", str(rep), "--mandatory", str(empty)).returncode == 3, "an empty gate policy is refused (exit 3)")


def test_disposable_key() -> None:
    script = ROOT / "ci" / "disposable-signing-key.sh"
    cp = subprocess.run(["bash", str(script)], capture_output=True, text=True)
    check(cp.returncode == 2, "disposable-signing-key.sh without arguments is a usage error (2)")
    if not shutil.which("gpg"):
        if REQUIRE_TOOLS:
            check(False, "gpg is not installed (OPENBOOK_REQUIRE_TOOLS=1: a missing tool is a failure, not a skip)")
        else:
            print("  SKIP: gpg is not installed; the key generation was NOT exercised")
        return
    with tempfile.TemporaryDirectory(prefix="ob-key-") as td:
        home, ring = Path(td) / "gnupg", Path(td) / "ring.gpg"
        env = dict(os.environ, GNUPGHOME=str(Path(td) / "unused"))
        cp = subprocess.run(["bash", str(script), "--gnupg-home", str(home), "--keyring-out", str(ring), "--label", "run 1.1"],
                            capture_output=True, text=True, env=env, timeout=120)
        fpr = cp.stdout.strip()
        check(cp.returncode == 0 and re.fullmatch(r"[0-9A-F]{40}", fpr) is not None,
              f"a key is generated and only its fingerprint is printed on stdout ({cp.stderr.strip()[-160:]})")
        if cp.returncode != 0:
            return
        ls = subprocess.run(["gpg", "--homedir", str(home), "--batch", "--with-colons", "--list-keys"],
                            capture_output=True, text=True).stdout
        uid = next((l.split(":")[9] for l in ls.splitlines() if l.startswith("uid:")), "")
        pub = next((l.split(":") for l in ls.splitlines() if l.startswith("pub:")), None)
        check("DISPOSABLE" in uid and "NOT a release key" in uid, f"the user ID says what the key is ({uid!r})")
        check(pub is not None and pub[6].isdigit() and 0 < int(pub[6]) - int(pub[5]) <= 86400 + 60,
              "the key expires within one day")
        check(ring.is_file() and ring.stat().st_size > 0, "the public keyring is exported")
        # it signs, and the repository's verifier accepts it only as THIS fingerprint
        doc = Path(td) / "doc.json"
        doc.write_text("{}\n", encoding="utf-8")
        sg = subprocess.run(["gpg", "--homedir", str(home), "--batch", "--yes", "--local-user", fpr, "--armor",
                             "--detach-sign", "--output", str(doc) + ".asc", str(doc)], capture_output=True, text=True)
        sys.path.insert(0, str(ROOT / "build" / "scripts"))
        import build_provenance as bp
        ok, _ = bp.verify_signature(str(doc), approved_key=fpr, keyring=str(ring))
        bad, _ = bp.verify_signature(str(doc), approved_key="0" * 40, keyring=str(ring))
        check(sg.returncode == 0 and ok and not bad,
              "a signature by the key verifies against its exported keyring and fingerprint, and not against another fingerprint")
        again = subprocess.run(["bash", str(script), "--gnupg-home", str(home), "--keyring-out", str(ring)],
                               capture_output=True, text=True, env=env)
        check(again.returncode == 3, "a GnuPG home that already holds keys is refused (3)")
        inj = subprocess.run(["bash", str(script), "--gnupg-home", str(Path(td) / "h2"), "--keyring-out", str(ring),
                              "--label", "release <owner@example.org>"], capture_output=True, text=True, env=env)
        check(inj.returncode == 2, "a label that could pose as another identity is refused (2)")
        subprocess.run(["gpgconf", "--homedir", str(home), "--kill", "all"], capture_output=True)


def test_preflight() -> None:
    script = ROOT / "ci" / "ipv6-preflight.sh"
    cp = subprocess.run(["bash", str(script), "--bogus"], capture_output=True, text=True)
    check(cp.returncode == 2, "ipv6-preflight.sh rejects an unknown argument (2)")
    # A PATH with the basic tools but no docker: the Docker checks cannot run, so
    # whatever the kernel says the result is never "available".
    with tempfile.TemporaryDirectory(prefix="ob-pre-") as td:
        bindir = Path(td) / "bin"
        bindir.mkdir()
        for tool in ("bash", "sed", "cat", "basename", "dirname", "head", "tail", "id", "cut", "seq", "sleep", "mktemp", "cp", "rm", "mkdir"):
            src = shutil.which(tool)
            if src:
                os.symlink(src, bindir / tool)
        summ = Path(td) / "summary.md"
        cp = subprocess.run(["bash", str(script), "--summary", str(summ)], capture_output=True, text=True,
                            env={"PATH": str(bindir), "HOME": td}, timeout=120)
        has_v6 = Path("/proc/sys/net/ipv6").is_dir()
        check(cp.returncode in (1, 77) and cp.returncode != 0,
              f"without Docker the preflight is never a pass (exit {cp.returncode})")
        check("NOT RUN" in cp.stdout and "docker" in cp.stdout.lower(), "the Docker checks are reported NOT RUN with the reason")
        if has_v6:
            check(cp.returncode in (1, 77), "with kernel IPv6 and no Docker the result is BLOCKED (77) or a kernel FAIL (1)")
        else:
            check(cp.returncode == 1 and "no IPv6 stack" in cp.stdout, "a kernel without IPv6 is a FAIL (1) that names the kernel")
        text = summ.read_text(encoding="utf-8") if summ.is_file() else ""
        check("| kernel |" in text and "| default-bridge" in text and "| internal-network" in text,
              "the Markdown summary lists all three checks")
        check(not Path("/etc/docker/daemon.json.tmp").exists(), "an observe-only run leaves no Docker configuration behind")


def main() -> int:
    test_workflow()
    test_summary()
    test_disposable_key()
    test_preflight()
    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
