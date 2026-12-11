#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""candidate-acceptance.sh: exit contract and report, through the real script.

The script needs a built browser, which no checkout has. So this test builds a
THROWAWAY copy of the parts of the repository the script reads, and replaces
only the things that need a real browser with stubs whose result the test
chooses:

  real   candidate-acceptance.sh, acceptance_report.py, promotion_policy.py,
         verify-release-permissions (run on a synthetic, root-owned archive),
         build_provenance.py (the package seal over the synthetic archive and
         the gpgv + pin-signer.sh check of its signature and the attestation's,
         against a DISPOSABLE key made for this run in an isolated keyring),
         release/mandatory-gates.json, release/scope-manifest.json, VERSION
  stub   verify_payload.py's payload checks, the Marionette probe, the egress
         observer, and the `openbook` binary inside the candidate. The stub
         keeps the one thing verify_payload.py does with --build-provenance:
         the real bp.verify_tree() of --root against the attestation.

Everything here is FIXTURE evidence about the acceptance COMMAND. No record it
produces describes a browser, and none is installed-candidate evidence for any
release gate.

Run: python3 tests/release/test_candidate_acceptance.py
"""
from __future__ import annotations

import copy
import datetime
import hashlib
import io
import json
import lzma
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "build" / "scripts"
REPORT = SCRIPTS / "acceptance_report.py"
VERSION = (ROOT / "VERSION").read_text().strip()
ARCHIVE = "openbook-fixture-linux-x64.tar.xz"

checks = 0
failures: list[str] = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        failures.append(msg)


# verify_payload.py needs a real ELF browser tree, so its payload checks are
# replaced by STUB_PAYLOAD_RC. Its --build-provenance handling is NOT replaced:
# given that option it does what the real script does, bp.load() and
# bp.verify_tree() of --root against the attestation, so a caller that hands it
# the attestation gets the real comparison with the sealed BUILD-OUTPUT tree.
STUB_PAYLOAD = '''#!/usr/bin/env python3
import os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_provenance as bp
a = sys.argv[1:]
opt = lambda n: a[a.index(n) + 1] if n in a else ""
if opt("--build-provenance"):
    try:
        errs = bp.verify_tree(opt("--root"), bp.load(opt("--build-provenance")),
                              ob_version=opt("--version"), upstream_version=opt("--upstream-version"))
    except bp.ProvenanceError as e:
        errs = [str(e)]
    if errs:
        print("verify_payload: PAYLOAD/SCOPE VIOLATION:", file=sys.stderr)
        for e in errs:
            print("  -", e, file=sys.stderr)
        sys.exit(1)
sys.exit(int(os.environ.get("STUB_PAYLOAD_RC", "0")))
'''

STUB_PROBE = '''#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
if "--json" in a:
    open(a[a.index("--json") + 1], "w").write(json.dumps({"stub": True}) + "\\n")
print("stub probe")
sys.exit(int(os.environ.get("STUB_PROBE_RC", "0")))
'''

# Writes what the real observer writes (tests/leak/netns_egress_observer.py):
# the deliberate-leak control, a scenario capture and the verdicts. Synthetic
# bytes only; no network is touched.
STUB_OBSERVER = '''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
a = sys.argv[1:]
out = Path(a[a.index("--out") + 1])
tag = os.environ.get("STUB_RUN_TAG", "run")
rc = int(os.environ.get("STUB_EGRESS_RC", "0"))
if os.environ.get("STUB_EGRESS_WRITES", "1") == "1":
    for d in ("negative-control", "first-run"):
        (out / d).mkdir(parents=True, exist_ok=True)
        (out / d / "capture.pcap").write_bytes(b"\\xd4\\xc3\\xb2\\xa1synthetic-" + tag.encode() + d.encode())
        (out / d / "flows.json").write_text(json.dumps([{"tag": tag, "scenario": d}]) + "\\n")
    (out / "first-run" / "verdicts.json").write_text(json.dumps({"tag": tag, "verdict": "PASS" if rc == 0 else "FAIL"}) + "\\n")
    (out / "verdicts.json").write_text(json.dumps({"tag": tag, "scenarios": {
        "negative-control": {"verdict": "PASS", "detected": ["DNS", "TCP", "UDP", "IPv6"]},
        "first-run": {"verdict": "PASS" if rc == 0 else "FAIL"}}}) + "\\n")
print("stub egress observer:", tag)
sys.exit(rc)
'''

FAKE_BROWSER = b'''#!/bin/sh
# Inert stand-in for the browser binary: writes the profile marker the launch
# gate looks for and stays alive. It opens no socket.
while [ $# -gt 0 ]; do [ "$1" = "-profile" ] && { p="$2"; shift; }; shift; done
[ -n "${p:-}" ] && : > "$p/prefs.js"
exec sleep 300
'''


def make_tree(base: Path, *, scope_gates: bool = True) -> Path:
    """A throwaway repository skeleton for candidate-acceptance.sh."""
    tree = base / "repo"
    (tree / "build").mkdir(parents=True)
    shutil.copytree(SCRIPTS, tree / "build" / "scripts",
                    ignore=shutil.ignore_patterns("__pycache__"))
    (tree / "build/scripts/verify_payload.py").write_text(STUB_PAYLOAD)
    (tree / "release").mkdir()
    mandatory = json.loads((ROOT / "release/mandatory-gates.json").read_text())
    scope = json.loads((ROOT / "release/scope-manifest.json").read_text())
    if not scope_gates:
        # A scope with no pre-ship extension gates, and the matching policy —
        # the only way a COMPLETE outcome is reachable without a real browser.
        for comp in scope["preview"]["components"]["included"]:
            comp.pop("acceptance_gates", None)
        mandatory["gates"] = {k: v for k, v in mandatory["gates"].items() if "scope_component" not in v}
    (tree / "release/mandatory-gates.json").write_text(json.dumps(mandatory))
    (tree / "release/scope-manifest.json").write_text(json.dumps(scope))
    shutil.copy(ROOT / "VERSION", tree / "VERSION")
    (tree / "tests/acceptance").mkdir(parents=True)
    (tree / "tests/acceptance/marionette_probe.py").write_text(STUB_PROBE)
    (tree / "tests/acceptance/expect-preview.json").write_text("{}\n")
    (tree / "tests/leak").mkdir(parents=True)
    (tree / "tests/leak/netns_egress_observer.py").write_text(STUB_OBSERVER)
    return tree


def candidate_tar(*, runnable: bool, extra: bytes | None = None) -> bytes:
    """A root-owned install tree that satisfies the permissions gate. With
    `runnable` the fake browser is executable, so the launch, probe and egress
    gates run (against stubs); without it they are BLOCKED."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tf:
        def add(name, body=None, mode=0o644):
            ti = tarfile.TarInfo(name)
            ti.uname = ti.gname = "root"
            if body is None:
                ti.type, ti.mode = tarfile.DIRTYPE, 0o755
                tf.addfile(ti)
            else:
                ti.mode, ti.size = mode, len(body)
                tf.addfile(ti, io.BytesIO(body))
        for d in ("openbook", "openbook/defaults", "openbook/defaults/pref", "openbook/distribution"):
            add(d)
        add("openbook/application.ini", b"[App]\nVendor=OpenBook\nName=OpenBook\n")
        add("openbook/openbook.cfg", b"// fixture\n")
        add("openbook/defaults/pref/autoconfig.js", b"// fixture\n")
        add("openbook/distribution/policies.json", b"{}\n")
        add("openbook/openbook", FAKE_BROWSER, 0o755 if runnable else 0o644)
        add("openbook/libxul.so", b"inert stand-in for the STRIPPED runtime library\n")
        if extra is not None:
            add("openbook/extra.txt", extra)
    return lzma.compress(raw.getvalue())


REVISION = "b" * 40


def descriptor(sha: str) -> dict:
    return {"manifest_kind": "openbook-package-manifest", "archive": ARCHIVE, "version": VERSION,
            "content_sha256": sha, "classification": "release", "dev_only": False,
            "source_revision": REVISION, "build_id": "20260101000000",
            "build_provenance": {"verified": True, "authenticated_signature": True,
                                 "package_sealed": True}}


# --- throwaway release key + package seal ---------------------------------------
# The package-identity gate does not trust the descriptor: it re-verifies the
# archive against a signed package seal and authenticates the seal and the build
# attestation itself (ADR-0035). The fixture therefore seals its synthetic archive
# and signs with an ephemeral key in an isolated keyring. No production key is
# involved, and the attestation describes no build.
sys.path.insert(0, str(SCRIPTS))
import build_provenance as bp  # noqa: E402

_KEY: dict = {}


def gpg_key() -> dict:
    """Made once, in main(), before any worker thread starts."""
    if _KEY:
        return _KEY
    import atexit
    home = tempfile.mkdtemp(prefix="obca-gnupg-")
    os.chmod(home, 0o700)
    atexit.register(shutil.rmtree, home, True)
    base = ["gpg", "--homedir", home, "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", ""]
    subprocess.run(base + ["--quick-gen-key", "OpenBook Test Release <t@example.invalid>", "ed25519", "sign", "never"],
                   check=True, capture_output=True)
    out = subprocess.run(base + ["--list-keys", "--with-colons"], check=True, capture_output=True, text=True).stdout
    fpr = next(l.split(":")[9] for l in out.splitlines() if l.startswith("fpr:"))
    ring = os.path.join(home, "approved.gpg")
    with open(ring, "wb") as fh:
        fh.write(subprocess.run(base + ["--export", fpr], check=True, capture_output=True).stdout)
    _KEY.update(base=base, fpr=fpr, ring=ring)
    return _KEY


def sign_file(path: Path) -> None:
    k = gpg_key()
    asc = Path(str(path) + ".asc")
    if asc.exists():
        asc.unlink()
    subprocess.run(k["base"] + ["-u", k["fpr"] + "!", "--armor", "--detach-sign", "-o", str(asc), str(path)],
                   check=True, capture_output=True)


def attestation(work: Path, cand: Path, *, build_differs: bool, revision: str = REVISION,
                version: str = VERSION) -> dict:
    """A build attestation in the real format: bp.seal_tree() of a BUILD-OUTPUT
    tree, plus the sha256 of each core artifact in it.

    With `build_differs` the build-output tree is what a real <objdir>/dist/bin
    is to its package: the launcher and libxul.so are the UNSTRIPPED binaries
    (other bytes, other sizes) and the tree holds build by-products that `mach
    package` does not ship. Without it the tree equals the packaged one, which is
    true of no real build."""
    out = work / "build-output"
    shutil.rmtree(out, ignore_errors=True)
    with tarfile.open(cand, "r:*") as tf:
        tf.extractall(out, filter="tar")
    dist = out / "openbook"
    if build_differs:
        for name in ("openbook", "libxul.so"):
            with open(dist / name, "ab") as fh:
                fh.write(b"\n.symtab .strtab .debug_info - removed from the package by strip\n" * 64)
        (dist / ".mkdir.done").write_text("")
        (dist / "EventArtifactDefinitions.json").write_text("{}\n")
    artifacts = {}
    for rel in bp.CORE_ARTIFACTS.values():
        data = (dist / rel).read_bytes()
        artifacts[rel] = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data), "role": "fixture"}
    sealed = bp.seal_tree(str(dist))
    return {"manifest_kind": bp.PROVENANCE_KIND, "schema_version": bp.SCHEMA_VERSION,
            "openbook_build": version,
            "upstream": {"product": "firefox", "version": VERSION.rsplit("-", 1)[0], "source_sha256": None},
            "source_revision": revision, "artifacts": artifacts,
            "sealed_tree": sealed, "sealed_member_count": len(sealed)}


def seal_args(work: Path, cand: Path, *, seal: str = "good", build_differs: bool = False) -> list[str]:
    """Write a fixture attestation and the package seal of `cand`, sign them, and
    return the arguments that hand them to candidate-acceptance.sh. `seal`:
      good          both signed, the seal matches the archive
      other-version the (signed) attestation is of another OpenBook version
      unsigned      the seal carries no signature
      unsigned-att  the attestation carries no signature
      other-archive the (signed) seal inventories a different archive
      other-rev     the (signed) attestation names another source revision
    """
    k = gpg_key()
    att = work / "attestation.json"
    att.write_text(json.dumps(attestation(
        work, cand, build_differs=build_differs,
        revision="e" * 40 if seal == "other-rev" else REVISION,
        version="1.0-1" if seal == "other-version" else VERSION)))
    sealed = cand
    if seal == "other-archive":
        other = work / "other" / ARCHIVE
        other.parent.mkdir(exist_ok=True)
        other.write_bytes(candidate_tar(runnable=False, extra=b"not in the candidate\n"))
        sealed = other
    seal_path = work / (ARCHIVE + ".packageseal.json")
    seal_path.write_text(json.dumps(bp.build_package_seal(str(sealed), str(att)), sort_keys=True))
    for path, skip in ((att, "unsigned-att"), (seal_path, "unsigned")):
        asc = Path(str(path) + ".asc")
        if seal == skip:
            if asc.exists():
                asc.unlink()
        else:
            sign_file(path)
    return ["--package-seal", str(seal_path), "--build-provenance", str(att),
            "--approved-key", k["fpr"], "--approved-keyring", k["ring"]]


class Run:
    def __init__(self, cp, out: Path, sha: str):
        self.rc, self.stdout, self.stderr, self.out, self.sha = cp.returncode, cp.stdout, cp.stderr, out, sha
        self.doc = json.loads(out.read_text()) if out.is_file() else None
        self.rows = {g["id"]: g for g in self.doc["gates"]} if self.doc else {}

    def statuses(self) -> dict:
        return {k: v["status"] for k, v in self.rows.items()}


def accept(tree: Path, work: Path, *, runnable: bool = False, with_descriptor: bool = True,
           seal: str | None = "good", build_differs: bool = False, out: Path | None = None,
           extra: tuple[str, ...] = (), **env) -> Run:
    work.mkdir(parents=True, exist_ok=True)
    cand = work / ARCHIVE
    if not cand.exists():
        cand.write_bytes(candidate_tar(runnable=runnable))
    sha = hashlib.sha256(cand.read_bytes()).hexdigest()
    args = ["bash", str(tree / "build/scripts/candidate-acceptance.sh"), "--candidate", str(cand)]
    if with_descriptor:
        (work / "d.json").write_text(json.dumps(descriptor(sha)))
        args += ["--descriptor", str(work / "d.json")]
        if seal is not None:
            args += seal_args(work, cand, seal=seal, build_differs=build_differs)
    out = out or work / "acceptance.json"
    args += ["--out", str(out), *extra]
    tmpdir = work / "tmp"
    tmpdir.mkdir(exist_ok=True)
    cp = subprocess.run(args, capture_output=True, text=True, timeout=300,
                        env={**{k: v for k, v in os.environ.items()
                                if k not in ("OPENBOOK_PROVENANCE_PUBKEY", "OPENBOOK_PROVENANCE_KEYRING")},
                             "TMPDIR": str(tmpdir), **{k: str(v) for k, v in env.items()}})
    return Run(cp, out, sha)


# --------------------------------------------------------------------------
# The exit contract, on acceptance_report.py directly: all four outcomes.
# --------------------------------------------------------------------------
def report_cli(tmp: Path, name: str, statuses: list[str], out: Path | None = None):
    d = tmp / name
    (d / "logs").mkdir(parents=True)
    (d / "logs/x.log").write_text("log\n")
    gates = d / "gates.jsonl"
    gates.write_text("".join(json.dumps({"id": f"gate-{i}", "status": s, "kind": "installed-candidate",
                                         "log": str(d / "logs/x.log"), "candidate_sha256": "a" * 64}) + "\n"
                             for i, s in enumerate(statuses)))
    out = out or d / "report.json"
    cp = subprocess.run([sys.executable, str(REPORT), "--gates", str(gates), "--out", str(out),
                         "--sha256", "a" * 64, "--archive", ARCHIVE, "--logs", str(d / "logs")],
                        capture_output=True, text=True)
    return cp, (json.loads(out.read_text()) if out.is_file() else None)


def exit_contract_unit(tmp: Path) -> None:
    cases = [
        ("complete", ["PASS", "PASS", "PASS"], 0, "COMPLETE"),
        ("failed", ["PASS", "FAIL", "PASS"], 1, "FAILED"),
        ("incomplete", ["PASS", "BLOCKED", "PASS"], 4, "INCOMPLETE"),
        ("mixed", ["FAIL", "BLOCKED", "PASS"], 5, "FAILED+INCOMPLETE"),
        ("all-blocked", ["BLOCKED", "BLOCKED"], 4, "INCOMPLETE"),
        ("unknown-status", ["PASS", "SKIPPED"], 1, "FAILED"),
        ("no-gates", [], 4, "INCOMPLETE"),
    ]
    for name, statuses, want, outcome in cases:
        cp, doc = report_cli(tmp, name, statuses)
        check(cp.returncode == want, f"report exit for {name} {statuses} is {want} (got {cp.returncode})")
        check(doc is not None and doc.get("outcome") == outcome and doc.get("exit_code") == want
              and [g["status"] for g in doc["gates"]] == statuses,
              f"the report is written for the {name} outcome and records it ({outcome})")
    codes = {c[2] for c in cases[:4]}
    check(len(codes) == 4, "complete, failed, incomplete and mixed have four distinct exit codes")
    # A clean egress verdict with nothing kept behind it is not acceptable.
    d = tmp / "pass-without-evidence"
    (d / "logs").mkdir(parents=True)
    (d / "gates.jsonl").write_text(json.dumps({"id": "independent-egress-capture", "status": "PASS",
                                               "kind": "installed-candidate", "log": None}) + "\n")
    cp = subprocess.run([sys.executable, str(REPORT), "--gates", str(d / "gates.jsonl"), "--out", str(d / "r.json"),
                         "--sha256", "a" * 64, "--archive", ARCHIVE, "--logs", str(d / "logs"),
                         "--egress", str(d / "no-such-dir")], capture_output=True, text=True)
    ev = json.loads((d / "r.json").read_text())["evidence"]
    check(cp.returncode == 1 and ev["status"] == "INCOMPLETE" and "egress-verdict" in ev["error"]
          and "EVIDENCE INCOMPLETE" in cp.stderr,
          f"an egress PASS with no verdict/capture/control files retained fails the run (rc={cp.returncode}, {ev['status']})")
    # The report cannot be written at all: its parent is a regular file.
    (tmp / "plainfile").write_text("x")
    cp, doc = report_cli(tmp, "unwritable-report", ["PASS"], out=tmp / "plainfile" / "report.json")
    check(cp.returncode == 6 and doc is None and "could not be written" in cp.stderr,
          f"an unwritable report is exit 6 with the reason on stderr (got {cp.returncode}: {cp.stderr.strip()[-120:]})")


# --------------------------------------------------------------------------
# The same contract through candidate-acceptance.sh.
# --------------------------------------------------------------------------
def exit_contract_script(tmp: Path) -> None:
    tree = make_tree(tmp / "t1")

    r = accept(tree, tmp / "incomplete")
    st = r.statuses()
    check(r.doc is not None, f"the report exists for a blocked-only run ({r.stderr.strip()[-200:]})")
    check(st.get("release-permissions-invariant") == "PASS" and st.get("package-identity-and-seal") == "PASS"
          and "FAIL" not in st.values() and "BLOCKED" in st.values(),
          f"fixture: nothing failed and something is blocked ({st})")
    check(r.rc == 4, f"candidate-acceptance.sh exits 4 (INCOMPLETE), not 0, when gates are only BLOCKED (got {r.rc})")
    check(r.doc is not None and r.doc.get("outcome") == "INCOMPLETE" and r.doc.get("exit_code") == 4,
          "the report records outcome INCOMPLETE")
    check("INCOMPLETE" in r.stderr and "not a pass" in r.stderr, "the INCOMPLETE verdict is printed on stderr")
    check(r.doc is not None and r.doc.get("source_revision") == REVISION,
          "the report names the descriptor's source revision")

    # The descriptor is an unsigned summary: the package-identity gate passes only
    # when the archive matches a signed package seal and the seal and attestation
    # authenticate against the approved key. Every way of not having that is not PASS.
    def identity(name: str, **kw) -> tuple[str, str, Run]:
        r = accept(tree, tmp / name, **kw)
        row = r.rows.get("package-identity-and-seal", {})
        files = (r.doc or {}).get("evidence", {}).get("files", [])
        kept = [f["path"] for f in files if f["path"].endswith("logs/payload.log")]
        log = (r.out.parent / kept[0]).read_text() if kept else ""
        return row.get("status"), log, r

    st, log, r = identity("seal-none", seal=None)
    check(st == "FAIL" and "--package-seal and --build-provenance are required" in log and r.rc & 1,
          f"a descriptor with no package seal and attestation does not pass package identity ({st}, rc={r.rc})")
    st, log, r = identity("seal-unsigned", seal="unsigned")
    check(st == "FAIL" and "package seal signature not authenticated" in log,
          f"an UNSIGNED package seal does not pass package identity ({st})")
    st, log, r = identity("att-unsigned", seal="unsigned-att")
    check(st == "FAIL" and "attestation signature not authenticated" in log,
          f"an UNSIGNED build attestation does not pass package identity ({st})")
    st, log, r = identity("seal-other-archive", seal="other-archive")
    check(st == "FAIL" and "package seal:" in log,
          f"a signed seal of a DIFFERENT archive does not pass package identity ({st})")
    st, log, r = identity("att-other-rev", seal="other-rev")
    check(st == "FAIL" and "source_revision does not equal the signed attestation's" in log,
          f"a descriptor whose revision is not the signed attestation's does not pass package identity ({st})")
    st, log, r = identity("att-other-version", seal="other-version")
    check(st == "FAIL" and "openbook_build '1.0-1'" in log,
          f"a signed attestation of ANOTHER OpenBook version does not pass package identity ({st})")

    # Regression: a real package is never the build-output tree. `mach package`
    # strips the launcher and libxul.so and leaves build by-products behind, so
    # the attestation's seal of <objdir>/dist/bin cannot match the unpacked
    # candidate. The gate binds the ARCHIVE through the signed package seal; it
    # must not also compare the packaged tree with the build-output seal, which
    # failed every real candidate while fixtures whose two trees were equal passed.
    st, log, r = identity("real-package-shape", build_differs=True)
    att = json.loads((tmp / "real-package-shape" / "attestation.json").read_text())
    shipped = hashlib.sha256(FAKE_BROWSER).hexdigest()
    check(att["artifacts"]["openbook"]["sha256"] != shipped and ".mkdir.done" in att["sealed_tree"],
          "fixture: the attested build tree has an unstripped launcher and a file the package does not ship")
    check(st == "PASS",
          f"a correctly sealed and signed package that differs from its build-output tree as a real one "
          f"does PASSES package identity ({st}): {log.strip()[:400]}")
    check("archive matches its signed package seal" in log,
          "…and it passed on the signed package seal, not on a build-tree comparison")

    st, log, r = identity("no-descriptor", with_descriptor=False)
    check(st == "BLOCKED" and r.rc == 4 and r.doc.get("source_revision") == "",
          f"with no descriptor package identity is BLOCKED and the report names no source revision ({st}, rc={r.rc})")

    r = accept(tree, tmp / "mixed", STUB_PAYLOAD_RC=1)
    st = r.statuses()
    check(st.get("package-identity-and-seal") == "FAIL" and "BLOCKED" in st.values(),
          f"fixture: one gate failed and others are blocked ({st})")
    check(r.rc == 5, f"candidate-acceptance.sh exits 5 for failed + blocked (got {r.rc})")
    check(r.doc is not None and r.doc.get("outcome") == "FAILED+INCOMPLETE",
          "the report is written for a failed + blocked run and records it")

    cp = subprocess.run(["bash", str(tree / "build/scripts/candidate-acceptance.sh"), "--bogus"],
                        capture_output=True, text=True)
    check(cp.returncode == 2, f"a usage error is still exit 2 (got {cp.returncode})")
    cp = subprocess.run(["bash", str(tree / "build/scripts/candidate-acceptance.sh"), "-h"],
                        capture_output=True, text=True)
    check(cp.returncode == 0 and all(s in cp.stdout for s in ("COMPLETE", "INCOMPLETE", "FAILED and INCOMPLETE")),
          "-h prints the exit contract")


# --------------------------------------------------------------------------
# Evidence retention (synthetic captures from the stub observer).
# --------------------------------------------------------------------------
def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def snapshot(d: Path) -> dict:
    return {str(p.relative_to(d)): sha256_file(p) for p in sorted(d.rglob("*")) if p.is_file()}


def references_resolve(r: Run, label: str) -> None:
    base = r.out.parent
    ev = r.doc["evidence"]
    check(ev["status"] == "RETAINED" and ev["candidate_sha256"] == r.sha and f"/{r.sha}/" in ev["directory"] + "/",
          f"{label}: evidence is RETAINED in a directory bound to the candidate SHA-256 ({ev.get('directory')})")
    bad = [f["path"] for f in ev["files"]
           if os.path.isabs(f["path"]) or not (base / f["path"]).is_file()
           or sha256_file(base / f["path"]) != f["sha256"]]
    check(ev["files"] and not bad, f"{label}: every evidence reference is report-relative, resolves and matches its SHA-256 (bad: {bad})")
    roles = {f["role"] for f in ev["files"]}
    check({"log", "egress-capture", "egress-verdict", "egress-collector-control"} <= roles,
          f"{label}: captures, verdicts, the collector control and the logs are all retained ({sorted(roles)})")
    logs = [g["log"] for g in r.doc["gates"]]
    check(all(l and not os.path.isabs(l) and (base / l).is_file() for l in logs),
          f"{label}: every gate's log reference is report-relative and resolves")
    eg = r.rows["independent-egress-capture"].get("evidence") or []
    check(any(p.endswith("egress/verdicts.json") for p in eg) and any(p.endswith(".pcap") for p in eg)
          and any("/negative-control/" in p for p in eg) and all((base / p).is_file() for p in eg),
          f"{label}: the egress gate names its verdicts, captures and control observation")
    man = json.loads((base / ev["manifest"]).read_text())
    check(man["candidate"]["sha256"] == r.sha and man["run_id"] == ev["run_id"],
          f"{label}: the run directory's MANIFEST.json is bound to the candidate SHA-256")
    check(json.loads((base / ev["report_copy"]).read_text()) == r.doc,
          f"{label}: the run directory holds a copy of its own report")
    left = list((r.out.parent / "tmp").glob("openbook-acceptance.*"))
    check(not left, f"{label}: the work directory was cleaned up ({left})")


def evidence_retention(tmp: Path) -> None:
    tree = make_tree(tmp / "t2")
    w = tmp / "retain"

    # 1. a normal run, with cleanup
    r1 = accept(tree, w, runnable=True, STUB_RUN_TAG="first")
    check(r1.doc is not None and r1.rows["independent-egress-capture"]["status"] == "PASS",
          f"fixture: the stub observer ran and the egress gate is PASS (rc={r1.rc} {r1.stderr.strip()[-200:]})")
    if r1.doc is None:
        return
    references_resolve(r1, "normal run")
    dir1 = w / r1.doc["evidence"]["directory"]
    before = snapshot(dir1)

    # 2. a FAILED rerun of the same candidate must not disturb run 1's evidence
    r2 = accept(tree, w, runnable=True, STUB_RUN_TAG="second", STUB_EGRESS_RC=1)
    check(r2.doc is not None and r2.rows["independent-egress-capture"]["status"] == "FAIL" and r2.rc & 1,
          f"fixture: the rerun failed (rc={r2.rc})")
    dir2 = w / r2.doc["evidence"]["directory"]
    check(dir2 != dir1 and dir2.is_dir(), "failed rerun: its evidence went to a NEW run directory")
    check(snapshot(dir1) == before, "failed rerun: the previous run's evidence is byte-for-byte intact")
    old_report = json.loads((dir1 / "acceptance.json").read_text())
    old_verdict = json.loads((dir1 / "egress/verdicts.json").read_text())
    check(old_report == r1.doc and old_verdict.get("tag") == "first"
          and {g["id"]: g["status"] for g in old_report["gates"]}["independent-egress-capture"] == "PASS",
          "failed rerun: the previous run's report and verdicts are still readable and still say PASS for run 1")
    check(json.loads((dir2 / "egress/verdicts.json").read_text()).get("tag") == "second",
          "failed rerun: the failing run's own verdicts are retained too")


def unwritable_destination(tmp: Path) -> None:
    tree = make_tree(tmp / "t3")
    w = tmp / "unwritable"
    w.mkdir()
    # Running as root ignores mode bits, so the destination is made unusable by
    # putting a regular file where the evidence directory has to go.
    (w / (ARCHIVE + ".acceptance-evidence")).write_text("not a directory\n")
    r = accept(tree, w)
    ev = r.doc["evidence"] if r.doc else {}
    check(r.doc is not None, "unwritable evidence destination: the report is still written")
    check(ev.get("status") == "NOT-RETAINED" and "could not copy the evidence" in ev.get("error", ""),
          f"unwritable evidence destination: the report says so ({ev.get('status')}: {ev.get('error')})")
    check(r.rc == 5 and r.doc and r.doc.get("exit_code") == 5 and r.doc.get("outcome") == "FAILED+INCOMPLETE",
          f"unwritable evidence destination: the exit status carries the failure (rc={r.rc}; 4 without it)")
    check("EVIDENCE NOT RETAINED" in r.stderr, "unwritable evidence destination: the failure is printed on stderr")
    check(all(g.get("log") is None and g.get("log_not_retained") for g in (r.doc or {}).get("gates", [{}])),
          "unwritable evidence destination: no gate is left pointing at a removed work directory")
    # …and promotion refuses that report for this reason, by name.
    (w / "approved.gpg").write_bytes(b"")
    cp = subprocess.run(
        ["bash", str(SCRIPTS / "promote.sh"), "--candidate", str(w / ARCHIVE), "--descriptor", str(w / "d.json"),
         "--evidence", str(r.out), "--approved-keyring", str(w / "approved.gpg"),
         "--signing-key", "A" * 40, "--dry-run"], capture_output=True, text=True)
    check(cp.returncode == 1 and "evidence was not retained" in cp.stderr,
          f"promote.sh refuses a report whose evidence was not retained (rc={cp.returncode})")


# --------------------------------------------------------------------------
# signed-update-n-to-n1: ONE authoritative record, from validated evidence.
# --------------------------------------------------------------------------
SU = SCRIPTS / "signed_update_evidence.py"
SU_GATE = "signed-update-n-to-n1"
SU_CASES = ("predecessor-installed-from-signed-channel", "unsigned-channel-rejected",
            "mismatched-package-hash-refused", "signed-upgrade-accepted", "downgrade-rejected")


def utc(days: float = 0.0) -> str:
    t = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def su_doc(sha: str, *, rehearsal: bool = False) -> dict:
    """The SHAPE signed_update_evidence.py run writes (the tool itself is
    exercised, with real apt, in tests/install-upgrade/test_apt_repo.py). The
    values are synthetic: this tests the validator and the consumer, and the
    only artifact it can speak for is the inert fixture archive with this hash."""
    pred = "b" * 64
    return {"manifest_kind": "openbook-signed-update-evidence", "schema_version": 1,
            "gate": SU_GATE, "kind": "installed-candidate",
            "producer": "build/scripts/signed_update_evidence.py",
            "observed_utc": utc(-1), "rehearsal": rehearsal,
            "status": "REHEARSAL" if rehearsal else "PASS",
            "candidate": {"archive": ARCHIVE, "sha256": sha, "version": "0.0.2-1"},
            "predecessor": {"archive": "n.deb", "sha256": pred, "version": "0.0.1-1",
                            "published": not rehearsal,
                            "approval": None if rehearsal else {
                                "verified": True, "signer": "A" * 40, "candidate_sha256": pred}},
            "cases": [{"id": c, "status": "PASS"} for c in SU_CASES]}


def su_validator(tmp: Path) -> None:
    sha = "c" * 64
    d = tmp / "su-validate"
    d.mkdir()

    def verdict(doc, name: str) -> tuple[int, str]:
        p = d / f"{name}.json"
        p.write_text(doc if isinstance(doc, str) else json.dumps(doc))
        cp = subprocess.run([sys.executable, str(SU), "validate", "--evidence", str(p),
                             "--candidate-sha256", sha], capture_output=True, text=True)
        return cp.returncode, cp.stdout.strip()

    def mut(**top) -> dict:
        doc = copy.deepcopy(su_doc(sha))
        for k, v in top.items():
            if v is None:
                doc.pop(k, None)
            else:
                doc[k] = v
        return doc

    rc, why = verdict(su_doc(sha), "valid")
    check(rc == 0 and why.startswith("PASS"), f"valid published-predecessor evidence for this candidate is PASS (rc={rc}: {why})")
    rc, why = verdict(su_doc(sha, rehearsal=True), "rehearsal")
    check(rc == 77 and "REHEARSAL" in why, f"a fixture rehearsal is BLOCKED, never PASS (rc={rc}: {why})")
    doc = su_doc(sha, rehearsal=True)
    doc["status"] = "PASS"
    rc, why = verdict(doc, "rehearsal-claiming-pass")
    check(rc == 77, f"a rehearsal whose status field says PASS is still BLOCKED (rc={rc})")
    doc = su_doc(sha)
    doc["predecessor"]["published"] = False
    rc, why = verdict(doc, "unpublished")
    check(rc == 77, f"an unpublished predecessor is BLOCKED (rc={rc})")

    one_failed = su_doc(sha)
    one_failed["cases"][3]["status"] = "FAIL"
    missing_case = su_doc(sha)
    missing_case["cases"].pop(1)
    dup_case = su_doc(sha)
    dup_case["cases"].append({"id": SU_CASES[0], "status": "PASS"})
    not_run = su_doc(sha)
    not_run["cases"][4]["status"] = "NOT_RUN"
    no_approval = su_doc(sha)
    no_approval["predecessor"]["approval"] = None
    other_approval = su_doc(sha)
    other_approval["predecessor"]["approval"]["candidate_sha256"] = "d" * 64
    same = su_doc(sha)
    same["predecessor"]["sha256"] = sha
    rejects = [
        ("wrong gate id", mut(gate="independent-egress-capture"), "evidence for gate"),
        ("fixture-integration kind", mut(kind="fixture-integration"), "evidence kind"),
        ("unit kind", mut(kind="unit"), "evidence kind"),
        ("wrong producer", mut(producer="by-hand"), "producer"),
        ("no producer", mut(producer=None), "producer"),
        ("another artifact", {**su_doc(sha), "candidate": {"sha256": "e" * 64}}, "different artifact"),
        ("no candidate hash", mut(candidate={}), "no candidate SHA-256"),
        ("stale", mut(observed_utc=utc(-31)), "stale"),
        ("future-dated", mut(observed_utc=utc(1)), "future"),
        ("undated", mut(observed_utc=None), "observed_utc"),
        ("wrong manifest kind", mut(manifest_kind="openbook-candidate-acceptance"), "manifest_kind"),
        ("a failed case", one_failed, "signed-upgrade-accepted is 'FAIL'"),
        ("a case not run", not_run, "downgrade-rejected is 'NOT_RUN'"),
        ("a missing case", missing_case, "is missing"),
        ("a duplicated case", dup_case, "recorded 2 times"),
        ("published without an approval", no_approval, "no verified signed approval"),
        ("an approval for another predecessor", other_approval, "no verified signed approval"),
        ("predecessor == candidate", same, "same artifact"),
        ("status not PASS", mut(status="FAIL"), "status is 'FAIL'"),
        ("rehearsal flag missing", mut(rehearsal=None), "'rehearsal' is not a boolean"),
        ("not an object", "[]", "not a JSON object"),
        ("not JSON", "{nope", "cannot read"),
    ]
    for label, doc, needle in rejects:
        rc, why = verdict(doc, "case")
        check(rc == 1 and why.startswith("FAIL") and needle in why,
              f"signed-update evidence with {label} is FAIL for the stated reason (rc={rc}: {why[:140]})")


def su_through_acceptance(tmp: Path) -> None:
    tree = make_tree(tmp / "t4")
    base = tmp / "su"
    sha = hashlib.sha256(candidate_tar(runnable=False)).hexdigest()

    def go(name: str, doc) -> Run:
        w = base / name
        w.mkdir(parents=True)
        extra: tuple[str, ...] = ()
        if doc is not None:
            (w / "su.json").write_text(json.dumps(doc))
            extra = ("--signed-update-evidence", str(w / "su.json"))
        return accept(tree, w, extra=extra)

    def one_record(r: Run, status: str, label: str) -> dict:
        recs = [g for g in (r.doc or {}).get("gates", []) if g["id"] == SU_GATE]
        check(len(recs) == 1 and recs[0]["status"] == status and recs[0]["kind"] == "installed-candidate"
              and recs[0]["candidate_sha256"] == r.sha,
              f"{label}: acceptance writes exactly ONE {SU_GATE} record, {status}, bound to the candidate "
              f"(got {[(g['status']) for g in recs]})")
        return recs[0] if recs else {}

    one_record(go("absent", None), "BLOCKED", "no evidence supplied")
    rec = one_record(go("rehearsal", su_doc(sha, rehearsal=True)), "BLOCKED", "fixture rehearsal supplied")
    check("REHEARSAL" in rec.get("command", ""), "the BLOCKED record says the evidence was only a rehearsal")
    rec = one_record(go("other-artifact", su_doc("f" * 64)), "FAIL", "evidence for another artifact supplied")
    check("different artifact" in rec.get("command", ""), "the FAIL record says the evidence is for a different artifact")
    failed = su_doc(sha)
    failed["cases"][1]["status"] = "FAIL"
    one_record(go("failed-case", failed), "FAIL", "evidence reporting a failed case supplied")
    w = base / "missing-file"
    w.mkdir(parents=True)
    one_record(accept(tree, w, extra=("--signed-update-evidence", str(w / "nope.json"))), "FAIL",
               "a named evidence file that does not exist")

    good = su_doc(sha)
    r = go("valid", good)
    rec = one_record(r, "PASS", "valid evidence supplied")
    check(rec.get("observed_utc") == good["observed_utc"] and rec.get("producer") == "build/scripts/candidate-acceptance.sh",
          "the PASS record carries the time the upgrade was OBSERVED, so promotion's freshness rule applies to the test itself")
    kept = [f["path"] for f in r.doc["evidence"]["files"] if f["path"].endswith("logs/signed-update-evidence.json")]
    check(len(kept) == 1 and json.loads((r.out.parent / kept[0]).read_text()) == good,
          "the evidence document that was judged is retained with the run")
    check(r.rc == 4, f"the other gates are still BLOCKED, so the run is INCOMPLETE (rc={r.rc})")

    # Promotion: no complaint about signed-update from this report alone…
    (base / "approved.gpg").write_bytes(b"")

    def promote(*evidence: Path, policy: Path = ROOT) -> subprocess.CompletedProcess:
        ev = [a for p in evidence for a in ("--evidence", str(p))]
        return subprocess.run(
            ["bash", str(SCRIPTS / "promote.sh"), "--candidate", str(r.out.parent / ARCHIVE),
             "--descriptor", str(r.out.parent / "d.json"), *ev,
             "--mandatory", str(policy / "release/mandatory-gates.json"),
             "--scope", str(policy / "release/scope-manifest.json"),
             "--approved-keyring", str(base / "approved.gpg"), "--signing-key", "A" * 40, "--dry-run"],
            capture_output=True, text=True)

    cp = promote(r.out)
    check(cp.returncode == 1 and SU_GATE not in cp.stderr,
          f"promotion has no objection to {SU_GATE} when acceptance recorded its PASS (rc={cp.returncode})")
    # …and a second, disagreeing record for the same gate still refuses.
    side = base / "side.json"
    side.write_text(json.dumps({"manifest_kind": "openbook-evidence-manifest",
                                "source_revision": REVISION, "gates": [
        {"id": SU_GATE, "status": "BLOCKED", "kind": "installed-candidate", "candidate_sha256": sha}]}))
    cp = promote(r.out, side)
    check(cp.returncode == 1 and f"mandatory gate {SU_GATE!r} has contradictory records" in cp.stderr,
          "conflicting results for the gate are still refused")


def complete_and_failed_runs(tmp: Path) -> None:
    """The two outcomes that need every runtime gate to run: reachable only in
    a tree whose scope carries no pre-ship extension gates (their harnesses
    need Docker and a real browser, which this fixture is not), with the fake browser and valid signed-update evidence."""
    tree = make_tree(tmp / "t5", scope_gates=False)
    sha = hashlib.sha256(candidate_tar(runnable=True)).hexdigest()
    import concurrent.futures

    def go(name: str, **env) -> Run:
        w = tmp / name
        w.mkdir()
        (w / "su.json").write_text(json.dumps(su_doc(sha)))
        return accept(tree, w, runnable=True, extra=("--signed-update-evidence", str(w / "su.json")), **env)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f_ok, f_bad = pool.submit(go, "e2e-complete"), pool.submit(go, "e2e-failed-only", STUB_PROBE_RC=1)
        ok, bad = f_ok.result(), f_bad.result()
    st = ok.statuses()
    check(bool(st) and set(st.values()) == {"PASS"}, f"fixture: every gate passed ({st})")
    check(ok.rc == 0 and ok.doc and ok.doc["outcome"] == "COMPLETE",
          f"candidate-acceptance.sh exits 0 only for a complete pass (rc={ok.rc}) {ok.stderr.strip()[-200:]}")
    st = bad.statuses()
    check("FAIL" in st.values() and "BLOCKED" not in st.values(), f"fixture: a gate failed and none is blocked ({st})")
    check(bad.rc == 1 and bad.doc and bad.doc["outcome"] == "FAILED",
          f"candidate-acceptance.sh exits 1 for a failed, fully-run candidate (rc={bad.rc})")
    # The complete report, plus the component-gates record acceptance does not
    # produce, is enough for promotion under that tree's policy: the single
    # signed-update PASS is accepted, not contradicted.
    w = ok.out.parent
    (w / "approved.gpg").write_bytes(b"")
    (w / "component.json").write_text(json.dumps({"manifest_kind": "openbook-evidence-manifest",
                                                  "source_revision": REVISION, "gates": [
        {"id": "component-gates", "status": "PASS", "kind": "unit", "candidate_sha256": ok.sha}]}))
    cp = subprocess.run(
        ["bash", str(SCRIPTS / "promote.sh"), "--candidate", str(w / ARCHIVE), "--descriptor", str(w / "d.json"),
         "--evidence", str(ok.out), "--evidence", str(w / "component.json"),
         "--mandatory", str(tree / "release/mandatory-gates.json"), "--scope", str(tree / "release/scope-manifest.json"),
         "--approved-keyring", str(w / "approved.gpg"), "--signing-key", "A" * 40, "--dry-run"],
        capture_output=True, text=True)
    check(cp.returncode == 0, f"a COMPLETE report is promotable under its tree's policy (dry run; rc={cp.returncode}) {cp.stderr.strip()[-300:]}")
    cp = subprocess.run(
        ["bash", str(SCRIPTS / "promote.sh"), "--candidate", str(w / ARCHIVE), "--descriptor", str(w / "d.json"),
         "--evidence", str(ok.out), "--evidence", str(w / "component.json"),
         "--approved-keyring", str(w / "approved.gpg"), "--signing-key", "A" * 40, "--dry-run"],
        capture_output=True, text=True)
    check(cp.returncode == 1 and "proxy-live-leak-capture" in cp.stderr and "ai-provider-integration" in cp.stderr,
          "…and the SAME report is refused under the repository's real policy, on the two extension gates")


# --------------------------------------------------------------------------
# The two installed-extension gates: how candidate-acceptance.sh believes (or
# does not believe) a harness. The harnesses here are STUBS — this is the
# wiring, not an observation of any browser.
# --------------------------------------------------------------------------
STUB_HARNESS = '''#!/usr/bin/env python3
import argparse, json, os, pathlib, sys
GATE = "{gate}"
ap = argparse.ArgumentParser()
ap.add_argument("--binary"); ap.add_argument("--out"); ap.add_argument("--candidate-sha256", default="")
a = ap.parse_args()
mode = os.environ.get("{var}", "pass")
out = pathlib.Path(a.out)
out.mkdir(parents=True, exist_ok=True)
rc, status = {{"pass": (0, "PASS"), "pass-no-capture": (0, "PASS"), "exit0-verdict-fail": (0, "FAIL"),
              "wrong-sha": (0, "PASS"), "wrong-gate": (0, "PASS"), "no-verdict": (0, None),
              "blocked": (77, "BLOCKED"), "fail": (1, "FAIL")}}[mode]
if status:
    sub = {{"PASS": "PASS", "FAIL": "FAIL", "BLOCKED": "BLOCKED"}}[status]
    (out / "verdict.json").write_text(json.dumps({{
        "gate": "other-gate" if mode == "wrong-gate" else GATE, "status": status,
        "candidate_sha256": "0" * 64 if mode == "wrong-sha" else a.candidate_sha256,
        "subchecks": [{{"id": "stub-one", "status": "PASS", "detail": ""}}, {{"id": "stub-two", "status": sub, "detail": ""}}]}}))
if mode != "pass-no-capture":
    (out / "run").mkdir(exist_ok=True)
    (out / "run" / "capture.pcap").write_bytes(b"stub")
(out / "fixture-events.jsonl").write_text("{{}}\\n")
print("stub harness", GATE, mode)
sys.exit(rc)
'''
PROXY_GATE, AI_GATE = "proxy-live-leak-capture", "ai-provider-integration"


def scope_gate_harness_wiring(tmp: Path) -> None:
    tree = make_tree(tmp / "t6")
    for gate, name, var in ((PROXY_GATE, "proxy_leak_gate.py", "STUB_PROXY_HARNESS"),
                            (AI_GATE, "ai_provider_gate.py", "STUB_AI_HARNESS")):
        (tree / "tests/acceptance" / name).write_text(STUB_HARNESS.format(gate=gate, var=var))
    import concurrent.futures
    cases = {"hw-pass-blocked": ("pass", "blocked"), "hw-disbelieved": ("exit0-verdict-fail", "wrong-sha"),
             "hw-fail-nocapture": ("fail", "pass-no-capture"), "hw-noverdict-wronggate": ("no-verdict", "wrong-gate")}
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futs = {n: pool.submit(accept, tree, tmp / n, runnable=True, STUB_PROXY_HARNESS=p, STUB_AI_HARNESS=a)
                for n, (p, a) in cases.items()}
        runs = {n: f.result() for n, f in futs.items()}

    r = runs["hw-pass-blocked"]
    st = r.statuses()
    check(st.get(PROXY_GATE) == "PASS" and st.get(AI_GATE) == "BLOCKED",
          f"a harness that exits 0 with a PASS verdict for this candidate is PASS; one that exits 77 is BLOCKED ({st.get(PROXY_GATE)}, {st.get(AI_GATE)}) {r.stderr.strip()[-200:]}")
    row = r.rows.get(PROXY_GATE, {})
    check(row.get("kind") == "installed-candidate" and row.get("candidate_sha256") == r.sha,
          "the harness gate's record is installed-candidate evidence bound to the archive's SHA-256")
    ev = (r.doc or {}).get("evidence", {})
    roles = {f["role"] for f in ev.get("files", []) if f"/logs/{PROXY_GATE}/" in f["path"]}
    check(roles == {"gate-verdict", "gate-capture", "gate-observation"},
          f"the harness's verdict, capture and fixture log are retained under their own roles ({sorted(roles)})")
    listed = row.get("evidence", [])
    check(any(p.endswith(f"logs/{PROXY_GATE}/verdict.json") for p in listed)
          and any(p.endswith("capture.pcap") for p in listed)
          and all((r.out.parent / p).is_file() for p in listed),
          "the gate's record lists its retained evidence by report-relative path, and the files exist")
    check(str(row.get("log", "")).endswith(f"logs/{PROXY_GATE}.log") and (r.out.parent / row["log"]).is_file(),
          "the gate's log is the harness's own output, retained")
    check("1/2 sub-checks PASS" in r.rows[AI_GATE].get("command", "") and "BLOCKED: stub-two" in r.rows[AI_GATE]["command"],
          "a BLOCKED record names the sub-check that blocked it")
    check(r.rc in (4, 5), f"a blocked extension gate keeps the run from being COMPLETE (rc={r.rc})")

    st = runs["hw-disbelieved"].statuses()
    check(st.get(PROXY_GATE) == "FAIL", f"exit 0 with a verdict that is not PASS is FAIL, not PASS ({st.get(PROXY_GATE)})")
    check(st.get(AI_GATE) == "FAIL", f"exit 0 with a PASS verdict for ANOTHER candidate's SHA-256 is FAIL ({st.get(AI_GATE)})")
    st = runs["hw-noverdict-wronggate"].statuses()
    check(st.get(PROXY_GATE) == "FAIL", f"exit 0 with no verdict.json at all is FAIL ({st.get(PROXY_GATE)})")
    check(st.get(AI_GATE) == "FAIL", f"exit 0 with another gate's verdict is FAIL ({st.get(AI_GATE)})")

    r = runs["hw-fail-nocapture"]
    st = r.statuses()
    check(st.get(PROXY_GATE) == "FAIL", f"a harness that exits 1 is FAIL ({st.get(PROXY_GATE)})")
    ev = (r.doc or {}).get("evidence", {})
    check(st.get(AI_GATE) == "PASS" and ev.get("status") == "INCOMPLETE" and AI_GATE in ev.get("error", "")
          and "gate-capture" in ev.get("error", "") and r.rc != 0,
          f"a harness PASS with no packet capture retained makes the evidence INCOMPLETE and the run non-zero ({ev.get('status')}, rc={r.rc})")

    # No browser binary to drive: the harness is not run and the gate is BLOCKED.
    r = accept(tree, tmp / "hw-nobinary", STUB_PROXY_HARNESS="pass", STUB_AI_HARNESS="pass")
    st = r.statuses()
    check(st.get(PROXY_GATE) == "BLOCKED" and st.get(AI_GATE) == "BLOCKED"
          and "not run" in r.rows[PROXY_GATE].get("command", ""),
          f"with no browser binary in the candidate the harness gates are BLOCKED, whatever the harness would say ({st.get(PROXY_GATE)}, {st.get(AI_GATE)})")



def main() -> int:
    with tempfile.TemporaryDirectory(prefix="openbook-acceptance-test-") as td:
        tmp = Path(td)
        gpg_key()
        # The cases that launch the fake browser wait out the launch gate's 30 s
        # each, so they run beside the quick ones.
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            slow = [pool.submit(evidence_retention, tmp), pool.submit(complete_and_failed_runs, tmp),
                    pool.submit(scope_gate_harness_wiring, tmp)]
            exit_contract_unit(tmp)
            exit_contract_script(tmp)
            unwritable_destination(tmp)
            su_validator(tmp)
            su_through_acceptance(tmp)
            for f in slow:
                f.result()
    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
