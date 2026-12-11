#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Evidence for the `signed-update-n-to-n1` gate: produce it, and validate it.

The gate asks one question of ONE candidate: does an install of the previously
published, signed release N upgrade to this exact candidate (N+1) over the
signed APT channel — and does the client refuse an unsigned channel, a
downgrade, and a package whose bytes do not match the signed index?

  run       performs the upgrade with the real apt and dpkg in an ISOLATED root
            (never the host's package database) and writes the evidence
            document. Nobody edits that document by hand.
  validate  is what build/scripts/candidate-acceptance.sh calls. It decides the
            gate's single record for the candidate: PASS, FAIL or BLOCKED.

`run` has two modes, and the difference is the whole point:

  * with --predecessor-approval (+ --approval-keyring, --approval-signer) the
    predecessor is shown to be a PROMOTED release: its signed approval verifies
    against the pinned key and names the predecessor's SHA-256. Only this mode
    can yield a PASS.
  * with --rehearsal nothing about the predecessor is claimed. The document is
    stamped `"rehearsal": true` and `validate` turns it into BLOCKED, whatever
    its cases say. A rehearsal with synthetic packages and disposable keys shows
    the mechanism works; it is not an upgrade from a published release.

Exit status of `run`: 0 every case passed (a rehearsal still does not satisfy
the gate); 1 a case failed; 2 usage; 3 an input could not be used; 4 a required
tool is missing. Exit status of `validate`: 0 PASS; 1 FAIL (the evidence is
rejected, or it reports a failed case); 77 BLOCKED (a rehearsal).
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

GATE = "signed-update-n-to-n1"
KIND = "installed-candidate"
MANIFEST_KIND = "openbook-signed-update-evidence"
PRODUCER = "build/scripts/signed_update_evidence.py"
UTC_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
FUTURE_TOLERANCE = datetime.timedelta(minutes=10)
SHA256_RE = re.compile(r"[0-9a-f]{64}")
# Every one of these must be present, once, and PASS.
REQUIRED_CASES = (
    "predecessor-installed-from-signed-channel",
    "unsigned-channel-rejected",
    "mismatched-package-hash-refused",
    "signed-upgrade-accepted",
    "downgrade-rejected",
)
HERE = Path(__file__).resolve().parent
DEFAULT_MANDATORY = HERE.parent.parent / "release" / "mandatory-gates.json"


def utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------
# validate
# --------------------------------------------------------------------------
def validate(doc, candidate_sha256: str, *, max_age_days: int, now: datetime.datetime | None = None
             ) -> tuple[str, str]:
    """(status, reason) of the gate for the candidate with this SHA-256."""
    now = now or utc_now()

    def rejected(why: str) -> tuple[str, str]:
        return "FAIL", f"signed-update evidence rejected: {why}"

    if not isinstance(doc, dict):
        return rejected("the document is not a JSON object")
    if doc.get("manifest_kind") != MANIFEST_KIND or doc.get("schema_version") != 1:
        return rejected(f"manifest_kind/schema_version is {doc.get('manifest_kind')!r}/"
                        f"{doc.get('schema_version')!r}, not {MANIFEST_KIND!r}/1")
    if doc.get("gate") != GATE:
        return rejected(f"it is evidence for gate {doc.get('gate')!r}, not {GATE!r}")
    if doc.get("kind") != KIND:
        return rejected(f"its evidence kind is {doc.get('kind')!r}, not {KIND!r}")
    if doc.get("producer") != PRODUCER:
        return rejected(f"its producer is {doc.get('producer')!r}, not {PRODUCER!r}")
    cand = doc.get("candidate")
    cand_sha = cand.get("sha256") if isinstance(cand, dict) else None
    if not isinstance(cand_sha, str) or not SHA256_RE.fullmatch(cand_sha):
        return rejected("it carries no candidate SHA-256")
    if cand_sha != candidate_sha256:
        return rejected(f"it is evidence for a different artifact ({cand_sha[:12]}…, not "
                        f"{candidate_sha256[:12]}…)")
    pred = doc.get("predecessor")
    pred_sha = pred.get("sha256") if isinstance(pred, dict) else None
    if not isinstance(pred_sha, str) or not SHA256_RE.fullmatch(pred_sha):
        return rejected("it carries no predecessor SHA-256")
    if pred_sha == cand_sha:
        return rejected("predecessor and candidate are the same artifact")
    try:
        observed = datetime.datetime.strptime(str(doc.get("observed_utc")), UTC_FORMAT).replace(
            tzinfo=datetime.timezone.utc)
    except ValueError:
        return rejected(f"observed_utc {doc.get('observed_utc')!r} is not {UTC_FORMAT}")
    if observed > now + FUTURE_TOLERANCE:
        return rejected(f"observed_utc {doc['observed_utc']} is in the future")
    if now - observed > datetime.timedelta(days=max_age_days):
        return rejected(f"stale: observed {doc['observed_utc']}, more than {max_age_days} days ago")
    cases = doc.get("cases")
    if not isinstance(cases, list) or not all(isinstance(c, dict) for c in cases):
        return rejected("'cases' is not a list of records")
    seen: dict[str, list] = {}
    for c in cases:
        seen.setdefault(str(c.get("id")), []).append(c.get("status"))
    for cid in REQUIRED_CASES:
        if cid not in seen:
            return rejected(f"required case {cid!r} is missing")
        if len(seen[cid]) != 1:
            return rejected(f"case {cid!r} is recorded {len(seen[cid])} times")
    failed = [cid for cid in REQUIRED_CASES if seen[cid][0] != "PASS"]
    if failed:
        return "FAIL", "signed-update test FAILED for this candidate: " + ", ".join(
            f"{cid} is {seen[cid][0]!r}" for cid in failed)
    rehearsal = doc.get("rehearsal")
    if not isinstance(rehearsal, bool):
        return rejected("'rehearsal' is not a boolean")
    approval = pred.get("approval") if isinstance(pred, dict) else None
    if rehearsal or pred.get("published") is not True:
        return "BLOCKED", ("FIXTURE REHEARSAL only: the predecessor is not shown to be a previously "
                           "published, signed release, so this does not satisfy the gate")
    if not (isinstance(approval, dict) and approval.get("verified") is True
            and approval.get("candidate_sha256") == pred_sha
            and re.fullmatch(r"[0-9A-F]{40}", str(approval.get("signer", "")))):
        return rejected("the predecessor is marked published but carries no verified signed approval "
                        "naming its SHA-256")
    if doc.get("status") != "PASS":
        return rejected(f"every case passed but the document's status is {doc.get('status')!r}")
    return "PASS", (f"upgrade from published {pred.get('version')} ({pred_sha[:12]}…) to this candidate "
                    f"accepted over the signed channel; unsigned, downgrade and mismatched-hash refused")


def cmd_validate(args) -> int:
    try:
        policy = json.loads(Path(args.mandatory).read_text(encoding="utf-8"))
        max_age = int(policy["evidence_rules"][KIND]["max_age_days"])
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f"FAIL: cannot read the freshness rule from {args.mandatory}: {e}")
        return 1
    try:
        doc = json.loads(Path(args.evidence).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"FAIL: signed-update evidence rejected: cannot read {args.evidence}: {e}")
        return 1
    status, reason = validate(doc, args.candidate_sha256, max_age_days=max_age)
    print(f"{status}: {reason}")
    if status == "PASS" and args.observed_out:
        Path(args.observed_out).write_text(doc["observed_utc"] + "\n", encoding="utf-8")
    return {"PASS": 0, "BLOCKED": 77}.get(status, 1)


# --------------------------------------------------------------------------
# run
# --------------------------------------------------------------------------
class Unusable(Exception):
    """An input the test cannot use (exit 3)."""


class AptRoot:
    """An isolated apt + dpkg root. The host's package database is never read
    or written: every apt path is derived from `Dir`, set through APT_CONFIG so
    the host's apt.conf.d is not loaded either."""

    def __init__(self, root: Path, keyring: Path, arch: str, logs: Path):
        self.root, self.keyring, self.arch, self.logs = root, keyring, arch, logs
        for d in ("etc/apt/apt.conf.d", "etc/apt/preferences.d", "etc/apt/trusted.gpg.d",
                  "var/lib/apt/lists/partial", "var/cache/apt/archives/partial",
                  "var/lib/dpkg/info", "var/lib/dpkg/updates", "var/log"):
            (root / d).mkdir(parents=True, exist_ok=True)
        status = root / "var/lib/dpkg/status"
        if not status.exists():
            status.write_text("")
        self.conf = root / "etc/apt/isolated.conf"
        self.conf.write_text(
            f'Dir "{root}";\n'
            f'Dir::State::status "{status}";\n'
            f'APT::Architecture "{arch}";\nAPT::Architectures {{ "{arch}"; }};\n'
            'APT::Sandbox::User "root";\n'
            'APT::Get::AllowUnauthenticated "false";\n'
            'Acquire::AllowInsecureRepositories "false";\n'
            'Acquire::AllowDowngradeToInsecureRepositories "false";\n'
            'APT::Update::Error-Mode "any";\n'
            'Acquire::Languages "none";\n'
            'Debug::NoLocking "true";\n'
            'APT::Install-Recommends "false";\n'
            'Dir::Etc::sourceparts "-";\n')
        self.env = {**os.environ, "APT_CONFIG": str(self.conf), "LC_ALL": "C",
                    "DEBIAN_FRONTEND": "noninteractive"}

    def use(self, repo: Path, suite: str, component: str) -> None:
        (self.root / "etc/apt/sources.list").write_text(
            f"deb [signed-by={self.keyring} arch={self.arch}] copy:{repo} {suite} {component}\n")
        for d in ("var/lib/apt/lists", "var/cache/apt/archives"):
            for p in (self.root / d).iterdir():
                if p.is_file():
                    p.unlink()
            for p in (self.root / d / "partial").iterdir():
                p.unlink()
        for p in (self.root / "var/cache/apt").glob("*.bin"):
            p.unlink()

    def apt(self, log: str, *argv: str) -> subprocess.CompletedProcess:
        cp = subprocess.run(["apt-get", *argv], env=self.env, capture_output=True, text=True, timeout=600)
        with open(self.logs / log, "a", encoding="utf-8") as fh:
            fh.write(f"$ apt-get {' '.join(argv)}\n{cp.stdout}{cp.stderr}[exit {cp.returncode}]\n\n")
        return cp

    def downloaded(self) -> list[Path]:
        return sorted((self.root / "var/cache/apt/archives").glob("*.deb"))

    def dpkg_install(self, log: str, deb: Path) -> subprocess.CompletedProcess:
        argv = ["dpkg", f"--root={self.root}", "--force-script-chrootless"]
        if os.geteuid() != 0:
            argv.append("--force-not-root")
        argv += ["-i", str(deb)]
        cp = subprocess.run(argv, env={**self.env, "DPKG_ROOT": str(self.root)},
                            capture_output=True, text=True, timeout=600)
        with open(self.logs / log, "a", encoding="utf-8") as fh:
            fh.write(f"$ {' '.join(argv)}\n{cp.stdout}{cp.stderr}[exit {cp.returncode}]\n\n")
        return cp

    def installed_version(self, package: str) -> str:
        cp = subprocess.run(["dpkg-query", f"--root={self.root}", "-W", "-f=${Status}\\t${Version}", package],
                            capture_output=True, text=True)
        status, _, version = cp.stdout.partition("\t")
        return version if cp.returncode == 0 and status == "install ok installed" else ""


def deb_field(deb: Path, field: str) -> str:
    cp = subprocess.run(["dpkg-deb", "-f", str(deb), field], capture_output=True, text=True)
    if cp.returncode != 0 or not cp.stdout.strip():
        raise Unusable(f"{deb} is not a readable Debian package (no {field}): {cp.stderr.strip()}")
    return cp.stdout.strip()


def verify_approval(approval: Path, keyring: Path, signer: str, pred_sha: str) -> dict:
    """The predecessor's signed promotion approval: signature by the pinned key,
    and it names the predecessor's SHA-256."""
    signer = signer.replace(" ", "").upper()
    if not re.fullmatch(r"[0-9A-F]{40}", signer):
        raise Unusable("--approval-signer must be a full 40-hex fingerprint")
    sig = Path(str(approval) + ".asc")
    if not approval.is_file() or not sig.is_file():
        raise Unusable(f"{approval} and its detached signature {sig.name} are both required")
    cp = subprocess.run(["gpgv", "--status-fd", "1", "--keyring", str(keyring), str(sig), str(approval)],
                        capture_output=True, text=True)
    valid = [ln.split() for ln in cp.stdout.splitlines() if ln.startswith("[GNUPG:] VALIDSIG ")]
    good = any(ln.startswith("[GNUPG:] GOODSIG ") for ln in cp.stdout.splitlines())
    if cp.returncode != 0 or not good or len(valid) != 1:
        raise Unusable(f"the predecessor approval's signature does not verify against {keyring}")
    if signer not in (valid[0][2].upper(), valid[0][-1].upper()):
        raise Unusable(f"the predecessor approval was signed by {valid[0][-1]}, not the pinned {signer}")
    try:
        doc = json.loads(approval.read_text(encoding="utf-8"))
    except ValueError as e:
        raise Unusable(f"the predecessor approval is not JSON: {e}") from None
    if (doc.get("candidate") or {}).get("sha256") != pred_sha:
        raise Unusable("the predecessor approval names a different artifact than --predecessor")
    return {"verified": True, "signer": signer, "candidate_sha256": pred_sha,
            "approval_sha256": sha256_file(approval), "approved_utc": doc.get("approved_utc")}


def copy_repo(src: Path, dst: Path) -> Path:
    # The publisher's dists/ and pool/ are symlinks into a snapshot: follow them.
    shutil.copytree(src, dst, symlinks=False, ignore=shutil.ignore_patterns(".snapshots", ".previous", "*.lock"))
    return dst


def cmd_run(args) -> int:
    for tool in ("apt-get", "dpkg", "dpkg-deb", "dpkg-query"):
        if not shutil.which(tool):
            print(f"signed-update: required tool missing: {tool} (run on a Debian/Ubuntu host)", file=sys.stderr)
            return 4
    cand, pred = Path(args.candidate).resolve(), Path(args.predecessor).resolve()
    repo_n, repo_n1 = Path(args.repo_predecessor).resolve(), Path(args.repo_candidate).resolve()
    keyring = Path(args.keyring).resolve()
    try:
        for p in (cand, pred, keyring):
            if not p.is_file():
                raise Unusable(f"not a file: {p}")
        for r, suite in ((repo_n, args.suite_predecessor), (repo_n1, args.suite_candidate)):
            if not (r / "dists" / suite / "InRelease").is_file():
                raise Unusable(f"{r} has no signed dists/{suite}/InRelease")
        package = deb_field(cand, "Package")
        if deb_field(pred, "Package") != package:
            raise Unusable("candidate and predecessor are different packages")
        v_n, v_n1 = deb_field(pred, "Version"), deb_field(cand, "Version")
        arch = deb_field(cand, "Architecture")
        if arch == "all":
            arch = subprocess.run(["dpkg", "--print-architecture"], capture_output=True, text=True).stdout.strip()
        if subprocess.run(["dpkg", "--compare-versions", v_n1, "gt", v_n]).returncode != 0:
            raise Unusable(f"candidate version {v_n1} is not newer than predecessor {v_n}")
        sha_n, sha_n1 = sha256_file(pred), sha256_file(cand)
        if args.rehearsal:
            if args.predecessor_approval:
                raise Unusable("--rehearsal and --predecessor-approval are mutually exclusive")
            approval = None
        else:
            if not (args.predecessor_approval and args.approval_keyring and args.approval_signer):
                raise Unusable("without --rehearsal, --predecessor-approval, --approval-keyring and "
                               "--approval-signer are required: the predecessor must be a promoted release")
            if not shutil.which("gpgv"):
                raise Unusable("gpgv is required to verify the predecessor approval")
            if args.suite_predecessor == "dev":
                raise Unusable("a predecessor served from suite 'dev' was never published to consumers")
            approval = verify_approval(Path(args.predecessor_approval), Path(args.approval_keyring),
                                       args.approval_signer, sha_n)
    except Unusable as e:
        print(f"signed-update: error: {e}", file=sys.stderr)
        return 3

    work = Path(args.work) if args.work else Path(tempfile.mkdtemp(prefix="openbook-signed-update."))
    work.mkdir(parents=True, exist_ok=True)
    logs = work / "logs"
    logs.mkdir(exist_ok=True)
    root = AptRoot(work / "root", keyring, arch, logs)
    cases: list[dict] = []

    def case(cid: str, ok: bool, detail: str, log: str) -> bool:
        cases.append({"id": cid, "status": "PASS" if ok else "FAIL", "detail": detail, "log": f"logs/{log}"})
        print(f"  {cid:<44} {'PASS' if ok else 'FAIL'}  {detail}")
        return ok

    def fetch(log: str, *spec: str) -> tuple[subprocess.CompletedProcess, list[Path]]:
        cp = root.apt(log, "-y", "--download-only", *spec)
        return cp, root.downloaded()

    print(f"signed-update: {package} {v_n} -> {v_n1}" + ("  [FIXTURE REHEARSAL]" if args.rehearsal else ""))
    # 1. N installs from the signed channel that serves it.
    log = "1-install-predecessor.log"
    root.use(repo_n, args.suite_predecessor, args.component)
    up = root.apt(log, "update")
    cp, debs = fetch(log, "install", package)
    got = sha256_file(debs[0]) if len(debs) == 1 else None
    ok = up.returncode == 0 and cp.returncode == 0 and got == sha_n
    if ok:
        ok = root.dpkg_install(log, debs[0]).returncode == 0 and root.installed_version(package) == v_n
    proceed = case(REQUIRED_CASES[0], ok,
                   f"apt verified the signed index and fetched {str(got)[:12]}… (predecessor is {sha_n[:12]}…); "
                   f"installed version {root.installed_version(package) or 'none'}", log)

    if proceed:
        # 2. The same index and package WITHOUT a signature must not be used.
        log = "2-unsigned-channel.log"
        unsigned = copy_repo(repo_n1, work / "repo-unsigned")
        for name in ("InRelease", "Release.gpg"):
            (unsigned / "dists" / args.suite_candidate / name).unlink(missing_ok=True)
        root.use(unsigned, args.suite_candidate, args.component)
        up = root.apt(log, "update")
        cp, debs = fetch(log, "dist-upgrade")
        case(REQUIRED_CASES[1], up.returncode != 0 and not debs and root.installed_version(package) == v_n,
             f"apt-get update exit {up.returncode} on the unsigned repository; packages fetched: {len(debs)}", log)

        # 3. Signed index, but the package bytes are not the ones it names.
        log = "3-mismatched-hash.log"
        tampered = copy_repo(repo_n1, work / "repo-tampered")
        victims = [p for p in (tampered / "pool").rglob("*.deb") if sha256_file(p) == sha_n1]
        same_size_other_bytes = bool(victims)
        for p in victims:
            data = bytearray(p.read_bytes())
            size_n1 = len(data)
            data[-1] ^= 0xFF  # same size, different bytes
            p.write_bytes(bytes(data))
            served = sha256_file(p)
            same_size_other_bytes &= p.stat().st_size == size_n1 and served != sha_n1
            # apt's wording for this refusal differs by version (2.8 prints
            # "Hash Sum mismatch", 3.2 prints "Undetermined Error" for copy:),
            # so the log states the cause itself instead of relying on it.
            with open(root.logs / log, "a", encoding="utf-8") as fh:
                fh.write(f"signed-update: the signed index names sha256 {sha_n1} size {size_n1}; "
                         f"the served bytes are sha256 {served} size {p.stat().st_size}\n")
        root.use(tampered, args.suite_candidate, args.component)
        up = root.apt(log, "update")
        cp, debs = fetch(log, "dist-upgrade")
        case(REQUIRED_CASES[2],
             same_size_other_bytes and up.returncode == 0 and cp.returncode != 0 and not debs
             and root.installed_version(package) == v_n,
             f"signed index accepted (update exit {up.returncode}), altered package refused "
             f"(fetch exit {cp.returncode}, packages kept: {len(debs)}, pool objects altered: {len(victims)})", log)

        # 4. The real thing: signed index, matching bytes, newer version.
        log = "4-signed-upgrade.log"
        root.use(repo_n1, args.suite_candidate, args.component)
        up = root.apt(log, "update")
        cp, debs = fetch(log, "dist-upgrade")
        got = sha256_file(debs[0]) if len(debs) == 1 else None
        ok = up.returncode == 0 and cp.returncode == 0 and got == sha_n1
        if ok:
            ok = root.dpkg_install(log, debs[0]).returncode == 0 and root.installed_version(package) == v_n1
        upgraded = case(REQUIRED_CASES[3], ok,
                        f"apt fetched {str(got)[:12]}… (candidate is {sha_n1[:12]}…); installed version "
                        f"{root.installed_version(package) or 'none'}", log)

        if upgraded:
            # 5. With N+1 installed, the channel offering N must not take it back.
            log = "5-downgrade.log"
            root.use(repo_n, args.suite_predecessor, args.component)
            up = root.apt(log, "update")
            cp1, debs1 = fetch(log, "dist-upgrade")
            cp2, debs2 = fetch(log, "install", f"{package}={v_n}")
            case(REQUIRED_CASES[4],
                 up.returncode == 0 and not debs1 and cp2.returncode != 0 and not debs2
                 and root.installed_version(package) == v_n1,
                 f"dist-upgrade fetched {len(debs1)} package(s); explicit install of {v_n} exit {cp2.returncode}; "
                 f"installed version still {root.installed_version(package) or 'none'}", log)

    done = {c["id"] for c in cases}
    for cid in REQUIRED_CASES:
        if cid not in done:
            cases.append({"id": cid, "status": "NOT_RUN", "detail": "an earlier case failed", "log": None})
    all_pass = all(c["status"] == "PASS" for c in cases)
    doc = {
        "manifest_kind": MANIFEST_KIND, "schema_version": 1,
        "gate": GATE, "kind": KIND, "producer": PRODUCER,
        "observed_utc": utc_now().strftime(UTC_FORMAT),
        "rehearsal": bool(args.rehearsal),
        "status": ("REHEARSAL" if args.rehearsal else ("PASS" if all_pass else "FAIL")),
        "rehearsal_result": (("PASS" if all_pass else "FAIL") if args.rehearsal else None),
        "note": ("FIXTURE REHEARSAL: the predecessor is not a published release; this document cannot "
                 "satisfy the gate." if args.rehearsal else
                 "Upgrade from a promoted predecessor over the signed channel, in an isolated dpkg root."),
        "candidate": {"archive": cand.name, "sha256": sha_n1, "package": package, "version": v_n1},
        "predecessor": {"archive": pred.name, "sha256": sha_n, "version": v_n,
                        "published": approval is not None, "approval": approval},
        "channel": {
            "keyring_sha256": sha256_file(keyring),
            "predecessor": {"suite": args.suite_predecessor, "inrelease_sha256": sha256_file(
                repo_n / "dists" / args.suite_predecessor / "InRelease")},
            "candidate": {"suite": args.suite_candidate, "inrelease_sha256": sha256_file(
                repo_n1 / "dists" / args.suite_candidate / "InRelease")},
        },
        "environment": {
            "apt": subprocess.run(["apt-get", "--version"], capture_output=True, text=True).stdout.splitlines()[0],
            "dpkg": subprocess.run(["dpkg", "--version"], capture_output=True, text=True).stdout.splitlines()[0],
            "package_database": "isolated root (dpkg --root); the host database is untouched",
        },
        "cases": cases,
    }
    out = Path(args.out)
    tmp = out.with_name(out.name + f".tmp.{os.getpid()}")
    tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, out)
    print(f"signed-update: evidence {out}  (transcripts: {logs})")
    if args.rehearsal:
        print("signed-update: FIXTURE REHEARSAL — this does NOT satisfy the signed-update-n-to-n1 gate.")
    return 0 if all_pass else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="perform the upgrade test and write the evidence")
    r.add_argument("--candidate", required=True, help="the N+1 .deb under test")
    r.add_argument("--predecessor", required=True, help="the N .deb")
    r.add_argument("--repo-predecessor", required=True, help="signed APT repository serving N")
    r.add_argument("--repo-candidate", required=True, help="signed APT repository serving N+1")
    r.add_argument("--suite-predecessor", default="stable")
    r.add_argument("--suite-candidate", default="stable")
    r.add_argument("--component", default="main")
    r.add_argument("--keyring", required=True, help="the channel's public key (what a client pins)")
    r.add_argument("--predecessor-approval", help="N's signed <artifact>.approval.json (+ .asc beside it)")
    r.add_argument("--approval-keyring", help="isolated keyring holding the approval signer")
    r.add_argument("--approval-signer", help="40-hex fingerprint the approval must be signed by")
    r.add_argument("--rehearsal", action="store_true",
                   help="fixture rehearsal: claims nothing about the predecessor; can never satisfy the gate")
    r.add_argument("--out", required=True)
    r.add_argument("--work", help="work directory (kept; holds the isolated root and transcripts)")
    r.set_defaults(fn=cmd_run)
    v = sub.add_parser("validate", help="decide the gate's record for one candidate")
    v.add_argument("--evidence", required=True)
    v.add_argument("--candidate-sha256", required=True)
    v.add_argument("--mandatory", default=str(DEFAULT_MANDATORY))
    v.add_argument("--observed-out", help="write the evidence's observed_utc here when it is a PASS")
    v.set_defaults(fn=cmd_validate)
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
