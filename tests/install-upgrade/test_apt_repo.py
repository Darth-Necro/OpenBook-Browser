#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""APT repository publisher gate (T3-12/13, OBT4-09/10, OBT5-06..09, OB6-05/13/16).

Every control drives the PRODUCTION entry point — `bash build/scripts/
make-apt-repo.sh` with its real arguments — against inert .debs built with the
real dpkg-deb, indexed by the real dpkg-scanpackages / apt-ftparchive, and
signed by THROWAWAY gpg keys in isolated GNUPGHOMEs. No production keys, no
trusted=yes, no weakening of verification.

Original invariants (T3-12/T3-13):
  * the generated Release carries the SHA256 index-hash chain APT requires;
  * those hashes actually match the Packages index (tamper-detectable);
  * a relative --out works; a deliberate SOURCE_DATE_EPOCH is required.

OBT4-09 / OBT4-10: N1 signing-key-missing and N2 promotion-boundary failure
  leave the prior signed repo byte-for-byte intact; P1 hash chain + bounded
  Valid-Until anchored to PUBLICATION time; N3 stale Valid-Until is detectable.

OBT5-06..09: control-metadata indexing of the real emitted filename; serving-
  account traversal; flock concurrency (no dangling `current`); legacy real-dir
  migration.

tester6 (OB6) regression controls, each FAILs on the pre-fix script and PASSes
after:
  OB6-13 (channel policy, APT side): the CONSUMER suite is published ONLY with a
    signed candidate approval (--approval FILE + FILE.asc) verified via gpgv
    --status-fd + pin-signer.sh against an ISOLATED keyring; publishing with no
    channel flag is REFUSED (exit 8); an approval signed by a decoy key whose UID
    contains the approved fingerprint, an unknown key, a tampered approval, a
    wrong candidate hash/version, a non-PASS mandatory gate, a non-release
    classification, or an unpinned signing_identity are each REFUSED and publish
    nothing; a valid approval publishes; --dev-channel publishes ONLY to suite
    'dev' (DEV-UNPROMOTABLE marker) and can never target or become a consumer
    suite; --approval and --dev-channel are mutually exclusive.
  OB6-05 (newest-only index semantics): two versions of the same package
    produce EXACTLY ONE Packages stanza (the newest) while the older pool object
    is RETAINED for clients holding the earlier still-valid index (pre-fix:
    exit 5 "Packages index has 1 entries for 2 validated .deb(s)"). Also:
    same-version immutability (re-publishing 156.0-2 with different bytes is
    refused, exit 9, live untouched); --rollback flips to the previous validated
    snapshot WITHOUT re-signing or re-publishing bytes (and keeps the newer
    pool object fetchable); interrupted swap and signature failure under a live
    v1 leave v1 intact; concurrent publishers serialize under flock.
  OB6-16 (fixture): the PUBLIC repository fixture lives under a dedicated 0755
    directory (the gpg homes stay in a 0700 TemporaryDirectory). When running
    as root, a REAL traversal as uid 65534 (nobody) reads the published
    InRelease; otherwise the on-disk modes of the whole fixture-owned chain are
    asserted. Neither path is a silent skip.

Full `apt-get update` acceptance against a signed repo and real N->N+1 browser
upgrades remain BLOCKED (need apt/root and two signed builds + a VM) -- see
docs/UPDATE-CHANNEL.md.

Run: python3 tests/install-upgrade/test_apt_repo.py
     (as root, e.g. inside the build container, the OB6-16 traversal is real)
"""
from __future__ import annotations

import calendar
import hashlib
import json
import os
import re
import shutil
import stat as statmod
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "build" / "scripts" / "make-apt-repo.sh"
FAILURES: list[str] = []
CHECKS = 0

# Control groups. With no argument EVERY group runs (that is what the release
# gate and CI invoke); naming groups runs only those, which is how the per-
# finding before/after evidence for tester6 was captured. An unknown name is an
# ERROR, never a silent no-op, and a run that executes zero checks FAILS.
GROUPS = ("core", "OB6-05", "OB6-13", "OB6-16", "SIGNED-UPDATE")
SELECT: set[str] = set()


def selected(*tags: str) -> bool:
    return not SELECT or bool(SELECT.intersection(tags))

# A fixed build epoch (reproducible-build timestamp) that is deliberately OLD so
# it is clearly distinct from publication time.
BUILD_EPOCH = "1600000000"          # 2020-09-13
FRESH_PUBLISH_EPOCH = str(int(time.time()))  # now-ish, for a fresh publish

DEV = "dev"           # the unapproved developer channel's only suite
CONSUMER = "stable"   # the approval-gated consumer suite (script default)
REAL_DEB_NAME = "openbook-156.0-1-linux-x64.deb"  # exactly what package.sh emits
V1, V2 = "156.0-1", "156.0-2"


REQUIRE_TOOLS = os.environ.get("OPENBOOK_REQUIRE_TOOLS") == "1"


def skip_tool(reason: str) -> None:
    """SKIP on a developer machine, FAILURE in CI (OPENBOOK_REQUIRE_TOOLS=1)."""
    if REQUIRE_TOOLS:
        check(False, f"{reason} (OPENBOOK_REQUIRE_TOOLS=1: a missing tool is a failure, not a skip)")
    else:
        print(f"  SKIP: {reason}", file=sys.stderr)


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append(msg)
        print(f"  FAIL: {msg}", file=sys.stderr)


def sha256_file(p: str | Path) -> str:
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


# --- inert .deb fixtures ------------------------------------------------------

def make_deb(pool: str, filename: str | None = None, name: str = "openbook",
             ver: str = V1, arch: str = "amd64", payload: str = "x") -> Path:
    """Build an inert .deb with the REAL dpkg-deb. `filename` defaults to the
    Debian-standard name; pass REAL_DEB_NAME for the packager's non-standard
    name (control still carries the real arch). Different `payload` => different
    bytes for the same version (the immutability fixtures)."""
    filename = filename or f"{name}_{ver}_{arch}.deb"
    with tempfile.TemporaryDirectory() as d:
        pkg = Path(d, "pkg")
        (pkg / "DEBIAN").mkdir(parents=True)
        (pkg / "DEBIAN" / "control").write_text(
            f"Package: {name}\nVersion: {ver}\nArchitecture: {arch}\n"
            "Maintainer: OpenBook <security@openbook.browser>\nDescription: test\n")
        (pkg / "usr" / "lib" / "openbook").mkdir(parents=True)
        (pkg / "usr" / "lib" / "openbook" / "x").write_text(payload + "\n")
        out = Path(pool, filename)
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(pkg), str(out)],
                       check=True, capture_output=True)
    return out


def make_deb_named(pool: str, filename: str, name: str = "openbook", ver: str = V1,
                   arch: str = "amd64", payload: str = "x") -> Path:
    return make_deb(pool, filename, name=name, ver=ver, arch=arch, payload=payload)


# --- running the production entry point --------------------------------------

class Approval:
    """A signed candidate approval as the consumer channel consumes it."""
    def __init__(self, path: Path, keyring: Path, signer: str) -> None:
        self.path, self.keyring, self.signer = path, keyring, signer

    def args(self) -> list[str]:
        return ["--approval", str(self.path), "--approval-keyring", str(self.keyring),
                "--approval-signer", self.signer]


def _argv(pool: str | None, out: str, channel, extra: tuple[str, ...]) -> list[str]:
    argv = ["bash", str(SCRIPT), "--out", out]
    if pool is not None:
        argv += ["--pool", pool]
    if channel == DEV:
        argv.append("--dev-channel")
    elif isinstance(channel, Approval):
        argv += channel.args()
    elif channel is not None:
        raise ValueError(channel)
    return argv + list(extra)


def run(pool: str | None, out: str, cwd: str, epoch=BUILD_EPOCH, *, env_extra=None,
        path_prepend: str | None = None, channel=DEV,
        extra: tuple[str, ...] = ()) -> subprocess.CompletedProcess:
    """channel: DEV (--dev-channel), an Approval (--approval ...), or None (no
    channel flag at all — must be refused, OB6-13)."""
    env = os.environ.copy()
    if epoch is None:
        env.pop("SOURCE_DATE_EPOCH", None)
    else:
        env["SOURCE_DATE_EPOCH"] = epoch
    if env_extra:
        env.update(env_extra)
    if path_prepend:
        env["PATH"] = path_prepend + os.pathsep + env.get("PATH", "")
    return subprocess.run(_argv(pool, out, channel, extra), cwd=cwd, env=env,
                          capture_output=True, text=True)


def _spawn(pool: str, out: str, cwd: str, env_extra: dict) -> subprocess.Popen:
    env = os.environ.copy()
    env["SOURCE_DATE_EPOCH"] = BUILD_EPOCH
    env.update(env_extra)
    return subprocess.Popen(_argv(pool, out, DEV, ()), cwd=cwd, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def rollback(out: str, cwd: str, env_extra=None) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(["bash", str(SCRIPT), "--out", out, "--rollback"], cwd=cwd,
                          env=env, capture_output=True, text=True)


def dist(repo: str, suite: str) -> Path:
    return Path(repo, "dists", suite)


def packages_file(repo: str, suite: str) -> Path:
    return dist(repo, suite) / "main" / "binary-amd64" / "Packages"


def parse_packages(text: str) -> list[dict]:
    stanzas = []
    for block in re.split(r"\n\s*\n", text.strip()):
        if not block.strip():
            continue
        fields = {}
        for line in block.splitlines():
            if ": " in line and not line.startswith(" "):
                k, v = line.split(": ", 1)
                fields[k] = v.strip()
        stanzas.append(fields)
    return stanzas


def parse_valid_until(release_text: str) -> int | None:
    m = re.search(r"(?m)^Valid-Until:\s*(.+?)\s*$", release_text)
    if not m:
        return None
    return calendar.timegm(time.strptime(m.group(1), "%a, %d %b %Y %H:%M:%S UTC"))


def parse_date(release_text: str) -> int | None:
    m = re.search(r"(?m)^Date:\s*(.+?)\s*$", release_text)
    if not m:
        return None
    return calendar.timegm(time.strptime(m.group(1), "%a, %d %b %Y %H:%M:%S UTC"))


# --- disposable keys ------------------------------------------------------------

def _gpg(gnupghome: str, *args: str, input: str | None = None) -> subprocess.CompletedProcess:
    env = os.environ.copy(); env["GNUPGHOME"] = gnupghome
    return subprocess.run(["gpg", "--batch", *args], input=input, text=True, env=env,
                          capture_output=True)


def make_disposable_key(gnupghome: str, name: str = "OpenBook Test Disposable") -> str | None:
    """Create a throwaway signing key in an isolated 0700 GNUPGHOME. Return keyid."""
    os.makedirs(gnupghome, exist_ok=True)
    os.chmod(gnupghome, 0o700)
    params = (
        "%no-protection\nKey-Type: eddsa\nKey-Curve: ed25519\n"
        f"Name-Real: {name}\nName-Email: test@openbook.invalid\n"
        "Expire-Date: 0\n%commit\n")
    if _gpg(gnupghome, "--gen-key", input=params).returncode != 0:
        return None
    r = _gpg(gnupghome, "--list-secret-keys", "--with-colons")
    for line in r.stdout.splitlines():
        if line.startswith("sec:"):
            return line.split(":")[4]
    return None


def key_fingerprint(gnupghome: str, keyid: str) -> str:
    r = _gpg(gnupghome, "--list-keys", "--with-colons", keyid)
    for line in r.stdout.splitlines():
        if line.startswith("fpr:"):
            return line.split(":")[9].upper()
    raise RuntimeError("no fingerprint for " + keyid)


def export_keyring(dest: Path, *sources: tuple[str, str]) -> Path:
    """Write an ISOLATED binary keyring holding exactly the given public keys.
    Concatenated OpenPGP key packets form a valid keyring file for gpgv."""
    blob = b""
    for gnupghome, keyid in sources:
        env = os.environ.copy(); env["GNUPGHOME"] = gnupghome
        r = subprocess.run(["gpg", "--batch", "--export", keyid], env=env, capture_output=True)
        if r.returncode != 0 or not r.stdout:
            raise RuntimeError("export failed for " + keyid)
        blob += r.stdout
    dest.write_bytes(blob)
    return dest


def gpg_verify_good(gnupghome: str, sig: Path, signed: Path) -> bool:
    env = os.environ.copy(); env["GNUPGHOME"] = gnupghome
    r = subprocess.run(["gpg", "--verify", str(sig), str(signed)], env=env,
                       text=True, capture_output=True)
    return "Good signature" in (r.stderr + r.stdout)


# --- candidate approvals (SHARED CONTRACT, schema 1) -----------------------------

def approval_gates(sha: str, *, gate_status: str = "PASS", gate_sha: str | None = None,
                   omit_gate: str | None = None,
                   gate_kind: tuple[str, str] | None = None) -> list[dict]:
    """One entry per gate the CURRENT promotion policy requires, exactly as
    build/scripts/promote_candidate.py lists them. The publisher derives that set
    itself (mandatory-gates.json cross-checked against the scope manifest), so a
    fixture with an invented or shorter list would be refused — which is the
    point. gate_status / gate_sha corrupt ONE gate; omit_gate drops one;
    gate_kind=(id, kind) files one gate under another evidence kind."""
    policy = json.loads((ROOT / "release" / "mandatory-gates.json").read_text())["gates"]
    victim = "independent-egress-capture"
    gates = []
    for gid in sorted(policy):
        if gid == omit_gate:
            continue
        kind = sorted(policy[gid]["allowed_kinds"])[0]
        if gate_kind and gate_kind[0] == gid:
            kind = gate_kind[1]
        gates.append({"id": gid, "kind": kind,
                      "status": gate_status if gid == victim else "PASS",
                      "candidate_sha256": (gate_sha or sha) if gid == victim else sha})
    return gates


def write_approval(dest_dir: str, deb: Path, *, sign_home: str, sign_keyid: str,
                   signing_identity: str, keyring: Path, allow: str | None = None,
                   version: str | None = None, sha256: str | None = None,
                   classification: str = "release", gate_status: str = "PASS",
                   gate_sha: str | None = None, omit_gate: str | None = None,
                   gate_kind: tuple[str, str] | None = None, tag: str = "") -> Approval:
    """<candidate>.approval.json + detached ASCII-armored .asc, exactly the
    contract the release workstream emits. Knobs produce the NEGATIVE fixtures."""
    sha = sha256 or sha256_file(deb)
    ver = version or subprocess.run(["dpkg-deb", "-f", str(deb), "Version"], check=True,
                                    capture_output=True, text=True).stdout.strip()
    doc = {
        "approval_kind": "openbook-candidate-approval",
        "schema_version": 1,
        "candidate": {"archive": deb.name, "sha256": sha, "version": ver,
                      "source_revision": "80a3710", "build_id": "20260916000000"},
        "signing_identity": signing_identity,
        "approved_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "mandatory_gates": approval_gates(sha, gate_status=gate_status, gate_sha=gate_sha,
                                          omit_gate=omit_gate, gate_kind=gate_kind),
        "classification": classification,
    }
    os.makedirs(dest_dir, exist_ok=True)
    path = Path(dest_dir, f"{deb.name}{tag}.approval.json")
    path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    asc = Path(str(path) + ".asc")
    r = _gpg(sign_home, "--yes", "--armor", "--detach-sign", "--local-user", sign_keyid,
             "-o", str(asc), str(path))
    if r.returncode != 0:
        raise RuntimeError("approval signing failed: " + r.stderr)
    return Approval(path, keyring, allow or signing_identity)


# --- OB6-16: the PUBLIC fixture root ----------------------------------------------

def _chain_traversable(path: str) -> bool:
    """True when `path` and every ancestor grant other-execute (traversal)."""
    p = os.path.realpath(path)
    while True:
        if not (os.stat(p).st_mode & statmod.S_IXOTH):
            return False
        parent = os.path.dirname(p)
        if parent == p:
            return True
        p = parent


def make_public_fixture_root() -> tuple[str, bool]:
    """A dedicated 0755 directory for the PUBLIC repositories (OB6-16). The
    tempfile.TemporaryDirectory used for gpg homes/pools is 0700 and stays so.
    Prefer a base whose whole ancestor chain is world-traversable (so a real
    traversal as another uid can reach it); report whether one was found."""
    for base in (os.environ.get("TMPDIR"), "/tmp", "/var/tmp"):
        if base and os.path.isdir(base) and _chain_traversable(base):
            pub = tempfile.mkdtemp(prefix="openbook-apt-public.", dir=base)
            os.chmod(pub, 0o755)
            return pub, True
    pub = tempfile.mkdtemp(prefix="openbook-apt-public.")
    os.chmod(pub, 0o755)
    return pub, False


def main(argv: list[str] | None = None) -> int:
    global SELECT
    SELECT = set(argv if argv is not None else sys.argv[1:])
    unknown = SELECT - set(GROUPS)
    if unknown:
        print(f"unknown control group(s): {sorted(unknown)}; known: {list(GROUPS)}", file=sys.stderr)
        return 2
    if not shutil.which("dpkg-deb"):
        skip_tool("dpkg-deb unavailable")
        if REQUIRE_TOOLS:
            return 1
        print("OK: apt repo — skipped"); return 0
    have_gpg = shutil.which("gpg") is not None and shutil.which("gpgv") is not None

    pub, pub_ok = make_public_fixture_root()
    try:
        with tempfile.TemporaryDirectory() as priv:   # 0700: keys, pools, approvals
            _main_controls(priv, pub, pub_ok, have_gpg)
    finally:
        shutil.rmtree(pub, ignore_errors=True)

    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks", file=sys.stderr)
        return 1
    if CHECKS == 0:
        print(f"FAILED: selection {sorted(SELECT)} executed ZERO checks", file=sys.stderr)
        return 1
    print(f"OK: apt repo publisher — {CHECKS} checks passed{' ' + repr(sorted(SELECT)) if SELECT else ''}.")
    return 0


def _main_controls(priv: str, pub: str, pub_ok: bool, have_gpg: bool) -> None:
    pool = os.path.join(priv, "pool"); os.makedirs(pool)
    make_deb(pool)

    # ---- structural controls (no gpg needed) ------------------------------
    if selected("core"):
        repo = os.path.join(pub, "repo")
        cp = run(pool, repo, cwd=priv)
        # No signing key -> fail-closed exit 5, publishing nothing.
        check(cp.returncode == 5, f"unsigned run must fail closed (exit 5); got {cp.returncode}\n{cp.stderr}")
        check(not (dist(repo, DEV) / "Release").is_file(),
              "unsigned run must NOT publish a client-facing Release (fail closed, no publication)")

        # T3-13: a RELATIVE --out is resolved against the cwd, not mangled. Unsigned
        # still exits 5 (fail closed) and publishes nothing, but the script must have
        # got far enough to create the out dir + its publish lock there.
        cp2 = run(pool, "relrepo", cwd=pub)
        check(cp2.returncode == 5,
              f"T3-13: a relative --out must be accepted and still fail closed (exit 5); got {cp2.returncode}\n{cp2.stderr}")
        check(Path(pub, "relrepo", ".publish.lock").is_file(),
              "T3-13: a relative --out must resolve against the cwd (the out dir + publish lock are created there)")
        check(not Path(pub, "relrepo", "dists").exists(),
              "T3-13: the relative-out unsigned run still publishes nothing")

        # T3-13: SOURCE_DATE_EPOCH is required (no silent epoch 0).
        cp3 = run(pool, os.path.join(pub, "r3"), cwd=priv, epoch=None)
        check(cp3.returncode == 2, f"missing SOURCE_DATE_EPOCH must fail (exit 2); got {cp3.returncode}")

    # ---- OB6-13: channel policy that needs no key at all --------------------
    if selected("OB6-13"):
        _ob6_13_keyless_channel_policy(priv, pub, pool)

    # ---- signing-dependent controls ------------------------------------------
    if not have_gpg:
        skip_tool("gpg/gpgv unavailable — signing-dependent controls skipped")
        return
    gnupghome = os.path.join(priv, "gnupg")
    keyid = make_disposable_key(gnupghome)
    if not keyid:
        skip_tool("could not create a disposable gpg key")
        return
    signenv = {"GNUPGHOME": gnupghome, "OPENBOOK_APT_SIGN_KEY": keyid,
               "OPENBOOK_APT_VALID_SECONDS": "3600"}
    if selected("core"):
        _run_signed_controls(priv, pub, pool, gnupghome, signenv)
        _t5_06_index_by_metadata(priv, pub, signenv)
        _t5_08_concurrent_publishers(priv, pub, signenv)
        _t5_09_legacy_layout_migration(priv, pub, signenv)
    if selected("OB6-16"):
        _ob6_16_serving_traversal(priv, pub, pub_ok, signenv)
    if not selected("OB6-05", "OB6-13", "SIGNED-UPDATE"):
        return
    kit = _approval_kit(priv, gnupghome)
    if kit is None:
        check(False, "OB6-13: could not create the disposable approval/decoy keys")
        return
    if selected("OB6-13"):
        _ob6_13_approval_gate(priv, pub, signenv, kit)
    if selected("OB6-05"):
        _ob6_05_newest_only_semantics(priv, pub, signenv, kit)
    if selected("SIGNED-UPDATE"):
        _signed_update_tool(priv, pub, signenv, kit, keyid)


def _signed_update_tool(priv: str, pub: str, signenv: dict, kit: ApprovalKit, apt_keyid: str) -> None:
    """build/scripts/signed_update_evidence.py against synthetic packages,
    disposable keys and repositories the real publisher wrote. The upgrade runs
    through the real apt-get and dpkg in an isolated root.

    This is a FIXTURE test of the tool. Its packages are inert and its keys are
    thrown away with the temporary directory, so nothing it writes is evidence
    for any real candidate — a real candidate has a different SHA-256, and the
    validator binds the evidence to that."""
    tool = [sys.executable, str(ROOT / "build" / "scripts" / "signed_update_evidence.py")]
    if not all(shutil.which(t) for t in ("apt-get", "dpkg", "dpkg-query")):
        print("  SKIP: apt-get/dpkg unavailable — signed-update tool not exercised", file=sys.stderr)
        return
    fresh = {**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": FRESH_PUBLISH_EPOCH}
    pool_n = os.path.join(priv, "su_n"); os.makedirs(pool_n)
    pool_n1 = os.path.join(priv, "su_n1"); os.makedirs(pool_n1)
    d_n = make_deb(pool_n, ver=V1, payload="su-n")
    shutil.copy2(d_n, pool_n1)
    d_n1 = make_deb(pool_n1, ver=V2, payload="su-n1")
    keyring = export_keyring(Path(priv, "su-channel.gpg"), (signenv["GNUPGHOME"], apt_keyid))
    dev_n, dev_n1, pub_n = (os.path.join(pub, n) for n in ("su_dev_n", "su_dev_n1", "su_consumer_n"))
    ap_n = kit.approve(d_n, tag=".su")
    for label, cp in (("N to dev", run(pool_n, dev_n, cwd=priv, env_extra=fresh)),
                      ("N+1 to dev", run(pool_n1, dev_n1, cwd=priv, env_extra=fresh)),
                      ("approved N to the consumer suite", run(pool_n, pub_n, cwd=priv, env_extra=fresh, channel=ap_n))):
        check(cp.returncode == 0, f"SIGNED-UPDATE fixture: publishing {label} succeeds; got {cp.returncode}\n{cp.stderr[-300:]}")
        if cp.returncode != 0:
            return

    def tool_run(name: str, *extra: str, repo_n: str = dev_n, suite_n: str = DEV):
        out = Path(priv, f"su-{name}.json")
        cp = subprocess.run(
            tool + ["run", "--candidate", str(d_n1), "--predecessor", str(d_n),
                    "--repo-predecessor", repo_n, "--suite-predecessor", suite_n,
                    "--repo-candidate", dev_n1, "--suite-candidate", DEV, "--keyring", str(keyring),
                    "--out", str(out), "--work", os.path.join(priv, f"su-work-{name}"), *extra],
            capture_output=True, text=True)
        return cp, (json.loads(out.read_text()) if out.is_file() else None), out

    def verdict(out: Path, sha: str) -> tuple[int, str]:
        cp = subprocess.run(tool + ["validate", "--evidence", str(out), "--candidate-sha256", sha],
                            capture_output=True, text=True)
        return cp.returncode, cp.stdout.strip()

    wanted = ["predecessor-installed-from-signed-channel", "unsigned-channel-rejected",
              "mismatched-package-hash-refused", "signed-upgrade-accepted", "downgrade-rejected"]

    # ---- rehearsal: the mechanism works, and can never satisfy the gate -----
    cp, doc, out = tool_run("rehearsal", "--rehearsal")
    check(cp.returncode == 0 and doc is not None,
          f"SIGNED-UPDATE: the rehearsal runs to the end; got {cp.returncode}\n{cp.stdout[-600:]}{cp.stderr[-300:]}")
    if doc is None:
        return
    got = {c["id"]: c["status"] for c in doc["cases"]}
    for cid in wanted:
        check(got.get(cid) == "PASS", f"SIGNED-UPDATE rehearsal: case {cid} is PASS (got {got.get(cid)})")
    check(doc["candidate"]["sha256"] == sha256_file(d_n1) and doc["predecessor"]["sha256"] == sha256_file(d_n),
          "SIGNED-UPDATE: the evidence is bound to the exact candidate and predecessor bytes")
    check(doc["rehearsal"] is True and doc["status"] == "REHEARSAL" and doc["predecessor"]["published"] is False,
          "SIGNED-UPDATE: a rehearsal is stamped as one and claims no published predecessor")
    logs = Path(priv, "su-work-rehearsal", "logs")
    text = {p.name: p.read_text() for p in logs.glob("*.log")}
    check("is not signed" in text.get("2-unsigned-channel.log", ""),
          "SIGNED-UPDATE: apt itself reports the unsigned repository as not signed")
    # apt 2.8 names the cause ("Hash Sum mismatch"); apt 3.2 refuses the same
    # bytes with "Undetermined Error". So: apt must fail to fetch the .deb, must
    # not name any OTHER cause, and the tool's own line must show that the only
    # difference from the signed index is the content hash (same size).
    t3 = text.get("3-mismatched-hash.log", "")
    check(re.search(r"Failed to fetch \S+\.deb", t3) is not None,
          "SIGNED-UPDATE: apt itself fails to fetch the altered package")
    check("Hash Sum mismatch" in t3 or not any(w in t3 for w in (
              "is not signed", "NO_PUBKEY", "BADSIG", "unexpected size", "Not Found", "404")),
          "SIGNED-UPDATE: apt names no cause other than the hash for refusing the altered package")
    m3 = re.search(r"index names sha256 ([0-9a-f]{64}) size (\d+); "
                   r"the served bytes are sha256 ([0-9a-f]{64}) size (\d+)", t3)
    check(m3 is not None and m3.group(1) == sha256_file(d_n1) and m3.group(1) != m3.group(3)
          and m3.group(2) == m3.group(4),
          "SIGNED-UPDATE: the refused package differs from the signed index in content hash only")
    check("downgraded" in text.get("5-downgrade.log", ""),
          "SIGNED-UPDATE: apt itself refuses the downgrade")
    rc, why = verdict(out, sha256_file(d_n1))
    check(rc == 77 and why.startswith("BLOCKED") and "REHEARSAL" in why,
          f"SIGNED-UPDATE: a rehearsal validates to BLOCKED, never PASS (rc={rc}: {why})")

    # ---- without --rehearsal a promoted predecessor is required -------------
    cp, doc, _ = tool_run("no-approval")
    check(cp.returncode == 3 and doc is None and "promoted release" in cp.stderr,
          f"SIGNED-UPDATE: no rehearsal flag and no predecessor approval is refused (exit 3); got {cp.returncode}")
    args = ("--predecessor-approval", str(ap_n.path), "--approval-keyring", str(kit.keyring))
    cp, doc, _ = tool_run("dev-predecessor", *args, "--approval-signer", kit.fpr)
    check(cp.returncode == 3 and doc is None and "'dev'" in cp.stderr,
          f"SIGNED-UPDATE: a predecessor served only from suite dev is not 'published'; got {cp.returncode}")
    cp, doc, _ = tool_run("wrong-signer", *args, "--approval-signer", kit.decoy_fpr, repo_n=pub_n, suite_n=CONSUMER)
    check(cp.returncode == 3 and doc is None and "pinned" in cp.stderr,
          f"SIGNED-UPDATE: an approval not signed by the pinned key is refused; got {cp.returncode} {cp.stderr[-200:]}")
    cp, doc, _ = tool_run("decoy-keyring", "--predecessor-approval", str(ap_n.path), "--approval-keyring",
                          str(kit.keyring_decoy_only), "--approval-signer", kit.fpr, repo_n=pub_n, suite_n=CONSUMER)
    check(cp.returncode == 3 and doc is None and "does not verify" in cp.stderr,
          f"SIGNED-UPDATE: an approval that does not verify against the keyring is refused; got {cp.returncode}")
    ap_other = kit.approve(d_n1, tag=".su-other")
    cp, doc, _ = tool_run("other-approval", "--predecessor-approval", str(ap_other.path), "--approval-keyring",
                          str(kit.keyring), "--approval-signer", kit.fpr, repo_n=pub_n, suite_n=CONSUMER)
    check(cp.returncode == 3 and doc is None and "different artifact" in cp.stderr,
          f"SIGNED-UPDATE: an approval for another artifact is refused; got {cp.returncode}")

    # ---- the real mode, on fixtures: predecessor promoted and on the consumer suite
    cp, doc, out = tool_run("published", *args, "--approval-signer", kit.fpr, repo_n=pub_n, suite_n=CONSUMER)
    check(cp.returncode == 0 and doc is not None and doc["status"] == "PASS" and doc["rehearsal"] is False
          and doc["predecessor"]["published"] is True
          and doc["predecessor"]["approval"]["candidate_sha256"] == sha256_file(d_n)
          and doc["predecessor"]["approval"]["signer"] == kit.fpr,
          f"SIGNED-UPDATE: with a verified predecessor approval the tool records a PASS for these fixture "
          f"packages; got {cp.returncode}\n{cp.stdout[-400:]}{cp.stderr[-300:]}")
    if doc is not None:
        rc, why = verdict(out, sha256_file(d_n1))
        check(rc == 0 and why.startswith("PASS"), f"SIGNED-UPDATE: that evidence validates for its own candidate (rc={rc}: {why})")
        rc, why = verdict(out, sha256_file(d_n))
        check(rc == 1 and "different artifact" in why,
              f"SIGNED-UPDATE: …and is rejected for any other artifact (rc={rc}: {why})")


def _ob6_13_keyless_channel_policy(priv: str, pub: str, pool: str) -> None:
    """OB6-13 channel policy that needs no signing key at all."""
    nochan = os.path.join(pub, "nochan")
    cp = run(pool, nochan, cwd=priv, channel=None)
    check(cp.returncode == 8,
          f"OB6-13: publishing with NO channel flag (no --approval, no --dev-channel) must be REFUSED (exit 8); got {cp.returncode}\n{cp.stderr}")
    check(not Path(nochan, "dists").exists() and not Path(nochan, "current").exists(),
          "OB6-13: a refused no-channel publish must publish NOTHING")
    cp = run(pool, os.path.join(pub, "devstable"), cwd=priv, extra=("--suite", CONSUMER))
    check(cp.returncode == 8,
          f"OB6-13: --dev-channel --suite {CONSUMER} (a consumer suite) must be REFUSED (exit 8); got {cp.returncode}\n{cp.stderr}")
    check(not Path(pub, "devstable", "dists").exists(),
          "OB6-13: a refused --dev-channel --suite stable publishes NOTHING")
    fake_approval = Path(priv, "fake.approval.json"); fake_approval.write_text("{}\n")
    cp = run(pool, os.path.join(pub, "both"), cwd=priv,
             extra=("--approval", str(fake_approval), "--dev-channel"))
    check(cp.returncode == 2,
          f"OB6-13: --approval and --dev-channel together must be a usage error (exit 2); got {cp.returncode}")
    check(not Path(pub, "both", "dists").exists(), "OB6-13: mutually-exclusive flags publish NOTHING")


def _run_signed_controls(priv: str, pub: str, pool: str, gnupghome: str, signenv: dict) -> None:
    srepo = os.path.join(pub, "srepo")

    # ---- P1: fresh signed publish validates (hash chain + Valid-Until) -----
    cp = run(pool, srepo, cwd=priv,
             env_extra={**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": FRESH_PUBLISH_EPOCH})
    check(cp.returncode == 0, f"P1: signed publish must succeed; got {cp.returncode}\n{cp.stderr}")
    rel = dist(srepo, DEV) / "Release"
    pkgs = packages_file(srepo, DEV)
    inrel = dist(srepo, DEV) / "InRelease"
    relgpg = dist(srepo, DEV) / "Release.gpg"
    check(rel.is_file() and pkgs.is_file(), "P1: Release + Packages must be published (via symlinks)")
    check(inrel.is_file() and relgpg.is_file(), "P1: InRelease + Release.gpg must be published")
    check((dist(srepo, DEV) / "DEV-UNPROMOTABLE").is_file(),
          "OB6-13: a --dev-channel snapshot must carry the DEV-UNPROMOTABLE marker")

    if rel.is_file() and pkgs.is_file():
        text = rel.read_text()
        check("SHA256:" in text, "P1: Release MUST contain a SHA256 index-hash section (T3-12)")
        want = hashlib.sha256(pkgs.read_bytes()).hexdigest()
        want_sz = pkgs.stat().st_size
        m = re.search(r"(?m)^\s*([0-9a-f]{64})\s+(\d+)\s+main/binary-amd64/Packages\s*$", text)
        check(m is not None, "P1: Release must list main/binary-amd64/Packages with a hash")
        if m:
            check(m.group(1) == want and int(m.group(2)) == want_sz,
                  "P1: Release SHA256/size for Packages must match the real index (chain verifiable)")
        tampered = hashlib.sha256(pkgs.read_bytes() + b"x").hexdigest()
        check(tampered != want, "P1: a modified Packages must not match the Release hash (tamper-detectable)")
        check(re.search(r"(?m)^Suite: dev$", text) is not None,
              "OB6-13: a --dev-channel publish must carry Suite: dev")

        vu = parse_valid_until(text)
        dt = parse_date(text)
        check(vu is not None, "P1 (OBT4-10): Release MUST carry a Valid-Until (bounded freshness)")
        check(dt is not None, "P1: Release must carry a Date")
        if vu is not None:
            check(vu > int(FRESH_PUBLISH_EPOCH),
                  "P1 (OBT4-10): fresh publish Valid-Until must be in the future (accepted by apt now)")
        if vu is not None and dt is not None:
            check(vu - dt != 3600,
                  "P1 (OBT4-10): Valid-Until must derive from PUBLICATION time, not SOURCE_DATE_EPOCH")

    if inrel.is_file() and relgpg.is_file():
        check(gpg_verify_good(gnupghome, relgpg, rel),
              "P1: detached Release.gpg must verify against the disposable key (verification NOT weakened)")
        first_inrelease = inrel.read_bytes()

        # ---- N1: signing-key-MISSING over an existing signed repo ---------
        cp = run(pool, srepo, cwd=priv, env_extra={"GNUPGHOME": gnupghome})  # no SIGN_KEY
        check(cp.returncode == 5, f"N1: missing key must fail closed (exit 5); got {cp.returncode}")
        check(inrel.is_file() and inrel.read_bytes() == first_inrelease,
              "N1 (OBT4-09): missing-key run MUST leave the prior signed InRelease byte-for-byte intact")
        check(pkgs.is_file() and Path(srepo, "pool").exists(),
              "N1 (OBT4-09): missing-key run MUST leave dists AND pool intact")
        check(gpg_verify_good(gnupghome, relgpg, rel),
              "N1 (OBT4-09): prior signature must still verify after a failed (keyless) republish")

        # ---- N2: failure AT the promotion boundary ------------------------
        shim = os.path.join(priv, "shimbin"); os.makedirs(shim, exist_ok=True)
        Path(shim, "mv").write_text("#!/usr/bin/env bash\necho 'injected mv failure' >&2\nexit 1\n")
        os.chmod(os.path.join(shim, "mv"), 0o755)
        cp = run(pool, srepo, cwd=priv, path_prepend=shim,
                 env_extra={**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": FRESH_PUBLISH_EPOCH})
        check(cp.returncode != 0, "N2 (OBT4-09): a promotion-boundary failure must exit nonzero")
        check("injected mv failure" in cp.stderr,
              "N2: the injected failure must be the one observed (the swap really was attempted)")
        check(inrel.is_file() and inrel.read_bytes() == first_inrelease,
              "N2 (OBT4-09): promotion failure MUST leave prior InRelease byte-for-byte intact")
        check(pkgs.is_file() and Path(srepo, "pool", "main").exists(),
              "N2 (OBT4-09): promotion failure MUST leave BOTH dists and pool present/consistent")
        check(gpg_verify_good(gnupghome, relgpg, rel),
              "N2 (OBT4-09): prior signature must still verify after a failed promotion")

        # ---- N3: stale/expired Valid-Until is DETECTABLE ------------------
        stale_repo = os.path.join(pub, "stalerepo")
        stale_pub = str(int(FRESH_PUBLISH_EPOCH) - 10 * 365 * 24 * 3600)  # ~10y ago
        cp = run(pool, stale_repo, cwd=priv,
                 env_extra={**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": stale_pub,
                            "OPENBOOK_APT_VALID_SECONDS": "3600"})
        check(cp.returncode == 0, f"N3: stale publish itself succeeds; got {cp.returncode}\n{cp.stderr}")
        srel = dist(stale_repo, DEV) / "Release"
        if srel.is_file():
            vu = parse_valid_until(srel.read_text())
            check(vu is not None, "N3 (OBT4-10): stale Release still carries a Valid-Until")
            if vu is not None:
                check(vu < int(FRESH_PUBLISH_EPOCH),
                      "N3 (OBT4-10): a 10-year-old publish yields Valid-Until in the past (apt would REJECT as stale)")


def _t5_06_index_by_metadata(priv: str, pub: str, signenv: dict) -> None:
    """T5-06: a pool .deb with the REAL non-standard emitted filename must be
    indexed (non-empty Packages + matching Release hash)."""
    pool = os.path.join(priv, "t506_pool"); os.makedirs(pool, exist_ok=True)
    make_deb_named(pool, REAL_DEB_NAME)
    repo = os.path.join(pub, "t506_repo")
    cp = run(pool, repo, cwd=priv,
             env_extra={**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": FRESH_PUBLISH_EPOCH})
    check(cp.returncode == 0,
          f"T5-06: real emitted filename {REAL_DEB_NAME!r} must publish "
          f"(select by control metadata, not --arch filename); got {cp.returncode}\n{cp.stderr}")
    pkgs = packages_file(repo, DEV)
    check(pkgs.is_file() and "Package: openbook" in pkgs.read_text(),
          "T5-06: Packages index must be NON-EMPTY for the real emitted filename")
    if pkgs.is_file():
        text = pkgs.read_text()
        check(REAL_DEB_NAME in text,
              "T5-06: the exact emitted .deb must appear as a Filename in Packages")
        rel = dist(repo, DEV) / "Release"
        if rel.is_file():
            want = hashlib.sha256(pkgs.read_bytes()).hexdigest()
            m = re.search(r"(?m)^\s*([0-9a-f]{64})\s+\d+\s+main/binary-amd64/Packages\s*$",
                          rel.read_text())
            check(m is not None and m.group(1) == want,
                  "T5-06: Release SHA256 must match the (non-empty) Packages for the real filename")


def _ob6_16_serving_traversal(priv: str, pub: str, pub_ok: bool, signenv: dict) -> None:
    """T5-07 / OB6-16: the PUBLISHED tree must be traversable/readable by a
    DISTINCT serving account. The public fixture root is a dedicated 0755
    directory (NOT the 0700 TemporaryDirectory that holds the gpg homes), so a
    real traversal as `nobody` can reach it when we run as root. Non-root runs
    assert the on-disk modes of the entire fixture-owned chain. Never a skip."""
    pool = os.path.join(priv, "t507_pool"); os.makedirs(pool, exist_ok=True)
    make_deb_named(pool, REAL_DEB_NAME)
    repo = os.path.join(pub, "t507_repo")
    cp = run(pool, repo, cwd=priv,
             env_extra={**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": FRESH_PUBLISH_EPOCH})
    check(cp.returncode == 0, f"T5-07: publish must succeed; got {cp.returncode}\n{cp.stderr}")

    # The fixture separation itself (OB6-16): public root 0755, private root 0700.
    pmode = os.stat(pub).st_mode & 0o777
    check(pmode == 0o755, f"OB6-16: the PUBLIC fixture root must be exactly 0755; is {oct(pmode)}")
    gmode = os.stat(os.path.join(priv, "gnupg")).st_mode & 0o777
    check(gmode == 0o700, f"OB6-16: the gpg home must stay 0700 (never loosened); is {oct(gmode)}")
    check(not os.path.realpath(repo).startswith(os.path.realpath(priv) + os.sep),
          "OB6-16: the public repository must NOT live under the 0700 private TemporaryDirectory")

    cur = Path(repo, "current")
    if not (cur.is_symlink() or cur.exists()):
        check(False, "T5-07: no published snapshot to inspect")
        return
    snap = os.path.realpath(cur)
    mode = os.stat(snap).st_mode & 0o777
    check(mode & 0o005 == 0o005,
          f"T5-07: published snapshot dir must be world-traversable+readable (o+rx); mode is {oct(mode)}")
    distdir = os.path.join(snap, "dists", DEV)
    dmode = os.stat(distdir).st_mode & 0o777
    check(dmode & 0o005 == 0o005, f"T5-07: published dists/<suite> dir must be o+rx; mode is {oct(dmode)}")
    inrel = os.path.join(distdir, "InRelease")
    check(os.path.exists(inrel), "T5-07: published InRelease must exist")
    if not os.path.exists(inrel):
        return
    imode = os.stat(inrel).st_mode & 0o777
    check(imode & 0o004 == 0o004, f"T5-07: published InRelease must be world-readable (o+r); mode is {oct(imode)}")

    # Every directory from the PUBLIC fixture root down to InRelease (the chain a
    # serving account actually walks) must grant traversal — on-disk assertion.
    chain = []
    p = os.path.dirname(os.path.realpath(inrel))
    while True:
        chain.append(p)
        if os.path.realpath(p) == os.path.realpath(pub) or os.path.dirname(p) == p:
            break
        p = os.path.dirname(p)
    check(os.path.realpath(chain[-1]) == os.path.realpath(pub),
          "OB6-16: InRelease must resolve underneath the public fixture root")
    for d in chain:
        dm = os.stat(d).st_mode & 0o777
        check(dm & 0o005 == 0o005, f"OB6-16: chain dir must be o+rx: {d} is {oct(dm)}")

    if os.geteuid() == 0:
        # REAL traversal as a distinct account (uid/gid 65534, nobody). A base
        # whose ancestors are not world-traversable makes this impossible — that
        # is a FAILED precondition, never a skip.
        check(pub_ok, "OB6-16: running as root but no world-traversable base (TMPDIR, /tmp, /var/tmp) "
                      "was available for the public fixture; real traversal cannot run — FAIL")
        pid = os.fork()
        if pid == 0:
            try:
                os.setgroups([]); os.setgid(65534); os.setuid(65534)  # nobody
                with open(inrel, "rb") as fh:
                    ok = b"BEGIN PGP SIGNED MESSAGE" in fh.read()
                os._exit(0 if ok else 3)
            except Exception:
                os._exit(4)
        else:
            _, st = os.waitpid(pid, 0)
            rc = os.WEXITSTATUS(st) if os.WIFEXITED(st) else -1
            check(rc == 0, f"OB6-16: a distinct (nobody, uid 65534) account could NOT read the published InRelease (child exit {rc})")
            if rc == 0:
                print("  OB6-16: REAL traversal as uid 65534 (nobody) read the published InRelease: OK")
    else:
        print("  OB6-16: not root — asserted on-disk modes of the fixture-owned chain "
              f"({len(chain)} dirs, public root {oct(pmode)}); run as root (build container) for the real traversal")


def _t5_08_concurrent_publishers(priv: str, pub: str, signenv: dict) -> None:
    """T5-08 / OB6-05: two publishers must NOT both succeed while one prunes the
    other's about-to-be-promoted snapshot and leaves `current` dangling."""
    pool = os.path.join(priv, "t508_pool"); os.makedirs(pool, exist_ok=True)
    make_deb_named(pool, REAL_DEB_NAME)
    repo = os.path.join(pub, "t508_repo")
    cp = run(pool, repo, cwd=priv,
             env_extra={**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": FRESH_PUBLISH_EPOCH})
    check(cp.returncode == 0, f"T5-08: initial publish must succeed; got {cp.returncode}\n{cp.stderr}")
    good_current = os.path.realpath(os.path.join(repo, "current"))

    lockfile = os.path.join(repo, ".publish.lock")
    holder = subprocess.Popen(
        [sys.executable, "-c",
         "import fcntl,os,sys,time;"
         f"fd=os.open({lockfile!r},os.O_WRONLY|os.O_CREAT,0o600);"
         "fcntl.flock(fd,fcntl.LOCK_EX);"
         "sys.stdout.write('locked\\n');sys.stdout.flush();time.sleep(30)"],
        stdout=subprocess.PIPE, text=True)
    try:
        assert holder.stdout is not None
        got = holder.stdout.readline()
        check(got.strip() == "locked", "T5-08: could not establish the held-lock precondition")
        cp2 = run(pool, repo, cwd=priv,
                  env_extra={**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": str(int(FRESH_PUBLISH_EPOCH) + 5),
                             "OPENBOOK_APT_LOCK_WAIT": "1"})
        check(cp2.returncode == 7,
              f"T5-08: a concurrent publisher must fail SAFELY (exit 7) while the lock is held; got {cp2.returncode}\n{cp2.stderr}")
        check(os.path.realpath(os.path.join(repo, "current")) == good_current,
              "T5-08: `current` must be unchanged by the refused concurrent publisher")
        check(os.path.exists(os.path.join(repo, "current")),
              "T5-08: `current` must not dangle after a refused concurrent publish")
        check((dist(repo, DEV) / "InRelease").is_file(),
              "T5-08: public InRelease must remain reachable after a refused concurrent publish")
    finally:
        holder.terminate()
        try:
            holder.wait(timeout=5)
        except subprocess.TimeoutExpired:
            holder.kill()

    # Serialization: two publishers of DIFFERENT versions both complete (default
    # blocking lock); `current` never dangles, the index is newest-only (exactly
    # one stanza) and BOTH pool objects survive whichever order they ran in.
    pool1 = os.path.join(priv, "t508_v1"); os.makedirs(pool1, exist_ok=True)
    pool2 = os.path.join(priv, "t508_v2"); os.makedirs(pool2, exist_ok=True)
    d1 = make_deb(pool1, ver=V1); d2 = make_deb(pool2, ver=V2)
    repo2 = os.path.join(pub, "t508_repo2")
    a = _spawn(pool1, repo2, priv, {**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": str(int(FRESH_PUBLISH_EPOCH) + 1)})
    b = _spawn(pool2, repo2, priv, {**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": str(int(FRESH_PUBLISH_EPOCH) + 2)})
    ra = a.wait(); rb = b.wait()
    check(ra == 0 and rb == 0, f"T5-08: two serialized publishers should both succeed; got {ra},{rb}")
    check(os.path.exists(os.path.join(repo2, "current")),
          "T5-08: after two serialized publishers, `current` must resolve (never dangle)")
    check((dist(repo2, DEV) / "InRelease").is_file(),
          "T5-08: after two serialized publishers, public InRelease must be reachable")
    pk = packages_file(repo2, DEV)
    if pk.is_file():
        st = parse_packages(pk.read_text())
        check(len(st) == 1, f"OB6-05: after serialized v1/v2 publishers the index has exactly ONE stanza; got {len(st)}")
    for d in (d1, d2):
        live = Path(repo2, "pool", "main", d.name)
        check(live.is_file() and sha256_file(live) == sha256_file(d),
              f"OB6-05: both pool objects survive serialized publishers: {d.name}")


def _t5_09_legacy_layout_migration(priv: str, pub: str, signenv: dict) -> None:
    """T5-09: migrating from the tester4 layout where dists/ and pool/ are REAL
    directories holding stale metadata."""
    pool = os.path.join(priv, "t509_pool"); os.makedirs(pool, exist_ok=True)
    make_deb_named(pool, REAL_DEB_NAME)
    repo = os.path.join(pub, "t509_repo")
    os.makedirs(os.path.join(repo, "dists", DEV), exist_ok=True)
    os.makedirs(os.path.join(repo, "pool", "main"), exist_ok=True)
    stale = "STALE-LEGACY-INRELEASE\n"
    Path(repo, "dists", DEV, "InRelease").write_text(stale)
    cp = run(pool, repo, cwd=priv,
             env_extra={**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": FRESH_PUBLISH_EPOCH})
    check(cp.returncode == 0,
          f"T5-09: publishing over a legacy real-dir layout must succeed after migration; got {cp.returncode}\n{cp.stderr}")
    check(os.path.islink(os.path.join(repo, "dists")),
          "T5-09: $OUT/dists must be MIGRATED to a symlink (not a real dir with a link inside it)")
    check(os.path.islink(os.path.join(repo, "pool")), "T5-09: $OUT/pool must be MIGRATED to a symlink")
    inrel = dist(repo, DEV) / "InRelease"
    check(inrel.is_file() and inrel.read_text() != stale,
          "T5-09: the client-facing InRelease must be the FRESH signed one, not the stale legacy bytes")
    if inrel.is_file():
        check("BEGIN PGP SIGNED MESSAGE" in inrel.read_text(),
              "T5-09: migrated InRelease must be a real clearsigned Release")
    check(not os.path.exists(os.path.join(repo, "dists", "dists")),
          "T5-09: no `dists/dists` link should be created inside a real dir (the pre-fix bug)")


# --- OB6-13: approval gate --------------------------------------------------------

class ApprovalKit:
    def __init__(self, home: str, keyid: str, fpr: str, decoy_home: str, decoy_keyid: str,
                 decoy_fpr: str, keyring: Path, keyring_mixed: Path, keyring_decoy_only: Path,
                 approvals: str) -> None:
        self.home, self.keyid, self.fpr = home, keyid, fpr
        self.decoy_home, self.decoy_keyid, self.decoy_fpr = decoy_home, decoy_keyid, decoy_fpr
        self.keyring, self.keyring_mixed, self.keyring_decoy_only = keyring, keyring_mixed, keyring_decoy_only
        self.approvals = approvals

    def approve(self, deb: Path, **kw) -> Approval:
        kw.setdefault("sign_home", self.home); kw.setdefault("sign_keyid", self.keyid)
        kw.setdefault("signing_identity", self.fpr); kw.setdefault("keyring", self.keyring)
        return write_approval(self.approvals, deb, **kw)


def _approval_kit(priv: str, apt_gnupghome: str) -> ApprovalKit | None:
    """A disposable APPROVAL key (distinct from the APT signing key, in its own
    0700 home) and a DECOY key whose UID contains the approved fingerprint as
    text; isolated keyrings: approved-only, approved+decoy (mixed), decoy-only."""
    home = os.path.join(priv, "gnupg-approval")
    keyid = make_disposable_key(home, "OpenBook Release Approver")
    if not keyid:
        return None
    fpr = key_fingerprint(home, keyid)
    decoy_home = os.path.join(priv, "gnupg-decoy")
    decoy_keyid = make_disposable_key(decoy_home, f"OpenBook Release Approver {fpr}")
    if not decoy_keyid:
        return None
    decoy_fpr = key_fingerprint(decoy_home, decoy_keyid)
    check(decoy_fpr != fpr, "OB6-13 fixture: decoy and approved keys must differ")
    uid = _gpg(decoy_home, "--list-keys", "--with-colons").stdout
    check(fpr in uid, "OB6-13 fixture: the decoy UID must contain the approved fingerprint as text")
    # The approval key must NOT be in the APT signing home (isolation of trust roots).
    check(_gpg(apt_gnupghome, "--list-keys", fpr).returncode != 0,
          "OB6-13 fixture: the approval key must not live in the APT signing GNUPGHOME")
    kr = Path(priv, "keyrings"); kr.mkdir(exist_ok=True)
    keyring = export_keyring(kr / "approved.gpg", (home, keyid))
    mixed = export_keyring(kr / "mixed.gpg", (home, keyid), (decoy_home, decoy_keyid))
    decoy_only = export_keyring(kr / "decoy-only.gpg", (decoy_home, decoy_keyid))
    return ApprovalKit(home, keyid, fpr, decoy_home, decoy_keyid, decoy_fpr, keyring, mixed,
                       decoy_only, os.path.join(priv, "approvals"))


def _nothing_published(repo: str, label: str) -> None:
    check(not Path(repo, "dists").exists() and not Path(repo, "current").exists(),
          f"{label}: a refused publish must publish NOTHING (no dists/, no current)")
    snaps = Path(repo, ".snapshots")
    check(not snaps.exists() or not any(p.name.startswith("snap-") for p in snaps.iterdir()),
          f"{label}: a refused publish must leave no promoted snapshot behind")


def _ob6_13_approval_gate(priv: str, pub: str, signenv: dict, kit: ApprovalKit) -> None:
    pool = os.path.join(priv, "ob613_pool"); os.makedirs(pool, exist_ok=True)
    deb = make_deb_named(pool, REAL_DEB_NAME)
    fresh = {**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": FRESH_PUBLISH_EPOCH}

    # missing approval (no channel) — already asserted keyless above; repeat with a key present.
    repo = os.path.join(pub, "ob613_nochan")
    cp = run(pool, repo, cwd=priv, env_extra=fresh, channel=None)
    check(cp.returncode == 8, f"OB6-13: consumer publish WITHOUT --approval must be REFUSED (exit 8) even with a signing key; got {cp.returncode}\n{cp.stderr}")
    _nothing_published(repo, "OB6-13 missing approval")

    # decoy signer: UID contains the approved fingerprint, key IS in the (mixed)
    # keyring, approval claims the approved identity — only status-record
    # fingerprint pinning refuses this.
    decoy = kit.approve(deb, sign_home=kit.decoy_home, sign_keyid=kit.decoy_keyid,
                        keyring=kit.keyring_mixed, tag=".decoy")
    repo = os.path.join(pub, "ob613_decoy")
    cp = run(pool, repo, cwd=priv, env_extra=fresh, channel=decoy)
    check(cp.returncode == 8, f"OB6-13: approval signed by a DECOY key (UID contains the approved fpr, key present in keyring) must be REFUSED (exit 8); got {cp.returncode}\n{cp.stderr}")
    _nothing_published(repo, "OB6-13 decoy signer")
    # decoy signer, key absent from the isolated keyring (NO_PUBKEY path)
    decoy2 = kit.approve(deb, sign_home=kit.decoy_home, sign_keyid=kit.decoy_keyid, tag=".decoy2")
    repo = os.path.join(pub, "ob613_decoy2")
    cp = run(pool, repo, cwd=priv, env_extra=fresh, channel=decoy2)
    check(cp.returncode == 8, f"OB6-13: approval signed by a key ABSENT from the isolated keyring must be REFUSED; got {cp.returncode}")
    _nothing_published(repo, "OB6-13 unknown signer")
    # a keyring that holds ONLY the decoy while the approval names the approved
    # identity: signature verifies against the keyring but not against the pin.
    decoy3 = kit.approve(deb, sign_home=kit.decoy_home, sign_keyid=kit.decoy_keyid,
                         keyring=kit.keyring_decoy_only, tag=".decoy3")
    cp = run(pool, os.path.join(pub, "ob613_decoy3"), cwd=priv, env_extra=fresh, channel=decoy3)
    check(cp.returncode == 8, f"OB6-13: a swapped keyring holding only the decoy must still be REFUSED by the fingerprint pin; got {cp.returncode}")

    # tampered approval after signing (BADSIG)
    tampered = kit.approve(deb, tag=".tampered")
    doc = json.loads(tampered.path.read_text()); doc["classification"] = "release "  # any byte change
    tampered.path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    repo = os.path.join(pub, "ob613_tampered")
    cp = run(pool, repo, cwd=priv, env_extra=fresh, channel=tampered)
    check(cp.returncode == 8, f"OB6-13: an approval modified after signing (BADSIG) must be REFUSED; got {cp.returncode}")
    _nothing_published(repo, "OB6-13 tampered approval")
    # missing detached signature
    unsigned = kit.approve(deb, tag=".unsigned"); Path(str(unsigned.path) + ".asc").unlink()
    cp = run(pool, os.path.join(pub, "ob613_unsigned"), cwd=priv, env_extra=fresh, channel=unsigned)
    check(cp.returncode == 8, f"OB6-13: an approval without its .asc must be REFUSED; got {cp.returncode}")

    # wrong hash / wrong version / non-PASS gate / gate for another candidate /
    # non-release classification / unpinned signing_identity
    other = hashlib.sha256(b"not the candidate").hexdigest()
    cases = [
        ("wrong candidate.sha256", kit.approve(deb, sha256=other, tag=".wronghash")),
        ("wrong candidate.version", kit.approve(deb, version="156.0-9", tag=".wrongver")),
        ("non-PASS mandatory gate", kit.approve(deb, gate_status="FAIL", tag=".gatefail")),
        ("mandatory gate ran against another candidate", kit.approve(deb, gate_sha=other, tag=".gatesha")),
        # The publisher derives the required gates itself. An approval that is
        # perfectly signed and internally consistent but does not COVER a
        # pre-ship gate (issued before the gate became mandatory, or written by
        # hand) must not publish.
        ("approval omits the proxy-live-leak-capture gate",
         kit.approve(deb, omit_gate="proxy-live-leak-capture", tag=".noleak")),
        ("approval omits the ai-provider-integration gate",
         kit.approve(deb, omit_gate="ai-provider-integration", tag=".noai")),
        ("approval omits the signed-update-n-to-n1 gate",
         kit.approve(deb, omit_gate="signed-update-n-to-n1", tag=".noupd")),
        ("an installed-candidate gate filed under fixture-integration evidence",
         kit.approve(deb, gate_kind=("proxy-live-leak-capture", "fixture-integration"), tag=".kind")),
        ("classification developer-preview", kit.approve(deb, classification="developer-preview", tag=".preview")),
        ("signing_identity not in the pinned allowlist", kit.approve(deb, allow=kit.decoy_fpr, tag=".unpinned")),
    ]
    for i, (label, ap) in enumerate(cases):
        repo = os.path.join(pub, f"ob613_neg{i}")
        cp = run(pool, repo, cwd=priv, env_extra=fresh, channel=ap)
        check(cp.returncode == 8, f"OB6-13: {label} must be REFUSED (exit 8); got {cp.returncode}\n{cp.stderr}")
        _nothing_published(repo, f"OB6-13 {label}")

    # --approval cannot target suite 'dev'
    good = kit.approve(deb)
    cp = run(pool, os.path.join(pub, "ob613_appdev"), cwd=priv, env_extra=fresh, channel=good,
             extra=("--suite", DEV))
    check(cp.returncode == 8, f"OB6-13: --approval --suite dev must be REFUSED (dev is reserved for --dev-channel); got {cp.returncode}")

    # VALID approval publishes to the consumer suite; the index names the candidate.
    repo = os.path.join(pub, "ob613_good")
    cp = run(pool, repo, cwd=priv, env_extra=fresh, channel=good)
    check(cp.returncode == 0, f"OB6-13: a VALID signed approval must publish to '{CONSUMER}'; got {cp.returncode}\n{cp.stderr}")
    inrel = dist(repo, CONSUMER) / "InRelease"
    check(inrel.is_file() and "BEGIN PGP SIGNED MESSAGE" in inrel.read_text(),
          "OB6-13: the consumer suite must carry a clearsigned InRelease")
    check(not (dist(repo, CONSUMER) / "DEV-UNPROMOTABLE").exists(),
          "OB6-13: an approved consumer snapshot must NOT carry the DEV-UNPROMOTABLE marker")
    pk = packages_file(repo, CONSUMER)
    if pk.is_file():
        st = parse_packages(pk.read_text())
        check(len(st) == 1 and st[0].get("SHA256") == sha256_file(deb) and st[0].get("Version") == V1,
              "OB6-13: the published index must name exactly the approved candidate (sha256 + version)")
    check(gpg_verify_good(signenv["GNUPGHOME"], dist(repo, CONSUMER) / "Release.gpg", dist(repo, CONSUMER) / "Release"),
          "OB6-13: the consumer Release must verify against the APT signing key")
    check("approval verified" in cp.stdout, "OB6-13: the publisher reports the verified approval")

    # a dev-channel publish can never land on a repo serving the consumer suite,
    # and an approval can never promote a repo holding a dev snapshot.
    if not inrel.is_file():
        check(False, "OB6-13: the approved consumer publish produced no InRelease; cannot continue")
        return
    live_inrel = inrel.read_bytes()
    live_pkgs = pk.read_text() if pk.is_file() else None
    live_snap = os.path.realpath(os.path.join(repo, "current"))
    cp = run(pool, repo, cwd=priv, env_extra=fresh)  # --dev-channel over the stable repo
    check(cp.returncode == 8, f"OB6-13: --dev-channel over a repo serving '{CONSUMER}' must be REFUSED; got {cp.returncode}")
    # read defensively: a publisher that wrongly accepted the dev publish may have
    # swapped the consumer suite away entirely, and that must read as a FAILED
    # invariant, not a crash.
    check(inrel.is_file() and inrel.read_bytes() == live_inrel
          and (pk.read_text() if pk.is_file() else None) == live_pkgs
          and os.path.realpath(os.path.join(repo, "current")) == live_snap,
          "OB6-13: the refused dev publish leaves the consumer repo byte-for-byte intact")
    check(not dist(repo, DEV).exists() and not (dist(repo, CONSUMER) / "DEV-UNPROMOTABLE").exists(),
          "OB6-13: the refused dev publish creates no 'dev' suite and no DEV-UNPROMOTABLE marker in the consumer repo")
    devrepo = os.path.join(pub, "ob613_devrepo")
    cp = run(pool, devrepo, cwd=priv, env_extra=fresh)
    check(cp.returncode == 0 and (dist(devrepo, DEV) / "DEV-UNPROMOTABLE").is_file(),
          "OB6-13: --dev-channel publishes to suite 'dev' with the marker")
    cp = run(pool, devrepo, cwd=priv, env_extra=fresh, channel=good)
    check(cp.returncode == 8, f"OB6-13: --approval over a DEV-UNPROMOTABLE repo must be REFUSED (no promotion path); got {cp.returncode}\n{cp.stderr}")
    check((dist(devrepo, DEV) / "InRelease").is_file() and not dist(devrepo, CONSUMER).exists(),
          "OB6-13: the dev repo keeps serving 'dev' only after the refused promotion")


# --- OB6-05: newest-only index semantics ------------------------------------------

def _ob6_05_newest_only_semantics(priv: str, pub: str, signenv: dict, kit: ApprovalKit) -> None:
    fresh = {**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": FRESH_PUBLISH_EPOCH}
    later = {**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": str(int(FRESH_PUBLISH_EPOCH) + 10)}
    apt_home = signenv["GNUPGHOME"]

    # Inert candidates: v1, v2, and v2' (same version, different bytes).
    pool_v1 = os.path.join(priv, "ob605_v1"); os.makedirs(pool_v1)
    d1 = make_deb(pool_v1, "openbook-156.0-1-linux-x64.deb", ver=V1, payload="one")
    pool_v12 = os.path.join(priv, "ob605_v12"); os.makedirs(pool_v12)
    shutil.copy2(d1, pool_v12)
    d2 = make_deb(pool_v12, "openbook-156.0-2-linux-x64.deb", ver=V2, payload="two")
    pool_v2b = os.path.join(priv, "ob605_v2b"); os.makedirs(pool_v2b)
    d2b = make_deb(pool_v2b, "openbook-156.0-2-linux-x64.deb", ver=V2, payload="two-prime")
    check(sha256_file(d2) != sha256_file(d2b), "OB6-05 fixture: v2 and v2' must differ in bytes")

    # ---- the tester's exact reproduction, dev channel: BOTH versions in one
    # pool -> exactly one stanza (newest) and the older object retained.
    repo0 = os.path.join(pub, "ob605_both")
    cp = run(pool_v12, repo0, cwd=priv, env_extra=fresh)
    check(cp.returncode == 0,
          f"OB6-05: a pool holding {V1} AND {V2} must publish (newest-only index), not stop with "
          f"'Packages index has 1 entries for 2 validated .deb(s)'; got {cp.returncode}\n{cp.stderr}")
    st = parse_packages(packages_file(repo0, DEV).read_text()) if packages_file(repo0, DEV).is_file() else []
    check(len(st) == 1, f"OB6-05: EXACTLY ONE stanza per (Package, Architecture); got {len(st)}")
    if len(st) == 1:
        check(st[0].get("Version") == V2 and st[0].get("SHA256") == sha256_file(d2),
              f"OB6-05: the single stanza names the NEWEST version {V2} with its real sha256")
    check(Path(repo0, "pool", "main", d1.name).is_file() and sha256_file(Path(repo0, "pool", "main", d1.name)) == sha256_file(d1),
          "OB6-05: the older pool object is RETAINED on disk (not indexed, not deleted)")

    # ---- consumer channel: v1 approved -> published; then v2 approved with a
    # pool holding v1 (already live) + v2 -> newest-only index, v1 retained.
    repo = os.path.join(pub, "ob605_consumer")
    ap1 = kit.approve(d1, tag=".v1")
    cp = run(pool_v1, repo, cwd=priv, env_extra=fresh, channel=ap1)
    check(cp.returncode == 0, f"OB6-05: v1 approved publish must succeed; got {cp.returncode}\n{cp.stderr}")
    inrel = dist(repo, CONSUMER) / "InRelease"
    pk = packages_file(repo, CONSUMER)
    if not (inrel.is_file() and pk.is_file()):
        check(False, "OB6-05: v1 consumer publish did not produce InRelease/Packages; cannot continue")
        return
    v1_inrelease = inrel.read_bytes(); v1_packages = pk.read_text()
    v1_snap = os.path.realpath(os.path.join(repo, "current"))
    old_client = parse_packages(v1_packages)[0]  # what a client fetched while v1 was live

    ap2 = kit.approve(d2, tag=".v2")
    cp = run(pool_v12, repo, cwd=priv, env_extra=later, channel=ap2)
    check(cp.returncode == 0, f"OB6-05: v1->v2 consumer publication must succeed; got {cp.returncode}\n{cp.stderr}")
    st = parse_packages(pk.read_text()) if pk.is_file() else []
    check(len(st) == 1 and st[0].get("Version") == V2 and st[0].get("SHA256") == sha256_file(d2),
          f"OB6-05: after v1->v2 the consumer index has exactly one stanza naming {V2}; got {[s.get('Version') for s in st]}")
    check(f"Version: {V1}" not in pk.read_text(), "OB6-05: the older version is NOT indexed (newest-only)")
    check(inrel.read_bytes() != v1_inrelease, "OB6-05: v2 publication produced a fresh signed InRelease")
    # stale client: still holds the v1 index -> its Filename/SHA256 must fetch
    fn = old_client.get("Filename", ""); want = old_client.get("SHA256", "")
    stale_obj = Path(repo, fn)
    check(fn.startswith("pool/") and stale_obj.is_file() and sha256_file(stale_obj) == want == sha256_file(d1),
          f"OB6-05: a stale client holding the v1 index can still download {fn} with the recorded sha256 after v2 is live")
    v2_inrelease = inrel.read_bytes(); v2_packages = pk.read_text()
    v2_snap = os.path.realpath(os.path.join(repo, "current"))
    check(v2_snap != v1_snap, "OB6-05: v2 is a new snapshot")

    # ---- same-version immutability: v2' (different bytes, SAME version), even
    # with its own freshly signed approval, is refused and the live v2 survives.
    ap2b = kit.approve(d2b, tag=".v2b")
    cp = run(pool_v2b, repo, cwd=priv, env_extra=later, channel=ap2b)
    check(cp.returncode == 9, f"OB6-05: re-publishing {V2} with DIFFERENT bytes must be REFUSED (exit 9, immutability); got {cp.returncode}\n{cp.stderr}")
    check(inrel.read_bytes() == v2_inrelease and pk.read_text() == v2_packages,
          "OB6-05: the refused immutability violation leaves the live v2 metadata byte-for-byte intact")
    live2 = Path(repo, "pool", "main", d2.name)
    check(live2.is_file() and sha256_file(live2) == sha256_file(d2),
          "OB6-05: the live v2 pool object is never replaced")
    check(os.path.realpath(os.path.join(repo, "current")) == v2_snap, "OB6-05: current still points at the v2 snapshot")
    # same on the dev channel (no approval in play): v2' over a live v2
    repo_dev = os.path.join(pub, "ob605_immut_dev")
    run(pool_v12, repo_dev, cwd=priv, env_extra=fresh)
    cp = run(pool_v2b, repo_dev, cwd=priv, env_extra=later)
    check(cp.returncode == 9, f"OB6-05: dev-channel re-publish of {V2} with different bytes must be REFUSED (exit 9); got {cp.returncode}")
    # ... and a same-version/different-bytes object under a DIFFERENT filename
    pool_v2c = os.path.join(priv, "ob605_v2c"); os.makedirs(pool_v2c)
    make_deb(pool_v2c, "openbook_156.0-2_amd64.deb", ver=V2, payload="two-renamed")
    cp = run(pool_v2c, repo_dev, cwd=priv, env_extra=later)
    check(cp.returncode == 9, f"OB6-05: the same (Package, Version, Architecture) with different bytes under another filename must be REFUSED (exit 9); got {cp.returncode}\n{cp.stderr}")

    # ---- interrupted swap under a live v1 (consumer): v1 stays intact
    repo_i = os.path.join(pub, "ob605_interrupt")
    cp = run(pool_v1, repo_i, cwd=priv, env_extra=fresh, channel=ap1)
    check(cp.returncode == 0, f"OB6-05: seed v1 for the interrupted-swap control; got {cp.returncode}\n{cp.stderr}")
    inrel_i = dist(repo_i, CONSUMER) / "InRelease"; pk_i = packages_file(repo_i, CONSUMER)
    seed_inrel = inrel_i.read_bytes(); seed_pk = pk_i.read_text()
    shim = os.path.join(priv, "shimbin2"); os.makedirs(shim, exist_ok=True)
    Path(shim, "mv").write_text("#!/usr/bin/env bash\necho 'injected mv failure' >&2\nexit 1\n")
    os.chmod(os.path.join(shim, "mv"), 0o755)
    cp = run(pool_v12, repo_i, cwd=priv, env_extra=later, channel=ap2, path_prepend=shim)
    check(cp.returncode != 0 and "injected mv failure" in cp.stderr,
          f"OB6-05: an interrupted v1->v2 swap must fail at the promotion boundary; got {cp.returncode}\n{cp.stderr}")
    check(inrel_i.read_bytes() == seed_inrel and pk_i.read_text() == seed_pk,
          "OB6-05: the interrupted swap leaves the v1 repo (InRelease + Packages) byte-for-byte intact")
    check(not Path(repo_i, "pool", "main", d2.name).exists(),
          "OB6-05: the interrupted swap exposes no v2 object in the live pool")
    check(gpg_verify_good(apt_home, dist(repo_i, CONSUMER) / "Release.gpg", dist(repo_i, CONSUMER) / "Release"),
          "OB6-05: the v1 signature still verifies after the interrupted swap")

    # ---- signature failure under a live v1 (consumer): publishes nothing
    cp = run(pool_v12, repo_i, cwd=priv, channel=ap2,
             env_extra={**later, "OPENBOOK_APT_SIGN_KEY": "0000000000000000"})  # no such key
    check(cp.returncode == 5, f"OB6-05: a signing failure must fail closed (exit 5); got {cp.returncode}")
    check(inrel_i.read_bytes() == seed_inrel and pk_i.read_text() == seed_pk
          and not Path(repo_i, "pool", "main", d2.name).exists(),
          "OB6-05: a signing failure publishes NOTHING — v1 metadata intact, no v2 object exposed")

    # ---- rollback to the previous validated snapshot WITHOUT republishing bytes
    cp = rollback(repo, cwd=priv)
    check(cp.returncode == 0, f"OB6-05: --rollback after v2 must succeed; got {cp.returncode}\n{cp.stderr}")
    check(os.path.realpath(os.path.join(repo, "current")) == v1_snap,
          "OB6-05: rollback flips `current` back to the v1 snapshot")
    check(inrel.read_bytes() == v1_inrelease,
          "OB6-05: rollback serves the ORIGINAL v1 InRelease bytes (no re-signing, no republishing)")
    check(pk.read_text() == v1_packages, "OB6-05: rollback serves the original v1 Packages index")
    check(gpg_verify_good(apt_home, dist(repo, CONSUMER) / "Release.gpg", dist(repo, CONSUMER) / "Release"),
          "OB6-05: the rolled-back Release signature still verifies")
    check(Path(repo, "pool", "main", d2.name).is_file() and sha256_file(Path(repo, "pool", "main", d2.name)) == sha256_file(d2),
          "OB6-05: after rollback a client holding the still-valid v2 index can still fetch the v2 object")
    check(Path(repo, "pool", "main", d1.name).is_file(), "OB6-05: after rollback the v1 object is served")
    check("no bytes re-signed or re-published" in cp.stdout, "OB6-05: rollback reports that nothing was re-signed/re-published")
    # rollback of the rollback (forward again) — still no republishing
    cp = rollback(repo, cwd=priv)
    check(cp.returncode == 0 and os.path.realpath(os.path.join(repo, "current")) == v2_snap
          and inrel.read_bytes() == v2_inrelease,
          f"OB6-05: a second --rollback returns to the v2 snapshot with its original bytes; got {cp.returncode}")
    # negative: nothing to roll back to
    cp = rollback(repo0, cwd=priv)
    check(cp.returncode == 5, f"OB6-05: --rollback with no previous snapshot must be refused (exit 5); got {cp.returncode}")
    # negative: previous snapshot's Valid-Until has passed -> refused, current unchanged
    repo_x = os.path.join(pub, "ob605_expired")
    stale = {**signenv, "OPENBOOK_APT_PUBLISH_EPOCH": str(int(FRESH_PUBLISH_EPOCH) - 10 * 365 * 24 * 3600)}
    run(pool_v1, repo_x, cwd=priv, env_extra=stale, channel=ap1)
    cp = run(pool_v12, repo_x, cwd=priv, env_extra=later, channel=ap2)
    check(cp.returncode == 0, f"OB6-05: v2 over an expired v1 publishes; got {cp.returncode}\n{cp.stderr}")
    cur_x = os.path.realpath(os.path.join(repo_x, "current"))
    cp = rollback(repo_x, cwd=priv)
    check(cp.returncode == 5 and os.path.realpath(os.path.join(repo_x, "current")) == cur_x,
          f"OB6-05: --rollback to a snapshot whose Valid-Until has passed must be refused (exit 5) and leave current unchanged; got {cp.returncode}")

    # ---- approval binding at index time: an already-live NEWER object must not
    # be re-indexed under an approval for an OLDER candidate (no silent downgrade).
    cp = run(pool_v12, repo, cwd=priv, env_extra=later, channel=ap1)  # approval for v1, pool has live v1+v2
    check(cp.returncode == 8, f"OB6-05/13: an approval for {V1} with a newer live {V2} in the pool must be REFUSED (index would not name the candidate); got {cp.returncode}\n{cp.stderr}")
    check(inrel.read_bytes() == v2_inrelease, "OB6-05/13: the refused downgrade leaves v2 live")


if __name__ == "__main__":
    sys.exit(main())
