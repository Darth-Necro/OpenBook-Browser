#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Staged update rehearsal: exact N -> exact N+1 over a signed STAGING apt repository.

Why. The consumer channel may only be fed a candidate that passed `signed-update-n-to-n1`,
and that gate used to need an already-published N: a circle (see docs/UPDATE-CHANNEL.md).
This tool breaks it. It builds a development/staging repository (suite `dev`, marked
DEV-UNPROMOTABLE, signed by a DISPOSABLE key generated for the run) from the exact N and
N+1 packages, installs N into a best-effort (NOT isolated) environment, writes a disposable profile with
markers, upgrades to N+1 over the signed repository, checks what survived, and writes ONE
`openbook-update-rehearsal` record. candidate-acceptance.sh turns that record into the
single `signed-update-n-to-n1` row BEFORE anything is published to consumers.

Isolation: NONE that is a security boundary (R3-04). The maintainer scripts of BOTH packages
run as REAL ROOT on this host inside a best-effort container: new mount/pid/net namespaces, a
chroot, an overlay over /usr, no network, a scratch /var/lib/dpkg and /etc/apt. That keeps an
honest package from touching the host's apt/dpkg state; it does NOT confine a hostile one. A
postinst can leave the chroot (os.chroot of a subdirectory then chdir('..') x N, a classic
breakout the reviewer demonstrated by writing a file on the host), the host /dev is
rbind-mounted, and root keeps every capability. So: run this only on a disposable host or VM,
only with packages you built, and it will not start without --i-accept-host-risk. The record
says so (result_class "staging-rehearsal-NOT-ISOLATED", host_risk_accepted true) and the
docs do not call it isolated. If the host cannot even build the best-effort environment (not
root, no unshare/overlay/chroot, not a merged-/usr system) the result is BLOCKED (exit 77).

What a PASS means, and does not. The record is produced by this script on this machine;
it is evidence a rehearsal ran, bound to the two package hashes, and carries nothing a
reader can verify without trusting the producer until the record is endorsed by an
evidence signer (docs/PROMOTION.md; candidate-acceptance.sh requires that signature). The
"restart" is whatever --restart-probe does, and a probe is only believed under a contract:
a SINGLE absolute path under /usr/lib/openbook/ that is a file of the installed package
(dpkg -L), run before and after the upgrade, which must print `OPENBOOK-STATE <json>` with
browser_started=true, the installed package version and the per-run nonce this tool passed
in OPENBOOK_REHEARSAL_NONCE. A shell one-liner, a path outside the package, or a state line
without those fields leaves the rehearsal BLOCKED with restart_probe_verified=false
("probe-unverified"): the tool cannot tell a trivial stub from a browser, so it does not
call that a PASS. The tool never launches a browser itself. The
staging repository is signed by a throwaway key, so this exercises the apt mechanism
(signature, hash, version ordering) and NOT the real release key or the consumer repository.

Implemented and checked: signature required (unsigned and wrong-key repositories refused);
tampered package refused after a valid signed index; downgrade refused; upgrade preserves
the profile bytes, extension and protection state; interruption between unpack and
configure recovers with `dpkg --configure -a`. NOT implemented (so not claimed): kill -9
during unpack or during maintainer scripts, disk-full, profile-format compatibility of a
newer browser on an older profile (needs a real browser; the probe is where it would show).

Exit: 0 PASS; 1 FAIL; 2 usage; 77 BLOCKED.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
MAKE_REPO = HERE / "make-apt-repo.sh"
KIND = "openbook-update-rehearsal"
STATE_PREFIX = "OPENBOOK-STATE "
PROBE_ROOT = "/usr/lib/openbook/"
RESULT_CLASS = "staging-rehearsal-NOT-ISOLATED"

REQUIRED = ("repo_signatures_verified", "repo_is_dev_unpromotable", "versions_ordered", "installed_n_from_staging",
            "upgraded_over_signed_channel", "unsigned_package_refused", "wrong_key_refused",
            "tampered_package_refused", "downgrade_refused", "installed_files_match_package",
            "profile_preserved", "extension_state_preserved", "protection_state_preserved",
            "restart_probe_passed", "interrupted_upgrade_recovered")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for c in iter(lambda: fh.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


class Blocked(Exception):
    pass


class Rehearsal:
    def __init__(self, a: argparse.Namespace) -> None:
        self.a = a
        self.log: list[str] = []
        self.flags: dict[str, object] = {k: None for k in REQUIRED}
        self.blocked: list[str] = []
        self.probe_verified: bool | None = None if a.restart_probe else False
        self.probe_sha256: dict[str, str | None] = {}
        self.work = Path(tempfile.mkdtemp(prefix="obrh-"))
        self.gnupg = self.work / "gnupg"
        self.gnupg.mkdir(mode=0o700)
        self.genv = {**os.environ, "GNUPGHOME": str(self.gnupg)}

    # ---- plumbing ----------------------------------------------------------
    def say(self, msg: str) -> None:
        self.log.append(msg)
        print(msg, flush=True)

    def sh(self, argv: list[str], **kw) -> subprocess.CompletedProcess:
        kw.setdefault("capture_output", True)
        kw.setdefault("text", True)
        return subprocess.run(argv, **kw)

    def prereqs(self) -> None:
        miss = []
        if os.geteuid() != 0:
            miss.append("must run as root (mount namespaces and chroot)")
        for t in ("unshare", "chroot", "mount", "dpkg-deb", "dpkg-scanpackages", "gpg", "gpgv", "dpkg", "apt-get"):
            if shutil.which(t) is None:
                miss.append(f"missing tool: {t}")
        for p in ("/bin", "/lib", "/sbin"):
            if not os.path.islink(p):
                miss.append(f"host is not merged-/usr ({p} is not a symlink); the isolated root cannot be built")
        if not miss:
            probe = self.work / "ovl-probe"
            for d in ("u", "w", "m"):
                (probe / d).mkdir(parents=True)
            r = self.sh(["unshare", "--mount", "--propagation", "private", "sh", "-c",
                         f"mount -t overlay overlay -o lowerdir=/usr,upperdir={probe}/u,workdir={probe}/w {probe}/m"])
            if r.returncode != 0:
                miss.append(f"overlay mounts are not available here: {(r.stderr or '').strip()[:120]}")
        if miss:
            raise Blocked("; ".join(miss))

    # ---- isolated environment ------------------------------------------------
    def make_env(self, name: str) -> Path:
        r = self.work / name
        for d in ("usr", "dev", "proc", "srv/repo", "tmp", "root", "home/rehearsal", "etc/apt/sources.list.d",
                  "etc/apt/keyrings", "etc/apt/apt.conf.d", "etc/apt/preferences.d", "etc/apt/trusted.gpg.d",
                  "var/lib/apt/lists/partial", "var/cache/apt/archives/partial", "var/lib/dpkg/info",
                  "var/lib/dpkg/updates", "var/lib/dpkg/alternatives", "var/log/apt", "upper", "work"):
            (r / d).mkdir(parents=True, exist_ok=True)
        os.chmod(r / "tmp", 0o1777)
        for link in ("bin", "sbin", "lib", "lib64"):
            if os.path.lexists(r / link):
                continue
            os.symlink(f"usr/{link}", r / link)
        (r / "var/lib/dpkg/status").write_text("")
        (r / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/sh\nrehearsal:x:1000:1000::/home/rehearsal:/bin/sh\n")
        (r / "etc/group").write_text("root:x:0:\nrehearsal:x:1000:\n")
        (r / "etc/apt/apt.conf.d/99rehearsal").write_text(
            'APT::Sandbox::User "root";\nAcquire::Languages "none";\nAPT::Get::Assume-Yes "true";\n'
            'APT::Install-Recommends "false";\nDir::Etc::trustedparts "/etc/apt/trusted.gpg.d";\n')
        return r

    def run_in(self, env_root: Path, repo: Path, argv: list[str], extra_env: dict | None = None) -> subprocess.CompletedProcess:
        e = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/home/rehearsal", "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive"}
        e.update(extra_env or {})
        envargs = [f"{k}={v}" for k, v in e.items()]
        script = (
            "set -e\n"
            f"mount -t overlay overlay -o lowerdir=/usr,upperdir={env_root}/upper,workdir={env_root}/work {env_root}/usr\n"
            f"mount --rbind /dev {env_root}/dev\n"
            f"mount --bind {repo} {env_root}/srv/repo && mount -o remount,bind,ro {env_root}/srv/repo\n"
            f"mount -t proc proc {env_root}/proc 2>/dev/null || true\n"
            f"exec chroot {env_root} /usr/bin/env -i {' '.join(shlex.quote(x) for x in envargs)} \"$@\"\n")
        return self.sh(["unshare", "--mount", "--pid", "--fork", "--net", "--propagation", "private",
                        "sh", "-c", script, "sh", *argv])

    def write_sources(self, env_root: Path, keyring_name: str = "openbook-rehearsal.gpg") -> None:
        (env_root / "etc/apt/sources.list.d/openbook-staging.sources").write_text(
            "Types: deb\nURIs: file:///srv/repo\nSuites: dev\nComponents: main\nArchitectures: amd64\n"
            f"Signed-By: /etc/apt/keyrings/{keyring_name}\n")

    def clear_lists(self, env_root: Path) -> None:
        lists = env_root / "var/lib/apt/lists"
        for p in lists.iterdir():
            if p.name != "partial":
                if p.is_dir():
                    shutil.rmtree(p)
                else:
                    p.unlink()

    def installed_version(self, env_root: Path, pkg: str) -> str | None:
        r = self.run_in(env_root, self.repo, ["dpkg-query", "-W", "-f=${Version}|${db:Status-Status}", pkg])
        if r.returncode != 0:
            return None
        v, _, st = r.stdout.partition("|")
        return v if st == "installed" else f"{v} ({st})"

    # ---- keys and repositories ---------------------------------------------------
    def new_key(self, label: str) -> tuple[str, Path]:
        subprocess.run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--quick-gen-key",
                        f"OpenBook DISPOSABLE staging {label} <throwaway@invalid>", "ed25519", "sign", "never"],
                       env=self.genv, capture_output=True, check=True)
        out = subprocess.run(["gpg", "--list-secret-keys", "--with-colons"], env=self.genv, capture_output=True, text=True).stdout
        fprs = [l.split(":")[9] for l in out.splitlines() if l.startswith("fpr:")]
        fpr = fprs[-1] if label == "other" else fprs[0]
        ring = self.work / f"{label}.gpg"
        ring.write_bytes(subprocess.run(["gpg", "--export", fpr], env=self.genv, capture_output=True).stdout)
        return fpr, ring

    def publish(self, pool: Path, repo: Path, fpr: str) -> None:
        env = {**self.genv, "SOURCE_DATE_EPOCH": str(int(__import__("time").time())), "OPENBOOK_APT_SIGN_KEY": fpr}
        r = self.sh(["bash", str(MAKE_REPO), "--pool", str(pool), "--out", str(repo), "--dev-channel"], env=env)
        if r.returncode != 0:
            raise RuntimeError(f"make-apt-repo.sh --dev-channel failed (rc={r.returncode}): {(r.stderr or r.stdout)[-300:]}")

    def verify_repo_signature(self, repo: Path, ring: Path, fpr: str) -> bool:
        inrel = repo / "dists" / "dev" / "InRelease"
        st = self.work / "gpgv.status"
        r = self.sh(["gpgv", "--status-fd", "1", "--keyring", str(ring), "--output", str(self.work / "release.txt"), str(inrel)])
        st.write_text(r.stdout)
        if r.returncode != 0:
            return False
        p = self.sh([str(HERE / "pin-signer.sh"), str(st), fpr])
        return p.returncode == 0

    # ---- profile -----------------------------------------------------------------
    def write_profile(self, env_root: Path) -> dict[str, str]:
        prof = env_root / "home/rehearsal/profile"
        (prof / "extensions").mkdir(parents=True, exist_ok=True)
        marker = hashlib.sha256(os.urandom(16)).hexdigest()
        (prof / "prefs.js").write_text(f'user_pref("openbook.rehearsal.marker", "{marker}");\n')
        (prof / "extensions.json").write_text(json.dumps({"addons": [
            {"id": "proxy-manager@openbook.browser", "active": True, "marker": marker},
            {"id": "ai-sidebar@openbook.browser", "active": True, "marker": marker}]}, sort_keys=True))
        (prof / "openbook-protection-state.json").write_text(json.dumps(
            {"connectionChoice": "proxy", "killSwitch": True, "marker": marker}, sort_keys=True))
        (prof / "extensions" / "marker.txt").write_text(marker)
        for p in prof.rglob("*"):
            os.chown(p, 1000, 1000)
        os.chown(prof, 1000, 1000)
        return self.profile_hashes(env_root)

    def profile_hashes(self, env_root: Path) -> dict[str, str]:
        prof = env_root / "home/rehearsal/profile"
        return {str(p.relative_to(prof)): f"{sha256_file(p)}:{os.stat(p).st_uid}" for p in sorted(prof.rglob("*")) if p.is_file()}

    def probe_unverified(self, why: str) -> None:
        self.probe_verified = False
        msg = f"probe-unverified: {why}"
        if msg not in self.blocked:
            self.blocked.append(msg)

    def probe(self, env_root: Path, label: str, pkg: str = "openbook", expect_version: str = "") -> tuple[bool, dict | None, str]:
        if not self.a.restart_probe:
            return False, None, "no --restart-probe"
        toks = shlex.split(self.a.restart_probe)
        path = toks[0] if len(toks) == 1 else ""
        if (not path or not path.startswith(PROBE_ROOT) or any(p in ("", ".", "..") for p in path[1:].split("/"))):
            self.probe_unverified(f"--restart-probe must be ONE absolute path under {PROBE_ROOT} (got {self.a.restart_probe!r}); "
                                  f"a shell command line is not a probe contract")
            return False, None, "probe path rejected"
        listing = self.run_in(env_root, self.repo, ["dpkg-query", "-L", pkg])
        if path not in (listing.stdout or "").splitlines():
            self.probe_unverified(f"{path} is not a file of the installed package {pkg}")
            return False, None, "probe not packaged"
        nonce = hashlib.sha256(os.urandom(16)).hexdigest()
        hsh = self.run_in(env_root, self.repo, ["sha256sum", path])
        self.probe_sha256[label] = (hsh.stdout or "").split()[0] if hsh.returncode == 0 and hsh.stdout else None
        r = self.run_in(env_root, self.repo, [path],
                        {"OPENBOOK_REHEARSAL_PROFILE": "/home/rehearsal/profile", "OPENBOOK_REHEARSAL_NONCE": nonce})
        state = None
        for line in (r.stdout or "").splitlines():
            if line.startswith(STATE_PREFIX):
                try:
                    state = json.loads(line[len(STATE_PREFIX):])
                except json.JSONDecodeError:
                    state = None
        self.say(f"  probe[{label}] rc={r.returncode} state={'yes' if state is not None else 'none'} "
                 f"out_sha256={hashlib.sha256((r.stdout or '').encode()).hexdigest()[:16]}")
        if isinstance(state, dict):
            bad = [k for k, want in (("browser_started", True), ("nonce", nonce), ("version", expect_version))
                   if state.get(k) != want]
            if bad:
                self.probe_unverified(f"the {label} probe state does not satisfy the contract (wrong or missing: "
                                      f"{', '.join(bad)})")
        return r.returncode == 0, state, (r.stderr or "")[-200:]

    # ---- the run -------------------------------------------------------------------
    def run(self) -> str:
        a = self.a
        frm, to = Path(a.from_deb).resolve(), Path(a.to_deb).resolve()
        for p in (frm, to):
            if not p.is_file():
                raise SystemExit(f"rehearse-update: not a file: {p}")

        def ctl(deb: Path, f: str) -> str:
            r = self.sh(["dpkg-deb", "-f", str(deb), f])
            if r.returncode != 0:
                raise SystemExit(f"rehearse-update: {deb.name} is not a readable .deb")
            return r.stdout.strip()
        pkg, arch = ctl(frm, "Package"), ctl(frm, "Architecture")
        self.from_ver, self.to_ver = ctl(frm, "Version"), ctl(to, "Version")
        self.from_sha, self.to_sha = sha256_file(frm), sha256_file(to)
        self.say(f"== identity: {pkg} {self.from_ver} ({self.from_sha[:12]}) -> {self.to_ver} ({self.to_sha[:12]})")
        ident_ok = (ctl(to, "Package") == pkg and ctl(to, "Architecture") == arch == "amd64" and self.from_sha != self.to_sha
                    and self.sh(["dpkg", "--compare-versions", self.from_ver, "lt", self.to_ver]).returncode == 0
                    and (not a.expect_from_sha256 or a.expect_from_sha256.lower() == self.from_sha)
                    and (not a.expect_to_sha256 or a.expect_to_sha256.lower() == self.to_sha))
        self.flags["versions_ordered"] = ident_ok
        if not ident_ok:
            self.say("  FAIL: the two packages are not the same product/arch, N < N+1, with the expected hashes")
            return "FAIL"
        self.prereqs()

        fpr, ring = self.new_key("staging")
        ofpr, oring = self.new_key("other")
        repo = self.work / "repo"; self.repo = repo
        pool = self.work / "pool"; pool.mkdir()
        shutil.copy2(frm, pool / frm.name)
        self.say("== staging repository (suite dev, disposable key %s)" % fpr[:16])
        self.publish(pool, repo, fpr)
        self.flags["repo_signatures_verified"] = self.verify_repo_signature(repo, ring, fpr)
        self.flags["repo_is_dev_unpromotable"] = any(repo.rglob("DEV-UNPROMOTABLE"))
        env = self.make_env("env")
        shutil.copy2(ring, env / "etc/apt/keyrings/openbook-rehearsal.gpg")
        self.write_sources(env)
        r = self.run_in(env, repo, ["apt-get", "update"])
        r2 = self.run_in(env, repo, ["apt-get", "install", "-y", pkg])
        v = self.installed_version(env, pkg)
        self.flags["installed_n_from_staging"] = (r.returncode == 0 and r2.returncode == 0 and v == self.from_ver)
        self.say(f"  install N: update rc={r.returncode} install rc={r2.returncode} installed={v}")
        if not self.flags["installed_n_from_staging"]:
            self.say((r.stderr + r2.stderr)[-400:])
            return "FAIL"

        before = self.write_profile(env)
        ok0, state0, _ = self.probe(env, "before", pkg, self.from_ver)
        shutil.copy2(to, pool / to.name)
        self.say("== publish N+1 into the same staging repository")
        self.publish(pool, repo, fpr)
        self.flags["repo_signatures_verified"] = bool(self.flags["repo_signatures_verified"]) and self.verify_repo_signature(repo, ring, fpr)

        self.say("== negative controls (each must be REFUSED, installed version must not change)")
        # unsigned
        unsigned = self.work / "repo-unsigned"; shutil.copytree(repo, unsigned, symlinks=False)
        for f in list(unsigned.rglob("InRelease")) + list(unsigned.rglob("Release.gpg")):
            f.unlink()
        self.clear_lists(env)
        ru = self.run_in(env, unsigned, ["apt-get", "update"])
        ri = self.run_in(env, unsigned, ["apt-get", "install", "-y", "--only-upgrade", pkg])
        self.flags["unsigned_package_refused"] = (ru.returncode != 0 and self.installed_version(env, pkg) == self.from_ver)
        self.say(f"  unsigned repository: update rc={ru.returncode} install rc={ri.returncode} -> refused={self.flags['unsigned_package_refused']}")
        # wrong key: valid signature by a key the client was NOT told to trust
        wrong = self.work / "repo-wrongkey"; shutil.copytree(repo, wrong, symlinks=False)
        for rel in wrong.rglob("Release"):
            if rel.name == "Release" and rel.parent.name == "dev":
                for f in (rel.parent / "InRelease", rel.parent / "Release.gpg"):
                    f.unlink(missing_ok=True)
                self.sh(["gpg", "--batch", "--yes", "--local-user", ofpr, "--clearsign", "-o", str(rel.parent / "InRelease"), str(rel)], env=self.genv)
                self.sh(["gpg", "--batch", "--yes", "--local-user", ofpr, "--detach-sign", "-o", str(rel.parent / "Release.gpg"), str(rel)], env=self.genv)
        self.clear_lists(env)
        rw = self.run_in(env, wrong, ["apt-get", "update"])
        self.flags["wrong_key_refused"] = (rw.returncode != 0 and self.installed_version(env, pkg) == self.from_ver)
        self.say(f"  wrong-key repository: update rc={rw.returncode} -> refused={self.flags['wrong_key_refused']}")
        # tampered package behind a valid signed index
        tam = self.work / "repo-tampered"; shutil.copytree(repo, tam, symlinks=False)
        victim = next(p for p in (tam / "pool").rglob("*.deb") if sha256_file(p) == self.to_sha) if (tam / "pool").exists() else None
        if victim is None:
            victim = next(p for p in tam.rglob("*.deb") if sha256_file(p) == self.to_sha)
        data = bytearray(victim.read_bytes()); data[len(data) // 2] ^= 0xFF; victim.write_bytes(bytes(data))
        self.clear_lists(env)
        rt0 = self.run_in(env, tam, ["apt-get", "update"])
        rt = self.run_in(env, tam, ["apt-get", "install", "-y", "--only-upgrade", pkg])
        self.flags["tampered_package_refused"] = (rt0.returncode == 0 and rt.returncode != 0
                                                  and self.installed_version(env, pkg) == self.from_ver)
        self.say(f"  tampered package: update rc={rt0.returncode} install rc={rt.returncode} -> refused={self.flags['tampered_package_refused']}")
        self.clear_lists(env)

        self.say("== upgrade N -> N+1 over the signed staging channel")
        self.run_in(env, repo, ["apt-get", "update"])
        up = self.run_in(env, repo, ["apt-get", "install", "-y", "--only-upgrade", pkg])
        v2 = self.installed_version(env, pkg)
        self.flags["upgraded_over_signed_channel"] = (up.returncode == 0 and v2 == self.to_ver)
        self.say(f"  upgrade rc={up.returncode} installed={v2}")
        if not self.flags["upgraded_over_signed_channel"]:
            self.say(up.stderr[-400:])
        self.flags["installed_files_match_package"] = self.files_match(env, to)

        after = self.profile_hashes(env)
        self.flags["profile_preserved"] = (before == after and bool(before))
        ok1, state1, perr = self.probe(env, "after", pkg, self.to_ver)
        if self.a.restart_probe and self.probe_verified is None and state0 is not None and state1 is not None:
            self.probe_verified = True   # both runs satisfied the probe contract (path, packaged, nonce, version)
        self.flags["restart_probe_passed"] = (bool(ok0 and ok1) if self.a.restart_probe and self.probe_verified is not False
                                              else None)
        if not self.a.restart_probe:
            self.blocked.append("no --restart-probe: nothing started the installed browser on the preserved profile, so "
                                "restart behavior (and profile compatibility) was NOT observed")
        elif self.probe_verified is False:
            pass   # blocked with the reason probe_unverified() recorded; a rejected probe is not a failed browser
        elif not (ok0 and ok1):
            self.say(f"  restart probe failed (before ok={ok0}, after ok={ok1}) {perr}")
        if self.a.restart_probe and (state0 is None or state1 is None):
            self.blocked.append("the restart probe printed no 'OPENBOOK-STATE <json>' line: the browser's own view of "
                                "extension/protection state was not observed")
        ext = lambda s: (s or {}).get("extensions")  # noqa: E731
        prot = lambda s: (s or {}).get("protection")  # noqa: E731
        file_ext = all(after.get(k) == before.get(k) for k in ("extensions.json", "extensions/marker.txt"))
        file_prot = after.get("openbook-protection-state.json") == before.get("openbook-protection-state.json")
        observed = self.a.restart_probe and state0 is not None and state1 is not None
        # Without the browser's own report the state is UNOBSERVED (None -> BLOCKED), not "preserved".
        self.flags["extension_state_preserved"] = (bool(file_ext and ext(state0) == ext(state1)) if observed else
                                                   (False if not file_ext else None))
        self.flags["protection_state_preserved"] = (bool(file_prot and prot(state0) == prot(state1)) if observed else
                                                    (False if not file_prot else None))

        dg = self.run_in(env, repo, ["apt-get", "install", "-y", f"{pkg}={self.from_ver}"])
        self.flags["downgrade_refused"] = (dg.returncode != 0 and self.installed_version(env, pkg) == self.to_ver)
        self.say(f"  downgrade to N: rc={dg.returncode} -> refused={self.flags['downgrade_refused']}")

        self.say("== interruption between unpack and configure (second isolated environment)")
        self.flags["interrupted_upgrade_recovered"] = self.interrupted(repo, ring, pkg, frm, to)
        return "DONE"

    def files_match(self, env_root: Path, deb: Path) -> bool:
        x = self.work / "deb-x"; shutil.rmtree(x, ignore_errors=True); x.mkdir()
        if self.sh(["dpkg-deb", "-x", str(deb), str(x)]).returncode != 0:
            return False
        n = 0
        for p in x.rglob("*"):
            if p.is_file() and not p.is_symlink():
                rel = p.relative_to(x)
                # /usr is an overlay of the host's: what the package wrote is in upper/
                got = env_root / "upper" / rel.relative_to("usr") if rel.parts[0] == "usr" else env_root / rel
                if not got.is_file() or sha256_file(got) != sha256_file(p):
                    self.say(f"  installed file differs or is missing: {rel}")
                    return False
                n += 1
        self.say(f"  {n} installed files are byte-identical to the N+1 package")
        return n > 0

    def interrupted(self, repo: Path, ring: Path, pkg: str, frm: Path, to: Path) -> bool:
        e = self.make_env("env-interrupt")
        shutil.copy2(ring, e / "etc/apt/keyrings/openbook-rehearsal.gpg")
        self.write_sources(e)
        self.run_in(e, repo, ["apt-get", "update"])
        # The index is newest-only (make-apt-repo.sh), so N is no longer offered by name; N goes in
        # from its exact file, N+1 then arrives through the signed channel as in the main flow.
        shutil.copy2(frm, e / "tmp" / frm.name)
        ri = self.run_in(e, repo, ["dpkg", "-i", f"/tmp/{frm.name}"])
        if ri.returncode != 0:
            self.say(f"  could not install N into the second environment: {(ri.stderr or ri.stdout)[-300:]}")
            return False
        marker = self.write_profile(e)
        # file: repositories are read in place (nothing lands in the apt cache), and the signed
        # channel was already exercised by the main flow, so the interruption test unpacks N+1 from
        # its exact file: it is about dpkg's recovery, not about transport.
        shutil.copy2(to, e / "tmp" / to.name)
        un = self.run_in(e, repo, ["dpkg", "--unpack", f"/tmp/{to.name}"])
        mid = self.installed_version(e, pkg)
        self.say(f"  after unpack only (simulated stop before configure): rc={un.returncode} state={mid}")
        rec = self.run_in(e, repo, ["dpkg", "--configure", "-a"])
        end = self.installed_version(e, pkg)
        ok = (un.returncode == 0 and rec.returncode == 0 and end == self.to_ver and self.profile_hashes(e) == marker)
        self.say(f"  dpkg --configure -a rc={rec.returncode} installed={end} profile_intact={self.profile_hashes(e) == marker}")
        return ok

    def finish(self, out_dir: Path, outcome: str) -> int:
        out_dir.mkdir(parents=True, exist_ok=True)
        log_path = out_dir / "update-rehearsal.log"
        status = "PASS"
        if outcome == "BLOCKED":
            status = "BLOCKED"
        elif outcome == "FAIL" or any(self.flags[k] is False for k in REQUIRED):
            status = "FAIL"
        elif self.blocked or any(self.flags[k] is None for k in REQUIRED):
            status = "BLOCKED"
        if status == "PASS" and not all(self.flags[k] is True for k in REQUIRED):
            status = "FAIL"
        for b in self.blocked:
            self.say(f"BLOCKED: {b}")
        self.say(f"RESULT {status}")
        log_path.write_text("\n".join(self.log) + "\n", encoding="utf-8")
        rec = {
            "manifest_kind": KIND, "schema_version": 3, "status": status,
            "result_class": RESULT_CLASS, "host_risk_accepted": True,
            "from": {"version": getattr(self, "from_ver", None), "sha256": getattr(self, "from_sha", None)},
            "to": {"version": getattr(self, "to_ver", None), "sha256": getattr(self, "to_sha", None)},
            **{k: self.flags[k] for k in REQUIRED},
            "channel": "staging: suite dev, DEV-UNPROMOTABLE, signed by a disposable key (NOT the release key, NOT the consumer repository)",
            "isolation": "NONE (not a security boundary): maintainer scripts ran as real root on the host inside "
                         "unshare mount+pid+net namespaces, a chroot and an /usr overlay; a hostile package can escape",
            "restart_probe": self.a.restart_probe or None,
            "restart_probe_verified": bool(self.probe_verified) if self.a.restart_probe else False,
            "restart_probe_sha256": self.probe_sha256,
            "blocked_reasons": self.blocked,
            "log": log_path.name, "log_sha256": sha256_file(log_path),
            "not_implemented": ["kill -9 during unpack or maintainer scripts", "disk-full",
                                "profile compatibility of a newer browser on an older profile (probe-dependent)"],
        }
        (out_dir / "update-rehearsal.json").write_text(json.dumps(rec, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        shutil.rmtree(self.work, ignore_errors=True)
        return {"PASS": 0, "FAIL": 1, "BLOCKED": 77}[status]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--from-deb", required=True, help="the exact N package")
    ap.add_argument("--to-deb", required=True, help="the exact N+1 CANDIDATE package")
    ap.add_argument("--out-dir", required=True, help="where update-rehearsal.json and its log go")
    ap.add_argument("--restart-probe", default="",
                    help="ONE absolute path under /usr/lib/openbook/ that is a file of the installed package, run "
                         "inside the environment before and after the upgrade: it starts the installed browser on "
                         "$OPENBOOK_REHEARSAL_PROFILE and prints 'OPENBOOK-STATE <json>' with browser_started=true, "
                         "version=<installed package version>, nonce=$OPENBOOK_REHEARSAL_NONCE, extensions, protection; "
                         "exit 0 = it started and verified. Anything else leaves the result BLOCKED (probe-unverified).")
    ap.add_argument("--expect-from-sha256", default=""); ap.add_argument("--expect-to-sha256", default="")
    ap.add_argument("--i-accept-host-risk", action="store_true",
                    help="REQUIRED. The maintainer scripts of both packages run as real root on THIS host; the "
                         "chroot/namespaces here are not a security boundary. Use a disposable host or VM.")
    a = ap.parse_args(argv)
    if not a.i_accept_host_risk:
        print("rehearse-update: refusing to run: this tool executes the maintainer scripts of both packages as "
              "root on THIS host and its chroot/namespaces do not confine a hostile package (a postinst can "
              "write to the host). Re-run on a disposable host or VM with --i-accept-host-risk.", file=sys.stderr)
        return 2
    rh = Rehearsal(a)
    try:
        outcome = rh.run()
    except Blocked as e:
        rh.blocked.append(str(e))
        outcome = "BLOCKED"
    except Exception as e:  # noqa: BLE001 - any harness failure is a FAIL with its reason, never a pass
        rh.say(f"rehearse-update: harness error: {type(e).__name__}: {e}")
        outcome = "FAIL"
    return rh.finish(Path(a.out_dir), outcome)


if __name__ == "__main__":
    sys.exit(main())
