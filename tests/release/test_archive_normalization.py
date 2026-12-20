#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""The shipped .tar.xz must be a function of its content, not of when it was packed (ADR-0056).

`mach package` stamps each tar member with the wall-clock time of the packaging
run, in directory-listing order. build/scripts/normalize_archive.py rewrites the
archive (member mtime = SOURCE_DATE_EPOCH, members ordered by name, one fixed xz
invocation) and build/scripts/package.sh runs it on the fresh archive BEFORE the
permissions check, the package seal and the descriptor read it.

Part 1 (no gpg, no Gecko) drives normalize_archive.py on synthetic archives:
  * two stagings of the same content with different mtimes, member order,
    container format and compression level normalise to identical bytes;
  * owners, modes (setuid and group-write included: nothing is repaired), types,
    symlink targets and file bytes are unchanged; a duplicate member stays one;
  * a different epoch or different content gives a different archive;
  * XZ_OPT / XZ_DEFAULTS in the environment do not change the bytes;
  * a gzip stream named .tar.xz, a truncated stream, an extended attribute and a
    bad --mtime are refused and the original file is left untouched.

Part 2 drives the real package.sh with a fake `mach` (the fixture of
test_package_identity.py) and a throwaway key:
  * two release runs in two directories, whose `mach package` archives differ in
    mtimes and order, ship byte-identical archives;
  * the descriptor's content_sha256 and the signed seal's archive_sha256 are the
    hash of the NORMALISED file, and every member carries the attested epoch;
  * a SOURCE_DATE_EPOCH that contradicts the attestation is refused in release
    mode; with no attested epoch the environment's value is used; with neither,
    a release stops rather than invent a timestamp.

This does not prove a Firefox build is reproducible; that takes two real builds
(tests/repro/README.md records the measured result).

Run: python3 tests/release/test_archive_normalization.py
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import random
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NORMALIZE = ROOT / "build" / "scripts" / "normalize_archive.py"
PACKAGE_SH = ROOT / "build" / "scripts" / "package.sh"
sys.path.insert(0, str(Path(__file__).resolve().parent))

FAILURES: list[str] = []
SKIPPED: list[str] = []
CHECKS = 0
EPOCH = 1789562946


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append(msg)
        print(f"  FAIL: {msg}", file=sys.stderr)


def sha(path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def normalize(archive, mtime=EPOCH, *, out=None, env=None) -> subprocess.CompletedProcess:
    cmd = [sys.executable, "-I", str(NORMALIZE), "--archive", str(archive), "--mtime", str(mtime)]
    if out:
        cmd += ["--out", str(out)]
    return subprocess.run(cmd, capture_output=True, text=True, env=env)


# (name, type, mode, data-or-target). Deliberately includes what a later gate
# refuses (setuid, group-writable): the normaliser must carry it through, not fix it.
CONTENT = [
    ("openbook", "d", 0o755, None),
    ("openbook/openbook", "f", 0o755, b"\x7fELF" + b"\x01" * 4096),
    ("openbook/libxul.so", "f", 0o755, bytes(range(256)) * 512),
    ("openbook/application.ini", "f", 0o644, b"[App]\nName=OpenBook\n"),
    ("openbook/openbook.cfg", "f", 0o444, b"// locked\n"),
    ("openbook/browser", "d", 0o755, None),
    ("openbook/browser/omni.ja", "f", 0o644, b"PK" + b"\x00" * 9000),
    ("openbook/browser/extensions", "d", 0o755, None),
    ("openbook/browser-extra.txt", "f", 0o664, b"sorts between browser and browser/\n"),
    ("openbook/openbook-bin", "l", 0o777, "openbook"),
    ("openbook/setuid-helper", "f", 0o4755, b"not repaired\n"),
    ("openbook/" + "long-directory-name-" * 6 + "x/file-with-a-name-beyond-one-hundred-characters.bin", "f", 0o600, b"long\n"),
]


def stage(path, *, mtime, order, fmt, preset=6, uid=0, gid=0, content=CONTENT, uname="", gname="", dup=False) -> None:
    """Write `content` as a .tar.xz the way one packaging run might."""
    entries = list(content)
    if order == "reversed":
        entries.reverse()
    elif order == "shuffled":
        random.Random(7).shuffle(entries)
    with tarfile.open(path, "w:xz", format=fmt, preset=preset) as tf:
        for i, (name, kind, mode, data) in enumerate(entries):
            ti = tarfile.TarInfo(name)
            ti.mode, ti.uid, ti.gid, ti.uname, ti.gname = mode, uid, gid, uname, gname
            ti.mtime = mtime + i * 61 + (0.25 if fmt == tarfile.PAX_FORMAT else 0)
            if kind == "d":
                ti.type = tarfile.DIRTYPE
                tf.addfile(ti)
            elif kind == "l":
                ti.type, ti.linkname = tarfile.SYMTYPE, data
                tf.addfile(ti)
            else:
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
        if dup:
            ti = tarfile.TarInfo("openbook/application.ini")
            ti.mode, ti.size, ti.mtime = 0o644, 6, mtime
            tf.addfile(ti, io.BytesIO(b"decoy\n"))


def listing(path) -> list:
    out = []
    with tarfile.open(path, "r:xz") as tf:
        for ti in tf:
            data = tf.extractfile(ti).read() if ti.isreg() else b""
            out.append((ti.name, ti.type, ti.mode, ti.uid, ti.gid, ti.uname, ti.gname, ti.linkname,
                        hashlib.sha256(data).hexdigest() if ti.isreg() else "", int(ti.mtime)))
    return out


def no_mtime(rows: list) -> list:
    return sorted(r[:-1] for r in rows)


def test_normalizer(tmp: Path) -> None:
    a, b = tmp / "a" / "x.tar.xz", tmp / "elsewhere" / "deeper" / "x.tar.xz"
    a.parent.mkdir(parents=True)
    b.parent.mkdir(parents=True)
    stage(a, mtime=1_700_000_000, order="given", fmt=tarfile.GNU_FORMAT)
    stage(b, mtime=1_800_000_123, order="shuffled", fmt=tarfile.PAX_FORMAT, preset=1)
    check(sha(a) != sha(b), "control: the two stagings must differ before normalisation")
    before_a, before_b = listing(a), listing(b)
    check(no_mtime(before_a) == no_mtime(before_b), "control: the two stagings carry the same content")

    ra, rb = normalize(a), normalize(b)
    check(ra.returncode == 0 and rb.returncode == 0,
          f"normalisation must succeed: {ra.returncode} {ra.stderr.strip()!r} / {rb.returncode} {rb.stderr.strip()!r}")
    check(sha(a) == sha(b), "two stagings with different mtimes, order, container format and xz preset "
                            "must normalise to byte-identical archives")
    check(sha(a) in ra.stdout, "the tool must print the hash of the archive it wrote")
    after = listing(a)
    check(no_mtime(after) == no_mtime(before_a),
          "names, types, modes, owners, link targets and file bytes must be unchanged")
    check(all(r[-1] == EPOCH for r in after), "every member mtime must be the given epoch")
    names = [r[0] for r in after]
    check(names == sorted(names, key=lambda n: n.encode()) and names[0] == "openbook",
          "members must be in byte order of their names, the top directory first")
    modes = {r[0]: r[2] for r in after}
    check(modes["openbook/setuid-helper"] == 0o4755 and modes["openbook/browser-extra.txt"] == 0o664
          and modes["openbook/openbook.cfg"] == 0o444,
          "modes must be carried verbatim (a setuid or group-writable member is for the §11 gate to refuse)")
    link = next(r for r in after if r[0] == "openbook/openbook-bin")
    check(link[1] == tarfile.SYMTYPE and link[7] == "openbook", "a symlink stays a symlink with the same target")
    check(not [p for p in a.parent.iterdir() if p.name != "x.tar.xz"], "no scratch file may be left next to the archive")

    again = sha(a)
    check(normalize(a).returncode == 0 and sha(a) == again, "normalising a normalised archive must not change it")

    # The compressor's environment must not leak into the bytes.
    c = tmp / "c.tar.xz"
    stage(c, mtime=5, order="reversed", fmt=tarfile.GNU_FORMAT)
    r = normalize(c, env={**os.environ, "XZ_OPT": "-0", "XZ_DEFAULTS": "--check=sha256 -1"})
    check(r.returncode == 0 and sha(c) == sha(a), "XZ_OPT / XZ_DEFAULTS must not change the normalised bytes")

    # A different epoch or different content is a different archive.
    d = tmp / "d.tar.xz"
    stage(d, mtime=5, order="given", fmt=tarfile.GNU_FORMAT)
    check(normalize(d, EPOCH + 1).returncode == 0 and sha(d) != sha(a), "a different epoch must give a different archive")
    e = tmp / "e.tar.xz"
    changed = [(n, k, m, (v + b"!" if n.endswith("omni.ja") else v)) for n, k, m, v in CONTENT]
    stage(e, mtime=5, order="given", fmt=tarfile.GNU_FORMAT, content=changed)
    check(normalize(e).returncode == 0 and sha(e) != sha(a), "different file bytes must give a different archive")

    # Owners are copied, never forced to root: a non-root archive must still fail §11 later.
    f = tmp / "f.tar.xz"
    stage(f, mtime=5, order="given", fmt=tarfile.GNU_FORMAT, uid=1000, gid=1000, uname="builder", gname="builder")
    check(normalize(f).returncode == 0 and {(r[3], r[4], r[5], r[6]) for r in listing(f)} == {(1000, 1000, "builder", "builder")},
          "uid/gid/uname/gname must be carried verbatim, not rewritten to root")

    # A duplicate member stays a duplicate, in the same relative order.
    g = tmp / "g.tar.xz"
    stage(g, mtime=5, order="given", fmt=tarfile.GNU_FORMAT, dup=True)
    r = normalize(g)
    dups = [x for x in listing(g) if x[0] == "openbook/application.ini"] if r.returncode == 0 else []
    check(len(dups) == 2 and dups[1][8] == hashlib.sha256(b"decoy\n").hexdigest(),
          "a duplicate member must survive, last one last (the inventory refuses it; the normaliser must not hide it)")

    # --out leaves the input alone.
    h, h_out = tmp / "h.tar.xz", tmp / "h-out.tar.xz"
    stage(h, mtime=5, order="reversed", fmt=tarfile.PAX_FORMAT)
    h_before = sha(h)
    check(normalize(h, out=h_out).returncode == 0 and sha(h) == h_before and sha(h_out) == sha(a),
          "--out must write the normalised archive elsewhere and leave the input untouched")

    # Refusals: nothing is replaced.
    gz = tmp / "gz.tar.xz"
    with tarfile.open(gz, "w:gz") as tf:
        ti = tarfile.TarInfo("openbook/x")
        ti.size = 1
        tf.addfile(ti, io.BytesIO(b"x"))
    gz_before = sha(gz)
    r = normalize(gz)
    check(r.returncode == 1 and "not an xz stream" in r.stderr and sha(gz) == gz_before,
          f"a gzip stream named .tar.xz must be refused and left untouched: rc={r.returncode} {r.stderr.strip()!r}")
    trunc = tmp / "trunc.tar.xz"
    trunc.write_bytes(a.read_bytes()[: a.stat().st_size // 2])
    t_before = sha(trunc)
    r = normalize(trunc)
    check(r.returncode == 1 and sha(trunc) == t_before, f"a truncated xz stream must be refused and left untouched: rc={r.returncode}")
    xattr = tmp / "xattr.tar.xz"
    with tarfile.open(xattr, "w:xz", format=tarfile.PAX_FORMAT) as tf:
        ti = tarfile.TarInfo("openbook/capable")
        ti.size = 1
        ti.pax_headers = {"SCHILY.xattr.security.capability": "AQAAAgAgAAAAAAAAAAAAAAAAAAA="}
        tf.addfile(ti, io.BytesIO(b"x"))
    x_before = sha(xattr)
    r = normalize(xattr)
    check(r.returncode == 1 and "SCHILY.xattr.security.capability" in r.stderr and sha(xattr) == x_before,
          f"an extended attribute must be refused, not silently dropped: rc={r.returncode} {r.stderr.strip()!r}")
    for bad in ("", "-1", "1.5", "now", "9" * 13):
        r = normalize(a, bad)
        check(r.returncode == 2 and sha(a) == again, f"--mtime {bad!r} must be a usage error that changes nothing: rc={r.returncode}")
    check(normalize(tmp / "missing.tar.xz").returncode == 1, "a missing archive is an error")
    check(not [p.name for p in tmp.iterdir() if p.name.startswith(".openbook-normalize.")],
          "a refused run must not leave its scratch directory behind")


# --- package.sh end to end (fake mach, throwaway key) -------------------------
def _reshuffle_held_archive(hold: Path, mtime: int) -> None:
    """Rewrite the archive the fake `mach package` will drop, as a different
    packaging run would have written it: other mtimes, other order."""
    for p in hold.iterdir():
        with tarfile.open(p, "r:xz") as src:
            rows = [(ti, src.extractfile(ti).read() if ti.isreg() else None) for ti in src]
        top, rest = rows[0], rows[1:]
        rest.reverse()
        with tarfile.open(p, "w:xz", format=tarfile.PAX_FORMAT, preset=2) as dst:
            for i, (ti, data) in enumerate([top, *rest]):
                ti.mtime = mtime + i
                dst.addfile(ti, io.BytesIO(data) if data is not None else None)


def _package(tpi, src: str, *, epoch_attested: str, env_epoch: str | None, dev: bool = False):
    env = os.environ.copy()
    env.pop("SOURCE_DATE_EPOCH", None)
    if env_epoch is not None:
        env["SOURCE_DATE_EPOCH"] = env_epoch
    env["OPENBOOK_SOURCE_REVISION"] = "testrev0000"
    gnupghome, keyid = tpi._emit_and_sign(src, epoch_attested)
    env.update({"OPENBOOK_PROVENANCE_PUBKEY": keyid, "OPENBOOK_GPG_KEY_ID": keyid, "GNUPGHOME": gnupghome,
                "OPENBOOK_PROVENANCE_KEYRING": os.path.join(src, "approved-keys.gpg")})
    cmd = ["bash", str(PACKAGE_SH), "--source", src, "--target", "linux-x64", "--format", "tar.xz"]
    return subprocess.run(cmd + (["--dev"] if dev else []), capture_output=True, text=True, env=env)


def test_package_sh(tmp: Path) -> None:
    if shutil.which("gpg") is None:
        print("  SKIP: gpg unavailable - package.sh cannot reach a release result without a signed attestation")
        SKIPPED.append("package.sh end to end (gpg unavailable)")
        return
    import test_package_identity as tpi  # the fake-mach source tree and the throwaway key
    # The fixture's XPIs are zip files stamped with the time they are made, so two
    # fake builds made a second apart would differ in CONTENT. Both builders get
    # the same XPI bytes; what differs between them is only how the tar was packed.
    _make_xpi, _xpis = tpi.make_xpi, {}
    tpi.make_xpi = lambda addon: _xpis.setdefault(addon, _make_xpi(addon))

    # The archive name carries the pinned upstream version (VERSION, as package.sh reads it).
    upstream = (ROOT / "VERSION").read_text(encoding="utf-8").strip().rsplit("-", 1)[0]
    name = f"firefox-{upstream}.en-US.linux-x86_64.tar.xz"
    results = []
    for label, shuffle_mtime in (("first-builder", None), ("second/longer/path/builder", 1_799_999_999)):
        d = tmp / label
        d.mkdir(parents=True)
        src = tpi._make_fake_source(str(d), [(name, "xz")])
        if shuffle_mtime is not None:
            _reshuffle_held_archive(d / "hold", shuffle_mtime)
        raw = sha(d / "hold" / name)
        cp = _package(tpi, src, epoch_attested=str(EPOCH), env_epoch=None)
        dist = Path(src) / "obj-openbook-linux-x64" / "dist"
        check(cp.returncode == 0, f"package.sh release run in {label} must succeed: rc={cp.returncode}\n{cp.stderr[-600:]}")
        if cp.returncode != 0:
            return
        results.append((label, raw, dist))
        arc = dist / name
        digest = sha(arc)
        check(digest != raw, f"{label}: the shipped archive must be the normalised one, not what mach wrote")
        check("normalising the packaged archive" in cp.stdout and cp.stdout.index("normalising the packaged archive")
              < cp.stdout.index("verifying §11 full-payload permissions"),
              f"{label}: normalisation must run before the permissions check reads the archive")
        man = json.loads((dist / name.replace(".tar.xz", ".manifest.json")).read_text())
        seal = json.loads((dist / (name + ".packageseal.json")).read_text())
        check(man["content_sha256"] == digest, f"{label}: the descriptor must bind the NORMALISED archive")
        check(seal["archive_sha256"] == digest and (dist / (name + ".packageseal.json.asc")).is_file(),
              f"{label}: the signed package seal must bind the NORMALISED archive")
        check(man["classification"] == "release" and man["build_provenance"].get("package_sealed") is True,
              f"{label}: the run must still be a sealed release (no check was relaxed)")
        with tarfile.open(arc, "r:xz") as tf:
            members = tf.getmembers()
        check({int(m.mtime) for m in members} == {EPOCH}, f"{label}: every member must carry the attested epoch")
        check({(m.uid, m.gid) for m in members} == {(0, 0)}, f"{label}: numeric owner stays 0/0")
        check(not [p.name for p in dist.iterdir() if p.name.startswith(".openbook-normalize.")],
              f"{label}: no scratch directory left in dist/")
    (_, raw1, dist1), (_, raw2, dist2) = results
    check(raw1 != raw2, "control: the two `mach package` archives must differ (mtimes, order)")
    check(sha(dist1 / name) == sha(dist2 / name),
          "two packaging runs in two directories must ship byte-identical archives")

    # A second run over the same build (what a following --format deb run does to the
    # archive, ADR-0068) must give the same archive again.
    src1 = str(dist1.parents[1])
    first = sha(dist1 / name)
    _reshuffle_held_archive(Path(src1).parent / "hold", 1_777_777_777)
    cp = _package(tpi, src1, epoch_attested=str(EPOCH), env_epoch=str(EPOCH))
    check(cp.returncode == 0 and sha(dist1 / name) == first,
          f"re-packaging the same build must reproduce the archive hash (and an agreeing SOURCE_DATE_EPOCH is accepted): rc={cp.returncode}")

    # Epoch selection.
    d = tmp / "epochs"
    d.mkdir()
    src = tpi._make_fake_source(str(d), [(name, "xz")])
    arc = Path(src) / "obj-openbook-linux-x64" / "dist" / name
    cp = _package(tpi, src, epoch_attested=str(EPOCH), env_epoch=str(EPOCH + 5))
    check(cp.returncode == 6 and "source_date_epoch" in cp.stderr and not arc.with_name(name.replace(".tar.xz", ".manifest.json")).exists(),
          f"release: a SOURCE_DATE_EPOCH that contradicts the attestation must be REFUSED (exit 6), rc={cp.returncode}")
    cp = _package(tpi, src, epoch_attested="", env_epoch=None)
    check(cp.returncode == 6 and "no SOURCE_DATE_EPOCH" in cp.stderr,
          f"release: with no attested epoch and none in the environment package.sh must STOP (exit 6), rc={cp.returncode} {cp.stderr[-200:]!r}")
    cp = _package(tpi, src, epoch_attested="", env_epoch="1234567890")
    ok = cp.returncode == 0
    if ok:
        with tarfile.open(arc, "r:xz") as tf:
            ok = {int(m.mtime) for m in tf.getmembers()} == {1234567890}
    check(ok, f"release: an attestation without an epoch leaves the environment's SOURCE_DATE_EPOCH, rc={cp.returncode} {cp.stderr[-200:]!r}")
    cp = _package(tpi, src, epoch_attested=str(EPOCH), env_epoch="not-a-number")
    check(cp.returncode == 6, f"release: a malformed SOURCE_DATE_EPOCH that contradicts the attestation is refused, rc={cp.returncode}")
    cp = _package(tpi, src, epoch_attested=str(EPOCH), env_epoch=str(EPOCH + 5), dev=True)
    ok = cp.returncode == 0 and "using the attested one" in cp.stderr
    if ok:
        with tarfile.open(arc, "r:xz") as tf:
            ok = {int(m.mtime) for m in tf.getmembers()} == {EPOCH}
    check(ok, f"--dev: a contradicting SOURCE_DATE_EPOCH is a warning and the ATTESTED epoch is used, rc={cp.returncode} {cp.stderr[-200:]!r}")


def main() -> int:
    if shutil.which("xz") is None:
        print("BLOCKED: xz not installed - archive normalisation was NOT exercised (not a pass)", file=sys.stderr)
        return 77
    with tempfile.TemporaryDirectory(prefix="ob-normalize-") as t:
        test_normalizer(Path(t))
    with tempfile.TemporaryDirectory(prefix="ob-normalize-e2e-") as t:
        test_package_sh(Path(t))
    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks", file=sys.stderr)
        return 1
    if SKIPPED:
        print(f"BLOCKED: archive normalisation - {CHECKS} checks passed, but {len(SKIPPED)} part(s) did NOT run: "
              + "; ".join(SKIPPED) + " (not a pass)", file=sys.stderr)
        return 77
    print(f"OK: archive normalisation - {CHECKS} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
