# SPDX-License-Identifier: MPL-2.0
"""A REAL .deb with its signed inventories, for the promotion/acceptance tests (R3-01).

The promotion tests used a 24-byte non-deb file named *.deb, which promotion accepted: nothing
looked inside a .deb. These helpers build what package.sh builds, from an attested dist tree:

  dist (sealed by the attestation) -> tar.xz -> SIGNED archive inventory
      -> stage_archive -> dpkg-deb -> SIGNED deb inventory (deb_binding.py --emit)

`mutate` lets a test change the staged buildroot before dpkg-deb runs, so the evil .deb is
a genuine package whose members differ from the signed inventories (inventories are always
those of the HONEST build).
"""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "build" / "scripts"))
import build_provenance as bp  # noqa: E402
import deb_binding  # noqa: E402

CONTROL = ("Package: openbook\nVersion: 156.0-1\nArchitecture: amd64\nMaintainer: OpenBook <security@openbook.browser>\n"
           "Description: fixture\n")
POSTINST = "#!/bin/sh\nset -e\nexit 0\n"
PRERM = "#!/bin/sh\nset -e\nexit 0\n"
POSTRM = "#!/bin/sh\nset -e\nexit 0\n"


def detach_sign(path: Path, att: dict) -> None:
    subprocess.run(["gpg", "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", "", "--armor",
                    "--detach-sign", "-u", att["fpr"], "-o", str(path) + ".asc", str(path)],
                   env=att["env"], capture_output=True, check=True)


def build_archive(dist: Path, out: Path) -> None:
    with tarfile.open(out, "w:xz") as tf:
        def add(name, data=b"", mode=0o644, d=False):
            ti = tarfile.TarInfo(name)
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = "root"
            if d:
                ti.type = tarfile.DIRTYPE
                ti.mode = 0o755
                tf.addfile(ti)
            else:
                ti.size = len(data)
                ti.mode = mode
                tf.addfile(ti, io.BytesIO(data))
        add("firefox", d=True)
        for p in sorted(dist.rglob("*")):
            rel = "firefox/" + str(p.relative_to(dist))
            if p.is_dir():
                add(rel, d=True)
            else:
                add(rel, p.read_bytes(), mode=0o755 if p.stat().st_mode & 0o111 else 0o644)


def build_deb(buildroot: Path, out: Path) -> None:
    r = subprocess.run(["dpkg-deb", "--root-owner-group", "-Zxz", "--build", str(buildroot), str(out)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(r.stderr)


def stage_buildroot(archive: Path, buildroot: Path) -> None:
    inst = buildroot / "usr/lib/openbook"
    inst.mkdir(parents=True)
    bp.stage_archive(str(archive), str(inst))
    for d in ("usr/bin", "usr/share/applications", "DEBIAN"):
        (buildroot / d).mkdir(parents=True, exist_ok=True)
    (buildroot / "usr/bin/openbook").write_text("#!/bin/sh\nexec /usr/lib/openbook/openbook \"$@\"\n")
    (buildroot / "usr/bin/openbook").chmod(0o755)
    (buildroot / "usr/share/applications/openbook.desktop").write_text("[Desktop Entry]\nName=OpenBook\n")
    (buildroot / "DEBIAN/control").write_text(CONTROL)
    (buildroot / "DEBIAN/postinst").write_text(POSTINST)
    (buildroot / "DEBIAN/prerm").write_text(PRERM)
    (buildroot / "DEBIAN/postrm").write_text(POSTRM)   # package.sh ships it: the whole chain must accept it
    (buildroot / "DEBIAN/postinst").chmod(0o755)
    (buildroot / "DEBIAN/prerm").chmod(0o755)
    (buildroot / "DEBIAN/postrm").chmod(0o755)
    for p in [buildroot, *buildroot.rglob("*")]:
        if p.is_dir():
            p.chmod(0o755)


def make_chain(base: Path, att: dict, *, mutate=None, name: str = "openbook-156.0-1-linux-x64.deb",
               honest_from: dict | None = None) -> dict:
    """Return paths + hashes. With `honest_from` (a previous honest chain) the inventories of
    THAT chain are reused and only the deb is rebuilt from the mutated buildroot."""
    base.mkdir(parents=True, exist_ok=True)
    prov = Path(att["path"])
    if honest_from is None:
        arc = base / "openbook-156.0-1-linux-x64.tar.xz"
        build_archive(prov.parent / "dist", arc)
        inv = base / "openbook-156.0-1-linux-x64.inventory.json"
        inv.write_text(json.dumps(bp.build_package_inventory(str(arc), str(prov)), indent=2, sort_keys=True) + "\n")
        detach_sign(inv, att)
    else:
        arc, inv = honest_from["archive"], honest_from["inventory"]
    root = base / "buildroot"
    shutil.rmtree(root, ignore_errors=True)
    stage_buildroot(arc, root)
    if mutate:
        mutate(root)
    deb = base / name
    build_deb(root, deb)
    if honest_from is None:
        dinv = base / "openbook-156.0-1-linux-x64.deb-inventory.json"
        dinv.write_text(json.dumps(deb_binding.build_inventory(str(deb), str(inv), str(prov)), indent=2, sort_keys=True) + "\n")
        detach_sign(dinv, att)
    else:
        dinv = honest_from["deb_inventory"]
    return {"archive": arc, "inventory": inv, "deb": deb, "deb_inventory": dinv,
            "deb_sha": bp.sha256_file(str(deb)), "inventory_sha": bp.sha256_file(str(inv)),
            "deb_inventory_sha": bp.sha256_file(str(dinv))}
