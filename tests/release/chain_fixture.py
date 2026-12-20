# SPDX-License-Identifier: MPL-2.0
"""Shared fixture: a CONSISTENT source chain (upstream record + patch record).

Used by every test that needs a release-grade attestation. The records are built
with the production constructors in build/scripts/source_chain.py (not hand-written
dicts), over the repository's real patches/SERIES, so a fixture cannot drift from
the shape the verifier demands. Tree hashes are arbitrary but internally consistent;
tests that need a real tree hash use source_chain.tree_hash on a real directory.
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "build" / "scripts"))
import build_provenance as bp  # noqa: E402
import source_chain as sc  # noqa: E402

MOZCONFIG = ROOT / "build" / "mozconfig" / "mozconfig.linux-x64"
TREE_UP = "1" * 64
TREE_PATCHED = "2" * 64


def make_records(upstream_version: str = "162.0.1", archive_sha: str = "a" * 64, repo_root: str = str(ROOT)) -> tuple[dict, dict]:
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        arch, sums, asc, st = td / "a.tar.xz", td / "SHA256SUMS", td / "SHA256SUMS.asc", td / "status"
        arch.write_bytes(b"archive")
        sums.write_text("sums"); asc.write_text("asc")
        st.write_text(f"[GNUPG:] GOODSIG X x\n[GNUPG:] VALIDSIG {'827E' + '0' * 36} 2026-01-01 1 0 4 0 22 8 01 "
                      f"{sc.MOZILLA_RELEASE_KEY_FPR}\n")
        up = sc.build_upstream_record(
            version=upstream_version, archive_name=f"firefox-{upstream_version}.source.tar.xz",
            archive_path=str(arch), sums_path=str(sums), sums_asc_path=str(asc), status_text=st.read_text(),
            accepted_pins=[sc.MOZILLA_RELEASE_KEY_FPR], pin_overridden=False, extracted_tree=None,
            tree_name=f"firefox-{upstream_version}")
    up["archive_sha256"] = archive_sha
    up["tarball_sha256"] = archive_sha  # the flat view must agree with the structured field
    up["extracted_dir"] = f"firefox-{upstream_version}"
    up["extraction"] = {"tree_name": f"firefox-{upstream_version}", "tree_sha256": TREE_UP, "member_count": 3}
    applied = bp.patch_receipt(repo_root)["order"]
    pt = sc.build_patch_record(upstream_record=up, upstream_record_path="", tree_before=TREE_UP,
                               tree_after=TREE_PATCHED, applied=applied, method="patch",
                               series_file_sha256="0" * 64, branding_staged=True, git_dir_present=False)
    return up, pt


def generate_kwargs(**over) -> dict:
    """Extra keyword arguments for build_provenance.generate() giving a complete chain."""
    rr = over.get("repo_root", str(ROOT))
    up, pt = make_records(repo_root=rr, **{k: v for k, v in over.items() if k in ("upstream_version", "archive_sha")})
    return {"upstream_record": up, "patch_record": pt, "source_tree_sha256": TREE_PATCHED,
            "mozconfig": str(MOZCONFIG), "repo_root": rr}
