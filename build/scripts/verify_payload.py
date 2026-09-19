#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook — installed/staged browser-payload identity + scope validator (T2-06/
# T2-09). The ONE product-identity contract shared with the tar path: it reuses
# package_manifest's ELF check and application.ini identity assertions, so a .deb
# and a .tar.xz are judged by the same rules. Operates on an on-disk dist/install
# root (what the .deb stages).
#
# Rejects: a non-ELF/wrong-arch/symlink `openbook` binary, a missing Gecko
# runtime, a wrong product name/vendor/version, a missing INCLUDED extension XPI,
# and any EXCLUDED component (vault UI/host, VPN helper) that leaked into the tree.
#
# Exit codes: 0 ok; 2 usage; 3 missing root/scope; 6 identity/scope violation.
from __future__ import annotations

import argparse
import json
import os
import zipfile
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import package_manifest as pm  # noqa: E402
import build_provenance as bp  # noqa: E402

EXIT_OK, EXIT_USAGE, EXIT_MISSING, EXIT_VIOLATION = 0, 2, 3, 6

# Bundled extensions are shipped as distribution extensions (a Firefox-standard
# per-distribution install location).
def _scope_extension_dir(default: str = "browser/extensions") -> str:
    """The application add-on directory, from release/scope-manifest.json
    (preview.install_root.extension_dir) — ONE source of truth shared with the
    packaging patch, build.sh and the scope gates. Runtime-verified as
    <install>/browser/extensions (XRE_ADDON_APP_DIR is the XUL app directory)."""
    try:
        import json as _json
        _scope = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..",
                               "release", "scope-manifest.json")
        with open(_scope, encoding="utf-8") as fh:
            return (_json.load(fh)["preview"]["install_root"].get("extension_dir") or default)
    except Exception:
        return default


EXT_DIR = _scope_extension_dir()
# Native-host artifacts that must NOT appear in the preview payload.
BANNED_NATIVE = pm.BANNED_NATIVE


def _read_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _read_autoconfig_loader(root: str, loose_path: str):
    """The AutoConfig loader's contents, wherever the packager put them.

    `mach package` packs default pref files INTO the GRE omni.ja, so a genuine
    Firefox package has no loose defaults/pref/autoconfig.js — verified against
    the real 156.0 package on 2026-09-18, where demanding a loose file rejected
    an otherwise correct artifact. The loader works identically from inside
    omni.ja, and its integrity there is covered by the same permission and seal
    checks that cover every other shipped file. Returns the text, or None when
    the loader is genuinely absent.
    """
    if os.path.isfile(loose_path):
        with open(loose_path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    omni = os.path.join(root, "omni.ja")
    if not os.path.isfile(omni):
        return None
    try:
        with zipfile.ZipFile(omni) as zf:
            return zf.read("defaults/pref/autoconfig.js").decode("utf-8", "replace")
    except (OSError, KeyError, zipfile.BadZipFile):
        return None


def validate_root(root: str, upstream_version: str, scope: dict,
                  *, build_prov: dict | None = None, ob_version: str | None = None) -> list[str]:
    errors: list[str] = []

    # 1. Real, correctly-architected, ORDINARY-USER-LAUNCHABLE browser binary.
    #    elf_reason() validates the whole-file ELF structure (kills 64-byte
    #    stubs); the mode check requires world read+execute (a root-owned 0744
    #    binary cannot be launched by an ordinary user — OBT4-05).
    binp = os.path.join(root, pm.APP_BINARY)
    if os.path.islink(binp):
        errors.append(f"{pm.APP_BINARY} is a symlink (must be a regular ELF executable)")
    elif not os.path.isfile(binp):
        errors.append(f"missing {pm.APP_BINARY} executable — not a browser payload")
    else:
        r = pm.elf_reason(_read_bytes(binp))
        if r:
            errors.append(f"{pm.APP_BINARY} is not a valid ELF x86-64 executable: {r}")
        try:
            pm._assert_ordinary_user_executable(os.stat(binp).st_mode & 0o7777, pm.APP_BINARY)
        except pm.IdentityError as e:
            errors.append(str(e))

    # 2. Gecko runtime: a real, structurally-valid ELF shared object.
    xul = os.path.join(root, pm.GECKO_RUNTIME_FILE)
    if not os.path.isfile(xul):
        errors.append(f"missing Gecko runtime {pm.GECKO_RUNTIME_FILE}")
    else:
        r = pm.elf_reason(_read_bytes(xul), allow_exec=False)
        if r:
            errors.append(f"{pm.GECKO_RUNTIME_FILE} is not a valid ELF x86-64 shared object: {r}")

    # 3. Product identity from application.ini (Name/Vendor/Version/ID/BuildID).
    aip = os.path.join(root, "application.ini")
    if not os.path.isfile(aip):
        errors.append("missing application.ini — not a browser payload")
    else:
        try:
            pm._assert_app_identity(
                pm._parse_app_ini(open(aip, encoding="utf-8", errors="replace").read()),
                upstream_version,
            )
        except pm.IdentityError as e:
            errors.append(str(e))

    # 4. Hardening provenance: real cfg, an ACTIVE (non-commented) AutoConfig
    #    loader, and a real policy — no comment-only placeholders (OBT4-02).
    cfg = os.path.join(root, "openbook.cfg")
    loader = os.path.join(root, "defaults", "pref", "autoconfig.js")
    pol = os.path.join(root, "distribution", "policies.json")
    try:
        if not os.path.isfile(cfg):
            errors.append("missing openbook.cfg")
        else:
            pm.assert_autoconfig_hardened(open(cfg, encoding="utf-8", errors="replace").read())
    except pm.IdentityError as e:
        errors.append(str(e))
    try:
        loader_text = _read_autoconfig_loader(root, loader)
        if loader_text is None:
            errors.append("missing defaults/pref/autoconfig.js (not loose, and not inside omni.ja)")
        else:
            pm.assert_autoconfig_loader(loader_text)
    except pm.IdentityError as e:
        errors.append(str(e))
    try:
        if not os.path.isfile(pol):
            errors.append("missing distribution/policies.json")
        else:
            pm.assert_policies_hardened(open(pol, encoding="utf-8", errors="replace").read())
    except pm.IdentityError as e:
        errors.append(str(e))

    # 4b. Bind to the verified build: shipped openbook/libxul/application.ini
    #     bytes must hash-match the build-provenance record (OBT4-01).
    if build_prov is not None:
        errors.extend(bp.verify_tree(root, build_prov, ob_version=ob_version or "",
                                     upstream_version=upstream_version))

    # 5. Scope: INCLUDED extension XPIs present + VALID; EXCLUDED components absent.
    comps = scope["preview"]["components"]
    excluded_ext_ids = {c["addon_id"] for c in comps["excluded"] if c.get("kind") == "extension"}
    for c in comps["included"]:
        if c.get("kind") == "extension":
            xpi = os.path.join(root, EXT_DIR, c["addon_id"] + ".xpi")
            if not os.path.isfile(xpi):
                errors.append(f"missing INCLUDED extension XPI: {EXT_DIR}/{c['addon_id']}.xpi")
            else:
                try:
                    pm.assert_xpi_bytes(open(xpi, "rb").read(), c["addon_id"])
                except pm.IdentityError as e:
                    errors.append(str(e))

    # 6. Nothing excluded may survive anywhere in the tree.
    for dirpath, _dirs, files in os.walk(root):
        for fn in files:
            rel = os.path.relpath(os.path.join(dirpath, fn), root)
            if fn in BANNED_NATIVE:
                errors.append(f"EXCLUDED native-host artifact present: {rel}")
            if fn.endswith(".xpi") and fn[:-4] in excluded_ext_ids:
                errors.append(f"EXCLUDED extension present: {rel}")
    return errors


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="verify_payload", description="Validate an installed/staged OpenBook payload identity + scope (T2-06/09).")
    p.add_argument("--root", required=True)
    p.add_argument("--upstream-version", required=True)
    p.add_argument("--scope-manifest", required=True)
    p.add_argument("--version", default="", help="OpenBook build version (for build-provenance identity match)")
    p.add_argument("--build-provenance", default="", help="build-provenance manifest to bind shipped bytes to the verified build (OBT4-01)")
    try:
        args = p.parse_args(argv)
    except SystemExit:
        return EXIT_USAGE
    if not os.path.isdir(args.root):
        print(f"verify_payload: root not found: {args.root}", file=sys.stderr)
        return EXIT_MISSING
    if not os.path.isfile(args.scope_manifest):
        print(f"verify_payload: scope manifest not found: {args.scope_manifest}", file=sys.stderr)
        return EXIT_MISSING
    scope = json.load(open(args.scope_manifest, encoding="utf-8"))
    build_prov = None
    if args.build_provenance:
        try:
            build_prov = bp.load(args.build_provenance)
        except bp.ProvenanceError as e:
            print(f"verify_payload: {e}", file=sys.stderr)
            return EXIT_VIOLATION
    errors = validate_root(args.root, args.upstream_version, scope,
                           build_prov=build_prov, ob_version=args.version)
    if errors:
        print("verify_payload: PAYLOAD/SCOPE VIOLATION:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return EXIT_VIOLATION
    print(f"verify_payload: OK — {args.root}: real ELF x86-64 OpenBook payload, Gecko runtime present, "
          f"identity + scope verified")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
