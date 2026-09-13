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
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import package_manifest as pm  # noqa: E402

EXIT_OK, EXIT_USAGE, EXIT_MISSING, EXIT_VIOLATION = 0, 2, 3, 6

# Bundled extensions are shipped as distribution extensions (a Firefox-standard
# per-distribution install location).
EXT_DIR = os.path.join("distribution", "extensions")
# Native-host artifacts that must NOT appear in the preview payload.
BANNED_NATIVE = {
    "openbook-vault-host", "openbook-vpn-helper",
    "org.openbook.vault_host.json", "org.openbook.vpn_helper.json",
}


def validate_root(root: str, upstream_version: str, scope: dict) -> list[str]:
    errors: list[str] = []

    # 1. Real, correctly-architected, EXECUTABLE browser binary.
    binp = os.path.join(root, pm.APP_BINARY)
    if os.path.islink(binp):
        errors.append(f"{pm.APP_BINARY} is a symlink (must be a regular ELF executable)")
    elif not os.path.isfile(binp):
        errors.append(f"missing {pm.APP_BINARY} executable — not a browser payload")
    else:
        with open(binp, "rb") as f:
            if not pm.is_elf_x86_64(f.read(pm.ELF64_HEADER_LEN)):
                errors.append(f"{pm.APP_BINARY} is not a complete ELF x86-64 executable (stub / relocatable / PE / wrong arch)")
        if not (os.stat(binp).st_mode & 0o111):
            errors.append(f"{pm.APP_BINARY} has no executable bit (cannot launch)")

    # 2. Gecko runtime: a real, non-empty ELF shared object.
    xul = os.path.join(root, pm.GECKO_RUNTIME_FILE)
    if not os.path.isfile(xul):
        errors.append(f"missing Gecko runtime {pm.GECKO_RUNTIME_FILE}")
    else:
        with open(xul, "rb") as f:
            if not pm.is_elf_x86_64(f.read(pm.ELF64_HEADER_LEN), allow_exec=False):
                errors.append(f"{pm.GECKO_RUNTIME_FILE} is not a valid ELF x86-64 shared object (empty/corrupt)")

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

    # 4. Hardening provenance: real cfg + policy, not a comment-only / {} stub.
    cfg = os.path.join(root, "openbook.cfg")
    pol = os.path.join(root, "distribution", "policies.json")
    try:
        if not os.path.isfile(cfg):
            errors.append("missing openbook.cfg")
        else:
            pm.assert_autoconfig_hardened(open(cfg, encoding="utf-8", errors="replace").read())
    except pm.IdentityError as e:
        errors.append(str(e))
    try:
        if not os.path.isfile(pol):
            errors.append("missing distribution/policies.json")
        else:
            pm.assert_policies_hardened(open(pol, encoding="utf-8", errors="replace").read())
    except pm.IdentityError as e:
        errors.append(str(e))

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
    errors = validate_root(args.root, args.upstream_version, scope)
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
