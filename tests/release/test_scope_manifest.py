#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Scope-consistency gate (Prompt 1 / Gate A).

Asserts that every representation of the shipping scope AGREES with
release/scope-manifest.json: VERSION + upstream pin, the enterprise policies
(included allowed, excluded absent), the packaging script (builds only included
components), the README (states unavailable capabilities), and the evidence
manifest (no blanket production-ready flag), and the promotion policy (every
pre-ship acceptance gate a shipping component names is a mandatory,
installed-candidate-only gate, and is on record in the evidence manifest). A
scope change that is not reflected everywhere fails here.

Run: python3 tests/release/test_scope_manifest.py
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "build" / "scripts"))
import promotion_policy  # noqa: E402  (the one derivation promote.sh and the publisher use)

FAILURES: list[str] = []
CHECKS = 0


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append(msg)
        print(f"  FAIL: {msg}", file=sys.stderr)


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def main() -> int:
    scope = json.loads(read("release/scope-manifest.json"))
    prev = scope["preview"]

    # --- version + upstream agreement ---------------------------------------
    version = read("VERSION").strip()
    check(prev["version"] == version, f"scope version {prev['version']!r} != VERSION {version!r}")
    pin = re.search(r'^FIREFOX_VERSION="([^"]+)"',
                    read("build/scripts/fetch-verify-upstream.sh"), re.MULTILINE)
    check(pin is not None, "no FIREFOX_VERSION pin found")
    if pin:
        check(prev["upstream"]["version"] == pin.group(1),
              f"scope upstream {prev['upstream']['version']!r} != pin {pin.group(1)!r}")
        check(version.rsplit("-", 1)[0] == pin.group(1),
              "VERSION prefix does not match upstream pin")

    inc_ext = {c["addon_id"] for c in prev["components"]["included"] if c.get("kind") == "extension"}
    exc_ext = {c["addon_id"] for c in prev["components"]["excluded"] if c.get("kind") == "extension"}
    inc_ext_ids = [c["id"] for c in prev["components"]["included"] if c.get("kind") == "extension"]
    inc_native = [c["id"] for c in prev["components"]["included"] if c.get("kind") == "native-host"]

    # --- policies agree (both copies) ---------------------------------------
    for pol_path in ("config/policies/policies.json",):
        pol = json.loads(read(pol_path))["policies"]["ExtensionSettings"]
        for eid in inc_ext:
            check(eid in pol and pol[eid].get("installation_mode") == "allowed",
                  f"{pol_path}: included {eid} not allowed")
        for eid in exc_ext:
            check(eid not in pol, f"{pol_path}: excluded {eid} still present (dead permission)")

    # --- packaging builds only included components --------------------------
    pkg = read("build/scripts/package-components.sh")
    check('for ext in "${INCLUDED_EXTS[@]}"' in pkg,
          "package-components.sh must iterate the scope's INCLUDED_EXTS")
    check("scope-manifest.json" in pkg, "package-components.sh must read the scope manifest")
    # excluded native hosts must be guarded by the scope, never unconditionally built
    check(re.search(r'contains "vault-host".*?build_native', pkg, re.DOTALL) is not None
          and re.search(r'contains "vpn-helper".*?build_native', pkg, re.DOTALL) is not None,
          "native-host builds must be gated by scope membership")

    # --- segregated (excluded) source still present but not shipped ---------
    for c in prev["components"]["excluded"]:
        src = c.get("segregated_source")
        if src:
            check((ROOT / src).exists(), f"excluded component source missing: {src}")

    # --- README states unavailable capabilities -----------------------------
    readme = read("README.md").lower()
    for phrase in ("profile encryption", "not a vpn"):
        check(phrase in readme, f"README must state '{phrase}' for the preview scope")
    check(prev["capabilities"]["profile_encryption"]["status"] == "UNAVAILABLE",
          "scope must mark profile_encryption UNAVAILABLE")

    # --- evidence manifest: no blanket production-ready ----------------------
    ev = json.loads(read("release/evidence-manifest.json"))
    check(ev.get("production_ready") is False, "evidence manifest must not claim production_ready")
    # PARTIAL distinguishes "source fixed + component-tested" from "installed
    # boundary accepted" — an OBT4-20 honesty requirement (don't over-label FIXED).
    valid_status = {"PASS", "PARTIAL", "FAIL", "NOT_RUN", "BLOCKED"}
    for g in ev.get("gates", []):
        check(g.get("status") in valid_status, f"gate {g.get('id')} has invalid status {g.get('status')!r}")

    # --- pre-ship acceptance gates are ENFORCED, not just declared ------------
    # The scope manifest names the gates each shipping component must pass in an
    # installed browser. They were once absent from release/mandatory-gates.json,
    # so promotion never asked for them. The cross-check is the same function
    # promote.sh and make-apt-repo.sh call; it fails here, offline, the moment
    # the two manifests disagree in either direction.
    mandatory = json.loads(read("release/mandatory-gates.json"))
    required, _rules, drift = promotion_policy.required_gates(mandatory, scope)
    for problem in drift:
        check(False, f"promotion policy: {problem}")
    scope_gates = {g: c for c in prev["components"]["included"] for g in c.get("acceptance_gates", [])}
    check(bool(scope_gates), "the scope manifest names no pre-ship acceptance gate for any shipping component")
    ev_rows: dict[str, list[dict]] = {}
    for g in ev.get("gates", []):
        ev_rows.setdefault(g.get("id"), []).append(g)
    for gid, comp in sorted(scope_gates.items()):
        check(required.get(gid, {}).get("allowed_kinds") == ["installed-candidate"],
              f"pre-ship gate {gid!r} of {comp['id']!r} must be mandatory and installed-candidate-only")
        rows = ev_rows.get(gid, [])
        check(len(rows) == 1,
              f"pre-ship gate {gid!r} must have exactly one row in release/evidence-manifest.json "
              f"(found {len(rows)}) — a gate that is not on record reads as a gate that passed")
        for row in rows:
            check(row.get("kind") == "installed-candidate",
                  f"evidence row for {gid!r} must be installed-candidate evidence, not {row.get('kind')!r}")
            # The component's status in the scope manifest and the evidence row
            # must tell the same story: neither may say PASS while the other
            # says BLOCKED.
            check(row.get("status") == comp.get("acceptance_status"),
                  f"{comp['id']}: scope acceptance_status {comp.get('acceptance_status')!r} != "
                  f"evidence row {gid!r} status {row.get('status')!r}")
            if row.get("status") == "PASS":
                check(bool(row.get("candidate_sha256")) and bool(row.get("producer"))
                      and bool(row.get("observed_utc")),
                      f"a PASS for {gid!r} must be bound to a candidate hash, a producer and an observation time")
    for gid in required:
        check(len(ev_rows.get(gid, [])) == 1,
              f"mandatory gate {gid!r} must have exactly one row in release/evidence-manifest.json")

    # --- included extension source dirs exist -------------------------------
    for eid in inc_ext_ids:
        check((ROOT / "extensions" / eid).is_dir(), f"included extension source missing: extensions/{eid}")

    # --- single-source XPI install location (OB6-09) -------------------------
    # The bundled first-party XPIs ship UNSIGNED in Firefox's APPLICATION add-on
    # scope: <install root>/browser/extensions/<addon_id>.xpi. That is
    # XRE_ADDON_APP_DIR/extensions, and XRE_ADDON_APP_DIR is the XUL app
    # directory <install>/browser, NOT the directory holding application.ini —
    # confirmed on 2026-09-18 by querying the running 156.0 build. Loading them
    # unsigned needs --with-unsigned-addon-scopes=app AND --allow-addon-sideload
    # (without the latter SCOPES_SIDELOAD is a constant SCOPE_PROFILE and the
    # add-on manager skips them without any error). The directory name lives in ONE place — install_root.extension_dir
    # — and the packaging patch, packager, provenance and install-tree checks
    # derive every XPI path from it. It must be the literal Firefox app-scope
    # directory; the profile-scope distribution/ path would be refused unsigned
    # by MOZ_REQUIRE_SIGNING on a release build.
    root = prev["install_root"]
    ext_dir = root.get("extension_dir")
    check(ext_dir == "browser/extensions",
          f"install_root.extension_dir must be 'browser/extensions' (XRE_ADDON_APP_DIR/extensions, "
          f"runtime-verified), got {ext_dir!r}")
    req = root.get("required_relative_paths", [])
    check(all(isinstance(r, str) and r and not r.startswith("/") and ".." not in r.split("/") for r in req),
          "install_root.required_relative_paths must be plain relative paths")
    for r in req:
        if r.endswith(".xpi"):
            d, _, base = r.rpartition("/")
            check(d == ext_dir and base[:-4] in inc_ext,
                  f"required XPI {r!r} must be <extension_dir>/<included addon_id>.xpi")
    check(not any("distribution/extensions" in r for r in req),
          "required_relative_paths must not point XPIs at the profile-scope distribution/extensions/")
    check(root.get("native_hosts") == [] or all(
        isinstance(h, dict) and h.get("id") in {c["id"] for c in prev["components"]["included"]}
        for h in root.get("native_hosts", [])),
          "install_root.native_hosts must be [] or name only INCLUDED native-host components")

    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} scope-consistency checks", file=sys.stderr)
        return 1
    print(f"OK: scope manifest consistent across VERSION, policies, packaging, README, evidence "
          f"({CHECKS} checks). included-ext={sorted(inc_ext)} excluded-ext={sorted(exc_ext)} "
          f"included-native={inc_native}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
