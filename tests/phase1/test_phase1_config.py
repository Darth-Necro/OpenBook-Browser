#!/usr/bin/env python3
"""Phase 1 structure and content validation for config, patches, and scripts."""
import json
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

REQUIRED_FILES = [
    "config/autoconfig/autoconfig.js",
    "config/autoconfig/openbook.cfg",
    "patches/branding/0002-neutral-default-bookmarks-and-start.patch",
    "patches/branding/0003-app-vendor-openbook.patch",
    "patches/SERIES",
    "build/scripts/stage-branding.sh",
    "build/scripts/install-config.sh",
    ".github/workflows/ci.yml",
    ".github/workflows/experimental.yml",
    ".github/dependabot.yml",
    "tests/leak/test_first_run_egress.py",
    # Firefox 156 branding-directory layout (mirrors browser/branding/unofficial):
    "branding/openbook/moz.build",
    "branding/openbook/configure.sh",
    "branding/openbook/pref/firefox-branding.js",
    "branding/openbook/content/moz.build",
    "branding/openbook/content/jar.mn",
    "branding/openbook/content/icon.svg",
    "branding/openbook/content/about-logo.svg",
    "branding/openbook/content/about-wordmark.svg",
    "branding/openbook/content/aboutDialog.css",
    "branding/openbook/locales/moz.build",
    "branding/openbook/locales/jar.mn",
    "branding/openbook/locales/en-US/brand.ftl",
    "branding/openbook/locales/en-US/brand.properties",
]

REQUIRED_DIRS = [
    "config/autoconfig",
    "patches/branding",
    "branding/openbook/content",
    "tests/phase1",
    "tests/leak",
]

# LibreWolf-equivalent baseline locks that must be present in openbook.cfg.
REQUIRED_CFG_LOCKS = [
    # NOTE: OpenBook KEEPS Safe Browsing ENABLED (openbook.cfg §4 — malware/
    # phishing protection is a net safety win), unlike a stock LibreWolf
    # baseline, so the provider updateURL prefs are intentionally left intact
    # and not asserted blank here.
    "browser.safebrowsing.malware.enabled",
    "browser.safebrowsing.phishing.enabled",
    "network.dns.disablePrefetch",
    # `network.predictor.enabled` was listed here until the Firefox 156 re-pin.
    # The Necko predictor is gone from 156, so requiring that name in the cfg
    # required a pref the browser never reads. `nimbus.rollouts.enabled` takes
    # its slot: it is the remote-experiment gate that actually still exists and
    # still defaults ON upstream.
    "nimbus.rollouts.enabled",
    "identity.fxaccounts.enabled",
    "network.http.speculative-parallel-limit",
    "geo.enabled",
    "browser.send_pings",
    "extensions.systemAddon.update.enabled",
]

# Compile-time hardening that must appear in every platform mozconfig.
REQUIRED_MOZCONFIG_FLAGS = [
    "--disable-crashreporter",
    "--disable-updater",
    "--disable-eme",
    # Environment option (toolkit/moz.configure option(env=...)); the only
    # form configure honours is an exported empty value. MOZ_NORMANDY and
    # MOZ_SERVICES_HEALTHREPORT are implied ON by browser/moz.configure and
    # are neutralized by locked prefs + the privacy patch, not here.
    "export MOZ_TELEMETRY_REPORTING=",
]

PLATFORM_MOZCONFIGS = [
    "build/mozconfig/mozconfig.linux-x64",
    "build/mozconfig/mozconfig.win-x64",
    "build/mozconfig/mozconfig.macos-universal",
]


def assert_file(relative: str) -> None:
    p = ROOT / relative
    assert p.is_file(), f"Missing file: {relative}"


def assert_dir(relative: str) -> None:
    p = ROOT / relative
    assert p.is_dir(), f"Missing directory: {relative}"


def assert_executable(relative: str) -> None:
    p = ROOT / relative
    mode = p.stat().st_mode
    assert mode & stat.S_IXUSR, f"Script not user-executable: {relative}"


def assert_contains(relative: str, text: str) -> None:
    content = (ROOT / relative).read_text(encoding="utf-8")
    assert text in content, f"{relative!r} does not contain {text!r}"


def main() -> None:
    for d in REQUIRED_DIRS:
        assert_dir(d)

    for f in REQUIRED_FILES:
        assert_file(f)

    # install-config.sh must be executable
    assert_executable("build/scripts/install-config.sh")

    # autoconfig.js must wire up the config filename
    assert_contains("config/autoconfig/autoconfig.js", "general.config.filename")
    assert_contains("config/autoconfig/autoconfig.js", "openbook.cfg")

    # openbook.cfg must start with a comment (Firefox AutoConfig requirement)
    cfg_text = (ROOT / "config/autoconfig/openbook.cfg").read_text(encoding="utf-8")
    assert cfg_text.startswith("//"), "openbook.cfg must start with a comment line"

    # openbook.cfg must lock telemetry prefs
    assert_contains("config/autoconfig/openbook.cfg", "toolkit.telemetry.enabled")
    assert_contains("config/autoconfig/openbook.cfg", "lockPref")

    # openbook.cfg must lock AI prefs (security invariant 5)
    assert_contains("config/autoconfig/openbook.cfg", "browser.ml.enable")

    # openbook.cfg must include the LibreWolf-equivalent baseline.
    for pref in REQUIRED_CFG_LOCKS:
        assert_contains("config/autoconfig/openbook.cfg", pref)

    # Every platform mozconfig must compile out telemetry/crashreporter/updater/EME.
    for mozconfig in PLATFORM_MOZCONFIGS:
        for flag in REQUIRED_MOZCONFIG_FLAGS:
            assert_contains(mozconfig, flag)

    # install-config.sh must use read-only install mode for privileged files.
    assert_contains("build/scripts/install-config.sh", "install -m 0444")

    # apply-patches.sh must apply hunks with --fuzz=0 (exact context): a privacy/
    # security hunk applying at drifted context is a silent semantic change, so
    # the series demands exact line matches or fails hard.
    apply_text = (ROOT / "build/scripts/apply-patches.sh").read_text(encoding="utf-8")
    assert "--fuzz=0" in apply_text, (
        "apply-patches.sh must invoke patch(1) with --fuzz=0 (exact context)"
    )
    # SERIES manifest must exist and be referenced by apply-patches.sh.
    assert "SERIES" in apply_text, "apply-patches.sh must consult patches/SERIES"

    # fetch-verify-upstream.sh must pin a signer fingerprint.
    assert_contains("build/scripts/fetch-verify-upstream.sh", "EXPECTED_KEY_FPRS")
    assert_contains("build/scripts/fetch-verify-upstream.sh", "VALIDSIG")

    # Workflows must declare read-only default permissions. phase0.yml/phase1.yml
    # were folded into ci.yml; the EXCLUDED components moved to experimental.yml.
    assert_contains(".github/workflows/ci.yml", "permissions:")
    assert_contains(".github/workflows/experimental.yml", "permissions:")
    # The phase-1 config checks that used to live in phase1.yml must still run.
    assert_contains(".github/workflows/ci.yml", "tests/phase1/test_phase1_config.py")
    assert_contains(".github/workflows/ci.yml", "test_first_run_egress.py")

    # policies.json must be valid JSON with a top-level "policies" key
    policies_path = ROOT / "config/policies/policies.json"
    policies = json.loads(policies_path.read_text(encoding="utf-8"))
    assert "policies" in policies, "policies.json must have a top-level 'policies' key"
    assert policies["policies"].get("DisableTelemetry") is True, (
        "policies.json must set DisableTelemetry: true"
    )
    # No-op SanitizeOnShutdown block must not be reintroduced.
    sos = policies["policies"].get("SanitizeOnShutdown")
    if sos is not None:
        assert any(v is True for k, v in sos.items() if k != "Locked"), (
            "policies.json SanitizeOnShutdown must sanitize at least one category"
        )

    # The brand directory is STAGED (copied + rasters rendered + verified), not
    # patched: both entry points into a source tree must call stage-branding.sh,
    # and no inert make-variable "compile-out" lines may remain in a mozconfig.
    assert_contains("build/scripts/apply-patches.sh", "stage-branding.sh")
    assert_contains("build/scripts/build.sh", "stage-branding.sh")
    assert_contains("build/scripts/stage-branding.sh", "--firefox-branding")
    for rel in PLATFORM_MOZCONFIGS:
        text = (ROOT / rel).read_text(encoding="utf-8")
        for inert in ("mk_add_options MOZ_TELEMETRY_REPORTING", "mk_add_options MOZ_NORMANDY",
                      "mk_add_options MOZ_DATA_REPORTING", "mk_add_options MOZ_SERVICES_HEALTHREPORT",
                      "mk_add_options MOZ_CRASHREPORTER"):
            assert inert not in text, f"{rel}: inert make-variable line {inert!r} (configure never sees it)"
    # The branding patch series must not contain a stale brand-directory patch.
    series = (ROOT / "patches/SERIES").read_text(encoding="utf-8")
    assert "0001-branding-add-openbook-brand-directory" not in series
    assert "branding/0003-app-vendor-openbook.patch" in series

    # install-config.sh must reference all three config artifacts
    assert_contains("build/scripts/install-config.sh", "autoconfig.js")
    assert_contains("build/scripts/install-config.sh", "openbook.cfg")
    assert_contains("build/scripts/install-config.sh", "policies.json")

    print("Phase 1 config checks passed.")


if __name__ == "__main__":
    main()
