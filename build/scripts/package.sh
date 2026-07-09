#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook Browser — per-OS packaging orchestration (Build Plan §5/§8).
#
# Runs `./mach package` to produce the base package from a built Firefox source
# tree, then orchestrates the requested OS-specific package format. Every format
# checks for its required packaging tool up front and FAILS CLOSED (nonzero exit,
# clear message) if the tool is missing — it NEVER emits a half-built package
# silently.
#
# IMPORTANT: release packaging runs on the proper PER-OS build hosts / CI runners
# (you cannot build a notarized .dmg off macOS, an MSI off Windows tooling, etc.).
# This script is the orchestration; the heavy lifting is the platform packager.
#
# Signing is a SEPARATE step (build/scripts/sign.sh) and is never done here.
#
# Usage:
#   package.sh --source DIR --target TARGET --format FORMAT
#   package.sh -h
#
#   --source DIR     Firefox source tree containing an executable `mach` (built).
#   --target         linux-x64 | win-x64 | macos-universal
#   --format         tar.xz | deb | rpm | flatpak | appimage | dmg | pkg | exe | msi
#
# Exit codes: 0 success; 2 usage error; 3 missing/invalid source; 4 missing
# packaging prerequisite; 5 target/format mismatch; 6 packaging step failed;
# 7 OpenBook security config missing from the built dist.

set -euo pipefail

PROG="$(basename "$0")"

usage() {
  cat <<USAGE
$PROG — OpenBook per-OS packaging orchestration

Usage:
  $PROG --source DIR --target TARGET --format FORMAT
  $PROG -h | --help

Options:
  --source DIR   Built Firefox source tree containing an executable 'mach'.
  --target       linux-x64 | win-x64 | macos-universal
  --format       tar.xz | deb | rpm | flatpak | appimage | dmg | pkg | exe | msi

Notes:
  * Release packaging must run on the matching per-OS build host / CI runner.
  * This script fails closed: if a required packaging tool is missing it exits
    nonzero with a clear message rather than producing a partial package.
  * Signing is performed separately by build/scripts/sign.sh.
USAGE
}

die() {
  # die CODE MESSAGE...
  local code="$1"
  shift
  echo "$PROG: error: $*" >&2
  exit "$code"
}

require_tool() {
  # require_tool TOOL HINT
  local tool="$1" hint="$2"
  if ! command -v "$tool" >/dev/null 2>&1; then
    die 4 "required packaging tool '$tool' not found. $hint"
  fi
}

SOURCE_DIR=""
TARGET=""
FORMAT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --source)
      [[ $# -ge 2 ]] || die 2 "--source requires a directory argument"
      SOURCE_DIR="$2"
      shift 2
      ;;
    --target)
      [[ $# -ge 2 ]] || die 2 "--target requires an argument"
      TARGET="$2"
      shift 2
      ;;
    --format)
      [[ $# -ge 2 ]] || die 2 "--format requires an argument"
      FORMAT="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die 2 "unknown argument: $1 (try -h)"
      ;;
  esac
done

# --- validate inputs --------------------------------------------------------

[[ -n "$SOURCE_DIR" ]] || die 2 "--source is required (try -h)"
[[ -n "$TARGET" ]] || die 2 "--target is required (try -h)"
[[ -n "$FORMAT" ]] || die 2 "--format is required (try -h)"

case "$TARGET" in
  linux-x64|win-x64|macos-universal) ;;
  *) die 2 "unknown --target '$TARGET' (linux-x64|win-x64|macos-universal)" ;;
esac

if [[ ! -d "$SOURCE_DIR" || ! -x "$SOURCE_DIR/mach" ]]; then
  die 3 "a built Firefox source directory with an executable 'mach' is required (got '$SOURCE_DIR')"
fi

# Reject obvious target/format mismatches early (fail closed, not half-built).
mismatch() { die 5 "format '$FORMAT' is not valid for target '$TARGET'"; }
case "$FORMAT" in
  tar.xz) ;;  # valid on any target's build host that produced a tree
  deb|rpm|flatpak|appimage)
    [[ "$TARGET" == "linux-x64" ]] || mismatch ;;
  dmg|pkg)
    [[ "$TARGET" == "macos-universal" ]] || mismatch ;;
  exe|msi)
    [[ "$TARGET" == "win-x64" ]] || mismatch ;;
  *)
    die 2 "unknown --format '$FORMAT'" ;;
esac

echo "$PROG: packaging target=$TARGET format=$FORMAT from source=$SOURCE_DIR"

# --- verify the OpenBook hardening layer is present in the dist (fail closed) -
# build.sh installs AutoConfig + policies into the dist; refuse to package a build
# that is missing them (it would ship without telemetry-off / enterprise policies —
# a release-blocking security regression, §4/§11).
objdir="obj-openbook-${TARGET}"
dist_dir=""
for cand in "$SOURCE_DIR/$objdir/dist/bin" "$SOURCE_DIR/$objdir"/dist/*.app/Contents/Resources; do
  [[ -d "$cand" ]] && { dist_dir="$cand"; break; }
done
[[ -n "$dist_dir" ]] || die 3 "built dist not found under $SOURCE_DIR/$objdir/dist (run build/scripts/build.sh first)"
for rel in "defaults/pref/autoconfig.js" "openbook.cfg" "distribution/policies.json"; do
  [[ -f "$dist_dir/$rel" ]] || die 7 "OpenBook security config missing from dist: $rel (run build/scripts/install-config.sh --dist '$dist_dir'); refusing to package an unhardened build"
done
echo "$PROG: verified OpenBook AutoConfig + policies present in $dist_dir"

# --- base package: mach package ---------------------------------------------
# Always produce the base package first; the OS format wraps/derives from it.
# MOZCONFIG must be exported for mach to find the OpenBook objdir — without it
# mach falls back to autodetection and can package the wrong (or no) build.

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." >/dev/null 2>&1 && pwd)"
MOZCONFIG_FILE="$REPO_ROOT/build/mozconfig/mozconfig.${TARGET}"
[[ -f "$MOZCONFIG_FILE" ]] || die 3 "mozconfig not found for target: $MOZCONFIG_FILE"

echo "$PROG: running './mach package' (base package, MOZCONFIG=$MOZCONFIG_FILE)"
(
  cd "$SOURCE_DIR"
  MOZCONFIG="$MOZCONFIG_FILE" ./mach package
) || die 6 "'mach package' failed"

# The §11 permissions invariant is enforced on the staged tree by
# verify-release-permissions.sh; each format branch below must run it against
# its staging directory before emitting a package. (The branches that are not
# yet implemented FAIL CLOSED instead of pretending success.)
VERIFY_PERMS="$REPO_ROOT/build/scripts/verify-release-permissions.sh"
[[ -x "$VERIFY_PERMS" ]] || die 3 "verify-release-permissions.sh missing/not executable"

# --- per-format orchestration -----------------------------------------------
# Each branch verifies its prerequisite tool, then runs the packager. The actual
# spec/recipe files (control files, .spec, manifests, .desktop, AppDir layout,
# WiX/NSIS scripts) live alongside the release config and are passed in by CI on
# the proper host. Here we gate prerequisites and fail closed.

case "$FORMAT" in
  tar.xz)
    require_tool tar "Install GNU tar (coreutils/tar package)."
    require_tool xz "Install xz-utils for .tar.xz compression."
    echo "$PROG: 'mach package' already emits the .tar.xz base artifact for this target."
    # §11 (RELEASE BLOCKER): the privileged files in the staged dist must be
    # root-owned and not user-writable. Run the verifier here — previously this
    # branch exited success WITHOUT running it, so a tarball with a user-writable
    # openbook.cfg / host manifest passed every gate (a local-privilege-escalation
    # hole). On a real release host the staged tree is root-owned and this passes;
    # a non-root dev/CI build cannot satisfy it, so we FAIL CLOSED by default and
    # only proceed on an explicit, loud dev override — never a silent skip.
    if "$VERIFY_PERMS" --root "$dist_dir"; then
      echo "$PROG: §11 permissions verified on $dist_dir"
    elif [[ "${OPENBOOK_ALLOW_UNPRIVILEGED_PACKAGE:-0}" == "1" ]]; then
      echo "$PROG: WARNING: §11 permissions NOT satisfied on $dist_dir." >&2
      echo "$PROG: WARNING: OPENBOOK_ALLOW_UNPRIVILEGED_PACKAGE=1 set — proceeding." >&2
      echo "$PROG: WARNING: this artifact is DEV/TEST ONLY and MUST NOT be released." >&2
    else
      die 6 "§11 permissions check failed on $dist_dir — privileged files must be root-owned and not user-writable before packaging. For a dev-only build, set OPENBOOK_ALLOW_UNPRIVILEGED_PACKAGE=1."
    fi
    ;;

  deb)
    require_tool dpkg-deb "Install dpkg-dev (provides dpkg-deb). Run on a Debian/Ubuntu build host."
    # Fail closed until the recipe lands: a success exit with no .deb produced
    # would let a caller (or CI) believe a package exists. When implementing:
    # assemble the DEBIAN/ control tree + payload, run
    #   "$VERIFY_PERMS" --root <stagedir>   (§11 — release blocker on failure)
    # then: dpkg-deb --build --root-owner-group <stagedir> <out.deb>
    die 6 "deb packaging recipe not implemented yet — refusing to report success (fail closed)"
    ;;

  rpm)
    require_tool rpmbuild "Install rpm-build (provides rpmbuild). Run on a Fedora/RHEL/openSUSE build host."
    # Fail closed until the openbook.spec lands. The %files section must mark
    # privileged files root-owned/non-user-writable and the staged buildroot
    # must pass "$VERIFY_PERMS" --root <buildroot> (§11).
    die 6 "rpm packaging recipe not implemented yet — refusing to report success (fail closed)"
    ;;

  flatpak)
    require_tool flatpak-builder "Install flatpak-builder + the Flatpak runtime/SDK. Run on a host with flatpak."
    # Fail closed until org.openbook.Browser.yml lands (then flatpak-builder
    # --repo=<repo> <builddir> org.openbook.Browser.yml + build-bundle).
    die 6 "flatpak packaging recipe not implemented yet — refusing to report success (fail closed)"
    ;;

  appimage)
    require_tool appimagetool "Install appimagetool (AppImageKit). Run on a Linux build host."
    # Fail closed until the AppDir staging (AppRun, .desktop, icon, payload,
    # "$VERIFY_PERMS" pass) lands; then appimagetool <AppDir> <out.AppImage>.
    die 6 "appimage packaging recipe not implemented yet — refusing to report success (fail closed)"
    ;;

  dmg)
    require_tool hdiutil "Run on macOS: 'hdiutil' ships with macOS and is required to build a .dmg."
    # Fail closed until the staged universal .app + hdiutil recipe lands
    # (codesign/notarize/staple stay in sign.sh).
    die 6 "dmg packaging recipe not implemented yet — refusing to report success (fail closed)"
    ;;

  pkg)
    # Prefer productbuild; fall back to pkgbuild. Require at least one.
    if ! command -v productbuild >/dev/null 2>&1 && ! command -v pkgbuild >/dev/null 2>&1; then
      die 4 "neither 'productbuild' nor 'pkgbuild' found. Run on a macOS build host with Xcode command line tools."
    fi
    die 6 "pkg packaging recipe not implemented yet — refusing to report success (fail closed)"
    ;;

  exe)
    require_tool makensis "Install NSIS (provides makensis). Run on a Windows build host (or wine-based CI)."
    # Fail closed until the NSIS script lands (Authenticode signing is sign.sh).
    die 6 "exe packaging recipe not implemented yet — refusing to report success (fail closed)"
    ;;

  msi)
    # WiX toolset: candle+light (v3) or the 'wix' CLI (v4+). Require at least one.
    if ! command -v wix >/dev/null 2>&1 \
       && ! { command -v candle >/dev/null 2>&1 && command -v light >/dev/null 2>&1; }; then
      die 4 "WiX toolset not found ('wix' or 'candle'+'light'). Install WiX and run on a Windows build host."
    fi
    die 6 "msi packaging recipe not implemented yet — refusing to report success (fail closed)"
    ;;

  *)
    die 2 "unhandled --format '$FORMAT'"
    ;;
esac

echo "$PROG: packaging orchestration complete for target=$TARGET format=$FORMAT."
