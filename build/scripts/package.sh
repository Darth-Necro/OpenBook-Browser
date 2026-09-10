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
  --dev          Explicit dev/unprivileged build: downgrade the §11 privileged-
                 file permission gate from fatal to a loud warning and mark the
                 artifact dev-only. NEVER pass this in release CI. (Default is
                 release mode: the §11 gate is a hard, non-bypassable blocker.)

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
# Release mode is the default. The §11 privileged-file permission check is a
# HARD, non-bypassable gate in release mode. `--dev` is the ONLY way to relax it
# (for local unprivileged builds); it is explicit on the command line — never an
# ambient environment variable a CI job could inherit by accident — and it loudly
# marks the artifact as dev-only.
RELEASE_MODE=1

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
    --dev)
      RELEASE_MODE=0
      shift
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

# Guard against the removed env override silently expecting the old behavior: if
# a caller still sets it, fail loudly rather than pretend it does anything.
if [[ -n "${OPENBOOK_ALLOW_UNPRIVILEGED_PACKAGE:-}" ]]; then
  die 2 "OPENBOOK_ALLOW_UNPRIVILEGED_PACKAGE is no longer honored; pass --dev on the command line for an explicit dev/unprivileged build (never in release CI)."
fi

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
# Record a sentinel timestamp immediately before `mach package` so we can
# verify the archive it produces is genuinely fresh (not a pre-existing stale
# artifact from a previous run). Without this, `find … | head -n1` on the dist
# directory would silently accept an old archive, leading a caller to believe
# the current build was packaged when it was not.
_BEFORE_PACKAGE_STAMP="$(mktemp /tmp/openbook-package-stamp.XXXXXX)"
(
  cd "$SOURCE_DIR"
  MOZCONFIG="$MOZCONFIG_FILE" ./mach package
) || { rm -f "$_BEFORE_PACKAGE_STAMP"; die 6 "'mach package' failed"; }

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
    # §11 (RELEASE BLOCKER): the privileged files that SHIP must be root-owned
    # and not user-writable. Verify what actually ships — the produced archive's
    # recorded ownership (uid/gid 0), not the live ownership of the build tree,
    # which on a non-root build host is the build user regardless of how the
    # release is assembled. Previously this branch verified the build tree and,
    # because that is never root-owned on an unprivileged build, fell through to
    # an env-var override that exited 0 — so the gate was defeated by default.
    #
    # Prefer the archive check; fall back to the staged-tree check only if the
    # archive can't be located. In RELEASE mode a failure is FATAL with no
    # bypass. `--dev` downgrades it to a loud warning and marks the artifact
    # dev-only.
    # Find archives that are strictly newer than the stamp file we created just
    # before running `mach package`. A pre-existing stale archive (from a prior
    # run) will be older than the stamp and is rejected. This prevents silently
    # re-publishing an old artifact when the current build failed to produce one.
    OB_ARCHIVE="$(find "$SOURCE_DIR/$objdir/dist" -maxdepth 1 -type f -newer "$_BEFORE_PACKAGE_STAMP" \
      \( -name '*.tar.xz' -o -name '*.tar.bz2' -o -name '*.tar.gz' \) 2>/dev/null | LC_ALL=C sort | head -n1 || true)"
    rm -f "$_BEFORE_PACKAGE_STAMP"
    # Require the archive to exist and be fresh: a staged directory is not a
    # package. If mach package exits 0 but produced no fresh archive, something
    # went wrong (wrong objdir, wrong mozconfig, clean build missing, or the dist
    # already had a stale archive from a prior run). Do NOT fall back to a
    # staged-tree check — that is exactly how a downstream caller would believe a
    # package was produced when none was.
    if [[ -z "$OB_ARCHIVE" ]]; then
      die 6 "'mach package' exited 0 but produced no fresh .tar.xz/.tar.bz2/.tar.gz archive under $SOURCE_DIR/$objdir/dist — packaging failed or a stale archive exists from a prior run. Verify the build completed and objdir matches the mozconfig."
    fi
    echo "$PROG: verifying §11 permissions on the produced archive: $OB_ARCHIVE"
    if "$VERIFY_PERMS" --archive "$OB_ARCHIVE"; then
      echo "$PROG: §11 permissions verified"
    elif [[ "$RELEASE_MODE" -eq 0 ]]; then
      echo "$PROG: WARNING: §11 permissions NOT satisfied." >&2
      echo "$PROG: WARNING: --dev set — proceeding. This artifact is DEV/TEST ONLY and MUST NOT be released." >&2
    else
      die 6 "§11 permissions check failed — privileged files must be root-owned and not user-writable in the shipped package. This is a release blocker; for an explicit dev-only build pass --dev."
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
