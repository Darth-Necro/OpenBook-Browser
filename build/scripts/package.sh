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
# The base .tar.xz is made deterministic before it is checked, sealed or staged
# into a .deb (ADR-0056): see normalize_fresh_archive below.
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
  * The .tar.xz 'mach package' writes is rewritten before anything certifies it:
    member mtimes become the build's SOURCE_DATE_EPOCH (the attested value),
    members are ordered by name, and one fixed xz invocation compresses it
    (build/scripts/normalize_archive.py). A release with no SOURCE_DATE_EPOCH,
    or with one that contradicts the attestation, stops.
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

# Version identity: the OpenBook build version (VERSION) and the pinned upstream
# Firefox version drive the exact expected-artifact contract in
# package_manifest.py (R4-03). Fail closed on drift here rather than let a
# wrong-version archive be published.
VERSION_FILE="$REPO_ROOT/VERSION"
[[ -f "$VERSION_FILE" ]] || die 3 "VERSION file not found at $VERSION_FILE"
OB_VERSION="$(tr -d '[:space:]' < "$VERSION_FILE")"
[[ "$OB_VERSION" =~ ^[0-9]+(\.[0-9]+)*-[0-9]+$ ]] \
  || die 3 "VERSION '$OB_VERSION' is not <firefox-version>-<openbook-build>"
UPSTREAM_VERSION="${OB_VERSION%-*}"
UPSTREAM_PIN="$(sed -n 's/^FIREFOX_VERSION="\([^"]*\)".*/\1/p' "$REPO_ROOT/build/scripts/fetch-verify-upstream.sh" | head -1)"
[[ -n "$UPSTREAM_PIN" && "$UPSTREAM_PIN" == "$UPSTREAM_VERSION" ]] \
  || die 3 "VERSION upstream '$UPSTREAM_VERSION' != fetch-verify-upstream pin '$UPSTREAM_PIN'"
SCOPE_MANIFEST="$REPO_ROOT/release/scope-manifest.json"
# Source revision for provenance: an explicit env wins (a released source
# tarball has no .git), else git HEAD, else empty.
SRC_REV="${OPENBOOK_SOURCE_REVISION:-$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo "")}"

echo "$PROG: running './mach package' (base package, MOZCONFIG=$MOZCONFIG_FILE)"
# Before packaging, remove any pre-existing archives of the target format from
# dist/ so that a future-dated or timestamp-touched stale artifact cannot
# satisfy the post-build freshness check. A -newer stamp alone does not prove
# the selected archive came from this build: a pre-existing future-dated file
# or one whose mtime was reset with `touch` would pass the stamp test without
# the current build having produced anything.
_DIST_PRE="$SOURCE_DIR/$objdir/dist"
if [[ -d "$_DIST_PRE" ]]; then
  while IFS= read -r _pre_arc; do
    echo "$PROG: removing pre-existing archive before packaging: $_pre_arc"
    rm -f "$_pre_arc"
  done < <(find "$_DIST_PRE" -maxdepth 1 -type f \
    \( -name '*.tar.xz' -o -name '*.tar.bz2' -o -name '*.tar.gz' \) 2>/dev/null)
fi
# Record a sentinel timestamp immediately before `mach package` as a secondary
# freshness check (belt-and-suspenders with the pre-removal above).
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

# --- build-provenance: CONSUME the build's signed attestation (T5-01) --------
# The packager must NOT create the evidence it then trusts (that was the tester5
# circularity). build.sh emits the attestation over the exact dist it built and
# sign.sh signs it; here we CONSUME it: verify the shipped bytes match it AND its
# detached signature verifies against the approved key. Only then is the build
# "verified" and promotable. Without an authenticated signature the package is
# DEV-ONLY (verified=false) — a verified release is unreachable without the key,
# which is the honest outcome, not a self-generated pass.
OB_PROV="$dist_dir/openbook-build-provenance.json"
_prov_arg=()
PROV_VERIFIED=0
if [[ -f "$OB_PROV" ]]; then
  # Verify and USE one private snapshot of the attestation and its signature. The
  # deb path used to verify $OB_PROV and let verify_payload / the manifest reload
  # it later, leaving a window in which the file could be swapped (F8).
  _PROV_SNAP_DIR="$(mktemp -d /tmp/openbook-prov.XXXXXX)"
  trap 'rm -rf "$_PROV_SNAP_DIR"' EXIT
  cp -- "$OB_PROV" "$_PROV_SNAP_DIR/openbook-build-provenance.json"
  for _sfx in .asc .sig; do
    [[ -f "$OB_PROV$_sfx" ]] && cp -- "$OB_PROV$_sfx" "$_PROV_SNAP_DIR/openbook-build-provenance.json$_sfx"
  done
  OB_PROV_ORIG="$OB_PROV"
  OB_PROV="$_PROV_SNAP_DIR/openbook-build-provenance.json"
  _prov_arg=(--build-provenance "$OB_PROV")
  # OB6-01: authentication needs BOTH the approved fingerprint and an EXPLICIT
  # isolated keyring. Verifying against the invoking user's default keyring let a
  # decoy key whose user ID merely contained the approved fingerprint pass.
  if [[ -n "${OPENBOOK_PROVENANCE_PUBKEY:-}" && -n "${OPENBOOK_PROVENANCE_KEYRING:-}" ]] \
     && python3 "$REPO_ROOT/build/scripts/build_provenance.py" --verify \
          --root "$dist_dir" --provenance "$OB_PROV" \
          --version "$OB_VERSION" --upstream-version "$UPSTREAM_VERSION" \
          --approved-key "$OPENBOOK_PROVENANCE_PUBKEY" \
          --approved-keyring "$OPENBOOK_PROVENANCE_KEYRING" >/dev/null 2>&1; then
    PROV_VERIFIED=1
    echo "$PROG: build attestation authenticated (signature from the approved key + bytes match)"
  else
    echo "$PROG: WARNING: build attestation present but NOT authenticated (no approved key / no valid signature). Bytes will still be hash-bound, but this is DEV-ONLY." >&2
  fi
else
  echo "$PROG: no build attestation in dist ($OB_PROV). build.sh must emit it (the packager never generates it)." >&2
fi
if [[ "$RELEASE_MODE" -eq 1 && "$PROV_VERIFIED" -ne 1 ]]; then
  die 6 "release requires a SIGNED build attestation verified against OPENBOOK_PROVENANCE_PUBKEY in the isolated keyring OPENBOOK_PROVENANCE_KEYRING (T5-01, OB6-01). The packager does not create it — build.sh emits it, sign.sh signs it. Without an authenticated attestation this is a DEV build only (pass --dev)."
fi
# package_manifest.py authenticates the attestation and the package seal itself
# (it no longer trusts a flag from this script); PROV_VERIFIED above is only the
# early fail-fast gate and the .deb manifest input.

# SOURCE REVISION (F4): a manifest names the revision the shipped bytes were BUILT
# from, and that is what the attestation records. The repo HEAD at packaging time
# is a different fact (the real 162.0 build was attested at 704446c and packaged
# from a checkout at 7471e02, and the manifest named 7471e02). So the attested
# revision wins, and an explicit OPENBOOK_SOURCE_REVISION that disagrees is refused
# in release mode (a warning under --dev) rather than silently overridden. Git HEAD
# is only the fallback for a build with no attestation at all (dev).
if [[ -f "$OB_PROV" ]]; then
  _ATT_REV="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("source_revision") or "")' "$OB_PROV" 2>/dev/null || true)"
  if [[ -n "$_ATT_REV" ]]; then
    if [[ -n "${OPENBOOK_SOURCE_REVISION:-}" && "$OPENBOOK_SOURCE_REVISION" != "$_ATT_REV" ]]; then
      if [[ "$RELEASE_MODE" -eq 1 ]]; then
        die 6 "OPENBOOK_SOURCE_REVISION ($OPENBOOK_SOURCE_REVISION) != the build attestation's source_revision ($_ATT_REV): refusing to label the package with a revision the bytes were not built from"
      fi
      echo "$PROG: WARNING: OPENBOOK_SOURCE_REVISION ($OPENBOOK_SOURCE_REVISION) != attested source_revision ($_ATT_REV); using the attested one (--dev)." >&2
    fi
    SRC_REV="$_ATT_REV"
  fi
fi

# ARCHIVE TIMESTAMP (ADR-0056): `mach package` stamps every tar member with the
# wall-clock time of this run, so the archive, and with it the candidate hash, the
# package seal and the descriptor, would differ between two packaging runs over the
# same files. normalize_fresh_archive below rewrites the archive with one timestamp:
# the SOURCE_DATE_EPOCH the bytes were BUILT under, which is what the attestation
# records (build.sh always has one). So, like the source revision above, the attested
# value wins, and a SOURCE_DATE_EPOCH in this environment that disagrees is refused
# in release mode (a warning under --dev). An attestation without the field (not one
# build.sh wrote) leaves the environment's value. A release never invents a
# timestamp: with neither, it stops. Only a --dev run with neither falls back to the
# checkout's HEAD commit time, the same fallback build.sh uses.
OB_EPOCH=""
if [[ -f "$OB_PROV" ]]; then
  _ATT_EPOCH="$(python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1])).get("source_date_epoch"); print("" if v is None else v)' "$OB_PROV" 2>/dev/null || true)"
  if [[ -n "$_ATT_EPOCH" ]]; then
    if [[ -n "${SOURCE_DATE_EPOCH:-}" && "$SOURCE_DATE_EPOCH" != "$_ATT_EPOCH" ]]; then
      if [[ "$RELEASE_MODE" -eq 1 ]]; then
        die 6 "SOURCE_DATE_EPOCH ($SOURCE_DATE_EPOCH) != the build attestation's source_date_epoch ($_ATT_EPOCH): refusing to stamp the archive with a time the bytes were not built under"
      fi
      echo "$PROG: WARNING: SOURCE_DATE_EPOCH ($SOURCE_DATE_EPOCH) != attested source_date_epoch ($_ATT_EPOCH); using the attested one (--dev)." >&2
    fi
    OB_EPOCH="$_ATT_EPOCH"
  fi
fi
if [[ -z "$OB_EPOCH" && -n "${SOURCE_DATE_EPOCH:-}" ]]; then
  OB_EPOCH="$SOURCE_DATE_EPOCH"
fi
if [[ -z "$OB_EPOCH" ]]; then
  if [[ "$RELEASE_MODE" -eq 1 ]]; then
    die 6 "no SOURCE_DATE_EPOCH: the build attestation records none and none is set in the environment. A release archive is stamped with the build's SOURCE_DATE_EPOCH and nothing else (ADR-0056); refusing to fall back to a clock or to the checkout."
  fi
  OB_EPOCH="$(git -C "$REPO_ROOT" log -1 --format=%ct 2>/dev/null || true)"
  [[ -n "$OB_EPOCH" ]] || die 6 "no SOURCE_DATE_EPOCH and no git history to derive one from: set SOURCE_DATE_EPOCH (--dev)"
  echo "$PROG: WARNING: no SOURCE_DATE_EPOCH attested or set; using the checkout's HEAD commit time $OB_EPOCH (--dev)." >&2
fi
[[ "$OB_EPOCH" =~ ^[0-9]{1,12}$ ]] \
  || die 6 "SOURCE_DATE_EPOCH '$OB_EPOCH' is not a non-negative integer of seconds"

# Pick the ONE fresh archive `mach package` just produced (shared by the tar.xz and
# deb paths: both ship this archive's tree).
select_fresh_archive() {
  mapfile -t _FRESH_ARCHIVES < <(
    find "$SOURCE_DIR/$objdir/dist" -maxdepth 1 -type f -newer "$_BEFORE_PACKAGE_STAMP" \
      -name "*.tar.xz" 2>/dev/null | LC_ALL=C sort
  )
  rm -f "$_BEFORE_PACKAGE_STAMP"
  if [[ "${#_FRESH_ARCHIVES[@]}" -eq 0 ]]; then
    die 6 "'mach package' exited 0 but produced no fresh .tar.xz under $SOURCE_DIR/$objdir/dist — packaging failed or the build is incomplete. (Only .tar.xz is accepted; a .tar.gz or .tar.bz2 would indicate a mozconfig mismatch.)"
  fi
  if [[ "${#_FRESH_ARCHIVES[@]}" -gt 1 ]]; then
    die 6 "'mach package' produced ${#_FRESH_ARCHIVES[@]} fresh .tar.xz archives — expected exactly one. Ambiguous output; aborting to avoid publishing the wrong artifact: ${_FRESH_ARCHIVES[*]}"
  fi
  OB_ARCHIVE="${_FRESH_ARCHIVES[0]}"
}

# ADR-0056: make the archive a function of its content. Runs on the archive
# select_fresh_archive chose and BEFORE anything reads it, so the §11 permissions
# check, the package seal, the descriptor and the candidate hash all describe the
# bytes that ship. normalize_archive.py changes member mtimes, member order and the
# xz stream only; owners, modes, types, link targets and file bytes are copied
# exactly and compared before the original is replaced, so no later check sees a
# repaired archive. It refuses a file that is not an xz stream.
normalize_fresh_archive() {
  command -v python3 >/dev/null 2>&1 || die 4 "python3 is required to normalise the packaged archive"
  require_tool xz "Install xz-utils for .tar.xz compression."
  echo "$PROG: normalising the packaged archive (member mtime=$OB_EPOCH, order by name, fixed xz invocation): $OB_ARCHIVE"
  python3 -I "$REPO_ROOT/build/scripts/normalize_archive.py" --archive "$OB_ARCHIVE" --mtime "$OB_EPOCH" \
    || die 6 "could not normalise the packaged archive (ADR-0056) — refusing to ship an archive whose bytes depend on when it was packed"
}

# R4-03 + F1: inventory every member of $OB_ARCHIVE AFTER `mach package`'s
# transformations, have the approved key sign it (release), then validate the
# archive's identity against the attestation and the signed inventory and write
# the manifest to $1. Used for the tar.xz artifact itself and, for the .deb, to
# certify the very archive the .deb is staged from.
certify_archive() {
  local manifest_out="$1"
  command -v python3 >/dev/null 2>&1 || die 4 "python3 is required for package identity validation"
  local _inv_arg=()
  if [[ -f "$OB_PROV" ]]; then
    OB_INV="${OB_ARCHIVE}.packageseal.json"
    rm -f "$OB_INV" "$OB_INV.asc" "$OB_INV.sha256"
    python3 "$REPO_ROOT/build/scripts/build_provenance.py" --emit-package-inventory \
        --archive "$OB_ARCHIVE" --provenance "$OB_PROV" --out "$OB_INV" \
      || die 6 "cannot inventory the packaged archive (F1) — refusing to certify it"
    if [[ "$RELEASE_MODE" -eq 1 ]]; then
      if [[ -n "${OPENBOOK_GPG_KEY_ID:-}" ]]; then
        "$SCRIPT_DIR/sign.sh" --target "$TARGET" --artifact "$OB_INV" --purpose release \
          || die 6 "signing the package seal failed"
      else
        # TWO-STEP release (main ADR-0035): without a key handle in this process the
        # operator signs the seal (keys on the owner's hardware), then creates the
        # manifest. The archive must not be rebuilt in between: the seal pins its bytes.
        echo "$PROG: the archive and its package seal (the signed inventory of every archive member) are built, but the seal is not signed yet: $OB_INV" >&2
        echo "$PROG: sign it, then create the release manifest (do NOT rebuild the archive in between), or export OPENBOOK_GPG_KEY_ID to sign in this run:" >&2
        echo "  OPENBOOK_GPG_KEY_ID=<key> build/scripts/sign.sh --target $TARGET --artifact $OB_INV --purpose release" >&2
        echo "  python3 build/scripts/package_manifest.py --archive $OB_ARCHIVE --target $TARGET --format tar.xz --version $OB_VERSION --upstream-version $UPSTREAM_VERSION --build-provenance $OB_PROV --package-seal $OB_INV --scope-manifest $SCOPE_MANIFEST --build-root $dist_dir --release --out ${OB_ARCHIVE%.tar.xz}.manifest.json" >&2
        exit 7
      fi
      _inv_arg=(--package-inventory "$OB_INV" --approved-key "$OPENBOOK_PROVENANCE_PUBKEY" \
                --approved-keyring "$OPENBOOK_PROVENANCE_KEYRING")
    fi
  fi
  local _dev_flag="--dev"; [[ "$RELEASE_MODE" -eq 1 ]] && _dev_flag="--release"
  local _scope_arg=(); [[ -f "$SCOPE_MANIFEST" ]] && _scope_arg=(--scope-manifest "$SCOPE_MANIFEST")
  local _rev_arg=();   [[ -n "$SRC_REV" ]] && _rev_arg=(--source-revision "$SRC_REV")
  # --build-root lets package_manifest re-derive the omni.ja manifest flattening
  # from the sealed source files (F1); it is the tree the attestation was verified
  # against above.
  python3 "$REPO_ROOT/build/scripts/package_manifest.py" \
      --archive "$OB_ARCHIVE" --target "$TARGET" --format tar.xz \
      --version "$OB_VERSION" --upstream-version "$UPSTREAM_VERSION" \
      --build-root "$dist_dir" \
      "${_scope_arg[@]}" "${_rev_arg[@]}" "${_prov_arg[@]}" "${_inv_arg[@]}" "$_dev_flag" --out "$manifest_out" \
    || die 6 "package identity validation failed (R4-03) — refusing to publish a mislabeled/wrong artifact"
}

# --- per-format orchestration -----------------------------------------------
# Each branch verifies its prerequisite tool, then runs the packager. The actual
# spec/recipe files (control files, .spec, manifests, .desktop, AppDir layout,
# WiX/NSIS scripts) live alongside the release config and are passed in by CI on
# the proper host. Here we gate prerequisites and fail closed.

case "$FORMAT" in
  tar.xz)
    require_tool tar "Install GNU tar (coreutils/tar package)."
    require_tool xz "Install xz-utils for .tar.xz compression."
    require_tool sha256sum "Install coreutils (provides sha256sum) for manifest generation."
    echo "$PROG: 'mach package' already emits the .tar.xz base artifact for this target; it is normalised below."
    # §11 (RELEASE BLOCKER): the privileged files that SHIP must be root-owned
    # and not user-writable. Verify what actually ships — the produced archive's
    # recorded ownership (uid/gid 0), not the live ownership of the build tree,
    # which on a non-root build host is the build user regardless of how the
    # release is assembled.
    #
    # Find archives that are strictly newer than the stamp file we created just
    # before running `mach package` (see select_fresh_archive): a pre-existing stale
    # archive is rejected, and only the requested compression is accepted, so there
    # is no silent substitution of an old or different artifact.
    select_fresh_archive
    normalize_fresh_archive
    OB_ARCHIVE_NAME="$(basename "$OB_ARCHIVE")"

    # §11 (RELEASE BLOCKER): verify the WHOLE shipped payload (executable,
    # libraries, extensions, config) is root-owned, not user-writable, and free
    # of setuid/setgid — using --full so the tar path enforces the SAME contract
    # as the .deb path (T3-06), not just the three config files.
    echo "$PROG: verifying §11 full-payload permissions on the produced archive: $OB_ARCHIVE"
    if "$VERIFY_PERMS" --archive "$OB_ARCHIVE" --full; then
      echo "$PROG: §11 permissions verified"
    elif [[ "$RELEASE_MODE" -eq 0 ]]; then
      echo "$PROG: WARNING: §11 permissions NOT satisfied." >&2
      echo "$PROG: WARNING: --dev set — proceeding. This artifact is DEV/TEST ONLY and MUST NOT be released." >&2
    else
      die 6 "§11 permissions check failed — privileged files must be root-owned and not user-writable in the shipped package. This is a release blocker; for an explicit dev-only build pass --dev."
    fi

    # R4-03: EXACT package-identity validation + serializer-generated provenance
    # manifest. Replaces the old "does the name contain a platform substring?"
    # check and the heredoc manifest (which produced invalid JSON for tricky
    # filenames). package_manifest.py detects REAL compression from magic bytes,
    # enforces the exact expected-artifact name contract, confirms the binary
    # target (application.ini Version) and required privileged files by reading
    # archive metadata WITHOUT extracting, then emits the manifest via a JSON
    # serializer and re-parses it. An identity mismatch is ALWAYS fatal (even
    # under --dev): --dev only relaxes the root-ownership gate, never "is this
    # the right artifact". Downstream/signing binds to content_sha256.
    OB_MANIFEST="${OB_ARCHIVE%.tar.xz}.manifest.json"
    certify_archive "$OB_MANIFEST"
    echo "$PROG: manifest written: $OB_MANIFEST"
    ;;

  deb)
    require_tool dpkg-deb "Install dpkg-dev (provides dpkg-deb). Run on a Debian/Ubuntu build host."
    require_tool install "coreutils"
    # FHS layout (proposal §5): the browser payload + privileged config under
    # /usr/lib/openbook/, a stable /usr/bin/openbook launcher, a desktop entry,
    # and the scalable icon. The privileged files MUST be root-owned; we chown
    # the buildroot to 0:0 (works as root or under fakeroot), verify §11 on the
    # install root, then build with --root-owner-group. As an ordinary user
    # WITHOUT fakeroot/root the chown fails and we abort — you cannot honestly
    # build a root-owned package without one of them.
    _DEB_ARCH="amd64"
    BUILDROOT="$(mktemp -d /tmp/openbook-deb.XXXXXX)"
    trap 'rm -rf "$BUILDROOT" "${_PROV_SNAP_DIR:-}"' EXIT
    INSTALL_ROOT="$BUILDROOT/usr/lib/openbook"
    mkdir -p "$INSTALL_ROOT" "$BUILDROOT/usr/bin" \
             "$BUILDROOT/usr/share/applications" \
             "$BUILDROOT/usr/share/icons/hicolor/scalable/apps" \
             "$BUILDROOT/DEBIAN"

    # Payload: the tree `mach package` PACKAGED, i.e. exactly what the tar.xz ships
    # (F4). Staging the raw build output (cp -a dist/bin) shipped 7832 symlinks
    # into the build host, a symlink where channel-prefs.js belongs and a link
    # escaping the root, and shipped unstripped binaries and loose chrome that the
    # tar path packs. So the .deb is staged FROM the archive, after that archive
    # has passed the same identity/attestation/inventory validation the tar.xz
    # artifact gets (certify_archive), and extracted by a helper that writes
    # regular files and directories only and hash-checks each file against the
    # inventory it just computed.
    # A restrictive builder umask must not produce 0700 directories in the payload
    # (main ADR-0035); the staged tree is also normalised below and the built .deb's
    # owners and modes are asserted by verify_deb_listing.py.
    umask 022
    select_fresh_archive
    # The same rewrite as the tar.xz path, so the archive this run leaves behind is
    # byte-identical to the one a --format tar.xz run over the same build produced.
    normalize_fresh_archive
    echo "$PROG: certifying the mach-packaged archive the .deb is staged from: $OB_ARCHIVE"
    certify_archive "$BUILDROOT/payload-archive.manifest.json"
    rm -f "$BUILDROOT/payload-archive.manifest.json"
    python3 "$REPO_ROOT/build/scripts/build_provenance.py" --stage-archive \
        --archive "$OB_ARCHIVE" --stage-into "$INSTALL_ROOT" \
      || die 6 "staging the packaged archive into the .deb root failed (F4)"
    for rel in openbook.cfg distribution/policies.json; do
      [[ -f "$INSTALL_ROOT/$rel" ]] || die 7 "staged payload missing privileged file: $rel"
    done
    # The AutoConfig loader is packed into omni.ja by `mach package` (validated by
    # verify_payload.py below, which reads it from there when it is not loose).
    [[ -x "$INSTALL_ROOT/openbook" ]] || die 7 "staged payload missing the openbook binary ($INSTALL_ROOT/openbook)"

    # Stable launcher entry (safe arg handling; never a source script).
    install -m 0755 "$REPO_ROOT/packaging/linux/openbook-launcher.sh" "$BUILDROOT/usr/bin/openbook"

    # Desktop entry.
    sed "s/@VERSION@/$OB_VERSION/g" "$REPO_ROOT/packaging/linux/openbook.desktop.in" \
      > "$BUILDROOT/usr/share/applications/openbook.desktop"

    # Icons: the scalable SVG plus a PNG at every hicolor size in generate-icons.sh. A release
    # build REQUIRES the full set (it is what makes the app-menu entry show the OpenBook icon on a
    # desktop whose icon loader cannot render SVG, and in every launcher size); a missing or
    # failing rasterizer stops it (exit 4), as does any PNG that is not a complete image of
    # exactly its size, or an SVG that is not inert (verify_icons.py). Only --dev may ship the SVG
    # alone, and says so.
    install -m 0644 "$REPO_ROOT/branding/openbook/content/icon.svg" \
      "$BUILDROOT/usr/share/icons/hicolor/scalable/apps/openbook.svg"
    _ICONS_ONLY_SVG=""
    if "$REPO_ROOT/build/scripts/generate-icons.sh" --out "$BUILDROOT/usr/share/icons" --linux >"$BUILDROOT/icons.log" 2>&1; then
      echo "$PROG: generated hicolor PNG icon set"
    elif [[ "$RELEASE_MODE" -eq 1 ]]; then
      cat "$BUILDROOT/icons.log" >&2
      die 4 "the hicolor PNG icon set could not be generated: a release .deb needs every size (install librsvg2-bin for rsvg-convert, or inkscape or imagemagick)"
    else
      cat "$BUILDROOT/icons.log" >&2
      echo "$PROG: WARNING: no usable SVG rasterizer (--dev) - shipping the scalable SVG only; PNG sizes NOT RUN. A release build refuses this." >&2
      rm -rf "$BUILDROOT"/usr/share/icons/hicolor/[0-9]*x[0-9]*
      _ICONS_ONLY_SVG="--svg-only"
    fi
    rm -f "$BUILDROOT/icons.log"
    # shellcheck disable=SC2086  # the optional flag is deliberately unquoted
    python3 -I "$REPO_ROOT/build/scripts/verify_icons.py" --root "$BUILDROOT/usr/share/icons" $_ICONS_ONLY_SVG \
      || die 6 "the staged hicolor icon set failed verification (verify_icons.py)"

    # Depends is DERIVED from the staged payload (the DT_NEEDED sonames and the glibc/libstdc++
    # symbol versions of every ELF file that ships), the way dpkg-shlibdeps does it, never
    # hand-written: a person installing from a graphical installer cannot repair a library the
    # list forgot, and the old six-entry list forgot libasound2 and libx11-xcb1 (libxul.so
    # needs both). A library that is not in the reviewed table stops the build (exit 6).
    DEB_DEPENDS="$(python3 -I "$REPO_ROOT/build/scripts/deb_depends.py" --root "$INSTALL_ROOT" --explain)" \
      || die 6 "could not derive the .deb Depends from the staged payload (see deb_depends.py above)"
    [[ -n "$DEB_DEPENDS" && "$DEB_DEPENDS" != *$'\n'* ]] || die 6 "deb_depends.py produced an unusable Depends value"
    echo "$PROG: Depends: $DEB_DEPENDS"

    # DEBIAN metadata.
    cat > "$BUILDROOT/DEBIAN/control" <<CONTROL
Package: openbook
Version: $OB_VERSION
Architecture: $_DEB_ARCH
Maintainer: OpenBook <security@openbook.browser>
Section: web
Priority: optional
Depends: $DEB_DEPENDS
Description: OpenBook Browser (privacy-hardened Firefox fork)
 Privacy-hardened, telemetry-free web browser built on Firefox $UPSTREAM_VERSION.
 Ships hardened AutoConfig + enterprise policy, the fail-closed proxy manager,
 and an opt-in, off-by-default AI assistant. Not a VPN; no profile encryption or
 hardware lockout in this preview.
CONTROL
    # Maintainer scripts. postinst (after install) and postrm (after removal) refresh the desktop-
    # entry database and the hicolor icon cache, so the app-menu entry and its icon appear, and
    # after removal disappear, without logging out. (dpkg triggers of desktop-file-utils already
    # rebuild mimeinfo.cache on install AND removal where that package is installed; nothing
    # triggers the icon cache, so postrm does it, as dh_icons would.) The scripts do NOTHING else:
    # they never start the browser, never act on a user's home (profiles, bookmarks and settings
    # survive remove and purge), and never change the default browser: no update-alternatives
    # (x-www-browser/gnome-www-browser are NOT registered, so OpenBook can never win an
    # "automatic" default), no xdg-settings/xdg-mime, no mimeapps.list. Every helper is guarded so
    # a minimal system without it (a container, a chroot) is not a failed install.
    cat > "$BUILDROOT/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
case "$1" in
  configure) ;;
  *) exit 0 ;;
esac
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
if command -v update-icon-caches >/dev/null 2>&1; then
  update-icon-caches /usr/share/icons/hicolor || true
elif command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
exit 0
POSTINST
    cat > "$BUILDROOT/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
exit 0
PRERM
    cat > "$BUILDROOT/DEBIAN/postrm" <<'POSTRM'
#!/bin/sh
set -e
case "$1" in
  remove|purge|disappear) ;;
  *) exit 0 ;;
esac
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
if command -v update-icon-caches >/dev/null 2>&1; then
  update-icon-caches /usr/share/icons/hicolor || true
elif command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
exit 0
POSTRM
    chmod 0755 "$BUILDROOT/DEBIAN/postinst" "$BUILDROOT/DEBIAN/prerm" "$BUILDROOT/DEBIAN/postrm"

    # Root-own the tree (root or fakeroot). Abort if we cannot — an honest
    # root-owned package requires privilege.
    if ! chown -R 0:0 "$BUILDROOT" 2>/dev/null; then
      die 4 "cannot chown buildroot to root:0 — run this deb build as root or under fakeroot (e.g. 'fakeroot build/scripts/package.sh ... --format deb')"
    fi
    # Normalize modes: privileged config/dirs must NOT be group/other-writable
    # (§11). The build dist inherits the dev umask (often 0664/0775); strip all
    # group+other write bits across the staged tree.
    # ...and a restrictive umask (e.g. 077) must not produce 0700 directories: a
    # normal user could not even reach /usr/bin/openbook. Grant read/traverse to all,
    # remove write from group/other.
    chmod -R u+rwX,go+rX,go-w "$BUILDROOT"

    # PRODUCT IDENTITY + SCOPE (T2-06/T2-09): the SAME contract as the tar path.
    # Reject a non-ELF/wrong-arch stub, missing Gecko runtime, wrong product
    # identity, a missing INCLUDED extension, or any EXCLUDED component that
    # leaked into the staged tree. Identity mismatch is ALWAYS fatal (even --dev).
    echo "$PROG: validating staged browser payload identity + scope: $INSTALL_ROOT"
    python3 "$REPO_ROOT/build/scripts/verify_payload.py" \
      --root "$INSTALL_ROOT" --upstream-version "$UPSTREAM_VERSION" \
      --version "$OB_VERSION" --scope-manifest "$SCOPE_MANIFEST" \
      || die 6 "staged .deb payload failed identity/scope validation (T2-06/09)"

    # §11 FULL-tree integrity (T2-07): EVERY file/dir (executable, libraries,
    # extensions, launcher, config) must be root-owned, non-writable, no
    # setuid/setgid — not just the three config files.
    echo "$PROG: verifying §11 full-payload permissions on staged install root: $INSTALL_ROOT"
    if "$VERIFY_PERMS" --root "$INSTALL_ROOT" --full; then
      echo "$PROG: §11 full-payload permissions verified"
    elif [[ "$RELEASE_MODE" -eq 0 ]]; then
      echo "$PROG: WARNING: §11 permissions NOT satisfied (--dev). DEV/TEST ONLY." >&2
    else
      die 6 "§11 full-payload permissions check failed on the staged .deb install root (release blocker)"
    fi

    # Write the .deb NEXT TO the dist (not inside dist/bin, which is the payload).
    OB_DEB="$SOURCE_DIR/$objdir/dist/openbook-$OB_VERSION-linux-x64.deb"
    # -Zxz: the compression is explicit (dpkg >= 1.21.18 defaults to zstd) so the strict
    # reader in deb_binding.py and dpkg-deb decode the same two tarballs.
    dpkg-deb --root-owner-group -Zxz --build "$BUILDROOT" "$OB_DEB" \
      || die 6 "dpkg-deb build failed"
    # Assert owners and modes on the package that actually ships, not only on the
    # staging tree it was built from.
    if ! python3 "$REPO_ROOT/build/scripts/verify_deb_listing.py" "$OB_DEB"; then
      [[ "$RELEASE_MODE" -eq 1 ]] && die 6 "the built .deb has wrong owners/modes (release blocker)"
      echo "$PROG: WARNING: the built .deb has wrong owners/modes (--dev). DEV/TEST ONLY." >&2
    fi

    # R3-01: bind the BUILT .deb to the signed build. The deb inventory lists every data
    # and control member (maintainer scripts included) and ties the payload to the SIGNED
    # archive inventory certified above, which seal_consistency ties to the attestation.
    # promote and candidate-acceptance re-verify against it, so a deb with a swapped
    # libxul.so, an extra library, a DEBIAN/postinst or an etc/cron.d file is refused there.
    OB_DEB_INV="${OB_DEB%.deb}.deb-inventory.json"
    rm -f "$OB_DEB_INV" "$OB_DEB_INV.asc" "$OB_DEB_INV.sha256"
    if [[ -f "$OB_PROV" && -n "${OB_INV:-}" && -f "$OB_INV" ]]; then
      python3 "$REPO_ROOT/build/scripts/deb_binding.py" --emit --deb "$OB_DEB" \
          --package-inventory "$OB_INV" --provenance "$OB_PROV" --out "$OB_DEB_INV" \
        || die 6 "the built .deb does not match the archive it was staged from (R3-01) — refusing to certify it"
      if [[ "$RELEASE_MODE" -eq 1 ]]; then
        "$SCRIPT_DIR/sign.sh" --target "$TARGET" --artifact "$OB_DEB_INV" --purpose release \
          || die 6 "signing the deb inventory failed"
        python3 "$REPO_ROOT/build/scripts/deb_binding.py" --verify --deb "$OB_DEB" \
            --package-inventory "$OB_INV" --provenance "$OB_PROV" --deb-inventory "$OB_DEB_INV" \
            --approved-key "$OPENBOOK_PROVENANCE_PUBKEY" --approved-keyring "$OPENBOOK_PROVENANCE_KEYRING" \
          || die 6 "the signed deb inventory does not verify against the .deb (R3-01)"
      fi
    elif [[ "$RELEASE_MODE" -eq 1 ]]; then
      die 6 "a release .deb needs the signed archive inventory it was staged from (R3-01)"
    fi

    # Classification is passed EXPLICITLY (T2-08) — never inferred from an
    # unexported shell variable that defaults to release.
    _DEB_CLASS="release"; [[ "$RELEASE_MODE" -eq 0 ]] && _DEB_CLASS="developer-preview"
    # OBT4-03: a release .deb must carry real provenance — the SAME requirement
    # the tar path enforces. Refuse to emit a release manifest with a null source
    # revision (a promotable candidate with no provenance).
    if [[ "$RELEASE_MODE" -eq 1 && -z "$SRC_REV" ]]; then
      die 6 "release .deb requires a source revision (provenance) — set OPENBOOK_SOURCE_REVISION or build in a git checkout (OBT4-03); refusing null provenance for a promotable candidate"
    fi
    OB_DEB_SHA="$(sha256sum "$OB_DEB" | awk '{print $1}')"
    _DEB_PROV="none"; [[ -f "$OB_PROV" ]] && _DEB_PROV="$OB_PROV"
    _DEB_INV_SHA="none"; [[ -f "$OB_DEB_INV" ]] && _DEB_INV_SHA="$(sha256sum "$OB_DEB_INV" | awk '{print $1}')"
    _ARC_INV_SHA="none"; [[ -n "${OB_INV:-}" && -f "$OB_INV" ]] && _ARC_INV_SHA="$(sha256sum "$OB_INV" | awk '{print $1}')"
    python3 - "$OB_DEB" "$OB_DEB_SHA" "$OB_VERSION" "$UPSTREAM_VERSION" "$SRC_REV" "$_DEB_CLASS" "$_DEB_PROV" "$PROV_VERIFIED" "$_DEB_INV_SHA" "$_ARC_INV_SHA" <<'PYDEB' > "${OB_DEB%.deb}.manifest.json"
import json, os, sys
deb, sha, ver, up, rev, classification, prov, verified, deb_inv, arc_inv = sys.argv[1:11]
if classification == "release" and not rev:
    sys.exit("release .deb manifest refuses null source_revision (OBT4-03)")
if classification == "release" and verified != "1":
    sys.exit("release .deb manifest refuses an unauthenticated build attestation (T5-01)")
print(json.dumps({
    "manifest_kind": "openbook-package-manifest",
    "schema_version": 1,
    "format": "deb",
    "target": "linux-x64",
    "archive": os.path.basename(deb),
    "version": ver,
    "upstream": {"product": "firefox", "version": up},
    "source_revision": rev or None,
    "content_sha256": sha,
    "build_provenance": {"verified": verified == "1", "authenticated_signature": verified == "1",
                          "path": os.path.basename(prov) if prov != "none" else None,
                          # promotion re-verifies THIS file's signature; the booleans are only claims
                          "attestation_sha256": (__import__("hashlib").sha256(open(prov, "rb").read()).hexdigest()
                                                 if prov != "none" else None),
                          # the SIGNED inventories that bind the deb's members (R3-01)
                          "package_inventory_sha256": arc_inv if arc_inv != "none" else None,
                          "deb_inventory_sha256": deb_inv if deb_inv != "none" else None},
    "classification": classification,
    "dev_only": classification != "release",
}, indent=2, sort_keys=True))
PYDEB
    trap 'rm -rf "${_PROV_SNAP_DIR:-}"' EXIT
    rm -rf "$BUILDROOT"
    echo "$PROG: built $OB_DEB (sha256=$OB_DEB_SHA) + provenance manifest"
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
