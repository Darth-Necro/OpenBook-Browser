#!/usr/bin/env bash
set -euo pipefail

SOURCE_DIR=""
TARGET="linux-x64"
ARTIFACT=0
SKIP_CONFIG=0
SKIP_XPI_STAGING=0
UPSTREAM_RECORD=""
PATCH_RECORD=""
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

usage() {
  cat <<USAGE
Usage: $0 --source DIR --target linux-x64|win-x64|macos-universal [--artifact] [--skip-config-install]
          [--upstream-record FILE] [--patch-record FILE]

Stages OpenBook branding into the source tree, runs Firefox's mach build with the
matching mozconfig, then installs the OpenBook AutoConfig + policies into the built
dist. Fails closed if branding, the dist, or the config cannot be installed.

  --skip-config-install   Build only; do NOT install the OpenBook security config.
                          Local development ONLY — such a build MUST NOT be released
                          (it has no telemetry-off / hardening layer).
  --upstream-record/--patch-record
                          The records fetch-verify-upstream.sh and apply-patches.sh
                          wrote (defaults: <parent of source>/.openbook-verified.json
                          and <source>.patch-record.json when present). The tree must
                          hash to the patch record's output immediately before the
                          build; both records are embedded in the build attestation, and
                          OPENBOOK_UPSTREAM_SHA256 must agree with them if it is set.
                          OPENBOOK_BUILD_MODE=release REQUIRES both and a clean objdir.
  --skip-xpi-staging      Do NOT build/stage the first-party extension XPIs.
                          Local development ONLY — `mach package` will then fail
                          on the add-ons the packaging manifest lists.
USAGE
}

require_value() {
  # require_value FLAG REMAINING NEXT — fail with usage if no value follows FLAG.
  if [[ "$2" -lt 2 || "${3:-}" == --* ]]; then
    echo "Option $1 requires a value." >&2
    usage >&2
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --source)
      require_value "$1" "$#" "${2:-}"
      SOURCE_DIR="$2"
      shift 2
      ;;
    --target)
      require_value "$1" "$#" "${2:-}"
      TARGET="$2"
      shift 2
      ;;
    --artifact)
      ARTIFACT=1
      shift
      ;;
    --skip-config-install)
      SKIP_CONFIG=1
      shift
      ;;
    --skip-xpi-staging)
      SKIP_XPI_STAGING=1
      shift
      ;;
    --upstream-record)
      require_value "$1" "$#" "${2:-}"
      UPSTREAM_RECORD="$2"
      shift 2
      ;;
    --patch-record)
      require_value "$1" "$#" "${2:-}"
      PATCH_RECORD="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$SOURCE_DIR" || ! -d "$SOURCE_DIR" ]]; then
  echo "A valid --source directory is required." >&2
  exit 3
fi
if [[ ! -x "$SOURCE_DIR/mach" ]]; then
  echo "Firefox mach executable not found in source directory: $SOURCE_DIR" >&2
  exit 3
fi

case "$TARGET" in
  linux-x64|win-x64|macos-universal)
    MOZCONFIG_PATH="$REPO_ROOT/build/mozconfig/mozconfig.${TARGET}"
    ;;
  *)
    echo "Unsupported target: $TARGET" >&2
    exit 2
    ;;
esac

if [[ "$ARTIFACT" -eq 1 ]]; then
  MOZCONFIG_PATH="$REPO_ROOT/build/mozconfig/mozconfig.artifact"
fi
if [[ ! -r "$MOZCONFIG_PATH" ]]; then
  echo "Mozconfig not readable: $MOZCONFIG_PATH" >&2
  exit 3
fi

# --- the chain from the verified archive to this tree (source_chain.py) ----
_SRC_ABS="$(cd "$SOURCE_DIR" && pwd)"
[[ -n "$UPSTREAM_RECORD" || ! -f "$(dirname "$_SRC_ABS")/.openbook-verified.json" ]] \
  || UPSTREAM_RECORD="$(dirname "$_SRC_ABS")/.openbook-verified.json"
[[ -n "$PATCH_RECORD" || ! -f "${_SRC_ABS%/}.patch-record.json" ]] || PATCH_RECORD="${_SRC_ABS%/}.patch-record.json"
SOURCE_TREE_SHA256=""
PRE_BUILD_TREE=""
if [[ -n "$UPSTREAM_RECORD" || -n "$PATCH_RECORD" ]]; then
  [[ -f "$UPSTREAM_RECORD" && -f "$PATCH_RECORD" ]] || {
    echo "Both --upstream-record and --patch-record are needed (got upstream='$UPSTREAM_RECORD' patch='$PATCH_RECORD')." >&2
    exit 4; }
  python3 -I "$REPO_ROOT/build/scripts/source_chain.py" verify-chain \
    --upstream-record "$UPSTREAM_RECORD" --patch-record "$PATCH_RECORD" || exit 4
  # The tree must be exactly what the patch step produced, hashed NOW, immediately
  # before the build. This replaces build.sh's own branding staging for a recorded
  # tree: apply-patches.sh already staged it, and re-staging would change what was
  # verified. A tree edited, re-patched or re-extracted since is refused.
  SOURCE_TREE_SHA256="$(python3 -I "$REPO_ROOT/build/scripts/source_chain.py" verify-patched-tree \
    --patch-record "$PATCH_RECORD" --source "$SOURCE_DIR")" || {
    echo "Refusing to build: the source tree is not the one apply-patches.sh produced and recorded." >&2; exit 4; }
  # R3-11: hash the tree again after `mach build` (ignoring only bytecode) and refuse a
  # build that changed the verified source.
  PRE_BUILD_TREE="$(python3 -I "$REPO_ROOT/build/scripts/source_chain.py" tree-hash --ignore-bytecode --root "$SOURCE_DIR")" || {
    echo "Refusing to build: cannot hash the source tree." >&2; exit 4; }
  _REC_DIGEST="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["archive_sha256"])' "$UPSTREAM_RECORD")"
  if [[ -n "${OPENBOOK_UPSTREAM_SHA256:-}" && "${OPENBOOK_UPSTREAM_SHA256,,}" != "$_REC_DIGEST" ]]; then
    echo "OPENBOOK_UPSTREAM_SHA256 ($OPENBOOK_UPSTREAM_SHA256) disagrees with the digest fetch-verify-upstream.sh" >&2
    echo "verified ($_REC_DIGEST). Unset it: the attestation takes the digest from the record." >&2
    exit 4
  fi
  export OPENBOOK_UPSTREAM_SHA256="$_REC_DIGEST"
elif [[ "${OPENBOOK_BUILD_MODE:-}" == "release" ]]; then
  echo "Release mode needs --upstream-record and --patch-record (fetch-verify-upstream.sh + apply-patches.sh)." >&2
  exit 4
fi
if [[ "${OPENBOOK_BUILD_MODE:-}" == "release" ]] && compgen -G "$SOURCE_DIR/obj-openbook-*" >/dev/null; then
  echo "Release mode refuses a source tree with a pre-existing objdir (stale build state is an unattested input)." >&2
  exit 4
fi

# Stage the OpenBook brand directory (browser/branding/openbook — the directory
# the mozconfig selects with --with-branding) and render its rasters; fails
# closed if the rasterizer or any referenced asset is missing (Build Plan §13).
if [[ -z "$SOURCE_TREE_SHA256" ]]; then
  "$REPO_ROOT/build/scripts/stage-branding.sh" --source "$SOURCE_DIR" || exit 4
fi

cd "$SOURCE_DIR"
export MOZCONFIG="$MOZCONFIG_PATH"
# Deterministic timestamp — MUST agree with build/scripts/package-components.sh
# so the browser build and the component artifacts share one epoch (a divergent
# default would break cross-artifact reproducibility). Precedence, identical to
# package-components.sh: an explicit SOURCE_DATE_EPOCH wins; otherwise the repo's
# HEAD commit time. A release build should pass SOURCE_DATE_EPOCH explicitly (the
# published upstream release commit time) so every step matches; we derive HEAD
# time only as an internally-consistent fallback rather than a fixed epoch that
# would silently disagree with the component packager.
if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
  if git -C "$REPO_ROOT" rev-parse --git-dir >/dev/null 2>&1; then
    SOURCE_DATE_EPOCH="$(git -C "$REPO_ROOT" log -1 --format=%ct)"
    echo "SOURCE_DATE_EPOCH not set; defaulting to HEAD commit time: $SOURCE_DATE_EPOCH" >&2
  else
    echo "SOURCE_DATE_EPOCH unset and no git history available — set it explicitly for a deterministic build." >&2
    exit 4
  fi
fi
export SOURCE_DATE_EPOCH
# Derive the Gecko BuildID from SOURCE_DATE_EPOCH so two builds of the same
# source produce the same application.ini BuildID (OB6-10). Without this the
# BuildID is wall-clock and every rebuild differs, which makes the attestation's
# build identity unreproducible and a repro-diff meaningless.
if [[ -z "${MOZ_BUILD_DATE:-}" ]]; then
  MOZ_BUILD_DATE="$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y%m%d%H%M%S 2>/dev/null || true)"
  [[ -n "$MOZ_BUILD_DATE" ]] && export MOZ_BUILD_DATE
fi

# Pin the mach state directory explicitly (ADR-0056). MOZBUILD_STATE_PATH is a
# configure option read from the environment (build/moz.configure/init.configure),
# and toolkit/moz.configure records every explicitly-given option in
# MOZ_CONFIGURE_OPTIONS, which about:buildconfig (buildconfig.html, a shipped
# file) prints. A builder who exported the variable and one who relied on the
# default therefore produced different buildconfig.html bytes for the SAME
# toolchain directory. Always exporting the effective value removes "set vs
# unset" as a hidden build input. The value itself remains a declared input:
# the bootstrapped compiler path under it is printed on the same page, so
# rebuilders must use the same state directory to reproduce that file.
export MOZBUILD_STATE_PATH="${MOZBUILD_STATE_PATH:-$HOME/.mozbuild}"

echo "Building target ${TARGET} with MOZCONFIG=${MOZCONFIG}."
./mach build

if [[ -n "$PRE_BUILD_TREE" ]]; then
  POST_BUILD_TREE="$(python3 -I "$REPO_ROOT/build/scripts/source_chain.py" tree-hash --ignore-bytecode --root "$SOURCE_DIR")" || POST_BUILD_TREE="unhashable"
  if [[ "$POST_BUILD_TREE" != "$PRE_BUILD_TREE" ]]; then
    echo "The source tree changed during the build (pre ${PRE_BUILD_TREE:0:12} != post ${POST_BUILD_TREE:0:12}); the attestation would not describe what was built." >&2
    if [[ "${OPENBOOK_BUILD_MODE:-}" == "release" ]]; then exit 4; fi
    echo "WARNING: not a release build; continuing, but this build is not release-grade." >&2
  fi
fi

if [[ "$ARTIFACT" -eq 1 ]]; then
  objdir="obj-openbook-artifact"
else
  objdir="obj-openbook-${TARGET}"
fi

if [[ "$SKIP_CONFIG" -eq 1 ]]; then
  echo "WARNING: --skip-config-install set; OpenBook AutoConfig + policies were NOT installed." >&2
  echo "This is a development-only build and MUST NOT be released." >&2
  exit 0
fi

# Install the OpenBook settings layer into the built dist. Fail closed: never
# report success for a build that lacks the hardening config — a silent skip could
# ship a browser with telemetry on and no enterprise policies.
dist_dir=""
for cand in "$SOURCE_DIR/$objdir/dist/bin" "$SOURCE_DIR/$objdir"/dist/*.app/Contents/Resources; do
  if [[ -d "$cand" ]]; then dist_dir="$cand"; break; fi
done
if [[ -z "$dist_dir" ]]; then
  echo "Error: built dist not found under $SOURCE_DIR/$objdir/dist; OpenBook config was NOT installed." >&2
  echo "Refusing to report success without the security config (use --skip-config-install for dev only)." >&2
  exit 4
fi

"$REPO_ROOT/build/scripts/install-config.sh" --dist "$dist_dir"

# --- stage the scope-included first-party XPIs (application add-on scope) ----
# The packaging manifest lists <install>/browser/extensions/<addon_id>.xpi for
# every INCLUDED extension, so `mach package` fails closed if they are absent.
# They must also exist BEFORE the attestation below, so the signed inventory
# covers the exact add-on bytes that ship. The directory comes from the scope
# manifest (install_root.extension_dir) — one source of truth, checked by
# tests/release/test_patch_scope.py.
if [[ "$SKIP_XPI_STAGING" -eq 0 ]]; then
  _scope="$REPO_ROOT/release/scope-manifest.json"
  _extdir="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["preview"]["install_root"].get("extension_dir","browser/extensions"))' "$_scope")"
  _xpidir="$(mktemp -d)"
  _pc_rel=(); [[ "${OPENBOOK_BUILD_MODE:-}" == "release" ]] && _pc_rel=(--release)
  # Release mode rebuilds each extension from a clean install and refuses a stale dist/ (exit 4/77).
  if ! "$REPO_ROOT/build/scripts/package-components.sh" --out "$_xpidir" --skip-native "${_pc_rel[@]}" >/dev/null; then
    rm -rf "$_xpidir"
    echo "Error: could not build the first-party extension XPIs (run 'npm ci && npm run build' in each extension)." >&2
    echo "Refusing to produce a build whose packaging manifest lists add-ons that are missing." >&2
    exit 4
  fi
  mkdir -p "$dist_dir/$_extdir"
  while IFS= read -r _id; do
    [[ -z "$_id" ]] && continue
    _src="$(find "$_xpidir" -maxdepth 1 -name "openbook-${_id}-*.xpi" | head -1)"
    if [[ -z "$_src" ]]; then
      rm -rf "$_xpidir"
      echo "Error: scope includes extension '$_id' but package-components.sh produced no XPI for it." >&2
      exit 4
    fi
    _addon_id="$(python3 -c 'import json,sys
scope=json.load(open(sys.argv[1]))
for c in scope["preview"]["components"]["included"]:
    if c.get("id")==sys.argv[2] and c.get("kind")=="extension":
        print(c["addon_id"]); break' "$_scope" "$_id")"
    [[ -n "$_addon_id" ]] || { rm -rf "$_xpidir"; echo "Error: no addon_id for '$_id' in the scope manifest." >&2; exit 4; }
    install -m 0444 "$_src" "$dist_dir/$_extdir/${_addon_id}.xpi"
    echo "staged first-party extension: $_extdir/${_addon_id}.xpi"
  done < <(python3 -c 'import json,sys
scope=json.load(open(sys.argv[1]))
for c in scope["preview"]["components"]["included"]:
    if c.get("kind")=="extension": print(c["id"])' "$_scope")
  rm -rf "$_xpidir"
else
  echo "WARNING: --skip-xpi-staging set; the first-party extensions were NOT staged." >&2
  echo "This is a development-only build and MUST NOT be released." >&2
fi

# --- build-provenance attestation (T5-01) -----------------------------------
# THIS is the trusted-build boundary that produces the attestation the packager
# later consumes. It records the full build identity + the SHA-256 of every
# security-relevant shipped file, over the dist we just built. It MUST then be
# signed on maintainer hardware (build/scripts/sign.sh) — packaging refuses a
# verified release without an authenticated signature. The packager never
# regenerates this record (that was the tester5 circularity).
if [[ -f "$REPO_ROOT/VERSION" ]]; then
  OB_VERSION="$(tr -d '[:space:]' < "$REPO_ROOT/VERSION")"
  UPSTREAM_VERSION="${OB_VERSION%-*}"
  SRC_REV="${OPENBOOK_SOURCE_REVISION:-$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo "")}"
  # The upstream digest comes from the record fetch-verify-upstream.sh wrote AFTER it
  # verified the Mozilla signature and checksum - never from an environment variable
  # (review SI-1: an unset or attacker-set variable made the attestation lie, or
  # refuse, depending on the day). No matching record means no digest.
  UPSTREAM_DIGEST=""
  _src_abs="$(cd "$SOURCE_DIR" && pwd)"
  _rec="$(dirname "$_src_abs")/.openbook-verified.json"
  if [[ -f "$_rec" ]]; then
    UPSTREAM_DIGEST="$(python3 - "$_rec" "$(basename "$_src_abs")" "$UPSTREAM_VERSION" <<'PYREC'
import json, re, sys
rec, top, ver = sys.argv[1:4]
try:
    d = json.load(open(rec, encoding="utf-8"))
except (OSError, ValueError):
    sys.exit(0)
ok = (d.get("schema_version") == 1 and d.get("firefox_version") == ver
      and d.get("extracted_dir") == top
      and re.fullmatch(r"[0-9a-f]{64}", str(d.get("tarball_sha256", ""))))
if ok:
    print(d["tarball_sha256"])
PYREC
)"
  fi
  if [[ -z "$UPSTREAM_DIGEST" ]]; then
    echo "WARNING: no verified-upstream record for $(basename "$_src_abs") (run build/scripts/fetch-verify-upstream.sh); the attestation will carry no upstream digest." >&2
  fi
  # The real BuildID is read from the built application.ini by build_provenance;
  # this is only the deterministic value we asked Gecko to use.
  BUILD_ID="${MOZ_BUILD_DATE:-$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y%m%d%H%M%S 2>/dev/null || echo "")}"
  OB_PROV="$dist_dir/openbook-build-provenance.json"
  # A release attestation must identify the build: verified upstream digest,
  # clean tree, builder, flags and the SERIES-ordered patch receipt (OB6-10).
  # F4: release-grade completeness is applied UNCONDITIONALLY. It used to depend
  # on OPENBOOK_BUILD_MODE=release, so any other invocation emitted an attestation
  # with source_dirty=true, a null upstream digest and no builder that package.sh
  # could still consume. Now an incomplete identity yields NO attestation (fatal
  # only in release mode, below) rather than a weak one.
  _release_args=(--release)
  _chain_args=()
  [[ -n "$SOURCE_TREE_SHA256" ]] && _chain_args=(--upstream-record "$UPSTREAM_RECORD" --patch-record "$PATCH_RECORD" \
                                                 --source-tree-sha256 "$SOURCE_TREE_SHA256")
  if git -C "$REPO_ROOT" rev-parse --git-dir >/dev/null 2>&1 \
     && [[ -n "$(git -C "$REPO_ROOT" status --porcelain 2>/dev/null)" ]]; then
    _release_args+=(--source-dirty)
  fi
  if [[ -z "$SRC_REV" ]]; then
    echo "Error: no source revision — cannot emit a build attestation." >&2
    [[ "${OPENBOOK_BUILD_MODE:-}" == "release" ]] && exit 4
  elif python3 "$REPO_ROOT/build/scripts/build_provenance.py" --emit \
        --dist "$dist_dir" --repo-root "$REPO_ROOT" --version "$OB_VERSION" \
        --upstream-version "$UPSTREAM_VERSION" --source-revision "$SRC_REV" \
        --upstream-digest "$UPSTREAM_DIGEST" --build-id "$BUILD_ID" \
        --mozconfig "$MOZCONFIG_PATH" --build-flag-file "$MOZCONFIG_PATH" \
        "${_release_args[@]}" "${_chain_args[@]}" \
        --source-date-epoch "$SOURCE_DATE_EPOCH" --out "$OB_PROV"; then
    echo "OpenBook build attestation written: $OB_PROV — SIGN IT (build/scripts/sign.sh) before packaging."
  else
    echo "Error: could not write the build attestation. A release build MUST produce and sign it." >&2
    # OB6-10: in release mode this is FATAL, never a warning that still reports success.
    [[ "${OPENBOOK_BUILD_MODE:-}" == "release" ]] && exit 4
  fi
fi
echo "OpenBook build complete for ${TARGET}: branding staged; AutoConfig + policies installed into $dist_dir."
