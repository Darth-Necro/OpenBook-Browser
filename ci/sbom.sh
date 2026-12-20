#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook Browser — Software Bill of Materials (SBOM) generation (Build Plan §11).
#
# A release SBOM is REQUIRED (§11 supply chain): every release must publish a
# machine-readable inventory of its dependencies so downstream users and auditors
# can assess supply-chain risk and CVE exposure. This script aggregates a
# CycloneDX SBOM across the project's two dependency ecosystems:
#
#   * Rust   -> `cargo metadata` (and, if installed, `cargo cyclonedx`) for
#               native/vault-host and native/vpn-helper.
#   * npm    -> `npm sbom --sbom-format cyclonedx` per extension (falls back to
#               `npm ls --json` if the npm version predates `npm sbom`).
#
# It then writes the product-level document `openbook-browser.cdx.json`
# (ci/sbom_coverage.py): upstream Firefox as ONE component taken from the pin
# definition in build/scripts/fetch-verify-upstream.sh, each shipping extension,
# and a machine-readable COVERAGE STATEMENT (`openbook:sbom:coverage:<class>` and
# `openbook:sbom:omissions` in metadata.properties). What this SBOM does NOT list
# by default: anything inside the Firefox archive (Gecko, the vendored Rust crates,
# NSS, ICU, codecs), the build toolchain, packaging tools, system libraries. The
# npm documents list development-only packages; the XPIs bundle none of them.
#
# On a build host, after fetch-verify-upstream.sh:
#   --upstream-record FILE  its .openbook-verified.json: adds the verified SHA-256
#                           of the Firefox archive to the Firefox component.
#   --upstream-source DIR   the extracted tree (needs --upstream-record; add
#                           --patch-record FILE once apply-patches.sh has run). The
#                           tree is hashed and must match the record; then the
#                           third-party crates of its Cargo.lock and the origin block
#                           of each moz.yaml are listed under the Firefox component.
#                           That is what the source declares (a superset for crates,
#                           partial for C/C++), not what was linked.
#
# Output goes to sbom/ (created if absent). The script DEGRADES GRACEFULLY: a
# missing tool or a missing component directory is WARNED and skipped, never
# fatal — so it runs in partial dev environments. (A *release* build should run
# it where all tools are present and treat any warning as a gap to close.)
#
# Usage:
#   ci/sbom.sh [--out DIR] [--upstream-record FILE [--upstream-source DIR [--patch-record FILE]]]
#              [--source-revision REV]
#   ci/sbom.sh -h
#
# Exit code: 0 on a normal run (missing-tool/missing-component warnings are
# non-fatal by design); 2 on a usage error; 6 when the scope manifest is present
# but MALFORMED — a corrupt scope must not silently yield an empty SBOM (OBT4-15),
# or when the product document cannot be written truthfully (an upstream record
# for another version or signer, a source tree that does not match its record).

set -euo pipefail

PROG="$(basename "$0")"

# Resolve repo root from this script's location (ci/ is at the repo root).
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." >/dev/null 2>&1 && pwd)"

OUT_DIR="$REPO_ROOT/sbom"
COVERAGE_ARGS=()

usage() {
  cat <<USAGE
$PROG — generate a CycloneDX SBOM for OpenBook (Rust + npm).

Usage:
  $PROG [--out DIR] [--upstream-record FILE [--upstream-source DIR [--patch-record FILE]]]
       [--source-revision REV]
  $PROG -h | --help

Options:
  --out DIR               Output directory for SBOM files (default: <repo>/sbom).
  --upstream-record FILE  .openbook-verified.json from fetch-verify-upstream.sh:
                          records the verified Firefox archive SHA-256.
  --upstream-source DIR   Extracted Firefox tree, verified against the record, to
                          list its Cargo.lock crates and moz.yaml origins from.
  --patch-record FILE     apply-patches.sh record, when DIR is the patched tree.
  --source-revision REV   Commit this SBOM describes (default: git HEAD).

openbook-browser.cdx.json states what is and is not covered. By default nothing
inside the Firefox archive is listed: Firefox is one component.

Degrades gracefully: missing tools/components are warned and skipped, not fatal.
A release SBOM is required (Build Plan §11); run this where all tools are present.
USAGE
}

warn() { echo "$PROG: WARN: $*" >&2; }
info() { echo "$PROG: $*"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)
      [[ $# -ge 2 ]] || { echo "$PROG: --out requires a directory" >&2; exit 2; }
      OUT_DIR="$2"
      shift 2
      ;;
    --upstream-record|--upstream-source|--patch-record|--source-revision)
      [[ $# -ge 2 && -n "$2" ]] || { echo "$PROG: $1 requires a value" >&2; exit 2; }
      COVERAGE_ARGS+=("$1" "$2")
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "$PROG: unknown argument: $1 (try -h)" >&2
      exit 2
      ;;
  esac
done

mkdir -p "$OUT_DIR"
info "writing SBOM artifacts to $OUT_DIR"

# --- Rust components --------------------------------------------------------

rust_sbom() {
  # rust_sbom NAME RELPATH
  local name="$1" rel="$2"
  local dir="$REPO_ROOT/$rel"
  if [[ ! -f "$dir/Cargo.toml" ]]; then
    warn "Rust component '$name' not found at $rel (no Cargo.toml) — skipping"
    return 0
  fi
  if ! command -v cargo >/dev/null 2>&1; then
    warn "cargo not found — skipping Rust SBOM for '$name'"
    return 0
  fi
  # Preferred: a real CycloneDX SBOM via the cargo-cyclonedx subcommand.
  if cargo cyclonedx --help >/dev/null 2>&1; then
    info "cargo cyclonedx for '$name'"
    if cargo cyclonedx --manifest-path "$dir/Cargo.toml" --format json >/dev/null 2>&1; then
      # cargo-cyclonedx writes <crate>.cdx.json next to the manifest; move it.
      find "$dir" -maxdepth 1 -name '*.cdx.json' -exec mv -f {} "$OUT_DIR/rust-$name.cdx.json" \; 2>/dev/null || true
      info "wrote $OUT_DIR/rust-$name.cdx.json"
      return 0
    fi
    warn "cargo cyclonedx failed for '$name'; falling back to cargo metadata"
  fi
  # Fallback: capture the full resolved dependency graph as cargo metadata JSON.
  # Write to a temp file and publish only on success so a failure leaves no
  # empty/partial file behind.
  info "cargo metadata for '$name' (CycloneDX subcommand not available)"
  local mtmp="$OUT_DIR/.rust-$name.metadata.json.tmp"
  if cargo metadata --manifest-path "$dir/Cargo.toml" --format-version 1 \
       > "$mtmp" 2>/dev/null && [[ -s "$mtmp" ]]; then
    mv -f "$mtmp" "$OUT_DIR/rust-$name.metadata.json"
    info "wrote $OUT_DIR/rust-$name.metadata.json (convert to CycloneDX in CI with cargo-cyclonedx)"
  else
    rm -f "$mtmp"
    warn "cargo metadata failed for '$name' — no Rust SBOM produced for it"
  fi
}

# Components come from the SHIPPING SCOPE (T3-14), never a hard-coded list: a
# preview with no native hosts must NOT invoke Rust tooling for excluded crates,
# and no excluded component (vault-*, vpn-helper) is inventoried. Emits zero
# lines for an empty kind (no spurious "" element).
SCOPE_MANIFEST="$REPO_ROOT/release/scope-manifest.json"
# Read + VALIDATE the scope ONCE. A MISSING scope / missing python is a dev
# degradation (warn + inventory nothing). A PRESENT-but-MALFORMED scope is a
# HARD error (exit 6): silently emitting an empty SBOM because the scope is
# corrupt would report "inventoried everything" while inventorying nothing
# (OBT4-15). The parser prints EXT:<id>/NAT:<id> lines and exits 3 on malformed.
_scope_dump() {
  python3 - "$SCOPE_MANIFEST" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    inc = d["preview"]["components"]["included"]
    if not isinstance(inc, list):
        raise ValueError("preview.components.included is not a list")
except Exception as e:
    sys.stderr.write(f"malformed scope manifest: {e}\n")
    sys.exit(3)
KNOWN = {"browser", "config", "policy", "branding", "extension", "native-host"}
for c in inc:
    k = c.get("kind")
    if k not in KNOWN:
        sys.stderr.write(f"unknown component kind {k!r}\n"); sys.exit(3)
    if k in ("extension", "native-host") and not c.get("id"):
        sys.stderr.write("component with empty/missing id\n"); sys.exit(3)
    if k == "extension":
        print("EXT:" + c["id"])
    elif k == "native-host":
        print("NAT:" + c["id"])
PY
}
SBOM_EXTS=(); SBOM_NATIVE=()
if ! command -v python3 >/dev/null 2>&1 || [[ ! -f "$SCOPE_MANIFEST" ]]; then
  warn "python3/scope manifest unavailable — cannot scope SBOM; inventorying nothing (a release run must provide the scope)"
else
  if ! _scope_out="$(_scope_dump)"; then
    echo "$PROG: error: $SCOPE_MANIFEST is malformed — refusing to emit an SBOM that inventories nothing (OBT4-15). $_scope_out" >&2
    exit 6
  fi
  while IFS= read -r _line; do
    case "$_line" in
      EXT:*) SBOM_EXTS+=("${_line#EXT:}") ;;
      NAT:*) SBOM_NATIVE+=("${_line#NAT:}") ;;
    esac
  done <<< "$_scope_out"
  # A valid scope that lists included extensions MUST yield a non-empty ext
  # inventory — otherwise the SBOM does not describe the shipped product.
  if [[ "${#SBOM_EXTS[@]}" -eq 0 ]] && grep -q '"kind": *"extension"' "$SCOPE_MANIFEST"; then
    echo "$PROG: error: scope lists extensions but the SBOM inventory is empty — refusing (OBT4-15)" >&2
    exit 6
  fi
fi
# native-host id -> crate dir is native/<id>
for _n in "${SBOM_NATIVE[@]}"; do
  [[ -n "$_n" ]] && rust_sbom "$_n" "native/$_n"
done

# --- npm components (extensions) -------------------------------------------

npm_sbom() {
  # npm_sbom NAME RELPATH
  local name="$1" rel="$2"
  local dir="$REPO_ROOT/$rel"
  if [[ ! -f "$dir/package.json" ]]; then
    warn "npm component '$name' not found at $rel (no package.json) — skipping"
    return 0
  fi
  if ! command -v npm >/dev/null 2>&1; then
    warn "npm not found — skipping npm SBOM for '$name'"
    return 0
  fi
  # Preferred: `npm sbom` (npm >= 9). Produces CycloneDX directly. Write to a
  # temp file and only publish it on success, so a failed run never leaves an
  # empty/partial .cdx.json behind.
  info "npm sbom for '$name'"
  local tmp="$OUT_DIR/.npm-$name.cdx.json.tmp"
  if ( cd "$dir" && npm sbom --sbom-format cyclonedx ) > "$tmp" 2>/dev/null && [[ -s "$tmp" ]]; then
    mv -f "$tmp" "$OUT_DIR/npm-$name.cdx.json"
    info "wrote $OUT_DIR/npm-$name.cdx.json"
    return 0
  fi
  rm -f "$tmp"
  warn "'npm sbom' unavailable/failed for '$name'; falling back to 'npm ls --json'"
  local lstmp="$OUT_DIR/.npm-$name.ls.json.tmp"
  if ( cd "$dir" && npm ls --all --json ) > "$lstmp" 2>/dev/null && [[ -s "$lstmp" ]]; then
    mv -f "$lstmp" "$OUT_DIR/npm-$name.ls.json"
    info "wrote $OUT_DIR/npm-$name.ls.json (dependency tree; convert in CI)"
  else
    rm -f "$lstmp"
    warn "'npm ls' failed for '$name' (deps may not be installed) — no npm SBOM for it"
  fi
}

for _e in "${SBOM_EXTS[@]}"; do
  [[ -n "$_e" ]] && npm_sbom "$_e" "extensions/$_e"
done

# --- product document + coverage statement -----------------------------------
# Written last so it can reference the npm documents above by SHA-256. A missing
# python3 is the same dev degradation as elsewhere (WARN, which the strict release
# path turns into a failure); a refusal by the generator is a HARD error: a
# statement about coverage that cannot be made truthfully is not made at all.
if ! command -v python3 >/dev/null 2>&1; then
  warn "python3 not found — no product document (openbook-browser.cdx.json) and no coverage statement"
else
  _cov=()
  for _e in "${SBOM_EXTS[@]}"; do [[ -n "$_e" ]] && _cov+=(--extension "$_e"); done
  for _n in "${SBOM_NATIVE[@]}"; do [[ -n "$_n" ]] && _cov+=(--native "$_n"); done
  rm -f -- "$OUT_DIR/openbook-browser.cdx.json"
  if ! python3 -I "$SCRIPT_DIR/sbom_coverage.py" --repo-root "$REPO_ROOT" --out-dir "$OUT_DIR" \
        "${_cov[@]}" "${COVERAGE_ARGS[@]}"; then
    echo "$PROG: error: could not write the product document and coverage statement" >&2
    exit 6
  fi
fi

# --- summary ----------------------------------------------------------------

info "SBOM generation finished. Files in $OUT_DIR:"
if command -v find >/dev/null 2>&1; then
  find "$OUT_DIR" -maxdepth 1 -type f -name '*.json' -printf '  %f\n' 2>/dev/null || true
fi
info "REMINDER: a release MUST publish this SBOM (§11). Re-run where cargo, npm,"
info "cargo-cyclonedx, and installed node_modules are all present, and treat warnings as gaps."
info "It is NOT a complete inventory of the shipped browser: read openbook:sbom:omissions in"
info "openbook-browser.cdx.json."
