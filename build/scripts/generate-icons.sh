#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook — deterministic platform icon generation from the master glyph
# (branding/openbook/content/icon.svg). Produces the exact assets each platform
# consumes: Linux hicolor PNGs + a scalable SVG, a Windows multi-resolution ICO,
# and a macOS .icns. Icons are packaged LOCALLY; nothing is fetched at launch.
#
# Rasterization requires a tool that is NOT always present in a dev checkout
# (rsvg-convert or inkscape for PNG; icotool for ICO; png2icns/iconutil for
# icns). When the required tool is missing this script FAILS CLOSED with the
# exact tool to install and a NOT-RUN status — it never emits a placeholder or a
# fetched image (that would be a fake asset).
#
# Usage: generate-icons.sh --out DIR [--linux|--windows|--macos|--all]
#        generate-icons.sh --firefox-branding DIR
#   --firefox-branding DIR  render the rasters Firefox's branding build glue
#                           requires INTO a staged browser/branding/openbook
#                           directory: default{16,22,24,32,48,64,128,256}.png
#                           (browser/branding/branding-common.mozbuild +
#                           content/jar.mn icon*.png), content/about-logo.png
#                           (192), about-logo@2x.png (384), about-logo-private
#                           (.png/@2x, same art) and about.png (300x236 About
#                           window backdrop) — all from content/icon.svg.
# Exit: 0 ok; 2 usage; 3 missing source; 4 missing rasterizer (NOT RUN/BLOCKED)
set -euo pipefail

PROG="$(basename "$0")"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." >/dev/null 2>&1 && pwd)"
SRC_SVG="$REPO_ROOT/branding/openbook/content/icon.svg"

OUT=""
BRAND_DIR=""
DO_LINUX=0 DO_WIN=0 DO_MAC=0
# Deterministic PNG mtime for reproducible packaging.
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-315532800}"
# freedesktop hicolor sizes for application icons.
LINUX_SIZES=(16 22 24 32 48 64 128 256 512)

usage() { cat <<USAGE
$PROG --out DIR [--linux|--windows|--macos|--all]
  Generates OpenBook icons from $SRC_SVG. Fails closed if a rasterizer is absent.
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUT="${2:?}"; shift 2 ;;
    --firefox-branding) BRAND_DIR="${2:?}"; shift 2 ;;
    --linux) DO_LINUX=1; shift ;;
    --windows) DO_WIN=1; shift ;;
    --macos) DO_MAC=1; shift ;;
    --all) DO_LINUX=1; DO_WIN=1; DO_MAC=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "$PROG: unknown arg $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -n "$BRAND_DIR" ]]; then
  [[ -d "$BRAND_DIR" ]] || { echo "$PROG: --firefox-branding dir does not exist: $BRAND_DIR" >&2; exit 2; }
  # The staged directory's own master glyph is the source (identical to the
  # repo copy after staging), so the rendered rasters match the staged SVG.
  SRC_SVG="$BRAND_DIR/content/icon.svg"
else
  [[ -n "$OUT" ]] || { echo "$PROG: --out is required" >&2; exit 2; }
  [[ $((DO_LINUX+DO_WIN+DO_MAC)) -ge 1 ]] || { echo "$PROG: choose a platform (or --all)" >&2; usage >&2; exit 2; }
  mkdir -p "$OUT"
fi
[[ -f "$SRC_SVG" ]] || { echo "$PROG: master glyph missing: $SRC_SVG" >&2; exit 3; }

have_rasterizer() {
  command -v rsvg-convert >/dev/null 2>&1 || command -v inkscape >/dev/null 2>&1 || command -v convert >/dev/null 2>&1
}

no_rasterizer() {
  echo "$PROG: NOT RUN — no SVG rasterizer found (install one of: librsvg2-bin/rsvg-convert, inkscape, imagemagick/convert)." >&2
  echo "$PROG: this is a BLOCKED asset step, not a success; re-run on a host with a rasterizer." >&2
  exit 4
}

# Pick an available SVG->PNG rasterizer, or fail closed.
raster() {
  # raster SIZE OUTPNG
  local size="$1" out="$2"
  if command -v rsvg-convert >/dev/null 2>&1; then
    rsvg-convert -w "$size" -h "$size" "$SRC_SVG" -o "$out"
  elif command -v inkscape >/dev/null 2>&1; then
    inkscape "$SRC_SVG" --export-type=png --export-filename="$out" -w "$size" -h "$size" >/dev/null 2>&1
  elif command -v convert >/dev/null 2>&1; then
    convert -background none -density 384 -resize "${size}x${size}" "$SRC_SVG" "$out"
  else
    no_rasterizer
  fi
  # Normalize mtime for reproducibility.
  touch -d "@$SOURCE_DATE_EPOCH" "$out" 2>/dev/null || true
}

if [[ -n "$BRAND_DIR" ]]; then
  command -v rsvg-convert >/dev/null 2>&1 || command -v inkscape >/dev/null 2>&1 || command -v convert >/dev/null 2>&1 \
    || { echo "$PROG: NOT RUN — no SVG rasterizer for --firefox-branding (install librsvg2-bin)" >&2; exit 4; }
  for s in 16 22 24 32 48 64 128 256; do raster "$s" "$BRAND_DIR/default${s}.png"; done
  raster 192 "$BRAND_DIR/content/about-logo.png"
  raster 384 "$BRAND_DIR/content/about-logo@2x.png"
  raster 192 "$BRAND_DIR/content/about-logo-private.png"
  raster 384 "$BRAND_DIR/content/about-logo-private@2x.png"
  # About-window backdrop: 300x236 canvas with the glyph centred (upstream size).
  if command -v rsvg-convert >/dev/null 2>&1; then
    rsvg-convert -w 200 -h 200 --page-width 300 --page-height 236 --left 50 --top 18 "$SRC_SVG" -o "$BRAND_DIR/content/about.png"
  else
    raster 236 "$BRAND_DIR/content/about.png"
  fi
  touch -d "@$SOURCE_DATE_EPOCH" "$BRAND_DIR/content/about.png" 2>/dev/null || true
  echo "$PROG: firefox branding rasters written into $BRAND_DIR"
  exit 0
fi

if [[ "$DO_LINUX" -eq 1 ]]; then
  # Fail closed BEFORE writing anything: a missing rasterizer must not leave a hicolor tree that
  # holds the scalable SVG and no PNG, which a caller could mistake for a finished icon set.
  have_rasterizer || no_rasterizer
  install -Dm0644 "$SRC_SVG" "$OUT/hicolor/scalable/apps/openbook.svg"
  touch -d "@$SOURCE_DATE_EPOCH" "$OUT/hicolor/scalable/apps/openbook.svg" 2>/dev/null || true
  for s in "${LINUX_SIZES[@]}"; do
    mkdir -p "$OUT/hicolor/${s}x${s}/apps"
    raster "$s" "$OUT/hicolor/${s}x${s}/apps/openbook.png"
  done
  echo "$PROG: linux hicolor icons written to $OUT/hicolor/"
fi

if [[ "$DO_WIN" -eq 1 ]]; then
  command -v icotool >/dev/null 2>&1 || { echo "$PROG: NOT RUN — icotool (icoutils) required for Windows .ico" >&2; exit 4; }
  tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
  for s in 16 24 32 48 64 128 256; do raster "$s" "$tmp/$s.png"; done
  icotool -c -o "$OUT/openbook.ico" "$tmp"/*.png
  echo "$PROG: windows icon written: $OUT/openbook.ico"
fi

if [[ "$DO_MAC" -eq 1 ]]; then
  if command -v iconutil >/dev/null 2>&1; then
    iconset="$(mktemp -d)/openbook.iconset"; mkdir -p "$iconset"
    for s in 16 32 128 256 512; do raster "$s" "$iconset/icon_${s}x${s}.png"; raster $((s*2)) "$iconset/icon_${s}x${s}@2x.png"; done
    iconutil -c icns -o "$OUT/openbook.icns" "$iconset"
  elif command -v png2icns >/dev/null 2>&1; then
    tmp="$(mktemp -d)"; for s in 16 32 48 128 256 512; do raster "$s" "$tmp/$s.png"; done
    png2icns "$OUT/openbook.icns" "$tmp"/*.png
  else
    echo "$PROG: NOT RUN — iconutil (macOS) or png2icns required for .icns" >&2; exit 4
  fi
  echo "$PROG: macos icon written: $OUT/openbook.icns"
fi

echo "$PROG: icon generation complete."
