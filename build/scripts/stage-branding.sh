#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook — stage the brand directory into a Firefox source tree.
#
#   stage-branding.sh --source DIR
#
# Copies branding/openbook/ to <source>/browser/branding/openbook/ (the
# directory build/mozconfig/*.linux-x64 selects with --with-branding), then
# renders every raster the Firefox 156 branding build glue requires from the
# committed SVG sources (build/scripts/generate-icons.sh --firefox-branding),
# and finally VERIFIES the staged directory is complete: every file that
# moz.build / content/jar.mn / locales/jar.mn / branding-common.mozbuild
# reference must exist, or configure/`mach build` fails late and obscurely.
#
# Fails closed: a missing rasterizer or a missing referenced asset is an error
# (exit 4) — a build without brand art would fall back to Mozilla trademarks or
# to a broken jar, neither of which may ship (Build Plan §13).
#
# Called by apply-patches.sh (after the series) and by build.sh (before mach).
# Exit: 0 ok; 2 usage; 3 missing source tree; 4 staging/verification failed.
set -euo pipefail

PROG="$(basename "$0")"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." >/dev/null 2>&1 && pwd)"
SRC_BRAND="$REPO_ROOT/branding/openbook"
SOURCE_DIR=""

usage() { echo "usage: $PROG --source <firefox-source-dir>"; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --source) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; SOURCE_DIR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "$PROG: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done
[[ -n "$SOURCE_DIR" ]] || { usage >&2; exit 2; }
[[ -d "$SOURCE_DIR" && -f "$SOURCE_DIR/browser/branding/branding-common.mozbuild" ]] \
  || { echo "$PROG: not a Firefox source tree (browser/branding/branding-common.mozbuild missing): $SOURCE_DIR" >&2; exit 3; }
[[ -d "$SRC_BRAND" && -f "$SRC_BRAND/moz.build" ]] \
  || { echo "$PROG: branding source missing or incomplete: $SRC_BRAND" >&2; exit 3; }

DST="$SOURCE_DIR/browser/branding/openbook"
echo "$PROG: staging $SRC_BRAND -> $DST"
rm -rf "$DST"
mkdir -p "$DST"
cp -a "$SRC_BRAND/." "$DST/"

# Rasters (default*.png, about*.png) are generated, never committed.
"$SCRIPT_DIR/generate-icons.sh" --firefox-branding "$DST" \
  || { echo "$PROG: raster generation failed — refusing to stage a brand directory without its icons (fail closed)" >&2; exit 4; }

# Verify completeness against what the Firefox 156 build glue references.
missing=0
need() { [[ -e "$DST/$1" ]] || { echo "$PROG: MISSING staged branding file: $1" >&2; missing=1; }; }
for f in moz.build configure.sh pref/firefox-branding.js \
         content/moz.build content/jar.mn locales/moz.build locales/jar.mn \
         locales/en-US/brand.ftl locales/en-US/brand.properties \
         default16.png default32.png default48.png default64.png default128.png; do
  need "$f"
done
# Every jar.mn entry: "content/branding/X" (source content/X) or "(../Y)" override.
jar_re='^[[:space:]]+content/branding/([^[:space:]]+)([[:space:]]+[(]([^)]+)[)])?[[:space:]]*$'
while IFS= read -r line; do
  line="${line%%#*}"
  [[ "$line" =~ $jar_re ]] || continue
  name="${BASH_REMATCH[1]}"; src="${BASH_REMATCH[3]:-}"
  if [[ -n "$src" ]]; then need "content/$src"; else need "content/$name"; fi
done < "$DST/content/jar.mn"
# No Mozilla/Firefox trademark may be staged as ART (Build Plan §13): scan the
# asset files (SVG/CSS) with XML/CSS comments stripped, so a source comment
# saying "not derived from Firefox" does not trip the check, but a copied
# upstream logo (which carries Mozilla text/ids) or a stray trademark does.
# firefox-wordmark.svg keeps the upstream FILE NAME the front-end references;
# its content is OpenBook's and is scanned like every other asset.
while IFS= read -r asset; do
  if perl -0pe 's/<!--.*?-->//gs; s#/\*.*?\*/##gs' "$asset" | grep -qiE 'mozilla|firefox'; then
    echo "$PROG: staged asset carries a Mozilla/Firefox reference outside comments: $asset" >&2
    missing=1
  fi
done < <(find "$DST/content" -type f \( -name '*.svg' -o -name '*.css' \))
[[ "$missing" -eq 0 ]] || exit 4
echo "$PROG: staged and verified $(find "$DST" -type f | wc -l) branding files"
