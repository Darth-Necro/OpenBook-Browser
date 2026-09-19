#!/usr/bin/env bash
set -euo pipefail

SOURCE_DIR=""
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PATCH_ROOT="${REPO_ROOT}/patches"
ALLOW_EMPTY=0

usage() {
  cat <<USAGE
Usage: $0 --source DIR [--patch-root DIR] [--allow-empty]

Applies the ordered patch series declared in patches/SERIES when present
(one path per line, relative to patches/; '#' comments and blank lines
ignored), falling back to the documented phase order — branding, then
privacy, then features — sorting within each phase under LC_ALL=C.

  --allow-empty   Do not fail if the patch set is empty. WITHOUT this flag an
                  empty set is an ERROR (fail closed): the OpenBook series is
                  expected, so a misconfigured --patch-root or a lost series
                  must not silently produce an unpatched (unhardened) build.

After patches apply, branding/openbook/ is staged into
<source>/browser/branding/openbook/ by build/scripts/stage-branding.sh (copy +
deterministic raster rendering + completeness check).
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
    --patch-root)
      require_value "$1" "$#" "${2:-}"
      PATCH_ROOT="$2"
      shift 2
      ;;
    --allow-empty)
      ALLOW_EMPTY=1
      shift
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

if [[ -z "$SOURCE_DIR" ]]; then
  echo "--source is required." >&2
  usage >&2
  exit 2
fi
if [[ ! -d "$SOURCE_DIR" ]]; then
  echo "Source directory does not exist: $SOURCE_DIR" >&2
  exit 3
fi
if [[ ! -d "$PATCH_ROOT" ]]; then
  echo "Patch root does not exist: $PATCH_ROOT" >&2
  exit 3
fi

# Build the patch list. An explicit patches/SERIES is authoritative (it must
# list EVERY patch, in apply order); without it, fall back to the documented
# phase order. A bare lexicographic sort over the whole tree would order the
# directories branding/features/privacy, contradicting that contract.
patches=()
if [[ -f "${PATCH_ROOT}/SERIES" ]]; then
  while IFS= read -r line; do
    # Strip comments and surrounding whitespace; skip blanks.
    line="${line%%#*}"
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [[ -z "$line" ]] && continue
    p="${PATCH_ROOT}/${line}"
    if [[ ! -f "$p" ]]; then
      echo "SERIES entry not found: ${line}" >&2
      exit 4
    fi
    patches+=("$p")
  done < "${PATCH_ROOT}/SERIES"
else
  patch_phase_dirs=(branding privacy features)
  for phase in "${patch_phase_dirs[@]}"; do
    [[ -d "$PATCH_ROOT/$phase" ]] || continue
    while IFS= read -r patch_file; do
      [[ -n "$patch_file" ]] && patches+=("$patch_file")
    done < <(find "$PATCH_ROOT/$phase" -type f \( -name '*.patch' -o -name '*.diff' \) | LC_ALL=C sort)
  done
fi

if [[ "${#patches[@]}" -eq 0 ]]; then
  if [[ "$ALLOW_EMPTY" -eq 1 ]]; then
    echo "No patches found under ${PATCH_ROOT}; --allow-empty set, upstream source remains unmodified."
    exit 0
  fi
  # FAIL CLOSED: the OpenBook series (branding/privacy/features) is expected. An
  # empty set almost always means a wrong --patch-root or a lost series, and
  # silently shipping an unpatched, unhardened build is a security regression.
  echo "No patches found under ${PATCH_ROOT}." >&2
  echo "Refusing to report success on an empty patch set (fail closed)." >&2
  echo "If an unpatched tree is genuinely intended, pass --allow-empty." >&2
  exit 4
fi

cd "$SOURCE_DIR"
for patch_file in "${patches[@]}"; do
  echo "Applying ${patch_file}"
  if [[ -d .git ]]; then
    git am --3way "$patch_file"
  else
    # --fuzz=0: a privacy/security hunk applying at a drifted offset is a
    # silent semantic change; demand exact context or fail hard.
    # --batch: never ask. Without it a hunk whose target file is missing makes
    # patch(1) prompt "File to patch:" on the terminal and wait forever (a
    # renamed upstream file would hang a maintainer build); with it the hunk
    # is skipped with a non-zero exit, so `set -e` fails the series closed.
    patch -p1 --forward --fuzz=0 --batch --input "$patch_file"
  fi
done
echo "Applied ${#patches[@]} patches."

# Stage the in-repo brand directory after the series applies (the brand
# directory is not a patch; it is copied + its rasters rendered by
# stage-branding.sh, which fails closed on a missing asset or rasterizer).
"$REPO_ROOT/build/scripts/stage-branding.sh" --source "$SOURCE_DIR"
