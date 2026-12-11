#!/usr/bin/env bash
set -euo pipefail

SOURCE_DIR=""
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PATCH_ROOT="${REPO_ROOT}/patches"
ALLOW_EMPTY=0
UPSTREAM_RECORD=""
RECORD_OUT=""
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<USAGE
Usage: $0 --source DIR [--patch-root DIR] [--allow-empty]
          [--upstream-record FILE] [--record-out FILE]

Applies the ordered patch series declared in patches/SERIES when present
(one path per line, relative to patches/; '#' comments and blank lines
ignored), falling back to the documented phase order — branding, then
privacy, then features — sorting within each phase under LC_ALL=C.

  --allow-empty   Do not fail if the patch set is empty. WITHOUT this flag an
                  empty set is an ERROR (fail closed): the OpenBook series is
                  expected, so a misconfigured --patch-root or a lost series
                  must not silently produce an unpatched (unhardened) build.

  --upstream-record FILE
                  The record fetch-verify-upstream.sh wrote. The tree in --source
                  must hash to the extraction recorded there, or nothing is
                  applied. Default: <parent of --source>/.openbook-verified.json
                  when present. Without any record a DEVELOPMENT run proceeds with a
                  warning and its patch record names no upstream record (the result
                  is not promotable); OPENBOOK_BUILD_MODE=release refuses.
  --record-out FILE
                  Where the patch-application record goes (default:
                  <source>.patch-record.json, outside the tree). It lists the
                  patches ACTUALLY applied, in order, each hashed from the exact
                  bytes handed to patch(1), plus the tree hashes before and after.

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
    --upstream-record)
      require_value "$1" "$#" "${2:-}"
      UPSTREAM_RECORD="$2"
      shift 2
      ;;
    --record-out)
      require_value "$1" "$#" "${2:-}"
      RECORD_OUT="$2"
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
    # An entry is a path INSIDE the patch root. An absolute path or a '..'
    # component would let SERIES name a file elsewhere on the build host.
    case "$line" in
      /*|..|../*|*/..|*/../*)
        echo "SERIES entry escapes the patch root: ${line}" >&2
        exit 4
        ;;
    esac
    p="${PATCH_ROOT}/${line}"
    if [[ ! -f "$p" ]]; then
      echo "SERIES entry not found: ${line}" >&2
      exit 4
    fi
    for seen in "${patches[@]:-}"; do
      if [[ "$seen" == "$p" ]]; then
        echo "SERIES lists ${line} more than once." >&2
        exit 4
      fi
    done
    patches+=("$p")
  done < "${PATCH_ROOT}/SERIES"
  # SERIES is authoritative, so a patch on disk that it does not list would be
  # silently dropped from the build (and from the recorded patch-set identity).
  while IFS= read -r on_disk; do
    listed=0
    for p in "${patches[@]:-}"; do
      [[ "$p" == "$on_disk" ]] && { listed=1; break; }
    done
    if [[ "$listed" -eq 0 ]]; then
      echo "Patch on disk is not listed in SERIES: ${on_disk#"${PATCH_ROOT}/"}" >&2
      echo "SERIES must list EVERY patch; add it or remove the file." >&2
      exit 4
    fi
  done < <(find "$PATCH_ROOT" -type f \( -name '*.patch' -o -name '*.diff' \) | LC_ALL=C sort)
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

SOURCE_DIR="$(cd "$SOURCE_DIR" && pwd)"
[[ -n "$RECORD_OUT" ]] || RECORD_OUT="${SOURCE_DIR%/}.patch-record.json"

# Link to the verified upstream extraction (build/scripts/source_chain.py).
if [[ -z "$UPSTREAM_RECORD" && -f "$(dirname "$SOURCE_DIR")/.openbook-verified.json" ]]; then
  UPSTREAM_RECORD="$(dirname "$SOURCE_DIR")/.openbook-verified.json"
fi
if [[ -n "$UPSTREAM_RECORD" ]]; then
  [[ -f "$UPSTREAM_RECORD" ]] || { echo "Upstream record not found: $UPSTREAM_RECORD" >&2; exit 3; }
  python3 -I "$SCRIPT_DIR/source_chain.py" verify-upstream-tree --record "$UPSTREAM_RECORD" --source "$SOURCE_DIR" \
    || { echo "Refusing to patch: the tree is not the verified upstream extraction." >&2; exit 6; }
elif [[ "${OPENBOOK_BUILD_MODE:-}" == "release" ]]; then
  echo "Refusing: release mode needs the upstream record fetch-verify-upstream.sh wrote (--upstream-record)." >&2
  exit 6
else
  echo "WARNING: no upstream record: this tree is not linked to a verified archive. The result is a" >&2
  echo "         DEVELOPMENT tree; its attestation will not be release-grade or promotable." >&2
fi
TREE_BEFORE="$(python3 -I "$SCRIPT_DIR/source_chain.py" tree-hash --root "$SOURCE_DIR")" \
  || { echo "Could not hash the source tree." >&2; exit 6; }

patch_has_content() {
  [[ -s "$1" ]] || return 1
  grep -q -e '^@@ ' -e '^GIT binary patch' -e '^rename from ' -e '^new mode ' -e '^Binary files ' "$1"
}

RECEIPTS="$(mktemp)"
PATCH_COPY_DIR="$(mktemp -d)"
trap 'rm -rf "$RECEIPTS" "$PATCH_COPY_DIR"' EXIT
METHOD="patch"; [[ -d "$SOURCE_DIR/.git" ]] && METHOD="git-am"
cd "$SOURCE_DIR"
idx=0
for patch_file in "${patches[@]}"; do
  echo "Applying ${patch_file}"
  # Hash the exact bytes that get applied: copy to a private file, hash the COPY,
  # apply the COPY. The receipt therefore describes what changed the tree, not
  # whatever the file contains a moment later.
  applied_copy="$PATCH_COPY_DIR/$(printf '%04d' "$idx").patch"
  cp -- "$patch_file" "$applied_copy"
  # R3-11: an empty (or hunk-less) patch exits 0 from patch(1) and git-am yet would be
  # recorded as applied. A patch that changes nothing is a lost patch: refuse it.
  if ! patch_has_content "$applied_copy"; then
    echo "Refusing: patch has no hunks (empty or not a patch): ${patch_file}" >&2
    exit 4
  fi
  printf '%s\t%s\t%s\n' "$idx" "${patch_file#"${PATCH_ROOT%/}/"}" "$(sha256sum -- "$applied_copy" | awk '{print $1}')" >> "$RECEIPTS"
  idx=$((idx + 1))
  patch_file="$applied_copy"
  if [[ -d .git ]]; then
    # EXACT context only. `git am --3way` falls back to a three-way merge when the
    # context has drifted, which can apply a privacy hunk at a place the patch never
    # described - the very thing --fuzz=0 below exists to refuse. `git apply` has no
    # fuzz; --check first so a failing patch leaves the tree untouched.
    git apply --check "$patch_file" \
      || { echo "Patch does not apply with exact context: ${patch_file}" >&2; exit 5; }
    git apply "$patch_file"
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

_up_args=(); [[ -n "$UPSTREAM_RECORD" ]] && _up_args=(--upstream-record "$UPSTREAM_RECORD")
_series_args=(); [[ -f "${PATCH_ROOT}/SERIES" ]] && _series_args=(--series-file "${PATCH_ROOT}/SERIES")
python3 -I "$SCRIPT_DIR/source_chain.py" patch-record --source "$SOURCE_DIR" "${_up_args[@]}" \
  --tree-before "$TREE_BEFORE" --receipts "$RECEIPTS" --method "$METHOD" "${_series_args[@]}" \
  --branding-staged 1 --out "$RECORD_OUT" || { echo "Could not write the patch record." >&2; exit 6; }
