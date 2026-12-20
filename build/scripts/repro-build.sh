#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook independent-rebuild entry point (F14). ONE command that runs the
# whole chain from verified source to a comparable archive, with every input that
# can change the bytes either fixed or RECORDED:
#
#   fetch-verify-upstream.sh -> apply-patches.sh -> build.sh -> mach package archive
#   -> <out>/repro-environment.json (+ optional comparison via tests/repro/repro_diff.py)
#
# Usage:
#   repro-build.sh --workdir DIR --out DIR --source-date-epoch N
#                  [--target linux-x64] [--jobs N] [--compare-with FILE_OR_DIR]
#                  [--plan] [--skip-resource-check]
#
#   --workdir DIR            Fresh (empty or absent) directory for the source and the
#                            objdir. Refused when it already holds anything, so a stale
#                            tree can never enter the build.
#   --out DIR                Where the archive, build records and repro-environment.json go.
#   --source-date-epoch N    REQUIRED, no default: the published release epoch. A rebuild
#                            with a different epoch is a different build and is not compared.
#   --compare-with PATH      The OTHER build's archive (or directory). Compared with
#                            tests/repro/repro_diff.py. MATCH is reported only when this
#                            run really produced an archive and the comparison ran.
#   --plan                   Validate arguments, host, tools and resources, write the
#                            environment record and STOP. Nothing is fetched or built; the
#                            record says build_ran=false.
#   --skip-resource-check    Do not require 30 GB disk / 8 GB RAM (the record notes it).
#
# Environment: OPENBOOK_UPSTREAM_GPG_KEYRING (required for the fetch step).
# OPENBOOK_BASE_IMAGE_DIGEST (optional) is copied into the record as the builder identity.
#
# Exit: 0 done (plan, or build [+ MATCH]); 1 MISMATCH or build failure; 2 usage;
#       77 BLOCKED (not x86_64 Linux, tool/resource missing). Never prints "match"
#       unless two builds exist and repro_diff.py said MATCH.
set -euo pipefail

PROG="repro-build.sh"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORKDIR="" OUT="" EPOCH="" TARGET="linux-x64" JOBS="" COMPARE="" PLAN=0 SKIP_RES=0

die() { local c="$1"; shift; echo "$PROG: $*" >&2; exit "$c"; }
usage() { sed -n '4,36p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

need_val() { [[ "$2" -ge 2 && "${3:-}" != --* ]] || die 2 "option $1 requires a value"; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --workdir) need_val "$1" "$#" "${2:-}"; WORKDIR="$2"; shift 2 ;;
    --out) need_val "$1" "$#" "${2:-}"; OUT="$2"; shift 2 ;;
    --source-date-epoch) need_val "$1" "$#" "${2:-}"; EPOCH="$2"; shift 2 ;;
    --target) need_val "$1" "$#" "${2:-}"; TARGET="$2"; shift 2 ;;
    --jobs) need_val "$1" "$#" "${2:-}"; JOBS="$2"; shift 2 ;;
    --compare-with) need_val "$1" "$#" "${2:-}"; COMPARE="$2"; shift 2 ;;
    --plan) PLAN=1; shift ;;
    --skip-resource-check) SKIP_RES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die 2 "unknown argument: $1" ;;
  esac
done

[[ -n "$WORKDIR" ]] || die 2 "--workdir is required"
[[ -n "$OUT" ]] || die 2 "--out is required"
[[ -n "$EPOCH" ]] || die 2 "--source-date-epoch is required (there is no default: it is part of the build identity)"
[[ "$EPOCH" =~ ^[0-9]{1,12}$ ]] || die 2 "--source-date-epoch must be a non-negative integer (got '$EPOCH')"
[[ "$TARGET" == "linux-x64" ]] || die 2 "only --target linux-x64 is supported by this entry point (got '$TARGET')"
[[ -z "$JOBS" || "$JOBS" =~ ^[1-9][0-9]{0,3}$ ]] || die 2 "--jobs must be a positive integer"
[[ "$WORKDIR" = /* && "$OUT" = /* ]] || die 2 "--workdir and --out must be absolute paths"
[[ "$WORKDIR" != "$OUT" && "$OUT" != "$WORKDIR"/* && "$WORKDIR" != "$OUT"/* ]] || die 2 "--out and --workdir must not contain each other"
if [[ -e "$WORKDIR" ]] && [[ -n "$(ls -A "$WORKDIR" 2>/dev/null)" ]]; then
  die 2 "--workdir '$WORKDIR' is not empty: a rebuild starts from a fresh directory so no stale file enters the tree"
fi
if [[ -e "$OUT" ]] && [[ -n "$(ls -A "$OUT" 2>/dev/null)" ]]; then
  die 2 "--out '$OUT' is not empty"
fi
if [[ -n "$COMPARE" && ! -e "$COMPARE" ]]; then die 2 "--compare-with '$COMPARE' does not exist"; fi

# ---- fixed environment (recorded below; part of the build identity) ----------
export LC_ALL=C.UTF-8 LANG=C.UTF-8 TZ=UTC PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1
export SOURCE_DATE_EPOCH="$EPOCH"
umask 022

# ---- host and tools: BLOCKED (77), never a pass ------------------------------
[[ "$(uname -s)" == "Linux" && "$(uname -m)" == "x86_64" ]] || { echo "$PROG: BLOCKED: needs Linux x86_64 (this host: $(uname -sm))" >&2; exit 77; }
missing=()
for t in python3 git tar xz sha256sum gpg curl cargo rustc clang; do command -v "$t" >/dev/null 2>&1 || missing+=("$t"); done
(( ${#missing[@]} == 0 )) || { echo "$PROG: BLOCKED: missing tools: ${missing[*]} (run inside build/docker/repro.Dockerfile)" >&2; exit 77; }
NPROC="$(nproc)"; JOBS="${JOBS:-$NPROC}"
mkdir -p "$WORKDIR" "$OUT"
disk_gb=$(( $(df -Pk "$WORKDIR" | awk 'NR==2{print $4}') / 1048576 ))
mem_gb=$(( $(awk '/MemTotal/{print $2}' /proc/meminfo) / 1048576 ))
if (( SKIP_RES == 0 )) && (( disk_gb < 30 || mem_gb < 8 )); then
  echo "$PROG: BLOCKED: a Firefox build needs >=30 GB free disk and >=8 GB RAM (have ${disk_gb} GB / ${mem_gb} GB). Pass --skip-resource-check to override (recorded)." >&2
  exit 77
fi

# ---- record the builder identity ---------------------------------------------
record_environment() {
  python3 -I - "$OUT/repro-environment.json" "$1" "$EPOCH" "$TARGET" "$JOBS" "$disk_gb" "$mem_gb" "$SKIP_RES" "$REPO_ROOT" <<'PY'
import hashlib, json, os, subprocess, sys
out, built, epoch, target, jobs, disk, mem, skip, root = sys.argv[1:10]
def cmd(*a):
    try: return subprocess.run(a, capture_output=True, text=True, timeout=60).stdout.strip().splitlines()[0]
    except Exception as e: return f"unavailable: {e.__class__.__name__}"
def dpkg(names):
    r = {}
    for n in names:
        try:
            v = subprocess.run(["dpkg-query", "-W", "-f=${Version}", n], capture_output=True, text=True).stdout.strip()
        except Exception: v = ""
        r[n] = v or "not installed (dpkg unknown)"
    return r
pk = ("build-essential clang lld llvm pkg-config python3 git zip unzip xz-utils zstd nasm yasm faketime m4 "
      "libgtk-3-dev libdbus-glib-1-dev libasound2-dev libpulse-dev libx11-xcb-dev libxt-dev").split()
rev = cmd("git", "-C", root, "rev-parse", "HEAD")
dirty = bool(subprocess.run(["git", "-C", root, "status", "--porcelain"], capture_output=True, text=True).stdout.strip())
d = {"manifest_kind": "openbook-repro-environment", "schema_version": 1,
     "build_ran": built == "1",
     "claim": ("NO build was run: this records the environment only" if built != "1"
               else "one build ran; reproducibility is established only by a comparison with a second, independent build"),
     "source_date_epoch": int(epoch), "target": target, "jobs": int(jobs),
     "arch": cmd("uname", "-m"), "kernel": cmd("uname", "-r"),
     "locale": {k: os.environ.get(k) for k in ("LC_ALL", "LANG", "TZ")},
     "umask": "022", "pythonhashseed": os.environ.get("PYTHONHASHSEED"),
     "resources": {"free_disk_gb": int(disk), "ram_gb": int(mem), "resource_check_skipped": skip == "1"},
     "openbook_revision": rev, "openbook_tree_dirty": dirty,
     "base_image_digest": os.environ.get("OPENBOOK_BASE_IMAGE_DIGEST") or "unknown (not run from the repro image)",
     "toolchain": {"rustc": cmd("rustc", "--version"), "cargo": cmd("cargo", "--version"),
                   "clang": cmd("clang", "--version"), "node": cmd("node", "--version"),
                   "python3": cmd("python3", "--version"), "gcc": cmd("gcc", "--version")},
     "apt_packages_unpinned_versions_recorded": dpkg(pk),
     "apt_note": ("The Dockerfile installs these from the distribution archive at build time, so their "
                  "versions are RECORDED here, not pinned; two rebuilds are comparable only if these match."),
     "upstream_gpg_keyring_sha256": None}
kr = os.environ.get("OPENBOOK_UPSTREAM_GPG_KEYRING")
if kr and os.path.isfile(kr): d["upstream_gpg_keyring_sha256"] = hashlib.sha256(open(kr, "rb").read()).hexdigest()
json.dump(d, open(out, "w"), indent=2, sort_keys=True); open(out, "a").write("\n")
PY
}

if (( PLAN == 1 )); then
  record_environment 0
  echo "$PROG: PLAN ONLY — environment recorded at $OUT/repro-environment.json; NO source fetched, NO build run."
  exit 0
fi

[[ -n "${OPENBOOK_UPSTREAM_GPG_KEYRING:-}" ]] || die 2 "OPENBOOK_UPSTREAM_GPG_KEYRING is required (the Mozilla signing keyring)"

# ---- verified source, patches, build (each step fails hard) -------------------
UP="$WORKDIR/upstream"
"$REPO_ROOT/build/scripts/fetch-verify-upstream.sh" --dest "$UP" || die 1 "upstream fetch/verification failed"
SRC="$(ls -d "$UP"/firefox-*/ 2>/dev/null | head -n1)"; SRC="${SRC%/}"
[[ -d "$SRC" && -f "$UP/.openbook-verified.json" ]] || die 1 "no verified source tree / upstream record under $UP"
"$REPO_ROOT/build/scripts/apply-patches.sh" --source "$SRC" --upstream-record "$UP/.openbook-verified.json" \
  --record-out "$SRC.patch-record.json" || die 1 "patch application failed"
export MOZ_MAKE_FLAGS="-j$JOBS" MACH_BUILD_JOBS="$JOBS"
OPENBOOK_BUILD_MODE=release "$REPO_ROOT/build/scripts/build.sh" --source "$SRC" --target "$TARGET" \
  --upstream-record "$UP/.openbook-verified.json" --patch-record "$SRC.patch-record.json" || die 1 "build failed"

objdir="$SRC/obj-openbook-$TARGET"
mapfile -t arcs < <(cd "$SRC" && MOZCONFIG="$REPO_ROOT/build/mozconfig/mozconfig.$TARGET" ./mach package >/dev/null 2>&1; ls "$objdir"/dist/*.tar.xz 2>/dev/null)
(( ${#arcs[@]} == 1 )) || die 1 "expected exactly one mach package archive, found ${#arcs[@]}"
# The same rewrite package.sh applies to the archive it ships (ADR-0056): member
# mtimes become the epoch, members are ordered by name, one fixed xz invocation.
# Without it this archive could never equal a published one.
python3 -I "$REPO_ROOT/build/scripts/normalize_archive.py" --archive "${arcs[0]}" --mtime "$EPOCH" \
  || die 1 "could not normalise the packaged archive"
ARCHIVE="$OUT/$(basename "${arcs[0]}")"
cp -- "${arcs[0]}" "$ARCHIVE"
cp -- "$UP/.openbook-verified.json" "$SRC.patch-record.json" "$OUT/"
sha256sum "$ARCHIVE" > "$ARCHIVE.sha256"
record_environment 1
echo "$PROG: ONE build produced $ARCHIVE ($(cut -d' ' -f1 "$ARCHIVE.sha256")). This is NOT reproducibility evidence by itself."

# ---- comparison step ---------------------------------------------------------
if [[ -n "$COMPARE" ]]; then
  if python3 "$REPO_ROOT/tests/repro/repro_diff.py" "$ARCHIVE" "$COMPARE"; then
    echo "$PROG: MATCH — this build and $COMPARE are byte-identical (two builds ran; scope: same source, same recorded environment ONLY if repro-environment.json files agree)."
  else
    rc=$?; echo "$PROG: MISMATCH or comparison error (repro_diff rc=$rc)" >&2; exit 1
  fi
else
  echo "$PROG: no --compare-with given: nothing was compared."
fi
