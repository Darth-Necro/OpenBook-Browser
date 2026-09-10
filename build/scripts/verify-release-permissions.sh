#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook Browser — release permissions verification (Build Plan §11).
#
# Asserts the privileged files in a STAGED release tree are root-owned and not
# group/other-writable. A user-writable privileged AutoConfig or native-messaging
# host is a local privilege-escalation hole and is a release blocker. Run on the
# staged package root in release CI (Linux packaging host; uses GNU stat).
#
# Usage: verify-release-permissions.sh --root DIR
#        verify-release-permissions.sh --archive FILE.tar.{xz,bz2,gz}
# Exit:  0 ok; 2 usage; 3 missing required file; 5 ownership/mode violation.
set -euo pipefail

PROG="$(basename "$0")"
ROOT=""
ARCHIVE=""

usage() {
  cat <<USAGE
$PROG --root DIR | --archive FILE

  --root DIR       staged release tree to check on-disk (openbook.cfg,
                   defaults/pref/autoconfig.js, distribution/policies.json, plus
                   any native messaging host manifests/binaries present).
  --archive FILE   a produced .tar.{xz,bz2,gz}: verify the RECORDED ownership of
                   the privileged entries is root (uid/gid 0) and that no entry
                   is group/other-writable. This checks what actually SHIPS,
                   independent of the build host's live file ownership.
USAGE
}

require_value() {
  if [[ "$2" -lt 2 || "${3:-}" == --* ]]; then
    echo "Option $1 requires a value." >&2
    usage >&2
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --root) require_value "$1" "$#" "${2:-}"; ROOT="$2"; shift 2 ;;
    --archive) require_value "$1" "$#" "${2:-}"; ARCHIVE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -n "$ROOT" && -n "$ARCHIVE" ]]; then
  echo "Pass exactly one of --root or --archive." >&2; usage >&2; exit 2
fi

# --- archive mode: verify the shipped tarball's recorded ownership/modes ------
if [[ -n "$ARCHIVE" ]]; then
  [[ -f "$ARCHIVE" ]] || { echo "archive does not exist: $ARCHIVE" >&2; exit 3; }
  command -v tar >/dev/null 2>&1 || { echo "$PROG: tar not found" >&2; exit 2; }
  # Numeric owner listing: columns are "mode owner/group size date time name".
  listing="$(tar --numeric-owner -tvf "$ARCHIVE" 2>/dev/null)" \
    || { echo "$PROG: cannot read archive: $ARCHIVE" >&2; exit 3; }
  arc=0
  # Privileged basenames that must be root-owned and not group/other-writable
  # wherever they appear in the package layout.
  priv_re='(^|/)(openbook\.cfg|autoconfig\.js|policies\.json|org\.openbook\.[a-z_]+\.json|openbook-vault-host|openbook-vpn-helper)$'
  # Track presence of each required hardening file.
  saw_cfg=0
  saw_autoconfig=0
  saw_policies=0
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    perms="$(awk '{print $1}' <<<"$line")"
    ownergroup="$(awk '{print $2}' <<<"$line")"
    name="$(awk '{ $1=""; $2=""; $3=""; $4=""; $5=""; sub(/^ +/,""); print }' <<<"$line")"
    # Check ALL defaults/pref/*.js files for writability — not just the known
    # privileged ones — because any writable JS in that directory can override
    # the AutoConfig loader and subvert the hardening layer.
    if [[ "$name" =~ defaults/pref/[^/]+\.js$ ]]; then
      gw="${perms:5:1}"; ow="${perms:8:1}"
      if [[ "$gw" == "w" || "$ow" == "w" ]]; then
        echo "$PROG: group/other-writable defaults/pref JS ($perms) in archive: $name" >&2; arc=5
      fi
    fi
    # Only ownership-check the specific privileged files.
    [[ "$name" =~ $priv_re ]] || continue
    [[ "$name" =~ openbook\.cfg$ ]] && saw_cfg=1
    [[ "$name" =~ autoconfig\.js$ ]] && saw_autoconfig=1
    [[ "$name" =~ policies\.json$ ]] && saw_policies=1
    uid="${ownergroup%%/*}"; gid="${ownergroup##*/}"
    if [[ "$uid" != "0" || "$gid" != "0" ]]; then
      echo "$PROG: NOT root-owned (owner=$ownergroup) in archive: $name" >&2; arc=5
    fi
    # perms like -rw-r--r-- : group-write is char 6, other-write is char 9.
    gw="${perms:5:1}"; ow="${perms:8:1}"
    if [[ "$gw" == "w" || "$ow" == "w" ]]; then
      echo "$PROG: group/other-writable ($perms) in archive: $name" >&2; arc=5
    fi
  done <<<"$listing"
  if [[ "$saw_cfg" -eq 0 ]]; then
    echo "$PROG: openbook.cfg not present in archive — refusing to pass an unhardened package: $ARCHIVE" >&2
    arc=3
  fi
  if [[ "$saw_autoconfig" -eq 0 ]]; then
    echo "$PROG: defaults/pref/autoconfig.js not present in archive — AutoConfig loader missing: $ARCHIVE" >&2
    arc=3
  fi
  if [[ "$saw_policies" -eq 0 ]]; then
    echo "$PROG: distribution/policies.json not present in archive — enterprise policy missing: $ARCHIVE" >&2
    arc=3
  fi
  if [[ "$arc" -eq 0 ]]; then
    echo "$PROG: OK — privileged entries in $ARCHIVE are root-owned and not user-writable"
  fi
  exit "$arc"
fi

[[ -n "$ROOT" ]] || { echo "--root or --archive is required." >&2; usage >&2; exit 2; }
[[ -d "$ROOT" ]] || { echo "root directory does not exist: $ROOT" >&2; exit 3; }
# Canonicalize so the dir-chain walk's stop condition (d == ROOT) actually
# matches dirname's normalized output: a trailing slash (e.g. --root /stage/)
# or a symlinked component would otherwise never equal the sentinel, sending
# the walk above the staging root and false-failing a correct package.
ROOT="$(realpath -- "$ROOT")" || { echo "cannot resolve --root: $ROOT" >&2; exit 3; }

rc=0
check_dir_chain() {
  # check_dir_chain FILE — every directory from FILE's parent up to (and
  # including) $ROOT must also be root-owned and not group/other-writable.
  # A root-owned 0644 openbook.cfg inside a user-writable directory is still
  # replaceable (rename + recreate), so the §11 invariant is only met when
  # the whole containing chain is locked down.
  local d uid mode
  d="$(dirname -- "$1")"
  while :; do
    uid="$(stat -c '%u' "$d")"
    mode="$(stat -c '%a' "$d")"
    if [[ "$uid" != "0" ]]; then echo "$PROG: parent dir NOT root-owned (uid=$uid): $d" >&2; rc=5; fi
    if (( 0$mode & 022 )); then echo "$PROG: parent dir group/other-writable (mode=$mode): $d" >&2; rc=5; fi
    [[ "$d" == "$ROOT" || "$d" == "/" || "$d" == "." ]] && break
    d="$(dirname -- "$d")"
  done
}

check() {
  # check FILE REQUIRED(required|optional)
  local f="$1" required="$2" uid mode
  if [[ ! -e "$f" ]]; then
    if [[ "$required" == "required" ]]; then
      echo "$PROG: missing required privileged file: $f" >&2
      rc=3
    fi
    return
  fi
  uid="$(stat -c '%u' "$f")"
  mode="$(stat -c '%a' "$f")"
  if [[ "$uid" != "0" ]]; then echo "$PROG: NOT root-owned (uid=$uid): $f" >&2; rc=5; fi
  if (( 0$mode & 022 )); then echo "$PROG: group/other-writable (mode=$mode): $f" >&2; rc=5; fi
  check_dir_chain "$f"
}

# Required Phase 1 hardening layer.
check "$ROOT/openbook.cfg" required
check "$ROOT/defaults/pref/autoconfig.js" required
check "$ROOT/distribution/policies.json" required

# Native messaging host manifests + binaries, if present in this tree.
while IFS= read -r f; do check "$f" optional; done < <(find "$ROOT" -type f -name 'org.openbook.*.json' 2>/dev/null)
while IFS= read -r f; do check "$f" optional; done < <(find "$ROOT" -type f \( -name 'openbook-vault-host' -o -name 'openbook-vpn-helper' \) 2>/dev/null)

if [[ "$rc" -eq 0 ]]; then
  echo "$PROG: OK — privileged files are root-owned and not user-writable in $ROOT"
fi
exit "$rc"
