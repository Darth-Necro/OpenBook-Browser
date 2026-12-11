#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook Browser — release permissions verification (Build Plan §11).
#
# Stable entrypoint kept for CI / package.sh / RELEASE-CHECKLIST references. The
# real implementation is verify_release_permissions.py, which reads STRUCTURED
# archive/tree metadata (tarfile TarInfo / os.lstat) into one inventory model
# rather than parsing the ambiguous human-readable `tar -tvf` listing. That
# rewrite closes R4-01/R4-02 (trailing-slash ancestors, symlink " -> target"
# name suffixes, "shared first component" mistaken for one install root, and the
# --root walker ignoring extra defaults/pref/*.js).
#
# Usage: verify-release-permissions.sh --archive FILE.tar.{xz,bz2,gz}
#        verify-release-permissions.sh --archive FILE.deb   (recorded metadata of
#                                       the package's data.tar; never an extraction)
#        verify-release-permissions.sh --root DIR
# Exit:  0 ok; 2 usage; 3 missing required file / unreadable archive;
#        5 ownership / mode / type / layout violation.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
IMPL="$SCRIPT_DIR/verify_release_permissions.py"

if ! command -v python3 >/dev/null 2>&1; then
  echo "verify-release-permissions: python3 is required for the structured validator" >&2
  exit 2
fi
[[ -f "$IMPL" ]] || { echo "verify-release-permissions: missing $IMPL" >&2; exit 2; }

exec python3 "$IMPL" "$@"
