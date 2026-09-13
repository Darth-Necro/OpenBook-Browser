#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook stable launcher — installed as /usr/bin/openbook by the .deb.
#
# Its ONLY jobs: locate the installed browser binary and hand off the caller's
# arguments UNCHANGED. Activation arguments (URLs, file paths from the desktop
# entry's %u, from other apps opening links) are passed with "$@" — the bash
# array expansion preserves each argument verbatim with NO word-splitting, NO
# globbing, and NO shell interpolation. There is deliberately no `eval`, no
# unquoted $@/$*, and no `sh -c "$url"` anywhere. Spaces, Unicode, query
# strings, long URLs, local .html paths, and malformed input are therefore
# passed through as single opaque arguments for Gecko itself to parse.
#
# This is a launcher, not a build tool: it must never compile, download, or run
# a developer script. It points at the INSTALLED binary only.
set -euo pipefail

# The real, installed browser binary (deb install prefix /usr/lib/openbook/).
OPENBOOK_BIN="${OPENBOOK_BIN_OVERRIDE:-/usr/lib/openbook/openbook}"

if [[ ! -x "$OPENBOOK_BIN" ]]; then
  echo "openbook: installed browser binary not found or not executable: $OPENBOOK_BIN" >&2
  echo "openbook: reinstall the OpenBook package (see docs/INSTALL.md)." >&2
  exit 127
fi

# Browsers should not run as root: a compromised page then has root. Warn loudly.
# The installer's maintainer scripts must NEVER invoke this launcher (they run as
# root); the desktop entry runs it as the ordinary user.
if [[ "${EUID:-$(id -u)}" -eq 0 && -z "${OPENBOOK_ALLOW_ROOT:-}" ]]; then
  echo "openbook: refusing to launch as root (set OPENBOOK_ALLOW_ROOT=1 to override)." >&2
  echo "openbook: ordinary browsing does not require administrator privileges." >&2
  exit 1
fi

# Hand off verbatim. exec replaces this process so remoting/profile-lock behavior
# (single-instance, external-link routing) is Gecko's, unaltered.
exec "$OPENBOOK_BIN" "$@"
