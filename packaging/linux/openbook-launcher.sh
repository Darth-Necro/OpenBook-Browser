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
# Decide on the KERNEL's effective uid (`id -u`), never on bash's $EUID: bash
# imports a pre-set EUID from its environment (`env EUID=1000 bash ...` reports
# 1000 while geteuid() is 0), which let a root process bypass this refusal
# without the explicit override and refused an ordinary user carrying a stray
# EUID=0 (tester6 / OB6-16).
# If the identity cannot be established at all we fail CLOSED, but say so
# accurately instead of calling an ordinary user root. The answer must also be
# VALIDATED as a uid before it is compared: `[[ x -eq 0 ]]` compares
# ARITHMETICALLY, so a non-numeric value is evaluated as a variable name and,
# under `set -u`, aborts with bash's own "unbound variable" error instead of a
# message anyone can act on. Compare as a STRING once the shape is known.
if ! euid="$(id -u 2>/dev/null)" || [[ ! "${euid:-}" =~ ^[0-9]+$ ]]; then
  echo "openbook: cannot determine the current user id ('id -u' failed or did not return a" >&2
  echo "openbook: number: '${euid:-}'); refusing to launch." >&2
  echo "openbook: this guard fails closed — check that coreutils is installed and on PATH." >&2
  exit 1
fi
if [[ "$euid" == "0" && -z "${OPENBOOK_ALLOW_ROOT:-}" ]]; then
  echo "openbook: refusing to launch as root (set OPENBOOK_ALLOW_ROOT=1 to override)." >&2
  echo "openbook: ordinary browsing does not require administrator privileges." >&2
  exit 1
fi

# Tell Gecko which path the DESKTOP knows it by. Gecko decides "is OpenBook the default
# browser?" (Settings, and the user's own "Make default" button) by comparing the program it
# thinks it is - the real binary, /usr/lib/openbook/openbook - with the executable of the
# desktop entries, and the entry runs THIS wrapper (Exec=/usr/bin/openbook). Without
# MOZ_APP_LAUNCHER (toolkit/xre/nsNativeAppSupportUnix.cpp, browser/components/shell/
# nsGNOMEShellService.cpp) the two never match: Settings says "not your default browser" even
# after the user picked OpenBook in the desktop's own chooser, and "Make default" does not find
# openbook.desktop and has GLib write a second, hidden entry into ~/.local/share/applications.
# It also names the wrapper as the session-restore command. A value already in the environment wins.
export MOZ_APP_LAUNCHER="${MOZ_APP_LAUNCHER:-/usr/bin/openbook}"

# Hand off verbatim. exec replaces this process so remoting/profile-lock behavior
# (single-instance, external-link routing) is Gecko's, unaltered.
exec "$OPENBOOK_BIN" "$@"
