#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Run one keyboard scenario against an unpacked candidate, isolated:
#   * a NEW network namespace with loopback only (nothing can leave it),
#   * private mounts: the install root read-only at /mnt/openbook, a tmpfs home,
#   * the browser itself runs as uid 65534 with no capabilities (kbd.py).
# Needs root (unshare, mount). Usage:
#   OB_INSTALL_ROOT=<unpacked>/openbook OB_OUT=<evidence dir> [OB_EXT_SRC=<dir of built extension dirs>] \
#     run.sh scen_proxy.py|scen_ai.py|scen_chrome.py
set -eu
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
: "${OB_INSTALL_ROOT:?install root of the unpacked candidate (holds application.ini)}"
: "${OB_OUT:?an evidence directory}"
export OB_REPO="${OB_REPO:-$(cd -- "$HERE/../../.." && pwd)}"
[ -f "$OB_INSTALL_ROOT/application.ini" ] || { echo "run.sh: no application.ini under $OB_INSTALL_ROOT" >&2; exit 3; }
[ "$(id -u)" = 0 ] || { echo "run.sh: needs root for the network and mount namespaces" >&2; exit 77; }
mkdir -p "$OB_OUT"
SCRIPT="$HERE/$1"; shift
export OB_INSTALL_ROOT OB_EXT_SRC="${OB_EXT_SRC:-}"
exec unshare -n -m --propagation private bash -c '
  set -eu
  ip link set lo up
  mount -t tmpfs tmpfs /mnt
  mkdir -p /mnt/openbook /mnt/home /mnt/ext
  mount --bind "$OB_INSTALL_ROOT" /mnt/openbook
  mount -o remount,ro,bind /mnt/openbook
  if [ -n "$OB_EXT_SRC" ]; then
    mount --bind "$OB_EXT_SRC" /mnt/ext && mount -o remount,ro,bind /mnt/ext
    export OB_EXT=/mnt/ext
  fi
  export OB_INSTALL=/mnt/openbook
  { ip -o addr show; ip route show; } | sed "s/^/[namespace] /" >&2
  exec python3 "$@"
' _ "$SCRIPT" "$@"
