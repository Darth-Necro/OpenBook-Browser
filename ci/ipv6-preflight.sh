#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook — can THIS host give the IPv6-dependent acceptance checks what they
# need? Answered by observation, before a long build is spent finding out.
#
#   independent-egress-capture   tests/leak/capture/harness.py runs its negative
#                                control in a container on Docker's DEFAULT
#                                bridge and must see an IPv6 packet from it. On
#                                a kernel with no IPv6 the control emits none,
#                                the collector is declared blind to IPv6 and the
#                                gate FAILs. With a link-local address only, the
#                                control passes with a warning (the routed probe
#                                was never sent); this script asks for the
#                                stronger case, a global address and a default
#                                route.
#   proxy-live-leak-capture      its installed-browser harness (not on main when
#                                this was written; ported separately) creates
#                                `docker network create --internal --ipv6` and
#                                needs the subject to get a global IPv6 address
#                                on it for its IPv6 no-bypass sub-check.
#
# Three checks, each reported PASS / FAIL / NOT RUN — all three are always
# attempted, so one run says everything that is wrong:
#
#   kernel           /proc/sys/net/ipv6 exists and IPv6 is not disabled
#   default-bridge   a container on the default bridge has a global-scope IPv6
#                    address and an IPv6 default route
#   internal-network two containers on an `--internal --ipv6` network exchange
#                    an IPv6 packet: one connects to a closed port on the
#                    other's IPv6 address and must get "Connection refused"
#                    (SYN out, RST back). No tool is installed in either
#                    container; bash's /dev/tcp is enough.
#
# Usage:
#   ipv6-preflight.sh [--configure] [--image REF] [--summary FILE]
#
#   --configure   May CHANGE THE HOST (root only; meant for a disposable CI
#                 runner): re-enable a sysctl-disabled IPv6 stack, and, if a
#                 Docker check fails, merge IPv6 settings into
#                 /etc/docker/daemon.json, restart the daemon and check again.
#                 Without this flag the script only observes.
#   --image REF   Image for the probe containers. Default: the digest-pinned
#                 base tests/leak/capture/harness.py uses, so nothing new is
#                 pulled into the evidence chain.
#   --summary F   Append a Markdown table of the results to F
#                 (e.g. "$GITHUB_STEP_SUMMARY").
#
# Exit: 0  IPv6 is available for both gates (all three checks PASS)
#       1  no IPv6: at least one check FAILED (the report names which)
#       77 BLOCKED: nothing failed, but a check could NOT RUN (no Docker
#          daemon, probe image not obtainable). Not a pass.
#       2  usage error
set -uo pipefail

PROG="$(basename "$0")"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." >/dev/null 2>&1 && pwd)"

CONFIGURE=0
IMAGE=""
SUMMARY=""
DAEMON_JSON="/etc/docker/daemon.json"
# Unique-local (RFC 4193) prefixes: never routed off the host. The default
# bridge gets one /64; user-defined networks draw /64s from the pool.
BRIDGE_V6_CIDR="fd6f:6b00:b00b::/64"
POOL_V6_BASE="fd6f:6b00:b00c::/48"

usage() { sed -n '3,53p' "$0" | sed 's/^# \{0,1\}//'; }
say() { echo "$PROG: $*"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --configure) CONFIGURE=1; shift ;;
    --image) [[ $# -ge 2 ]] || { echo "$PROG: --image requires a value" >&2; exit 2; }; IMAGE="$2"; shift 2 ;;
    --summary) [[ $# -ge 2 ]] || { echo "$PROG: --summary requires a value" >&2; exit 2; }; SUMMARY="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "$PROG: unknown argument: $1 (try -h)" >&2; exit 2 ;;
  esac
done

if [[ "$CONFIGURE" -eq 1 && "$(id -u)" -ne 0 ]]; then
  echo "$PROG: --configure changes sysctls and the Docker daemon configuration: run it as root" >&2
  exit 2
fi

if [[ -z "$IMAGE" ]]; then
  # One source of truth for the pinned base: the capture harness.
  IMAGE="$(sed -n 's/^DEFAULT_IMAGE = "\(.*\)"$/\1/p' "$REPO_ROOT/tests/leak/capture/harness.py" | head -1)"
  [[ -n "$IMAGE" ]] || { echo "$PROG: could not read DEFAULT_IMAGE from tests/leak/capture/harness.py; pass --image" >&2; exit 2; }
fi

KERNEL_STATUS="NOT RUN";  KERNEL_DETAIL=""
BRIDGE_STATUS="NOT RUN";  BRIDGE_DETAIL=""
INTERNAL_STATUS="NOT RUN"; INTERNAL_DETAIL=""
CONFIG_NOTE="host not modified"

TAG="ob-ipv6-preflight-$$"
NET="$TAG-net"
cleanup() {
  command -v docker >/dev/null 2>&1 || return 0
  docker rm -f "$TAG-a" "$TAG-b" >/dev/null 2>&1
  docker network rm "$NET" >/dev/null 2>&1
  return 0
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
check_kernel() {
  if [[ ! -d /proc/sys/net/ipv6 ]]; then
    KERNEL_STATUS="FAIL"
    KERNEL_DETAIL="the kernel has no IPv6 stack (/proc/sys/net/ipv6 is absent)"
    return
  fi
  local all_off
  all_off="$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo "?")"
  if [[ "$all_off" == "1" && "$CONFIGURE" -eq 1 ]]; then
    sysctl -q -w net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 >/dev/null 2>&1
    all_off="$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo "?")"
    CONFIG_NOTE="net.ipv6.conf.{all,default}.disable_ipv6 set to 0"
  fi
  if [[ "$all_off" == "0" ]]; then
    KERNEL_STATUS="PASS"
    KERNEL_DETAIL="/proc/sys/net/ipv6 present, net.ipv6.conf.all.disable_ipv6=0"
  else
    KERNEL_STATUS="FAIL"
    KERNEL_DETAIL="IPv6 is compiled in but disabled (net.ipv6.conf.all.disable_ipv6=$all_off)"
  fi
}

# Returns 0 if Docker can be used; otherwise fills DOCKER_WHY.
DOCKER_WHY=""
docker_ready() {
  if ! command -v docker >/dev/null 2>&1; then
    DOCKER_WHY="the docker CLI is not installed"; return 1
  fi
  if ! docker info >/dev/null 2>&1; then
    DOCKER_WHY="the Docker daemon is not reachable"; return 1
  fi
  if ! docker image inspect "$IMAGE" >/dev/null 2>&1 && ! docker pull -q "$IMAGE" >/dev/null 2>&1; then
    DOCKER_WHY="the probe image could not be pulled ($IMAGE)"; return 1
  fi
  return 0
}

# A global-scope address (scope field 00) on a non-loopback interface, and a
# ::/0 route that does not point at lo. Read from /proc, so the probe image
# needs no iproute2.
# shellcheck disable=SC2016  # $-expressions below are for the container's shell and awk
BRIDGE_PROBE='
addr="$(awk '"'"'$4 == "00" && $6 != "lo" { print $1; exit }'"'"' /proc/net/if_inet6 2>/dev/null)"
route="$(awk '"'"'$1 ~ /^0+$/ && $2 == "00" && $NF != "lo" { print $NF; exit }'"'"' /proc/net/ipv6_route 2>/dev/null)"
echo "addr=${addr:-none} default_route_dev=${route:-none}"
[ -n "$addr" ] && [ -n "$route" ]
'

check_default_bridge() {
  local out rc
  out="$(docker run --rm --name "$TAG-a" "$IMAGE" bash -c "$BRIDGE_PROBE" 2>&1)"; rc=$?
  out="$(tail -n 1 <<<"$out")"
  if [[ "$rc" -eq 0 ]]; then
    BRIDGE_STATUS="PASS"
    BRIDGE_DETAIL="a default-bridge container has a global IPv6 address and an IPv6 default route ($out)"
  else
    BRIDGE_STATUS="FAIL"
    BRIDGE_DETAIL="a default-bridge container has no usable IPv6 ($out): the egress negative control cannot emit an IPv6 packet there"
  fi
}

check_internal_network() {
  local err addr out
  docker network rm "$NET" >/dev/null 2>&1
  if ! err="$(docker network create --internal --ipv6 "$NET" 2>&1)"; then
    INTERNAL_STATUS="FAIL"
    INTERNAL_DETAIL="docker network create --internal --ipv6 failed: $(tail -n 1 <<<"$err" | cut -c1-200)"
    return
  fi
  if ! err="$(docker run -d --name "$TAG-b" --network "$NET" "$IMAGE" sleep 120 2>&1)"; then
    INTERNAL_STATUS="FAIL"
    INTERNAL_DETAIL="could not start a container on the IPv6 network: $(tail -n 1 <<<"$err" | cut -c1-200)"
    return
  fi
  addr="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.GlobalIPv6Address}}{{end}}' "$TAG-b" 2>/dev/null)"
  if [[ -z "$addr" ]]; then
    INTERNAL_STATUS="FAIL"
    INTERNAL_DETAIL="a container on the --ipv6 network was given no global IPv6 address"
    return
  fi
  # Nothing listens on port 9 in the peer: a delivered SYN is answered with a
  # RST and bash reports ECONNREFUSED. A timeout or ENETUNREACH means no packet
  # made the round trip.
  out="$(docker run --rm --name "$TAG-a" --network "$NET" -e LC_ALL=C "$IMAGE" \
          timeout 15 bash -c "exec 3<>/dev/tcp/$addr/9" 2>&1)"
  if grep -q "Connection refused" <<<"$out"; then
    INTERNAL_STATUS="PASS"
    INTERNAL_DETAIL="an IPv6 packet crossed between two containers on an --internal --ipv6 network (SYN to [$addr]:9 answered with RST)"
  else
    INTERNAL_STATUS="FAIL"
    INTERNAL_DETAIL="no IPv6 round trip between two containers (peer $addr): $(tail -n 1 <<<"${out:-no answer within 15s}" | cut -c1-200)"
  fi
  docker rm -f "$TAG-b" >/dev/null 2>&1
  docker network rm "$NET" >/dev/null 2>&1
}

run_docker_checks() {
  cleanup
  check_default_bridge
  check_internal_network
}

# Merge IPv6 settings into daemon.json and restart the daemon. Level 1 enables
# IPv6 on the default bridge; level 2 also gives user-defined networks an IPv6
# address pool (older daemons have none built in). The previous file is put
# back if the daemon does not come up with the new one.
configure_docker() {
  local level="$1" backup=""
  command -v systemctl >/dev/null 2>&1 || { CONFIG_NOTE="cannot reconfigure Docker: no systemctl"; return 1; }
  mkdir -p "$(dirname "$DAEMON_JSON")"
  if [[ -f "$DAEMON_JSON" ]]; then
    backup="$(mktemp)"; cp -- "$DAEMON_JSON" "$backup"
  fi
  if ! python3 - "$DAEMON_JSON" "$level" "$BRIDGE_V6_CIDR" "$POOL_V6_BASE" <<'PY'
import json, os, sys
path, level, bridge_cidr, pool_base = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
try:
    with open(path, encoding="utf-8") as fh:
        cfg = json.load(fh)
except FileNotFoundError:
    cfg = {}
if not isinstance(cfg, dict):
    sys.exit("daemon.json is not a JSON object")
cfg["ipv6"] = True
cfg["ip6tables"] = True
cfg.setdefault("fixed-cidr-v6", bridge_cidr)
if level >= 2 and "default-address-pools" not in cfg:
    # Docker's built-in IPv4 pools, restated because this key replaces them,
    # plus one unique-local IPv6 pool.
    cfg["default-address-pools"] = [
        {"base": "172.17.0.0/16", "size": 16}, {"base": "172.18.0.0/16", "size": 16},
        {"base": "172.19.0.0/16", "size": 16}, {"base": "172.20.0.0/14", "size": 16},
        {"base": "172.24.0.0/14", "size": 16}, {"base": "172.28.0.0/14", "size": 16},
        {"base": "192.168.0.0/16", "size": 20}, {"base": pool_base, "size": 64},
    ]
tmp = path + ".tmp"
with open(tmp, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2)
    fh.write("\n")
os.replace(tmp, path)
PY
  then
    CONFIG_NOTE="could not rewrite $DAEMON_JSON"; [[ -n "$backup" ]] && rm -f "$backup"; return 1
  fi
  systemctl restart docker >/dev/null 2>&1
  for _ in $(seq 1 30); do docker info >/dev/null 2>&1 && break; sleep 2; done
  if ! docker info >/dev/null 2>&1; then
    if [[ -n "$backup" ]]; then cp -- "$backup" "$DAEMON_JSON"; else rm -f "$DAEMON_JSON"; fi
    systemctl restart docker >/dev/null 2>&1
    for _ in $(seq 1 30); do docker info >/dev/null 2>&1 && break; sleep 2; done
    CONFIG_NOTE="Docker did not start with the IPv6 configuration (level $level); the previous $DAEMON_JSON was restored"
    [[ -n "$backup" ]] && rm -f "$backup"
    return 1
  fi
  [[ -n "$backup" ]] && rm -f "$backup"
  CONFIG_NOTE="$DAEMON_JSON: ipv6=true, ip6tables=true, fixed-cidr-v6=$BRIDGE_V6_CIDR"
  [[ "$level" -ge 2 ]] && CONFIG_NOTE="$CONFIG_NOTE, default-address-pools with $POOL_V6_BASE"
  CONFIG_NOTE="$CONFIG_NOTE; daemon restarted"
  return 0
}

# ---------------------------------------------------------------------------
check_kernel
if docker_ready; then
  run_docker_checks
  level=0
  while [[ "$CONFIGURE" -eq 1 && "$KERNEL_STATUS" == "PASS" && "$level" -lt 2 \
           && ( "$BRIDGE_STATUS" != "PASS" || "$INTERNAL_STATUS" != "PASS" ) ]]; do
    level=$((level + 1))
    say "a Docker check failed; applying Docker IPv6 configuration level $level"
    configure_docker "$level" || break
    run_docker_checks
  done
else
  BRIDGE_DETAIL="$DOCKER_WHY"
  INTERNAL_DETAIL="$DOCKER_WHY"
fi

RESULT="available"; RC=0
for s in "$KERNEL_STATUS" "$BRIDGE_STATUS" "$INTERNAL_STATUS"; do
  [[ "$s" == "NOT RUN" && "$RC" -eq 0 ]] && { RESULT="undetermined (BLOCKED)"; RC=77; }
done
for s in "$KERNEL_STATUS" "$BRIDGE_STATUS" "$INTERNAL_STATUS"; do
  [[ "$s" == "FAIL" ]] && { RESULT="no IPv6"; RC=1; }
done

say "kernel            $KERNEL_STATUS — $KERNEL_DETAIL"
say "default-bridge    $BRIDGE_STATUS — $BRIDGE_DETAIL"
say "internal-network  $INTERNAL_STATUS — $INTERNAL_DETAIL"
say "configuration     $CONFIG_NOTE"
case "$RC" in
  0) say "RESULT: IPv6 available — the egress negative control and an --internal --ipv6 network have what they need" ;;
  1) say "RESULT: no IPv6 — a check FAILED (named above). Without kernel IPv6 the egress negative control cannot show an IPv6 packet and independent-egress-capture FAILs on this host" ;;
  77) say "RESULT: BLOCKED (undetermined) — nothing failed, but a check could not run. This is not a pass." ;;
esac

if [[ -n "$SUMMARY" ]]; then
  {
    echo "### IPv6 preflight: $RESULT"
    echo
    echo "| Check | Status | Observation |"
    echo "|---|---|---|"
    echo "| kernel | $KERNEL_STATUS | ${KERNEL_DETAIL//|/\\|} |"
    echo "| default-bridge (independent-egress-capture) | $BRIDGE_STATUS | ${BRIDGE_DETAIL//|/\\|} |"
    echo "| internal-network (proxy-live-leak-capture harness) | $INTERNAL_STATUS | ${INTERNAL_DETAIL//|/\\|} |"
    echo
    echo "Host configuration: ${CONFIG_NOTE//|/\\|}"
    echo
  } >> "$SUMMARY"
fi
exit "$RC"
