#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook — acceptance of ONE real candidate (tester6 OB6-15).
#
# The component gates (build/scripts/release-gate.sh) test the SOURCE: they run
# on any checkout, prove nothing about a built browser, and every prior round
# reported them in a way that read as release readiness. This command is the
# other half, and it is deliberately separate: it takes a built artifact, runs the
# checks that can only be answered by that artifact, and records every result
# against its SHA-256 so build/scripts/promote.sh can refuse stale evidence.
#
#   candidate-acceptance.sh --candidate <.tar.xz|.deb> [--descriptor <manifest.json>]
#                           [--out <evidence.json>] [--keep]
#
# Results are recorded with their KIND, and a gate that could not run is recorded
# BLOCKED with the missing prerequisite — never omitted and never PASS. Promotion
# treats BLOCKED exactly like FAIL, so an unrunnable gate cannot be skipped by
# staying silent.
#
# Exit: 0 every mandatory gate PASSED; 1 a gate FAILED; 2 usage; 3 missing input.
set -uo pipefail

PROG="$(basename "$0")"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." >/dev/null 2>&1 && pwd)"

CANDIDATE="" DESCRIPTOR="" OUT="" KEEP=0
die() { local c="$1"; shift; echo "$PROG: error: $*" >&2; exit "$c"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --candidate) CANDIDATE="${2:?}"; shift 2 ;;
    --descriptor) DESCRIPTOR="${2:?}"; shift 2 ;;
    --out) OUT="${2:?}"; shift 2 ;;
    --keep) KEEP=1; shift ;;
    -h|--help) sed -n '4,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die 2 "unknown argument: $1 (try -h)" ;;
  esac
done
[[ -n "$CANDIDATE" && -f "$CANDIDATE" ]] || die 2 "--candidate must name a built artifact"

CAND_SHA="$(sha256sum "$CANDIDATE" | awk '{print $1}')"
OUT="${OUT:-${CANDIDATE}.acceptance.json}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/openbook-acceptance.XXXXXX")"
LOGS="$WORK/logs"; mkdir -p "$LOGS"
cleanup() { [[ "$KEEP" -eq 1 ]] && { echo "$PROG: kept $WORK"; return; }; rm -rf "$WORK"; }
trap cleanup EXIT

echo "$PROG: candidate $(basename "$CANDIDATE")"
echo "$PROG: sha256    $CAND_SHA"

GATES_JSON="$WORK/gates.jsonl"
: > "$GATES_JSON"

record() {
  # record ID STATUS KIND EXIT LOG COMMAND...
  local id="$1" status="$2" kind="$3" code="$4" log="$5"; shift 5
  python3 - "$GATES_JSON" "$id" "$status" "$kind" "$code" "$log" "$CAND_SHA" "$*" <<'PY'
import json, sys
path, gid, status, kind, code, log, sha, cmd = sys.argv[1:9]
with open(path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({"id": gid, "status": status, "kind": kind,
                         "exit_code": int(code), "log": log, "command": cmd,
                         "candidate_sha256": sha}) + "\n")
PY
  printf '  %-34s %s\n' "$id" "$status"
}

# ---------------------------------------------------------------------------
# 1. Unpack the artifact so the runtime gates act on the SHIPPED bytes.
# ---------------------------------------------------------------------------
INSTALL_ROOT=""
case "$CANDIDATE" in
  *.tar.xz|*.tar.gz|*.tar.bz2)
    mkdir -p "$WORK/unpack"
    if tar -xf "$CANDIDATE" -C "$WORK/unpack" 2>"$LOGS/unpack.log"; then
      INSTALL_ROOT="$(find "$WORK/unpack" -maxdepth 2 -name application.ini -printf '%h\n' 2>/dev/null | head -1)"
    fi
    ;;
  *.deb)
    mkdir -p "$WORK/unpack"
    if command -v dpkg-deb >/dev/null 2>&1 && dpkg-deb -x "$CANDIDATE" "$WORK/unpack" 2>"$LOGS/unpack.log"; then
      INSTALL_ROOT="$(find "$WORK/unpack" -maxdepth 5 -name application.ini -printf '%h\n' 2>/dev/null | head -1)"
    fi
    ;;
  *) die 2 "unsupported candidate type: $CANDIDATE" ;;
esac
[[ -n "$INSTALL_ROOT" ]] || die 3 "could not find application.ini in the unpacked candidate (see $LOGS/unpack.log)"
echo "$PROG: install root $INSTALL_ROOT"

# ---------------------------------------------------------------------------
# 2. §11 permissions on the SHIPPED archive (not the build tree).
# ---------------------------------------------------------------------------
if "$SCRIPT_DIR/verify-release-permissions.sh" --archive "$CANDIDATE" --full \
     >"$LOGS/permissions.log" 2>&1; then
  record release-permissions-invariant PASS fixture-integration 0 "$LOGS/permissions.log" \
    "verify-release-permissions.sh --archive <candidate> --full"
else
  rc=$?
  record release-permissions-invariant FAIL fixture-integration "$rc" "$LOGS/permissions.log" \
    "verify-release-permissions.sh --archive <candidate> --full"
fi

# ---------------------------------------------------------------------------
# 3. Payload identity + the signed whole-tree seal.
# ---------------------------------------------------------------------------
UPSTREAM="$(tr -d '[:space:]' < "$REPO_ROOT/VERSION" 2>/dev/null)"; UPSTREAM="${UPSTREAM%-*}"
OB_VERSION="$(tr -d '[:space:]' < "$REPO_ROOT/VERSION" 2>/dev/null)"
PROV="$INSTALL_ROOT/openbook-build-provenance.json"
_prov_args=(); [[ -f "$PROV" ]] && _prov_args=(--build-provenance "$PROV")
if python3 "$SCRIPT_DIR/verify_payload.py" --root "$INSTALL_ROOT" \
     --upstream-version "$UPSTREAM" --version "$OB_VERSION" \
     --scope-manifest "$REPO_ROOT/release/scope-manifest.json" "${_prov_args[@]}" \
     >"$LOGS/payload.log" 2>&1; then
  record package-identity-and-seal PASS fixture-integration 0 "$LOGS/payload.log" \
    "verify_payload.py --root <install> --build-provenance <attestation>"
else
  rc=$?
  status=FAIL; [[ -f "$PROV" ]] || status=BLOCKED
  record package-identity-and-seal "$status" fixture-integration "$rc" "$LOGS/payload.log" \
    "verify_payload.py --root <install> --build-provenance <attestation>"
fi

# ---------------------------------------------------------------------------
# 4. It starts, as an ordinary user, and stays up.
# ---------------------------------------------------------------------------
BIN="$INSTALL_ROOT/openbook"
if [[ -x "$BIN" ]]; then
  PROFILE="$WORK/profile"; mkdir -p "$PROFILE"
  ( "$BIN" -headless -no-remote -profile "$PROFILE" about:blank >"$LOGS/launch.log" 2>&1 & echo $! > "$WORK/pid" )
  BP="$(cat "$WORK/pid")"
  alive=1
  for _ in $(seq 1 30); do sleep 1; kill -0 "$BP" 2>/dev/null || { alive=0; break; }; done
  if [[ "$alive" -eq 1 ]] && [[ -f "$PROFILE/prefs.js" || -d "$PROFILE/cache2" || -f "$PROFILE/extensions.json" ]]; then
    record installed-candidate-launch PASS installed-candidate 0 "$LOGS/launch.log" \
      "<install>/openbook -headless -profile <tmp> about:blank (alive 30s, profile written)"
  else
    record installed-candidate-launch FAIL installed-candidate 1 "$LOGS/launch.log" \
      "<install>/openbook -headless -profile <tmp> about:blank"
  fi
  kill "$BP" 2>/dev/null; wait "$BP" 2>/dev/null
else
  record installed-candidate-launch BLOCKED installed-candidate 3 "$LOGS/unpack.log" \
    "no executable <install>/openbook in the candidate"
fi

# ---------------------------------------------------------------------------
# 5. Is the hardening actually IN FORCE, and are the first-party add-ons active?
#    Asked of the running browser from chrome context, not read from files.
# ---------------------------------------------------------------------------
PROBE="$REPO_ROOT/tests/acceptance/marionette_probe.py"
EXPECT="$REPO_ROOT/tests/acceptance/expect-preview.json"
if [[ -x "$BIN" && -f "$PROBE" && -f "$EXPECT" ]]; then
  python3 "$PROBE" --binary "$BIN" --expect "$EXPECT" \
    --json "$LOGS/probe.json" >"$LOGS/probe.log" 2>&1
  rc=$?
  case "$rc" in
    0) record runtime-hardening-effective PASS installed-candidate 0 "$LOGS/probe.log" \
         "marionette_probe.py --binary <install>/openbook --expect expect-preview.json"
       record installed-extension-activation PASS installed-candidate 0 "$LOGS/probe.json" \
         "marionette_probe.py (addons_enabled expectations)" ;;
    3) record runtime-hardening-effective BLOCKED installed-candidate 3 "$LOGS/probe.log" \
         "marionette_probe.py (Marionette did not answer)"
       record installed-extension-activation BLOCKED installed-candidate 3 "$LOGS/probe.log" \
         "marionette_probe.py (Marionette did not answer)" ;;
    *) record runtime-hardening-effective FAIL installed-candidate "$rc" "$LOGS/probe.log" \
         "marionette_probe.py --binary <install>/openbook --expect expect-preview.json"
       record installed-extension-activation FAIL installed-candidate "$rc" "$LOGS/probe.json" \
         "marionette_probe.py (addons_enabled expectations)" ;;
  esac
else
  record runtime-hardening-effective BLOCKED installed-candidate 3 "$LOGS/unpack.log" \
    "runtime probe or expectations missing"
  record installed-extension-activation BLOCKED installed-candidate 3 "$LOGS/unpack.log" \
    "runtime probe or expectations missing"
fi

# ---------------------------------------------------------------------------
# 6. Independent egress observation of THIS candidate.
# ---------------------------------------------------------------------------
OBS="$REPO_ROOT/tests/leak/netns_egress_observer.py"
if [[ -x "$BIN" ]]; then
  OPENBOOK_BIN="$INSTALL_ROOT" python3 "$OBS" --out "$WORK/egress" >"$LOGS/egress.log" 2>&1
  rc=$?
  case "$rc" in
    0)  record independent-egress-capture PASS installed-candidate 0 "$LOGS/egress.log" \
          "netns_egress_observer.py (negative control + browser scenarios)" ;;
    77) record independent-egress-capture BLOCKED installed-candidate 77 "$LOGS/egress.log" \
          "netns_egress_observer.py (prerequisite missing — see log)" ;;
    *)  record independent-egress-capture FAIL installed-candidate "$rc" "$LOGS/egress.log" \
          "netns_egress_observer.py (negative control + browser scenarios)" ;;
  esac
else
  record independent-egress-capture BLOCKED installed-candidate 3 "$LOGS/unpack.log" \
    "no browser binary to observe"
fi

# ---------------------------------------------------------------------------
# 7. The signed N -> N+1 upgrade needs a SECOND signed build and a channel.
# ---------------------------------------------------------------------------
record signed-update-n-to-n1 BLOCKED installed-candidate 77 "$LOGS/unpack.log" \
  "needs a previously published signed build plus the release key: publish N, then run promote.sh for N+1 and apt-get upgrade from N"

# ---------------------------------------------------------------------------
# 8. Emit the evidence, keyed by the candidate hash.
# ---------------------------------------------------------------------------
python3 - "$GATES_JSON" "$OUT" "$CAND_SHA" "$(basename "$CANDIDATE")" "$LOGS" <<'PY'
import json, sys, datetime, os, shutil
gates_path, out, sha, archive, logs = sys.argv[1:6]
gates = [json.loads(l) for l in open(gates_path, encoding="utf-8") if l.strip()]
# Logs outlive the work dir so a reviewer can read what actually happened.
keep = os.path.join(os.path.dirname(os.path.abspath(out)), f"{archive}.acceptance-logs")
try:
    shutil.rmtree(keep, ignore_errors=True)
    shutil.copytree(logs, keep)
    for g in gates:
        if g.get("log"):
            g["log"] = os.path.join(keep, os.path.basename(g["log"]))
except OSError:
    pass
doc = {
    "manifest_kind": "openbook-candidate-acceptance",
    "schema_version": 1,
    "candidate": {"archive": archive, "sha256": sha},
    "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "note": ("Runtime acceptance of ONE artifact. A gate that could not run is BLOCKED with its "
             "prerequisite, never omitted and never PASS; build/scripts/promote.sh treats BLOCKED "
             "exactly like FAIL, so an unrunnable gate cannot pass by staying silent."),
    "gates": gates,
}
with open(out, "w", encoding="utf-8") as fh:
    fh.write(json.dumps(doc, indent=2, sort_keys=True) + "\n")
fails = [g["id"] for g in gates if g["status"] == "FAIL"]
blocked = [g["id"] for g in gates if g["status"] == "BLOCKED"]
print(f"\nacceptance: {len(gates)} gates — "
      f"{sum(1 for g in gates if g['status'] == 'PASS')} PASS, {len(fails)} FAIL, {len(blocked)} BLOCKED")
if fails:
    print("  FAILED:  " + ", ".join(fails))
if blocked:
    print("  BLOCKED: " + ", ".join(blocked))
print(f"acceptance evidence: {out}")
print(f"acceptance logs:     {keep}")
sys.exit(1 if fails else 0)
PY
rc=$?
if [[ "$rc" -ne 0 ]]; then
  echo "$PROG: candidate is NOT acceptable" >&2
  exit 1
fi
echo "$PROG: no gate FAILED. Any BLOCKED gate above still refuses promotion (see docs/PROMOTION.md)."
exit 0
