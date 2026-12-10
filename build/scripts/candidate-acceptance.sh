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
# Results are recorded with their KIND, this command as their PRODUCER and the UTC
# time each was observed, and a gate that could not run is recorded BLOCKED with
# the missing prerequisite — never omitted and never PASS. Promotion treats
# BLOCKED exactly like FAIL, so an unrunnable gate cannot be skipped by staying
# silent. That includes every pre-ship acceptance gate release/scope-manifest.json
# assigns to a shipping component: a gate this command has no harness for is
# written BLOCKED, by name, rather than left out of the evidence.
#
# Exit: 0 no gate FAILED (BLOCKED gates are listed and still refuse promotion);
#       1 a gate FAILED; 2 usage; 3 missing input.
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
    -h|--help) sed -n '4,24p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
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
# The identity promotion requires on installed-candidate evidence
# (release/mandatory-gates.json -> evidence_rules.installed-candidate.producer).
PRODUCER="build/scripts/candidate-acceptance.sh"

record() {
  # record ID STATUS KIND EXIT LOG COMMAND...
  local id="$1" status="$2" kind="$3" code="$4" log="$5"; shift 5
  python3 - "$GATES_JSON" "$id" "$status" "$kind" "$code" "$log" "$CAND_SHA" "$PRODUCER" "$*" <<'PY'
import datetime, json, sys
path, gid, status, kind, code, log, sha, producer, cmd = sys.argv[1:10]
observed = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
with open(path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({"id": gid, "status": status, "kind": kind,
                         "exit_code": int(code), "log": log, "command": cmd,
                         "candidate_sha256": sha, "producer": producer,
                         "observed_utc": observed}) + "\n")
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
# 3. Payload identity, and the chain from the signed build.
#
#    The attestation seals the BUILD OUTPUT tree (<objdir>/dist/bin). `mach
#    package` then TRANSFORMS that tree — loose default prefs and chrome are
#    packed into omni.ja — so the packaged tree deliberately does not match the
#    sealed one member for member, and comparing them would always fail. The
#    chain is: the attestation seals the build output, package.sh verifies the
#    build output against it before packaging, package.sh records the resulting
#    archive's content_sha256 in the descriptor, and promote.sh binds every gate
#    to that hash. So what this gate checks is the descriptor's link to THIS
#    artifact, plus the payload identity of the unpacked tree.
# ---------------------------------------------------------------------------
UPSTREAM="$(tr -d '[:space:]' < "$REPO_ROOT/VERSION" 2>/dev/null)"; UPSTREAM="${UPSTREAM%-*}"
OB_VERSION="$(tr -d '[:space:]' < "$REPO_ROOT/VERSION" 2>/dev/null)"
if python3 "$SCRIPT_DIR/verify_payload.py" --root "$INSTALL_ROOT" \
     --upstream-version "$UPSTREAM" --version "$OB_VERSION" \
     --scope-manifest "$REPO_ROOT/release/scope-manifest.json" \
     >"$LOGS/payload.log" 2>&1; then
  payload_rc=0
else
  payload_rc=$?
fi

if [[ "$payload_rc" -ne 0 ]]; then
  record package-identity-and-seal FAIL fixture-integration "$payload_rc" "$LOGS/payload.log" \
    "verify_payload.py --root <unpacked candidate>"
elif [[ -z "$DESCRIPTOR" ]]; then
  # No descriptor: the payload is right, but nothing ties this artifact to a
  # signed build. That is missing evidence, not a pass.
  echo "no --descriptor supplied: the payload identity is verified, but the link to a signed build is not" \
    >> "$LOGS/payload.log"
  record package-identity-and-seal BLOCKED fixture-integration 77 "$LOGS/payload.log" \
    "verify_payload.py passed; re-run with --descriptor <artifact>.manifest.json to bind this artifact to its signed build"
else
  python3 - "$DESCRIPTOR" "$CAND_SHA" "$(basename "$CANDIDATE")" "$OB_VERSION" \
      >>"$LOGS/payload.log" 2>&1 <<'PYD'
import json, sys
desc_path, sha, archive, version = sys.argv[1:5]
d = json.load(open(desc_path, encoding="utf-8"))
problems = []
if (d.get("content_sha256") or "").lower() != sha:
    problems.append("the descriptor describes a different artifact")
if d.get("archive") and d["archive"] != archive:
    problems.append(f"descriptor archive {d['archive']!r} != {archive!r}")
if version and d.get("version") != version:
    problems.append(f"descriptor version {d.get('version')!r} != {version!r}")
prov = d.get("build_provenance") or {}
if not prov.get("verified") or not prov.get("authenticated_signature"):
    problems.append("the descriptor records no AUTHENTICATED build attestation")
if problems:
    print("descriptor does not bind this artifact to a signed build:")
    for p in problems:
        print("  -", p)
    sys.exit(1)
print("descriptor binds this exact artifact to an authenticated build attestation")
PYD
  chain_rc=$?
  if [[ "$chain_rc" -eq 0 ]]; then
    record package-identity-and-seal PASS fixture-integration 0 "$LOGS/payload.log" \
      "verify_payload.py + descriptor bound to an authenticated attestation"
  else
    record package-identity-and-seal FAIL fixture-integration "$chain_rc" "$LOGS/payload.log" \
      "descriptor does not bind this artifact to a signed build"
  fi
fi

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
# 8. The pre-ship acceptance gates of the shipping components.
#
#    release/scope-manifest.json gives each INCLUDED component the gates it must
#    pass in an installed browser (the proxy manager's live leak capture, the AI
#    assistant's provider/permission integration). They are derived from the
#    manifest, not listed here, so a gate added to the scope can never be missing
#    from the evidence. This command has NO harness that drives the installed
#    extensions — the egress observer above watches the browser's own first-run
#    traffic and does not exercise either extension — so each one is recorded
#    BLOCKED with what it needs. It is not inferred from the unit, node:test or
#    Jest suites: those run against a mocked browser.* API.
# ---------------------------------------------------------------------------
if SCOPE_GATES="$(python3 "$SCRIPT_DIR/promotion_policy.py" \
      --mandatory "$REPO_ROOT/release/mandatory-gates.json" \
      --scope "$REPO_ROOT/release/scope-manifest.json" --scope-gates 2>"$LOGS/scope-gates.log")"; then
  while IFS=$'\t' read -r gate_id component; do
    [[ -n "$gate_id" ]] || continue
    grep -q "\"id\": \"$gate_id\"" "$GATES_JSON" && continue
    echo "$gate_id ($component): no installed-candidate harness is wired into this command" \
      >> "$LOGS/scope-gates.log"
    record "$gate_id" BLOCKED installed-candidate 77 "$LOGS/scope-gates.log" \
      "no installed-candidate harness exists for the $component pre-ship gate: it needs a harness that drives the INSTALLED extension in this candidate and observes it from outside the browser (see tests/acceptance/installed-extension-boundary.md)"
  done <<<"$SCOPE_GATES"
else
  # The scope manifest and the mandatory-gate policy disagree. Promotion refuses
  # on that by itself; say so here too rather than emit evidence that looks whole.
  cat "$LOGS/scope-gates.log" >&2
  record promotion-policy-consistency FAIL fixture-integration 1 "$LOGS/scope-gates.log" \
    "promotion_policy.py --mandatory release/mandatory-gates.json --scope release/scope-manifest.json"
fi

# ---------------------------------------------------------------------------
# 9. Emit the evidence, keyed by the candidate hash.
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
