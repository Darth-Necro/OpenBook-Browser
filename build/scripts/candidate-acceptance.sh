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
#                           [--package-seal <seal.json> --build-provenance <att.json>]
#                           [--approved-key <fpr> --approved-keyring <ring>]
#                           [--signed-update-evidence <evidence.json>]
#                           [--out <evidence.json>] [--keep]
#
# --signed-update-evidence takes the document written by
# `build/scripts/signed_update_evidence.py run` for THIS candidate. It is
# validated here (gate, evidence kind, producer, candidate SHA-256, age, every
# required case, and that the predecessor is a promoted release) and becomes the
# gate's ONE record. Without it the gate is BLOCKED; a fixture rehearsal is
# BLOCKED too; evidence that is rejected, or that reports a failed case, is FAIL.
#
# --descriptor alone is not evidence: the package-identity gate re-verifies the
# archive against the signed package seal and checks the seal's and the build
# attestation's signatures itself, so without --package-seal and
# --build-provenance (and the approved key and keyring) it cannot PASS. The
# report names the descriptor's source_revision; promotion refuses a report
# whose revision is absent or differs from the descriptor's.
#
# Results are recorded with their KIND, this command as their PRODUCER and the UTC
# time each was observed, and a gate that could not run is recorded BLOCKED with
# the missing prerequisite — never omitted and never PASS. Promotion treats
# BLOCKED exactly like FAIL, so an unrunnable gate cannot be skipped by staying
# silent. That includes every pre-ship acceptance gate release/scope-manifest.json
# assigns to a shipping component. The proxy manager's and the AI assistant's are
# run by the harnesses under tests/acceptance/ (proxy_leak_gate.py,
# ai_provider_gate.py), which need Docker and root for the watched namespace and
# report BLOCKED with the exact prerequisite when they cannot run; a scope gate
# this command has no harness for is written BLOCKED, by name, rather than left
# out of the evidence.
#
# The gate logs, the egress observer's captures, verdicts and collector control,
# and the two harnesses' verdicts, captures and fixture logs are kept next to the
# report, in a directory of their own per run under
# <archive>.acceptance-evidence/<sha256>/, and the report refers to them by
# report-relative path. An earlier run's evidence is never deleted.
#
# Exit (decided by acceptance_report.py, which writes the report FIRST, for every
# one of these outcomes):
#   0  COMPLETE    every gate PASSED — nothing failed, nothing blocked
#   1  FAILED      a gate FAILED (none blocked), or the evidence was not retained
#   4  INCOMPLETE  nothing failed, but a gate is BLOCKED — not a pass
#   5  FAILED and INCOMPLETE (bit 0 = failed, bit 2 = incomplete)
#   6  the report could not be written
#   2  usage error; 3 an input could not be used (no gate ran, so no report)
set -uo pipefail

PROG="$(basename "$0")"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." >/dev/null 2>&1 && pwd)"

CANDIDATE="" DESCRIPTOR="" OUT="" KEEP=0 SIGNED_UPDATE_EVIDENCE=""
SEAL="" PROVENANCE="" APPROVED_KEY="${OPENBOOK_PROVENANCE_PUBKEY:-}" APPROVED_RING="${OPENBOOK_PROVENANCE_KEYRING:-}"
die() { local c="$1"; shift; echo "$PROG: error: $*" >&2; exit "$c"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --candidate) CANDIDATE="${2:?}"; shift 2 ;;
    --descriptor) DESCRIPTOR="${2:?}"; shift 2 ;;
    --package-seal) SEAL="${2:?}"; shift 2 ;;
    --build-provenance) PROVENANCE="${2:?}"; shift 2 ;;
    --approved-key) APPROVED_KEY="${2:?}"; shift 2 ;;
    --approved-keyring) APPROVED_RING="${2:?}"; shift 2 ;;
    --out) OUT="${2:?}"; shift 2 ;;
    --signed-update-evidence) SIGNED_UPDATE_EVIDENCE="${2:?}"; shift 2 ;;
    --keep) KEEP=1; shift ;;
    -h|--help) sed -n '4,58p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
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
  # OBSERVED_UTC, when set by the caller, is the time the observation was really
  # made (evidence consumed from another tool); otherwise it is now.
  python3 - "$GATES_JSON" "$id" "$status" "$kind" "$code" "$log" "$CAND_SHA" "$PRODUCER" "$*" "${OBSERVED_UTC:-}" <<'PY'
import datetime, json, sys
path, gid, status, kind, code, log, sha, producer, cmd, observed = sys.argv[1:11]
observed = observed or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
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
#    package` then TRANSFORMS that tree — the launcher and libxul.so are
#    stripped, loose default prefs and chrome are packed into omni.ja, build
#    by-products are left behind — so the packaged tree deliberately does not
#    match the sealed one member for member, and comparing them always fails.
#    verify_payload.py is therefore NOT given the attestation here: with
#    --build-provenance it runs exactly that comparison, and it failed every
#    real candidate. It checks the payload identity of the unpacked tree only.
#
#    The chain is: the attestation seals the build output; package.sh verifies
#    the build output against it before packaging and cuts a PACKAGE SEAL that
#    inventories every member of the final archive and is pinned to that
#    attestation's sha256; the release key signs both. The check below
#    re-verifies THIS archive against the package seal member for member,
#    authenticates the seal's and the attestation's signatures, and requires
#    the attestation to be of this version and of the descriptor's revision.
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
  # The descriptor is an UNSIGNED summary: it is never trusted on its own. The gate
  # re-verifies, independently of package_manifest.py, that THIS archive matches the
  # signed package seal member for member and that the seal and the build attestation
  # carry a valid signature from the approved key (review findings 3 and 4).
  python3 -I - "$DESCRIPTOR" "$CAND_SHA" "$(basename "$CANDIDATE")" "$OB_VERSION" \
      "$CANDIDATE" "${SEAL:-}" "${PROVENANCE:-}" "${APPROVED_KEY:-}" "${APPROVED_RING:-}" "$SCRIPT_DIR" \
      "$UPSTREAM" \
      >>"$LOGS/payload.log" 2>&1 <<'PYD'
import json, sys
desc_path, sha, archive, version, cand, seal_path, prov_path, key, ring, scripts, upstream = sys.argv[1:12]
sys.path.insert(0, scripts)
import build_provenance as bp
d = json.load(open(desc_path, encoding="utf-8"))
problems = []
if (d.get("content_sha256") or "").lower() != sha:
    problems.append("the descriptor describes a different artifact")
if d.get("archive") and d["archive"] != archive:
    problems.append(f"descriptor archive {d['archive']!r} != {archive!r}")
if version and d.get("version") != version:
    problems.append(f"descriptor version {d.get('version')!r} != {version!r}")
prov = d.get("build_provenance") or {}
if not prov.get("verified") or not prov.get("authenticated_signature") or not prov.get("package_sealed"):
    problems.append("the descriptor records no AUTHENTICATED, SEALED build attestation")
if not (seal_path and prov_path):
    problems.append("--package-seal and --build-provenance are required: the descriptor alone is not evidence")
else:
    try:
        seal = json.load(open(seal_path, encoding="utf-8"))
        att = json.load(open(prov_path, encoding="utf-8"))
        errs = bp.verify_package_seal(cand, seal, attestation_path=prov_path)
    except (OSError, ValueError, bp.ProvenanceError) as e:
        errs, att = [f"cannot check the package seal: {e}"], {}
    problems += [f"package seal: {e}" for e in errs[:8]]
    for label, path in (("attestation", prov_path), ("package seal", seal_path)):
        ok, why = bp.verify_signature(path, approved_key=key, keyring=ring)
        if not ok:
            problems.append(f"{label} signature not authenticated: {why}")
    # The attestation must be of THIS version and upstream. verify_payload.py used
    # to assert this as part of a tree comparison that cannot hold for a package.
    try:
        bp.assert_identity(att if isinstance(att, dict) else {}, ob_version=version,
                           upstream_version=upstream)
    except bp.ProvenanceError as e:
        problems.append(f"attestation: {e}")
    rev = str(att.get("source_revision") or "") if isinstance(att, dict) else ""
    if not rev or d.get("source_revision") != rev:
        problems.append("descriptor source_revision does not equal the signed attestation's")
if problems:
    print("descriptor does not bind this artifact to a signed build:")
    for p in problems:
        print("  -", p)
    sys.exit(1)
print("the archive matches its signed package seal; descriptor, seal and attestation agree")
PYD
  chain_rc=$?
  if [[ "$chain_rc" -eq 0 ]]; then
    record package-identity-and-seal PASS fixture-integration 0 "$LOGS/payload.log" \
      "verify_payload.py + archive matches its signed package seal + descriptor agrees"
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
# 7. The signed N -> N+1 upgrade needs a SECOND signed build and a channel, so
#    it cannot be run from inside this command. Its result comes from
#    signed_update_evidence.py, and this is the ONLY place it becomes a gate
#    record: promotion refuses contradictory records for one gate, so a result
#    filed separately from this report could never be accepted next to it.
# ---------------------------------------------------------------------------
SU_LOG="$LOGS/signed-update.log"
if [[ -z "$SIGNED_UPDATE_EVIDENCE" ]]; then
  echo "no --signed-update-evidence supplied" > "$SU_LOG"
  record signed-update-n-to-n1 BLOCKED installed-candidate 77 "$SU_LOG" \
    "needs a previously published signed build plus the release key: run build/scripts/signed_update_evidence.py run against the published predecessor, then pass its output with --signed-update-evidence"
else
  python3 "$SCRIPT_DIR/signed_update_evidence.py" validate \
    --evidence "$SIGNED_UPDATE_EVIDENCE" --candidate-sha256 "$CAND_SHA" \
    --mandatory "$REPO_ROOT/release/mandatory-gates.json" \
    --observed-out "$WORK/signed-update.observed" >"$SU_LOG" 2>&1
  rc=$?
  # Keep the document that was judged with the rest of this run's evidence.
  cp -- "$SIGNED_UPDATE_EVIDENCE" "$LOGS/signed-update-evidence.json" 2>>"$SU_LOG" || true
  verdict="$(head -n 1 "$SU_LOG")"
  case "$rc" in
    0)  OBSERVED_UTC="$(tr -d '[:space:]' < "$WORK/signed-update.observed")" \
          record signed-update-n-to-n1 PASS installed-candidate 0 "$SU_LOG" \
          "signed_update_evidence.py validate — $verdict" ;;
    77) record signed-update-n-to-n1 BLOCKED installed-candidate 77 "$SU_LOG" \
          "signed_update_evidence.py validate — $verdict" ;;
    *)  record signed-update-n-to-n1 FAIL installed-candidate "$rc" "$SU_LOG" \
          "signed_update_evidence.py validate — $verdict" ;;
  esac
fi

# ---------------------------------------------------------------------------
# 8. The pre-ship acceptance gates of the shipping components.
#
#    release/scope-manifest.json gives each INCLUDED component the gates it must
#    pass in an installed browser (the proxy manager's live leak capture, the AI
#    assistant's provider/permission integration). They are derived from the
#    manifest, not listed here, so a gate added to the scope can never be missing
#    from the evidence.
#
#    Each has a harness under tests/acceptance/ that drives the INSTALLED
#    extension through its own pages, inside a network namespace watched by a
#    capture sidecar, against local fixtures only (ADR-0046). The harness exits
#    0 PASS / 1 FAIL / 77 BLOCKED and writes verdict.json plus its captures to
#    logs/<gate id>/, which is retained with the rest of this run's evidence. A
#    sub-check that could not be exercised makes the gate BLOCKED, never PASS.
#    A scope gate with no harness is still written BLOCKED, by name. Nothing
#    here is inferred from the unit, node:test or Jest suites: those run against
#    a mocked browser.* API.
# ---------------------------------------------------------------------------
scope_gate_harness() {
  case "$1" in
    proxy-live-leak-capture) echo "$REPO_ROOT/tests/acceptance/proxy_leak_gate.py" ;;
    ai-provider-integration) echo "$REPO_ROOT/tests/acceptance/ai_provider_gate.py" ;;
    *) echo "" ;;
  esac
}

# What the harness's verdict.json says, in one line, and whether it agrees with
# the exit status: prints "<status>\t<summary>". A harness that exits 0 without
# a PASS verdict bound to THIS candidate is not believed.
scope_gate_verdict() {
  python3 - "$1" "$2" "$CAND_SHA" <<'PYV'
import json, sys
path, gate, sha = sys.argv[1:4]
try:
    d = json.load(open(path, encoding="utf-8"))
except (OSError, ValueError) as e:
    print(f"NONE\tno readable verdict.json ({e.__class__.__name__})"); sys.exit(0)
if d.get("gate") != gate or d.get("candidate_sha256") != sha:
    print("NONE\tverdict.json is for another gate or another candidate"); sys.exit(0)
subs = d.get("subchecks") or []
parts = []
if d.get("blocked_reason"):
    parts.append("BLOCKED: " + str(d["blocked_reason"]))
for st in ("FAIL", "BLOCKED"):
    ids = [s.get("id", "?") for s in subs if s.get("status") == st]
    if ids:
        parts.append(f"{st}: " + ", ".join(ids))
npass = sum(1 for s in subs if s.get("status") == "PASS")
parts.append(f"{npass}/{len(subs)} sub-checks PASS")
print(str(d.get("status")) + "\t" + "; ".join(parts).replace("\n", " ")[:900])
PYV
}

if SCOPE_GATES="$(python3 "$SCRIPT_DIR/promotion_policy.py" \
      --mandatory "$REPO_ROOT/release/mandatory-gates.json" \
      --scope "$REPO_ROOT/release/scope-manifest.json" --scope-gates 2>"$LOGS/scope-gates.log")"; then
  while IFS=$'\t' read -r gate_id component; do
    [[ -n "$gate_id" ]] || continue
    grep -q "\"id\": \"$gate_id\"" "$GATES_JSON" && continue
    harness="$(scope_gate_harness "$gate_id")"
    if [[ -z "$harness" || ! -f "$harness" ]]; then
      echo "$gate_id ($component): no installed-candidate harness is wired into this command" \
        >> "$LOGS/scope-gates.log"
      record "$gate_id" BLOCKED installed-candidate 77 "$LOGS/scope-gates.log" \
        "no installed-candidate harness exists for the $component pre-ship gate: it needs a harness that drives the INSTALLED extension in this candidate and observes it from outside the browser (see tests/acceptance/installed-extension-boundary.md)"
      continue
    fi
    glog="$LOGS/$gate_id.log"
    hname="tests/acceptance/$(basename "$harness")"
    if [[ ! -x "$BIN" ]]; then
      echo "no executable <install>/openbook in the candidate" > "$glog"
      record "$gate_id" BLOCKED installed-candidate 3 "$glog" \
        "$hname not run: no browser binary in the candidate to drive"
      continue
    fi
    python3 "$harness" --binary "$BIN" --out "$LOGS/$gate_id" --candidate-sha256 "$CAND_SHA" \
      >"$glog" 2>&1 </dev/null
    rc=$?
    IFS=$'\t' read -r vstatus vsummary < <(scope_gate_verdict "$LOGS/$gate_id/verdict.json" "$gate_id")
    cmd="$hname --binary <install>/openbook ($component, installed) — $vsummary"
    case "$rc" in
      0)  if [[ "$vstatus" == "PASS" ]]; then
            record "$gate_id" PASS installed-candidate 0 "$glog" "$cmd"
          else
            echo "the harness exited 0 but its verdict is '$vstatus': not accepted as a pass" >> "$glog"
            record "$gate_id" FAIL installed-candidate 1 "$glog" "$cmd"
          fi ;;
      77) record "$gate_id" BLOCKED installed-candidate 77 "$glog" "$cmd" ;;
      *)  record "$gate_id" FAIL installed-candidate "$rc" "$glog" "$cmd" ;;
    esac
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
#    acceptance_report.py writes the report for EVERY outcome and returns the
#    exit status documented at the top of this file.
python3 "$SCRIPT_DIR/acceptance_report.py" --gates "$GATES_JSON" --out "$OUT" \
  --sha256 "$CAND_SHA" --archive "$(basename "$CANDIDATE")" --logs "$LOGS" --egress "$WORK/egress" \
  ${DESCRIPTOR:+--descriptor "$DESCRIPTOR"}
rc=$?
case "$rc" in
  0) echo "$PROG: COMPLETE — every gate passed for this exact artifact." ;;
  1) echo "$PROG: candidate is NOT acceptable: a gate FAILED or this run's evidence could not be retained." >&2 ;;
  4) echo "$PROG: INCOMPLETE — no gate failed, but at least one is BLOCKED. This is not a pass; promotion refuses it (see docs/PROMOTION.md)." >&2 ;;
  5) echo "$PROG: candidate is NOT acceptable: a gate FAILED, and others are BLOCKED." >&2 ;;
  6) echo "$PROG: the acceptance report could not be written." >&2 ;;
  *) echo "$PROG: internal error writing the acceptance report (status $rc)." >&2; rc=1 ;;
esac
exit "$rc"
