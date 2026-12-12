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
#                           [--provenance|--build-provenance <signed attestation>]
#                           [--package-inventory|--package-seal <signed>]
#                           [--deb-inventory <signed deb inventory>]
#                           [--approved-keyring <isolated.gpg>] [--approved-key <40-hex>]
#                           [--update-rehearsal <record.json> --evidence-signer <40-hex> ...
#                            [--evidence-keyring <isolated.gpg>]] [--out <evidence.json>] [--keep]
#
# The package-identity-and-seal gate no longer accepts the two booleans a
# descriptor carries about itself: it re-verifies the attestation signature (and,
# for an archive, the signed post-packaging inventory; for a .deb the signed archive
# inventory it was staged from AND the signed deb inventory that binds every data and
# control member, R3-01) and is BLOCKED when it cannot. The update gate is BLOCKED
# unless --update-rehearsal names a record of a real N -> N+1 rehearsal bound to this
# candidate, endorsed by a detached signature from an --evidence-signer key (a record
# anyone can write is not evidence), produced with a verified restart probe. The egress capture is KEPT next
# to the evidence and its hash and the scenarios that were NOT run are recorded.
#
# The pre-ship gates of the extensions the scope manifest ships
# (proxy-live-leak-capture, ai-provider-integration) are run by the harnesses under
# tests/acceptance/ (proxy_leak_gate.py, ai_provider_gate.py). They need Docker, root
# (nsenter into the watched namespace) and the unpacked browser; without those the
# harness exits 77 and the row is BLOCKED with the exact prerequisite. A row is PASS
# only when the harness exited 0 AND its verdict and result-contract documents say
# PASS for THIS candidate hash with no sub-check left blocked or unreported.
#
# EVIDENCE RETENTION: every run keeps its logs, captures and verdicts in its OWN
# directory, <out dir>/<archive>.acceptance-logs/<UTC>-<sha12>/, and never deletes or
# overwrites an earlier run's. Rows reference their log relative to the report. If
# the copy fails the report says so and no row stays PASS (an unauditable result is
# not a pass), so the exit status is never 0.
#
# Results are recorded with their KIND, and a gate that could not run is recorded
# BLOCKED with the missing prerequisite — never omitted and never PASS. Promotion
# treats BLOCKED exactly like FAIL, so an unrunnable gate cannot be skipped by
# staying silent.
#
# Exit: 0 ONLY when every gate PASSED; 1 a gate FAILED; 77 no gate FAILED but at least
# one is BLOCKED (never success: a wrapper reading $? must not see 0 for an
# acceptance that proved nothing about the blocked gates); 2 usage; 3 missing input.
set -uo pipefail

PROG="$(basename "$0")"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." >/dev/null 2>&1 && pwd)"

CANDIDATE="" DESCRIPTOR="" OUT="" KEEP=0
PROVENANCE="" INVENTORY="" DEB_INVENTORY="" EVIDENCE_SIGNERS="" EVIDENCE_KEYRING="" APPROVED_KEYRING="${OPENBOOK_PROVENANCE_KEYRING:-}" APPROVED_KEY="${OPENBOOK_PROVENANCE_PUBKEY:-}"
UPDATE_REHEARSAL=""
die() { local c="$1"; shift; echo "$PROG: error: $*" >&2; exit "$c"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --candidate) CANDIDATE="${2:?}"; shift 2 ;;
    --descriptor) DESCRIPTOR="${2:?}"; shift 2 ;;
    --out) OUT="${2:?}"; shift 2 ;;
    --keep) KEEP=1; shift ;;
    --provenance|--build-provenance) PROVENANCE="${2:?}"; shift 2 ;;
    --package-inventory|--package-seal) INVENTORY="${2:?}"; shift 2 ;;
    --deb-inventory) DEB_INVENTORY="${2:?}"; shift 2 ;;
    --evidence-signer) EVIDENCE_SIGNERS="${EVIDENCE_SIGNERS:+$EVIDENCE_SIGNERS,}${2:?}"; shift 2 ;;
    --evidence-keyring) EVIDENCE_KEYRING="${2:?}"; shift 2 ;;
    --approved-keyring) APPROVED_KEYRING="${2:?}"; shift 2 ;;
    --approved-key) APPROVED_KEY="${2:?}"; shift 2 ;;
    --update-rehearsal) UPDATE_REHEARSAL="${2:?}"; shift 2 ;;
    -h|--help) sed -n '4,44p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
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
#
#    verify_payload.py is therefore NOT given the attestation here. With
#    --build-provenance it compares the tree it is shown against the BUILD-OUTPUT
#    seal, which is right for <objdir>/dist/bin and always wrong for a packaged
#    tree: on a real `mach package` archive it reports the stripped launcher and
#    libxul, the packed defaults/pref/autoconfig.js and every sealed build-only
#    member as violations (ADR-0057; package.sh validates its staged tree the same
#    way, without the attestation). What the attestation contributes for a package
#    is checked below instead: its signature, that it is OF this version and
#    upstream, that it is release-grade, and the archive against the signed
#    package seal that is pinned to it.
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
  # The descriptor is an UNSIGNED summary: it is never trusted on its own. It is
  # checked for internal consistency here (this artifact, version, revision); the
  # signed seal/inventory and the attestation signature are RE-VERIFIED below with
  # build_provenance.py --verify-package (archive) or deb_binding.py --verify (.deb),
  # independently of package_manifest.py (main ADR-0035; review findings 3 and 4).
  python3 -I - "$DESCRIPTOR" "$CAND_SHA" "$(basename "$CANDIDATE")" "$OB_VERSION" "${PROVENANCE:-}" \
      >>"$LOGS/payload.log" 2>&1 <<'PYD'
import json, sys
desc_path, sha, archive, version, prov_path = sys.argv[1:6]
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
if prov_path:
    # The descriptor's revision must equal the attestation's (the signature on the
    # attestation is verified below); evidence then carries that revision.
    try:
        rev = str(json.load(open(prov_path, encoding="utf-8")).get("source_revision") or "")
    except (OSError, ValueError):
        rev = ""
    if not rev or d.get("source_revision") != rev:
        problems.append("descriptor source_revision does not equal the attestation's")
if problems:
    print("descriptor does not bind this artifact to a signed build:")
    for p in problems:
        print("  -", p)
    sys.exit(1)
print("descriptor binds this exact artifact to an authenticated build attestation")
PYD
  chain_rc=$?
  if [[ "$chain_rc" -ne 0 ]]; then
    record package-identity-and-seal FAIL fixture-integration "$chain_rc" "$LOGS/payload.log" \
      "descriptor does not bind this artifact to a signed build"
  elif [[ -z "$PROVENANCE" || -z "$APPROVED_KEYRING" || -z "$APPROVED_KEY" ]]; then
    # The descriptor's booleans are claims it makes about itself. Without the
    # attestation, the approved key and the isolated keyring the signature cannot
    # be re-verified here, and an unverified link is not a pass.
    echo "attestation not re-verified: pass --provenance, --approved-key and --approved-keyring" >> "$LOGS/payload.log"
    record package-identity-and-seal BLOCKED fixture-integration 77 "$LOGS/payload.log" \
      "descriptor consistent, but the attestation signature was NOT re-verified (supply --provenance/--approved-key/--approved-keyring)"
  elif ! python3 - "$SCRIPT_DIR" "$PROVENANCE" "$OB_VERSION" "$UPSTREAM" >>"$LOGS/payload.log" 2>&1 <<'PYA'
# The attestation's own identity. verify_payload.py used to assert this as a side
# effect of comparing the tree with the build seal; that comparison is gone for
# packaged trees (see above), the identity check is not.
import sys
sys.path.insert(0, sys.argv[1])
import build_provenance as bp
errors = []
try:
    prov = bp.load(sys.argv[2])
    try:
        bp.assert_identity(prov, ob_version=sys.argv[3], upstream_version=sys.argv[4])
    except bp.ProvenanceError as exc:
        errors.append(str(exc))
    errors += [f"attestation is not release-grade: {g}" for g in bp.release_grade_errors(prov)]
except Exception as exc:  # noqa: BLE001 - an unreadable attestation is a refusal, not a crash
    errors.append(f"the attestation cannot be read: {exc}")
if errors:
    print("the build attestation does not certify this candidate:")
    for e in errors:
        print("  -", e)
    sys.exit(1)
print("the build attestation is of this version and upstream, and is release-grade")
PYA
  then
    record package-identity-and-seal FAIL fixture-integration 1 "$LOGS/payload.log" \
      "the build attestation is not of this version/upstream, or is not release-grade"
  else
    case "$CANDIDATE" in
      *.tar.xz|*.tar.gz|*.tar.bz2)
        if [[ -z "$INVENTORY" ]]; then
          echo "an archive needs its signed post-packaging inventory (--package-inventory)" >> "$LOGS/payload.log"
          record package-identity-and-seal BLOCKED fixture-integration 77 "$LOGS/payload.log" \
            "no signed package inventory: archive members are not bound to the attestation"
        elif python3 "$SCRIPT_DIR/build_provenance.py" --verify-package --archive "$CANDIDATE" \
               --provenance "$PROVENANCE" --package-inventory "$INVENTORY" \
               --approved-key "$APPROVED_KEY" --approved-keyring "$APPROVED_KEYRING" >>"$LOGS/payload.log" 2>&1; then
          record package-identity-and-seal PASS fixture-integration 0 "$LOGS/payload.log" \
            "verify_payload.py + descriptor + build_provenance.py --verify-package (attestation + inventory signatures re-verified)"
        else
          record package-identity-and-seal FAIL fixture-integration "$?" "$LOGS/payload.log" \
            "build_provenance.py --verify-package refused the candidate"
        fi ;;
      *.deb)
        # R3-01: the deb is bound member for member: the attestation signature, the SIGNED
        # archive inventory its payload was staged from, and the SIGNED deb inventory
        # (maintainer scripts, conffiles and non-payload paths included) are all
        # re-verified, and the deb's own bytes are compared with them.
        if [[ -z "$INVENTORY" || -z "$DEB_INVENTORY" ]]; then
          echo "a .deb needs both signed inventories (--package-inventory, --deb-inventory): its data and control members are not bound to the attestation" >> "$LOGS/payload.log"
          record package-identity-and-seal BLOCKED fixture-integration 77 "$LOGS/payload.log" \
            "no signed deb inventory: the .deb's members (libraries, maintainer scripts, non-payload paths) are not bound to the signed build"
        elif python3 - "$SCRIPT_DIR" "$DESCRIPTOR" "$INVENTORY" "$DEB_INVENTORY" "$PROVENANCE" >>"$LOGS/payload.log" 2>&1 <<'PYN'
import json, sys
sys.path.insert(0, sys.argv[1])
import build_provenance as bp
desc, inv, dinv, prov = sys.argv[2:6]
b = (json.load(open(desc, encoding="utf-8")).get("build_provenance") or {})
bad = []
if (b.get("package_inventory_sha256") or "").lower() != bp.sha256_file(inv): bad.append("descriptor does not name this archive inventory")
if (b.get("deb_inventory_sha256") or "").lower() != bp.sha256_file(dinv): bad.append("descriptor does not name this deb inventory")
if (b.get("attestation_sha256") or "").lower() != bp.sha256_file(prov): bad.append("descriptor names a different attestation")
for x in bad: print("  -", x)
sys.exit(1 if bad else 0)
PYN
        then
          if python3 "$SCRIPT_DIR/deb_binding.py" --verify --deb "$CANDIDATE" --package-inventory "$INVENTORY" \
               --provenance "$PROVENANCE" --deb-inventory "$DEB_INVENTORY" \
               --approved-key "$APPROVED_KEY" --approved-keyring "$APPROVED_KEYRING" >>"$LOGS/payload.log" 2>&1; then
            record package-identity-and-seal PASS fixture-integration 0 "$LOGS/payload.log" \
              "verify_payload.py + descriptor + deb_binding.py --verify (attestation, archive inventory and deb inventory signatures re-verified; every deb member compared)"
          else
            record package-identity-and-seal FAIL fixture-integration "$?" "$LOGS/payload.log" \
              "deb_binding.py --verify refused the .deb (members differ from the signed inventories)"
          fi
        else
          record package-identity-and-seal FAIL fixture-integration 1 "$LOGS/payload.log" \
            "descriptor does not name the supplied inventories / attestation"
        fi ;;
      *)
        record package-identity-and-seal FAIL fixture-integration 1 "$LOGS/payload.log" \
          "unsupported candidate type for a signed-inventory binding" ;;
    esac
  fi
fi

# 4. It starts, as an ordinary user, and stays up.
#
#    WHO RUNS WHAT (ADR-0059 and ADR-0057 both hold, whoever starts this command).
#    The launch and probe gates are "starts as an ordinary user". The extension
#    harnesses of section 8 need root (nsenter into the watched namespace); the
#    browser they drive runs in a container as an unprivileged uid.
#      started as an ordinary user: the browser gates run as that user. Each harness
#        runs through `sudo -n` ONLY when OPENBOOK_ACCEPTANCE_SUDO=1 is set (the
#        hosted workflow sets it) and passwordless sudo works: root is never taken
#        silently, because a warm sudo timestamp would otherwise be enough. Without
#        it the harness reports "root on the host" and its row is BLOCKED.
#      started as root: each harness runs as root, and the browser gates drop to an
#        unprivileged uid (setpriv; OPENBOOK_ACCEPTANCE_UID, default 65534). When
#        privileges cannot be dropped the browser gates are BLOCKED. They are never
#        run as root and recorded as an ordinary-user launch.
# ---------------------------------------------------------------------------
AS_UNPRIV=() AS_ROOT=() AS_ROOT_NOTE="" UNPRIV_BLOCK="" LAUNCH_AS="uid $(id -u)"
RUN_DIR="$WORK/run"; mkdir -p "$RUN_DIR"
if [[ "$(id -u)" -eq 0 ]]; then
  UNPRIV_UID="${OPENBOOK_ACCEPTANCE_UID:-65534}"
  SETPRIV="${OPENBOOK_ACCEPTANCE_SETPRIV:-setpriv}"
  if [[ ! "$UNPRIV_UID" =~ ^[1-9][0-9]*$ ]]; then
    UNPRIV_BLOCK="OPENBOOK_ACCEPTANCE_UID=$UNPRIV_UID is not an unprivileged numeric uid; the browser gates will not run as root"
  elif ! command -v "$SETPRIV" >/dev/null 2>&1; then
    UNPRIV_BLOCK="started as root and setpriv (util-linux) is not available to drop privileges; a launch as root is not 'an ordinary user'"
  else
    chown -R "$UNPRIV_UID:$UNPRIV_UID" "$RUN_DIR" && chmod 0711 "$WORK" \
      || UNPRIV_BLOCK="could not hand $RUN_DIR to uid $UNPRIV_UID; the browser gates will not run as root"
    AS_UNPRIV=("$SETPRIV" --reuid "$UNPRIV_UID" --regid "$UNPRIV_UID" --clear-groups
               env "HOME=$RUN_DIR" "TMPDIR=$RUN_DIR" PYTHONDONTWRITEBYTECODE=1)
    LAUNCH_AS="uid $UNPRIV_UID (dropped from root with setpriv)"
  fi
elif [[ "${OPENBOOK_ACCEPTANCE_SUDO:-}" == "1" ]] && command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
  OB_ENV=(); while IFS= read -r _v; do OB_ENV+=("$_v=${!_v}"); done < <(compgen -e | grep '^OPENBOOK_' || true)
  AS_ROOT=(sudo -n -H env "PATH=$PATH" PYTHONDONTWRITEBYTECODE=1 ${OB_ENV[@]+"${OB_ENV[@]}"})
  AS_ROOT_NOTE="; run as root through sudo -n"
fi
if [[ -z "$UNPRIV_BLOCK" && ${#AS_UNPRIV[@]} -gt 0 ]]; then
  # Every file the browser gates read must be readable by that uid, or the gate
  # would fail for a reason that has nothing to do with the candidate.
  for _f in "$INSTALL_ROOT/openbook" "$REPO_ROOT/tests/acceptance/marionette_probe.py" "$REPO_ROOT/tests/acceptance/expect-preview.json"; do
    if ! "${AS_UNPRIV[@]}" test -r "$_f"; then
      UNPRIV_BLOCK="uid $UNPRIV_UID cannot read $_f; run from a world-readable checkout and extraction directory, or set OPENBOOK_ACCEPTANCE_UID"
      break
    fi
  done
fi
[[ -z "$UNPRIV_BLOCK" ]] || echo "$UNPRIV_BLOCK" >> "$LOGS/launch.log"
BIN="$INSTALL_ROOT/openbook"
if [[ -x "$BIN" && -n "$UNPRIV_BLOCK" ]]; then
  record installed-candidate-launch BLOCKED installed-candidate 77 "$LOGS/launch.log" "$UNPRIV_BLOCK"
elif [[ -x "$BIN" ]]; then
  PROFILE="$RUN_DIR/profile"; mkdir -p "$PROFILE"; [[ ${#AS_UNPRIV[@]} -eq 0 ]] || chown "$UNPRIV_UID:$UNPRIV_UID" "$PROFILE"
  ( ${AS_UNPRIV[@]+"${AS_UNPRIV[@]}"} "$BIN" -headless -no-remote -profile "$PROFILE" about:blank >"$LOGS/launch.log" 2>&1 & echo $! > "$WORK/pid" )
  BP="$(cat "$WORK/pid")"
  alive=1
  for _ in $(seq 1 30); do sleep 1; kill -0 "$BP" 2>/dev/null || { alive=0; break; }; done
  if [[ "$alive" -eq 1 ]] && [[ -f "$PROFILE/prefs.js" || -d "$PROFILE/cache2" || -f "$PROFILE/extensions.json" ]]; then
    record installed-candidate-launch PASS installed-candidate 0 "$LOGS/launch.log" \
      "<install>/openbook -headless -profile <tmp> about:blank (alive 30s, profile written; started as $LAUNCH_AS)"
  else
    record installed-candidate-launch FAIL installed-candidate 1 "$LOGS/launch.log" \
      "<install>/openbook -headless -profile <tmp> about:blank (started as $LAUNCH_AS)"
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
if [[ -x "$BIN" && -f "$PROBE" && -f "$EXPECT" && -n "$UNPRIV_BLOCK" ]]; then
  record runtime-hardening-effective BLOCKED installed-candidate 77 "$LOGS/launch.log" "$UNPRIV_BLOCK"
  record installed-extension-activation BLOCKED installed-candidate 77 "$LOGS/launch.log" "$UNPRIV_BLOCK"
elif [[ -x "$BIN" && -f "$PROBE" && -f "$EXPECT" ]]; then
  PROBE_JSON="$LOGS/probe.json"; [[ ${#AS_UNPRIV[@]} -eq 0 ]] || PROBE_JSON="$RUN_DIR/probe.json"
  ${AS_UNPRIV[@]+"${AS_UNPRIV[@]}"} python3 "$PROBE" --binary "$BIN" --expect "$EXPECT" \
    --json "$PROBE_JSON" >"$LOGS/probe.log" 2>&1
  rc=$?
  [[ "$PROBE_JSON" == "$LOGS/probe.json" || ! -f "$PROBE_JSON" ]] || cp -- "$PROBE_JSON" "$LOGS/probe.json"
  case "$rc" in
    0) record runtime-hardening-effective PASS installed-candidate 0 "$LOGS/probe.log" \
         "marionette_probe.py --binary <install>/openbook --expect expect-preview.json (started as $LAUNCH_AS)"
       record installed-extension-activation PASS installed-candidate 0 "$LOGS/probe.json" \
         "marionette_probe.py (addons_enabled expectations; started as $LAUNCH_AS)" ;;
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
EXTRAS="$WORK/extras.json"; echo '{}' > "$EXTRAS"
extra() { python3 - "$EXTRAS" "$1" "$2" <<'PYX'
import json, sys
p, gid, blob = sys.argv[1:4]
d = json.load(open(p)); d.setdefault(gid, {}).update(json.loads(blob)); json.dump(d, open(p, "w"))
PYX
}
egress_kept=1
if [[ -x "$BIN" ]]; then
  # The driven scenarios (ADR-0069) operate the browser in a watched network namespace
  # and need root on the host (nsenter, the namespace's default route), like the other
  # privileged harnesses below; started as root this already is root. With neither root
  # nor passwordless sudo the observer lists them as required-and-not-run, which blocks
  # this row, and says why. It is never skipped quietly.
  ${AS_ROOT[@]+"${AS_ROOT[@]}"} env OPENBOOK_BIN="$INSTALL_ROOT" python3 "$OBS" --out "$WORK/egress" >"$LOGS/egress.log" 2>&1
  rc=$?
  # The observer ran as root through sudo: hand what it wrote back (see the harnesses below).
  # shellcheck disable=SC2024  # the log is the invoking user's own; only chown needs root
  [[ ${#AS_ROOT[@]} -eq 0 ]] || sudo -n chown -R "$(id -u):$(id -g)" "$WORK/egress" >>"$LOGS/egress.log" 2>&1
  # KEEP the capture. $WORK is removed on exit, and the policy requires the
  # capture to be stored with the artifact hash: a PASS row with nothing behind it
  # cannot be audited. The scenarios the observer did NOT run are recorded on the
  # row rather than left in a file nobody reads.
  if [[ -d "$WORK/egress" ]]; then
    # Losing the retained capture is NOT ignorable: a PASS row with no evidence behind
    # it cannot be audited, so a failed copy downgrades the row below.
    if ! { mkdir -p "$LOGS/egress-evidence" && cp -a "$WORK/egress/." "$LOGS/egress-evidence/" 2>>"$LOGS/egress.log"; }; then
      egress_kept=0
      echo "$PROG: could not retain the egress capture under $LOGS/egress-evidence" | tee -a "$LOGS/egress.log" >&2
    fi
    extra independent-egress-capture "$(python3 - "$WORK/egress" <<'PYE'
import hashlib, json, os, sys
root = sys.argv[1]
h = hashlib.sha256(); n = 0
for dp, dn, fn in os.walk(root):
    dn.sort()
    for f in sorted(fn):
        p = os.path.join(dp, f); rel = os.path.relpath(p, root)
        h.update(rel.encode() + b"\0" + hashlib.sha256(open(p, "rb").read()).digest()); n += 1
nr, ran = [], []
v = os.path.join(root, "verdicts.json")
if os.path.isfile(v):
    d = json.load(open(v))
    nr = [s.get("id") for s in d.get("not_run", [])]
    ran = sorted(d.get("scenarios", {}))
print(json.dumps({"evidence_files": n, "evidence_tree_sha256": h.hexdigest(),
                  "scenarios_run": ran, "scenarios_not_run": nr}))
PYE
)"
  fi
  if [[ "$egress_kept" -ne 1 && "$rc" -eq 0 ]]; then
    record independent-egress-capture BLOCKED installed-candidate 77 "$LOGS/egress.log" \
      "netns_egress_observer.py exited 0 but its capture could not be retained next to the evidence (copy failed): an unauditable result is not a PASS"
    rc=-1
  fi
  case "$rc" in
    -1) : ;;   # recorded above
    0)  # A partial run must not satisfy a mandatory gate: when the observer reports
        # scenarios it did NOT run, the row is BLOCKED (the scenarios are listed on it).
        _nr_left="$(python3 -c 'import json,os,sys; v=os.path.join(sys.argv[1],"verdicts.json"); print(len(json.load(open(v)).get("not_run",[])) if os.path.isfile(v) else -1)' "$WORK/egress" 2>/dev/null || echo -1)"
        if [[ "$_nr_left" == "0" ]]; then
          record independent-egress-capture PASS installed-candidate 0 "$LOGS/egress.log" \
            "netns_egress_observer.py (negative control + browser scenarios; capture kept under egress-evidence/)"
        else
          record independent-egress-capture BLOCKED installed-candidate 77 "$LOGS/egress.log" \
            "netns_egress_observer.py ran, but $_nr_left required scenario(s) were NOT run (or the verdict list is unreadable): a partial run is not a PASS"
        fi ;;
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
# The id is ONE string everywhere (mandatory-gates.json, docs, this row). It is
# PASS only when --update-rehearsal names a record of a REAL rehearsal — an older
# published signed build upgraded to THIS candidate over the signed channel, with an
# unsigned package and a downgrade both refused — bound to this candidate's hash.
# Anything else stays BLOCKED; there is no way to reach PASS by omission.
if [[ -n "$UPDATE_REHEARSAL" && -f "$UPDATE_REHEARSAL" ]]; then
  if python3 - "$UPDATE_REHEARSAL" "$CAND_SHA" "$SCRIPT_DIR" "$EVIDENCE_SIGNERS" "${EVIDENCE_KEYRING:-$APPROVED_KEYRING}" >"$LOGS/update-rehearsal.log" 2>&1 <<'PYU'
import hashlib, json, os, sys
path, sha, script_dir, signers, ring = sys.argv[1:6]
sys.path.insert(0, script_dir)
import build_provenance as bp
d = json.load(open(path, encoding="utf-8"))
bad = []
# R3-04: the record is written by an unprivileged tool on the machine that ran it; a record
# anyone can type is not evidence. It must carry a detached signature from an evidence signer.
if not signers.strip() or not ring:
    bad.append("no --evidence-signer / keyring: the record's signature cannot be verified, so it is an unendorsed claim")
else:
    reasons = []
    for fpr in [x.strip().upper() for x in signers.split(",") if x.strip()]:
        ok, why = bp.verify_signature(path, approved_key=fpr, keyring=ring)
        if ok: break
        reasons.append(why)
    else:
        bad.append("the rehearsal record is not endorsed by any evidence signer (" + (reasons[-1] if reasons else "none") + ")")
if d.get("result_class") != "staging-rehearsal-NOT-ISOLATED" or d.get("host_risk_accepted") is not True:
    bad.append("record does not state its result_class/host_risk_accepted (not produced by rehearse-update.py)")
if d.get("restart_probe_verified") is not True:
    bad.append("restart_probe_verified is not true: the probe was not shown to satisfy the probe contract (probe-unverified)")
if d.get("manifest_kind") != "openbook-update-rehearsal": bad.append("manifest_kind is not openbook-update-rehearsal")
if d.get("status") != "PASS": bad.append(f"rehearsal status is {d.get('status')!r}")
if (d.get("to") or {}).get("sha256", "").lower() != sha: bad.append("the rehearsal upgraded to a DIFFERENT candidate hash")
f = d.get("from") or {}
if not f.get("version") or not f.get("sha256"): bad.append("no 'from' build (version + sha256) — an upgrade needs an older published build")
if f.get("sha256", "").lower() == sha: bad.append("'from' and 'to' are the same build")
# The flag list is the one rehearse-update.py emits as REQUIRED; a record from an older or
# hand-written producer that lacks any of them is not a rehearsal of this protocol.
if d.get("schema_version") != 3: bad.append("schema_version is not 3 (record not produced by the current rehearse-update.py)")
for k in ("repo_signatures_verified", "repo_is_dev_unpromotable", "versions_ordered", "installed_n_from_staging",
          "upgraded_over_signed_channel", "unsigned_package_refused", "wrong_key_refused", "tampered_package_refused",
          "downgrade_refused", "installed_files_match_package", "profile_preserved", "extension_state_preserved",
          "protection_state_preserved", "restart_probe_passed", "interrupted_upgrade_recovered"):
    if d.get(k) is not True: bad.append(f"{k} is not true")
if d.get("blocked_reasons"): bad.append("the record lists blocked_reasons")
log = d.get("log")
if not log or not os.path.isfile(os.path.join(os.path.dirname(path), log)):
    bad.append("the rehearsal's own log is not present beside the record")
else:
    if hashlib.sha256(open(os.path.join(os.path.dirname(path), log), "rb").read()).hexdigest() != (d.get("log_sha256") or ""):
        bad.append("the rehearsal log does not match its recorded hash")
for b in bad: print("  -", b)
sys.exit(1 if bad else 0)
PYU
  then
    record signed-update-n-to-n1 PASS installed-candidate 0 "$LOGS/update-rehearsal.log" \
      "update rehearsal record bound to this candidate (N -> N+1 over the signed channel; unsigned and downgrade refused)"
  else
    record signed-update-n-to-n1 BLOCKED installed-candidate 77 "$LOGS/update-rehearsal.log" \
      "the supplied update rehearsal record does not establish a real N -> N+1 upgrade of THIS candidate (see log)"
  fi
else
  record signed-update-n-to-n1 BLOCKED installed-candidate 77 "$LOGS/unpack.log" \
    "needs a previously published signed build plus the release key: publish N, then run promote.sh for N+1 and apt-get upgrade from N, then pass --update-rehearsal"
fi

# ---------------------------------------------------------------------------
# 8. The pre-ship gates of the extensions this candidate ships.
#
#    The gate ids come from release/scope-manifest.json (acceptance_gates of every
#    INCLUDED component): the same derivation promote_candidate.py uses, so a gate
#    the scope names cannot be missing from the report. Each is run by a harness
#    that drives the INSTALLED extension through its own pages inside a network
#    namespace watched by a capture sidecar. A gate with no harness, no browser,
#    or a missing prerequisite (Docker, root, nsenter) is BLOCKED and says which.
# ---------------------------------------------------------------------------
ext_harness() {
  case "$1" in
    proxy-live-leak-capture) echo "$REPO_ROOT/tests/acceptance/proxy_leak_gate.py" ;;
    ai-provider-integration) echo "$REPO_ROOT/tests/acceptance/ai_provider_gate.py" ;;
    *) echo "" ;;
  esac
}
EXT_GATES="$(python3 -I - "$REPO_ROOT/release/scope-manifest.json" 2>"$LOGS/scope-gates.log" <<'PYS'
import json, sys
scope = json.load(open(sys.argv[1], encoding="utf-8"))
seen = []
for comp in scope["preview"]["components"]["included"]:
    for gid in comp.get("acceptance_gates") or []:
        if not isinstance(gid, str) or not gid.replace("-", "").isalnum():
            sys.exit(f"scope manifest names an unusable gate id: {gid!r}")
        if gid not in seen:
            seen.append(gid)
print("\n".join(seen))
PYS
)" || die 3 "could not derive the shipped components' acceptance gates from release/scope-manifest.json (see $LOGS/scope-gates.log)"

for gid in $EXT_GATES; do
  harness="$(ext_harness "$gid")"
  glog="$LOGS/$gid.log"
  if [[ -z "$harness" || ! -f "$harness" ]]; then
    echo "no installed-candidate harness for $gid in this checkout" > "$glog"
    record "$gid" BLOCKED installed-candidate 77 "$glog" \
      "no installed-candidate harness exists for the $gid pre-ship gate: it needs one that drives the INSTALLED extension in this candidate and observes it from outside the browser (tests/acceptance/installed-extension-boundary.md)"
    continue
  fi
  if [[ ! -x "$BIN" ]]; then
    echo "no executable <install>/openbook in the candidate" > "$glog"
    record "$gid" BLOCKED installed-candidate 3 "$glog" "no browser binary to drive ($(basename "$harness") not started)"
    continue
  fi
  gout="$WORK/ext/$gid"; mkdir -p "$gout"
  ${AS_ROOT[@]+"${AS_ROOT[@]}"} python3 "$harness" --binary "$BIN" --out "$gout" --candidate-sha256 "$CAND_SHA" >"$glog" 2>&1
  rc=$?
  # The harness ran as root through sudo: hand what it wrote back, so this user can
  # read, copy and remove it (a failed hand-back surfaces as the copy failing below).
  # shellcheck disable=SC2024  # the log is the invoking user's own; only chown needs root
  [[ ${#AS_ROOT[@]} -eq 0 ]] || sudo -n chown -R "$(id -u):$(id -g)" "$gout" >>"$glog" 2>&1
  # KEEP what the harness produced (captures, fixture logs, verdict). A result whose
  # evidence cannot be retained is not auditable, so a failed copy can never be PASS.
  ext_kept=1
  if ! { mkdir -p "$LOGS/$gid-evidence" && cp -a "$gout/." "$LOGS/$gid-evidence/" 2>>"$glog"; }; then
    ext_kept=0
    echo "$PROG: could not retain the $gid evidence under $LOGS/$gid-evidence" | tee -a "$glog" >&2
  fi
  # What do the harness's own documents say? The exit status alone is not trusted:
  # the verdict must be for THIS gate and THIS candidate, agree with the exit status,
  # and the result contract must validate with no control left blocked or unreported.
  summary="$(python3 - "$gout" "$gid" "$CAND_SHA" "$rc" "$REPO_ROOT/tests/lib" 2>>"$glog" <<'PYV'
import hashlib, json, os, sys
root, gid, sha, rc, lib = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5]
problems, subs, reason = [], {}, ""
h = hashlib.sha256(); n = 0
for dp, dn, fn in os.walk(root):
    dn.sort()
    for f in sorted(fn):
        p = os.path.join(dp, f)
        h.update(os.path.relpath(p, root).encode() + b"\0" + hashlib.sha256(open(p, "rb").read()).digest()); n += 1
want = {0: "PASS", 1: "FAIL", 77: "BLOCKED"}.get(rc)
try:
    v = json.load(open(os.path.join(root, "verdict.json"), encoding="utf-8"))
except (OSError, ValueError) as exc:
    v = {}
    problems.append(f"no readable verdict.json ({exc})")
if v:
    if v.get("gate") != gid:
        problems.append(f"verdict.json is for gate {v.get('gate')!r}")
    if (v.get("candidate_sha256") or "").lower() != sha:
        problems.append("verdict.json is for a different candidate hash")
    if want is None or v.get("status") != want:
        problems.append(f"verdict status {v.get('status')!r} does not match the harness exit status {rc}")
    reason = str(v.get("blocked_reason") or "")
    for s in v.get("subchecks") or []:
        subs.setdefault(str(s.get("status")), []).append(str(s.get("id")))
    if v.get("not_reported"):
        subs.setdefault("BLOCKED", []).extend(f"{i} (never reported)" for i in v["not_reported"])
try:
    sys.path.insert(0, lib)
    import result_contract as rcon
    c = json.load(open(os.path.join(root, "result-contract.json"), encoding="utf-8"))
    rcon.validate(c)
    if c.get("exit_code") != rc:
        problems.append(f"result-contract exit_code {c.get('exit_code')} does not match the harness exit status {rc}")
    if (c.get("identity") or {}).get("candidate_sha256") != sha:
        problems.append("result-contract.json is for a different candidate hash")
    if rc == 0 and any(x.get("status") != "PASS" for x in c.get("controls") or []):
        problems.append("result-contract.json holds a control that is not PASS")
except Exception as exc:  # noqa: BLE001 - any defect here means the PASS is not established
    problems.append(f"result-contract.json is missing or invalid ({type(exc).__name__}: {exc})")
print(json.dumps({"evidence_files": n, "evidence_tree_sha256": h.hexdigest(), "subchecks": subs,
                  "blocked_reason": reason[:600], "verdict_problems": problems}))
PYV
)"
  [[ -n "$summary" ]] || summary='{"verdict_problems": ["the harness evidence could not be summarised"]}'
  extra "$gid" "$summary"
  consistent="$(python3 -c 'import json,sys; print(0 if json.loads(sys.argv[1]).get("verdict_problems") else 1)' "$summary" 2>/dev/null || echo 0)"
  why="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print("; ".join(d.get("verdict_problems") or []) or d.get("blocked_reason") or ", ".join((d.get("subchecks") or {}).get("BLOCKED") or []) or "see log")' "$summary" 2>/dev/null || echo "see log")"
  hname="$(basename "$harness")"
  case "$rc" in
    0)  if [[ "$ext_kept" -ne 1 ]]; then
          record "$gid" BLOCKED installed-candidate 77 "$glog" \
            "$hname exited 0 but its evidence could not be retained (copy failed): an unauditable result is not a PASS"
        elif [[ "$consistent" != "1" ]]; then
          record "$gid" BLOCKED installed-candidate 77 "$glog" \
            "$hname exited 0 but its own documents do not establish a PASS for this candidate: $why"
        else
          record "$gid" PASS installed-candidate 0 "$glog" \
            "$hname --binary <install>/openbook (every sub-check PASS; captures and verdict kept under $gid-evidence/$AS_ROOT_NOTE)"
        fi ;;
    77) record "$gid" BLOCKED installed-candidate 77 "$glog" "$hname could not run or complete: $why" ;;
    *)  record "$gid" FAIL installed-candidate "$rc" "$glog" \
          "$hname --binary <install>/openbook (failed sub-checks: $(python3 -c 'import json,sys; print(", ".join((json.loads(sys.argv[1]).get("subchecks") or {}).get("FAIL") or []) or "none recorded: the harness itself failed, see log")' "$summary" 2>/dev/null || echo "see log"))" ;;
  esac
done

# ---------------------------------------------------------------------------
# 9. Emit the evidence, keyed by the candidate hash.
# ---------------------------------------------------------------------------
python3 - "$GATES_JSON" "$OUT" "$CAND_SHA" "$(basename "$CANDIDATE")" "$LOGS" "${EXTRAS:-}" "${DESCRIPTOR:-}" <<'PY'
import json, sys, datetime, os, shutil
gates_path, out, sha, archive, logs = sys.argv[1:6]
extras_path = sys.argv[6] if len(sys.argv) > 6 else ""
descriptor_path = sys.argv[7] if len(sys.argv) > 7 else ""
# The evidence names the source revision the candidate was built from, taken from
# the descriptor the candidate shipped with. promote_candidate.py refuses evidence
# whose revision is absent or differs from the descriptor's (review finding 4).
source_revision = ""
if descriptor_path:
    try:
        source_revision = str(json.load(open(descriptor_path, encoding="utf-8")).get("source_revision") or "")
    except (OSError, ValueError):
        source_revision = ""
gates = [json.loads(l) for l in open(gates_path, encoding="utf-8") if l.strip()]
extras = json.load(open(extras_path)) if extras_path and os.path.isfile(extras_path) else {}
for g in gates:
    g.update(extras.get(g["id"], {}))
# EVIDENCE RETENTION. Logs, captures and verdicts outlive the work dir, in a directory
# of THIS run: <archive>.acceptance-logs/<UTC>-<sha12>[-n]/. An earlier run's directory
# is never deleted or written into (the previous code removed the whole directory
# first, so a second run destroyed the first run's captures). Rows name their log
# relative to the report, so the report and its evidence can be moved together.
generated = datetime.datetime.now(datetime.timezone.utc)
report_dir = os.path.dirname(os.path.abspath(out))
base = os.path.join(report_dir, f"{archive}.acceptance-logs")
stem = f"{generated.strftime('%Y%m%dT%H%M%SZ')}-{sha[:12]}"
keep, n = os.path.join(base, stem), 1
while os.path.lexists(keep):
    n += 1
    keep = os.path.join(base, f"{stem}-{n}")
retention = {"retained": True, "run_dir": os.path.relpath(keep, report_dir), "reason": ""}
try:
    os.makedirs(base, exist_ok=True)
    shutil.copytree(logs, keep, symlinks=True)   # refuses an existing destination
except OSError as exc:
    retention = {"retained": False, "run_dir": None, "reason": f"{type(exc).__name__}: {exc}"}
for g in gates:
    if not g.get("log"):
        continue
    rel = os.path.relpath(g["log"], logs)
    inside = not rel.startswith(os.pardir) and not os.path.isabs(rel)
    if retention["retained"] and inside:
        g["log"] = os.path.join(retention["run_dir"], rel)
    else:
        g["log"] = None
if not retention["retained"]:
    # A copy failure is not ignorable: the work dir is removed on exit, so nothing
    # behind a PASS row would survive. No row stays PASS and the exit is never 0.
    why = ("this run's evidence could not be retained next to the report (" + retention["reason"]
           + "): an unauditable result is not a PASS")
    for g in gates:
        if g["status"] == "PASS":
            g.update(status="BLOCKED", exit_code=77, command=f"{g.get('command', '')} [{why}]")
    print("acceptance: EVIDENCE NOT RETAINED - " + retention["reason"], file=sys.stderr)
doc = {
    "manifest_kind": "openbook-candidate-acceptance",
    "schema_version": 1,
    "candidate": {"archive": archive, "sha256": sha},
    "source_revision": source_revision,
    "generated_utc": generated.strftime("%Y-%m-%dT%H:%M:%SZ"),
    "evidence_retention": retention,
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
print(f"acceptance logs:     {keep}" if retention["retained"] else "acceptance logs:     NOT RETAINED")
sys.exit(1 if fails else (77 if blocked else 0))
PY
rc=$?
if [[ "$rc" -eq 77 ]]; then
  echo "$PROG: no gate FAILED, but at least one gate is BLOCKED: the candidate is NOT accepted (exit 77; see docs/PROMOTION.md)." >&2
  exit 77
fi
if [[ "$rc" -ne 0 ]]; then
  echo "$PROG: candidate is NOT acceptable" >&2
  exit 1
fi
echo "$PROG: every gate PASSED."
exit 0
