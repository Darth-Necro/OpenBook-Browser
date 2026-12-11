#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook — production promotion boundary (tester6 OB6-13).
#
# Signing and APT publication used to accept an artifact path and a key handle,
# so holding the release key was enough to publish a package whose mandatory
# runtime gates had never run: the release checklist was documentation, not a
# control. Promotion to the CONSUMER channel now goes through this one command.
#
#   promote.sh --candidate <artifact> --descriptor <artifact>.manifest.json \
#              --evidence release/evidence-manifest.json \
#              --provenance <signed openbook-build-provenance.json> \
#              [--package-inventory <signed archive inventory>] [--deb-inventory <signed deb inventory>] \
#              --pin-currency <signed pin-currency.json> \
#              [--evidence-signer <40-hex> ...] [--evidence-keyring <isolated.gpg>] \
#              --approved-keyring <isolated.gpg> --signing-key <40-hex> \
#              [--version <openbook-version>; default: this checkout's VERSION] \
#              [--publish-apt <repo dir> [--apt-args "..."]] [--dry-run]
#
# The mandatory-gate policy, the scope manifest and their pins are release/ of THIS
# checkout: there is no flag and no environment variable that substitutes them
# (R3-02). A test run may pass --dev-override-inputs --mandatory/--scope-manifest/
# --policy-pins; that run is forced to --dry-run, signs nothing and writes an approval
# marked promotable=false that make-apt-repo.sh refuses.
#
# It refuses unless the descriptor, every mandatory gate and the build
# attestation all bind to the EXACT candidate hash (promote_candidate.py), then
# writes an approval descriptor, signs it with the approved release key, signs
# the artifact itself, and only then may publish. Generic development signing
# (sign.sh --purpose dev) is deliberately unable to produce any of this.
#
# Exit: 0 promoted; 1 refused; 2 usage; 4 missing tool/key; 6 a step failed.
set -euo pipefail

PROG="$(basename "$0")"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." >/dev/null 2>&1 && pwd)"

CANDIDATE="" DESCRIPTOR="" KEYRING="" SIGNING_KEY="" VERSION_ARG=""
PROVENANCE="" INVENTORY="" DEB_INVENTORY=""
# The policy inputs are NOT taken from the environment (an ambient MANDATORY=/POLICY_PINS=
# used to redefine production approval).
unset MANDATORY SCOPE POLICY_PINS
DEV_OVERRIDE=0; DEV_ARGS=()
# Repeatable: the component gates and the candidate-acceptance results are
# separate documents and a release needs both.
EVIDENCE_ARGS=()
PUBLISH_APT="" APT_ARGS="" DRY_RUN=0
PIN_CURRENCY="" EVIDENCE_KEYRING=""
EVIDENCE_SIGNER_ARGS=()

die() { local c="$1"; shift; echo "$PROG: error: $*" >&2; exit "$c"; }
usage() { sed -n '4,22p' "$0" | sed 's/^# \{0,1\}//'; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --candidate) CANDIDATE="${2:?}"; shift 2 ;;
    --version) VERSION_ARG="${2:?}"; shift 2 ;;
    --descriptor) DESCRIPTOR="${2:?}"; shift 2 ;;
    --evidence) EVIDENCE_ARGS+=(--evidence "${2:?}"); shift 2 ;;
    --dev-override-inputs) DEV_OVERRIDE=1; DEV_ARGS+=(--dev-override-inputs); shift ;;
    --mandatory|--scope-manifest|--policy-pins)
      [[ "$DEV_OVERRIDE" -eq 1 ]] || die 2 "$1 is not a production input (release/ of this checkout defines the policy, scope and pins); a test run must pass --dev-override-inputs BEFORE it, and is then non-promotable"
      DEV_ARGS+=("$1" "${2:?}"); shift 2 ;;
    --provenance) PROVENANCE="${2:?}"; shift 2 ;;
    --package-inventory) INVENTORY="${2:?}"; shift 2 ;;
    --deb-inventory) DEB_INVENTORY="${2:?}"; shift 2 ;;
    --approved-keyring) KEYRING="${2:?}"; shift 2 ;;
    --signing-key) SIGNING_KEY="${2:?}"; shift 2 ;;
    --pin-currency) PIN_CURRENCY="${2:?}"; shift 2 ;;
    --evidence-keyring) EVIDENCE_KEYRING="${2:?}"; shift 2 ;;
    --evidence-signer) EVIDENCE_SIGNER_ARGS+=(--evidence-signer "${2:?}"); shift 2 ;;
    --publish-apt) PUBLISH_APT="${2:?}"; shift 2 ;;
    --apt-args) APT_ARGS="${2:?}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die 2 "unknown argument: $1 (try -h)" ;;
  esac
done

# The version being promoted is always named (the descriptor must carry exactly it); the
# default is this checkout's VERSION (main ADR-0035: an empty one skipped the check).
[[ -n "$VERSION_ARG" ]] || VERSION_ARG="$(tr -d '[:space:]' < "$REPO_ROOT/VERSION" 2>/dev/null || true)"
[[ -n "$VERSION_ARG" ]] || die 2 "no --version given and $REPO_ROOT/VERSION is unreadable"
[[ -n "$CANDIDATE" && -n "$DESCRIPTOR" && -n "$SIGNING_KEY" ]] \
  || die 2 "--candidate, --descriptor and --signing-key are required"
[[ -f "$CANDIDATE" ]] || die 2 "candidate not found: $CANDIDATE"
[[ ${#EVIDENCE_ARGS[@]} -gt 0 ]] || EVIDENCE_ARGS=(--evidence "$REPO_ROOT/release/evidence-manifest.json")
[[ -n "$PROVENANCE" && -f "$PROVENANCE" ]] \
  || die 2 "--provenance <signed build attestation> is required: promotion re-verifies the attestation signature instead of trusting the descriptor"
KEYRING="${KEYRING:-${OPENBOOK_PROVENANCE_KEYRING:-}}"
[[ -n "$KEYRING" && -f "$KEYRING" ]] \
  || die 2 "--approved-keyring must name an ISOLATED keyring holding only approved keys"

command -v gpg >/dev/null 2>&1 || die 4 "gpg is required to sign the approval"
[[ -n "$PIN_CURRENCY" && -f "$PIN_CURRENCY" ]] \
  || die 2 "--pin-currency <signed ci/mfsa-track.sh --result-out file> is required: a release needs a fresh upstream-currency PASS for this candidate's upstream version (no result = BLOCKED)"
if [[ "$DEV_OVERRIDE" -eq 1 ]]; then
  DRY_RUN=1
  echo "$PROG: !!! --dev-override-inputs: DRY RUN ONLY, nothing will be signed or published, and the approval is NON-PROMOTABLE !!!" >&2
fi
# Evidence is endorsed by detached signatures (<file>.asc). Which keys may endorse is
# stated, not assumed: with none given, the release key itself is the only endorser
# (the single-maintainer case) and that is said out loud. See docs/PROMOTION.md.
if [[ ${#EVIDENCE_SIGNER_ARGS[@]} -eq 0 ]]; then
  echo "$PROG: NOTE: no --evidence-signer given; evidence must be signed by the release key $SIGNING_KEY itself (no separation of duties)." >&2
  EVIDENCE_SIGNER_ARGS=(--evidence-signer "$SIGNING_KEY")
fi

# FROZEN CANDIDATE. The decision, the approval signature, the artifact signature
# and publication must all be about the SAME bytes. Operating on the caller's path
# leaves a window between each step in which another process can swap the file;
# --expect-sha256 detects that, but detection after the fact is weaker than not
# exposing the file. So the candidate is copied ONCE into a private (0700) staging
# directory, and every step below uses that copy. Outputs are placed next to the
# original only after it is shown to still hash to the approved bytes.
ORIG_CANDIDATE="$CANDIDATE"
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/openbook-promote.XXXXXX")"
chmod 0700 "$STAGE"
trap 'rm -rf "$STAGE"' EXIT
cp -- "$ORIG_CANDIDATE" "$STAGE/$(basename "$ORIG_CANDIDATE")"
chmod 0600 "$STAGE/$(basename "$ORIG_CANDIDATE")"
CANDIDATE="$STAGE/$(basename "$ORIG_CANDIDATE")"

finalize_outputs() {
  # Only after the ORIGINAL is shown to be the approved bytes do outputs go beside it.
  [[ "$(sha256sum "$ORIG_CANDIDATE" | awk '{print $1}')" == "$APPROVED_SHA256" ]] \
    || die 6 "the original candidate changed while it was being promoted (sha256 mismatch); outputs were NOT placed beside it"
  local f
  for f in "${CANDIDATE}.approval.json" "${CANDIDATE}.approval.json.asc" "${CANDIDATE}.asc" "${CANDIDATE}.sha256"; do
    [[ -f "$f" ]] && install -m 0644 -- "$f" "$(dirname "$ORIG_CANDIDATE")/$(basename "$f")"
  done
  return 0
}

# 1. The decision. Refuses on any stale/missing/non-PASS evidence.
APPROVAL="${CANDIDATE}.approval.json"
APPROVED_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
_inv_args=(); [[ -n "$INVENTORY" ]] && _inv_args=(--package-inventory "$INVENTORY")
[[ -n "$DEB_INVENTORY" ]] && _inv_args+=(--deb-inventory "$DEB_INVENTORY")
python3 "$SCRIPT_DIR/promote_candidate.py" \
  --candidate "$CANDIDATE" --descriptor "$DESCRIPTOR" \
  "${EVIDENCE_ARGS[@]}" "${DEV_ARGS[@]}" \
  --provenance "$PROVENANCE" "${_inv_args[@]}" \
  --pin-currency "$PIN_CURRENCY" "${EVIDENCE_SIGNER_ARGS[@]}" \
  --evidence-keyring "${EVIDENCE_KEYRING:-$KEYRING}" \
  --approved-keyring "$KEYRING" --provenance-key "${OPENBOOK_PROVENANCE_PUBKEY:-$SIGNING_KEY}" \
  --signing-key "$SIGNING_KEY" --approved-utc "$APPROVED_UTC" \
  --version "$VERSION_ARG" \
  --out "$APPROVAL" || exit 1
# The bytes the decision was made about. Everything that signs or publishes below
# re-hashes the candidate and refuses if it is no longer these bytes (TOCTOU).
APPROVED_SHA256="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["candidate"]["sha256"])' "$APPROVAL")"
[[ "$(sha256sum "$CANDIDATE" | awk '{print $1}')" == "$APPROVED_SHA256" ]] \
  || die 6 "candidate changed after the approval decision (sha256 mismatch); nothing was signed"

if [[ "$DRY_RUN" -eq 1 ]]; then
  finalize_outputs
  echo "$PROG: --dry-run: approval written to ${ORIG_CANDIDATE}.approval.json; NOT signing and NOT publishing."
  exit 0
fi

# 2. Sign the approval, so publication can verify it independently of who runs it.
echo "$PROG: signing the approval with $SIGNING_KEY"
gpg --batch --yes --local-user "$SIGNING_KEY" --armor --detach-sign \
    --output "${APPROVAL}.asc" "$APPROVAL" || die 6 "failed to sign the approval"

# 3. Sign the artifact itself through the release path (never the dev path).
OPENBOOK_GPG_KEY_ID="$SIGNING_KEY" "$SCRIPT_DIR/sign.sh" \
  --target linux-x64 --artifact "$CANDIDATE" --purpose release \
  --expect-sha256 "$APPROVED_SHA256" \
  || die 6 "artifact signing failed"

# 3b. Place the signature and approval beside the original, only if it is still the approved bytes.
finalize_outputs

# 4. Publication is the ONLY step allowed to touch the consumer channel, and it
#    re-verifies the approval itself rather than trusting this process.
if [[ -n "$PUBLISH_APT" ]]; then
  echo "$PROG: publishing to the consumer APT channel at $PUBLISH_APT"
  # shellcheck disable=SC2086
  OPENBOOK_APPROVAL_KEYRING="$KEYRING" "$SCRIPT_DIR/make-apt-repo.sh" \
    --pool "$(dirname "$CANDIDATE")" --out "$PUBLISH_APT" \
    --approval "$APPROVAL" --approval-signer "$SIGNING_KEY" $APT_ARGS \
    || die 6 "APT publication failed"
else
  echo "$PROG: no --publish-apt given; the signed approval and artifact are ready to publish."
fi

echo "$PROG: promoted $(basename "$ORIG_CANDIDATE")"
