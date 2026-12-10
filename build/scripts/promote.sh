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
#              --mandatory release/mandatory-gates.json \
#              --scope release/scope-manifest.json \
#              --approved-keyring <isolated.gpg> --signing-key <40-hex> \
#              [--publish-apt <repo dir> [--apt-args "..."]] [--dry-run]
#
# --evidence is repeatable: pass the candidate's own <artifact>.acceptance.json
# (written by candidate-acceptance.sh) and the document recording component-gates.
#
# It refuses unless the descriptor, every mandatory gate and the build
# attestation all bind to the EXACT candidate hash (promote_candidate.py), and
# unless the scope manifest's pre-ship acceptance gates are all in the mandatory
# list (promotion_policy.py — the two cannot drift apart unnoticed), then
# writes an approval descriptor, signs it with the approved release key, signs
# the artifact itself, and only then may publish. Generic development signing
# (sign.sh --purpose dev) is deliberately unable to produce any of this.
#
# Exit: 0 promoted; 1 refused; 2 usage; 4 missing tool/key; 6 a step failed.
set -euo pipefail

PROG="$(basename "$0")"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." >/dev/null 2>&1 && pwd)"

CANDIDATE="" DESCRIPTOR="" MANDATORY="" SCOPE="" KEYRING="" SIGNING_KEY=""
# Repeatable: the component gates and the candidate-acceptance results are
# separate documents and a release needs both.
EVIDENCE_ARGS=()
PUBLISH_APT="" APT_ARGS="" DRY_RUN=0

die() { local c="$1"; shift; echo "$PROG: error: $*" >&2; exit "$c"; }
usage() { sed -n '4,29p' "$0" | sed 's/^# \{0,1\}//'; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --candidate) CANDIDATE="${2:?}"; shift 2 ;;
    --descriptor) DESCRIPTOR="${2:?}"; shift 2 ;;
    --evidence) EVIDENCE_ARGS+=(--evidence "${2:?}"); shift 2 ;;
    --mandatory) MANDATORY="${2:?}"; shift 2 ;;
    --scope) SCOPE="${2:?}"; shift 2 ;;
    --approved-keyring) KEYRING="${2:?}"; shift 2 ;;
    --signing-key) SIGNING_KEY="${2:?}"; shift 2 ;;
    --publish-apt) PUBLISH_APT="${2:?}"; shift 2 ;;
    --apt-args) APT_ARGS="${2:?}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die 2 "unknown argument: $1 (try -h)" ;;
  esac
done

[[ -n "$CANDIDATE" && -n "$DESCRIPTOR" && -n "$SIGNING_KEY" ]] \
  || die 2 "--candidate, --descriptor and --signing-key are required"
[[ -f "$CANDIDATE" ]] || die 2 "candidate not found: $CANDIDATE"
[[ ${#EVIDENCE_ARGS[@]} -gt 0 ]] || EVIDENCE_ARGS=(--evidence "$REPO_ROOT/release/evidence-manifest.json")
MANDATORY="${MANDATORY:-$REPO_ROOT/release/mandatory-gates.json}"
SCOPE="${SCOPE:-$REPO_ROOT/release/scope-manifest.json}"
KEYRING="${KEYRING:-${OPENBOOK_PROVENANCE_KEYRING:-}}"
[[ -n "$KEYRING" && -f "$KEYRING" ]] \
  || die 2 "--approved-keyring must name an ISOLATED keyring holding only approved keys"

command -v gpg >/dev/null 2>&1 || die 4 "gpg is required to sign the approval"

# The candidate must be a build of THIS checkout's version: the policy, the scope
# and the gate definitions being applied are this checkout's.
OB_VERSION="$(tr -d '[:space:]' < "$REPO_ROOT/VERSION" 2>/dev/null || true)"
[[ -n "$OB_VERSION" ]] || die 2 "cannot read $REPO_ROOT/VERSION"

# 1. The decision. Refuses on any stale/missing/non-PASS/malformed/contradictory
#    evidence, and on any scope-manifest / mandatory-gate mismatch.
APPROVAL="${CANDIDATE}.approval.json"
APPROVED_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
python3 "$SCRIPT_DIR/promote_candidate.py" \
  --candidate "$CANDIDATE" --descriptor "$DESCRIPTOR" \
  "${EVIDENCE_ARGS[@]}" --mandatory "$MANDATORY" --scope "$SCOPE" \
  --version "$OB_VERSION" \
  --signing-key "$SIGNING_KEY" --approved-utc "$APPROVED_UTC" \
  --out "$APPROVAL" || exit 1

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "$PROG: --dry-run: approval written to $APPROVAL; NOT signing and NOT publishing."
  exit 0
fi

# 2. Sign the approval, so publication can verify it independently of who runs it.
echo "$PROG: signing the approval with $SIGNING_KEY"
gpg --batch --yes --local-user "$SIGNING_KEY" --armor --detach-sign \
    --output "${APPROVAL}.asc" "$APPROVAL" || die 6 "failed to sign the approval"

# 3. Sign the artifact itself through the release path (never the dev path).
OPENBOOK_GPG_KEY_ID="$SIGNING_KEY" "$SCRIPT_DIR/sign.sh" \
  --target linux-x64 --artifact "$CANDIDATE" --purpose release \
  || die 6 "artifact signing failed"

# 4. Publication is the ONLY step allowed to touch the consumer channel, and it
#    re-verifies the approval itself rather than trusting this process.
if [[ -n "$PUBLISH_APT" ]]; then
  echo "$PROG: publishing to the consumer APT channel at $PUBLISH_APT"
  # shellcheck disable=SC2086
  OPENBOOK_APPROVAL_KEYRING="$KEYRING" "$SCRIPT_DIR/make-apt-repo.sh" \
    --pool "$(dirname "$CANDIDATE")" --out "$PUBLISH_APT" \
    --approval "$APPROVAL" $APT_ARGS \
    || die 6 "APT publication failed"
else
  echo "$PROG: no --publish-apt given; the signed approval and artifact are ready to publish."
fi

echo "$PROG: promoted $(basename "$CANDIDATE")"
